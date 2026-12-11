"""Claim-level evaluation: does the verifier catch a vendor's false CBOM/SBOM statements?

Detection accuracy (corpus_eval) is not the same thing as verification accuracy. Here every held-out image
gets an honest CBOM and SBOM built from its linker map, then one misstatement is seeded at a time:

  omission          a shipped algorithm is left out of the CBOM       -> should raise undeclared-crypto
  phantom           an algorithm the build never contained is listed  -> should raise phantom-claim
  phantom-discarded an algorithm compiled but removed by the linker   -> should raise phantom-claim
  library-omission  a linked crypto library is left out of the SBOM   -> should raise undeclared-crypto-library

The verifier runs as an outside auditor would: on the stripped image only, without the map. The honest
documents measure false accusations. Three evidence sources are compared under the same claim checker:
IoTruth, findcrypt YARA rules, and algorithm-name strings (what a text-matching verifier sees).

This is a post-freeze analysis: it runs the frozen detector and does not change it.
"""
from __future__ import annotations

import json
import math
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from . import certs, check, corpus_eval, detect, ext_ct, fuse, image, libid, truth

CATALOG = ["AES", "AES-GCM", "SHA-1", "SHA-256", "SHA-512", "MD5", "DES", "ChaCha20", "Blowfish", "Camellia",
           "ECC-P-256", "ECC-P-384", "ECC-P-521", "ECC-secp256k1", "Curve25519", "ML-KEM", "ML-DSA", "RSA"]
LIBS = ["mbedTLS", "BearSSL", "wolfSSL", "wpa_supplicant", "Bluetooth stack", "Wi-Fi blob"]
LIB_NAMES = {"Bluetooth stack": "NimBLE", "Wi-Fi blob": "esp_wifi"}
SHIPPED = ("core-linked", "rom-backed", "hardware-backed")


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return (round((c - h) / d, 3), round((c + h) / d, 3))


def _cbom(algs) -> dict:
    return {"components": [{"type": "cryptographic-asset", "name": a,
                            "cryptoProperties": {"assetType": "algorithm"}} for a in sorted(algs)]}


def _sbom(libs) -> dict:
    return {"components": [{"type": "library", "name": LIB_NAMES.get(lib, lib)} for lib in sorted(libs)]}


def _flat(prims: set[str]) -> dict:
    return {p: {"verdict": "CONFIRMED", "implementations_min": 1, "evidence": []} for p in prims}


def _outcome(findings, rule_hit: str, subject: str) -> str:
    for f in findings:
        if f["subject"] == subject and f["rule"] == rule_hit:
            return "flagged"
    for f in findings:
        if f["subject"] == subject and f["rule"] in ("claim-unverifiable", "claim-referenced-only"):
            return "abstained"
    return "missed"


def one(args) -> dict:
    item, data_dir = args
    base = Path(data_dir) / item["release"] / item["name"]
    img = image.load(f"{base}.bin")
    tinv = truth.parse_map(f"{base}.map.gz").inventory()
    evidence = detect.run_all(img)
    cert_list = certs.find_certificates(img)
    keys = certs.find_private_keys(img)
    tls = [s for e in evidence if e.kind == "tls" for s in e.extra.get("suites", [])]
    libraries = {e.primitive[4:]: "string" for e in evidence
                 if e.kind == "string" and e.primitive[4:] not in ("ESP-IDF",)}
    sources = {"iotruth": fuse.fuse(evidence, cert_list),
               "iotruth + ext_ct (post-freeze)": fuse.fuse(evidence + ext_ct.scan(img), cert_list),
               "names in strings": _flat(corpus_eval.strings_baseline(img))}
    fc = corpus_eval.findcrypt_baseline(img, Path(data_dir) / "baselines" / "findcrypt3.rules")
    if fc is not None:
        sources["findcrypt YARA"] = _flat(fc)

    usable = {a for a in CATALOG if a in check.normalise_algorithm(a)}
    shipped = {p for p, r in tinv.items() if r["status"] in SHIPPED and p in usable}
    discarded = {p for p, r in tinv.items() if r["status"] == "discarded" and p in usable} - shipped
    absent = {p for p in usable if p not in tinv or tinv[p]["status"] == "absent"}
    linked_libs = {lib for p, r in tinv.items() if r["status"] == "core-linked" for lib in r["libraries"] if lib in LIBS}

    def run(src, cbom=None, sbom=None):
        return check.check(sources[src], cert_list, keys, tls, libraries, img.chip, cbom=cbom, sbom=sbom)

    rows = []
    for src in sources:
        honest = run(src, _cbom(shipped), _sbom(linked_libs))
        false_flags = [f["subject"] for f in honest if f["rule"] in ("undeclared-crypto", "phantom-claim")]
        rows.append({"source": src, "case": "honest-cbom", "subject": "*",
                     "outcome": "false-accusation" if false_flags else "clean", "detail": false_flags})
        for a in sorted(shipped):
            if a == "AES" and "AES-GCM" in shipped:
                continue                      # declaring AES-GCM already declares AES
            out = _outcome(run(src, _cbom(shipped - {a})), "undeclared-crypto", a)
            rows.append({"source": src, "case": "omission", "subject": a, "outcome": out})
            if a in truth.CONSTANT_BEARING and tinv[a]["status"] == "core-linked":
                rows.append({"source": src, "case": "omission (has constants, in software)", "subject": a,
                             "outcome": out})
        for case, pool in (("phantom", absent), ("phantom-discarded", discarded)):
            for b in sorted(pool):
                out = _outcome(run(src, _cbom(shipped | {b})), "phantom-claim", b)
                rows.append({"source": src, "case": case, "subject": b, "outcome": out})
    named = libid.name_libraries(img.data)
    lib_rules = ("undeclared-crypto-library", "sbom-too-few-crypto-libraries")
    for src, libs in (("frozen string scan", libraries), ("libid (post-freeze)", {**libraries, **named})):
        def run_lib(sbom):
            return check.check(sources["iotruth"], cert_list, keys, tls, libs, img.chip, sbom=sbom)
        honest_lib = run_lib(_sbom(linked_libs))
        lib_false = [f["subject"] for f in honest_lib if f["rule"] in lib_rules]
        rows.append({"source": src, "case": "honest-sbom", "subject": "*",
                     "outcome": "false-accusation" if lib_false else "clean", "detail": lib_false})
        for lib in sorted(linked_libs):
            fs = run_lib(_sbom(linked_libs - {lib}))
            hit = any(f["rule"] == "undeclared-crypto-library" and f["subject"] == lib for f in fs)
            counted = any(f["rule"] == "sbom-too-few-crypto-libraries" for f in fs)
            rows.append({"source": src, "case": "library-omission", "subject": lib,
                         "outcome": "flagged" if hit else "flagged-unnamed" if counted else "missed"})
    return {"id": item["id"], "split": item["split"], "arch": img.arch, "rows": rows}


def summarise(results: list[dict], split: str = "heldout") -> dict:
    agg = defaultdict(Counter)
    per_subject = defaultdict(Counter)
    for r in results:
        if r["split"] != split:
            continue
        for row in r["rows"]:
            agg[(row["source"], row["case"])][row["outcome"]] += 1
            if row["source"] in ("iotruth", "libid (post-freeze)") and not row["case"].startswith(("honest", "omission (")):
                per_subject[(row["case"], row["subject"])][row["outcome"]] += 1
    out = {}
    for (src, case), c in sorted(agg.items()):
        n = sum(c.values())
        good = c["flagged"] + c["flagged-unnamed"] if case not in ("honest-cbom", "honest-sbom") else c["clean"]
        out.setdefault(src, {})[case] = {"n": n, **dict(c), "rate": round(good / n, 3) if n else None,
                                         "ci95": wilson(good, n)}
    return {"cases": out, "by_subject": {f"{k[0]}:{k[1]}": dict(v) for k, v in sorted(per_subject.items())}}


def to_markdown(s: dict, n_images: int) -> str:
    lines = [f"# Claim verification: seeded misstatements on {n_images} held-out images", "",
             "The verifier sees only the stripped image (no linker map). Rate = share flagged correctly; for honest "
             "documents, share with no false accusation. 95% Wilson intervals; cases within one image are not "
             "independent, so read the intervals as optimistic.", "",
             "| Evidence source | Case | N | Flagged / clean | Abstained (UNVERIFIABLE) | Missed / falsely accused | Rate [95% CI] |",
             "|---|---|---|---|---|---|---|"]
    for src, cases in s["cases"].items():
        for case, v in cases.items():
            honest = case.startswith("honest")
            good = v.get("clean", 0) if honest else v.get("flagged", 0) + v.get("flagged-unnamed", 0)
            bad = v.get("false-accusation", 0) if honest else v.get("missed", 0)
            lines.append(f"| {src} | {case} | {v['n']} | {good} | {v.get('abstained', 0)} | {bad} | "
                         f"{v['rate']:.3f} [{v['ci95'][0]:.2f}, {v['ci95'][1]:.2f}] |")
    lines += ["", "## IoTruth outcome by subject", "", "| Case:subject | Outcomes |", "|---|---|"]
    for k, v in s["by_subject"].items():
        lines.append(f"| {k} | {', '.join(f'{o} {n}' for o, n in sorted(v.items()))} |")
    return "\n".join(lines) + "\n"


def run(manifest: str, data_dir: str, out: Path) -> dict:
    items = json.loads(Path(manifest).read_text())["images"]
    with ProcessPoolExecutor(max_workers=4) as ex:
        results = list(ex.map(one, [(i, data_dir) for i in items]))
    s = summarise(results)
    n = sum(r["split"] == "heldout" for r in results)
    (out / "claims.json").write_text(json.dumps({"summary": s, "images": results}, indent=2), encoding="utf-8")
    md = to_markdown(s, n)
    (out / "claims.md").write_text(md, encoding="utf-8")
    print(md)
    return s
