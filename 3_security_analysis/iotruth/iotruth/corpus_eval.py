"""Run the detector, its ablations and two baselines over a corpus with linker-map truth."""
from __future__ import annotations

import json
import re
import time
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from . import certs, check, detect, evaluate, fuse, image, truth

CRYPTO_STACKS = ("BearSSL", "mbedTLS", "wolfSSL", "wpa_supplicant", "Bluetooth stack", "Wi-Fi blob", "tinycrypt")

FINDCRYPT_MAP = [(r"^RijnDael", "AES"), (r"^MD5_Constants", "MD5"), (r"^SHA1_Constants", "SHA-1"),
                 (r"^SHA256_Constants", "SHA-256"), (r"^SHA512_Constants", "SHA-512"), (r"^DES_", "DES"),
                 (r"^BLOWFISH_Constants", "Blowfish"), (r"^(salsa20|Sosemanuk)", "ChaCha20")]
STRING_MAP = [(rb"AES", "AES"), (rb"SHA-?1(?![0-9])", "SHA-1"), (rb"SHA-?256", "SHA-256"), (rb"SHA-?512", "SHA-512"),
              (rb"(?<![A-Za-z])MD5", "MD5"), (rb"(?<![A-Za-z])3?DES(?![A-Za-z])", "DES"), (rb"(?i)chacha", "ChaCha20"),
              (rb"(?i)secp256r1|prime256v1|P-256", "ECC-P-256"), (rb"(?i)secp384r1|P-384", "ECC-P-384"),
              (rb"(?i)secp521r1|P-521", "ECC-P-521"), (rb"(?i)x25519|ed25519|curve25519", "Curve25519"),
              (rb"GCM", "AES-GCM"), (rb"(?i)blowfish", "Blowfish")]


def strings_baseline(img) -> set[str]:
    text = b"\n".join(m.group(0) for m in re.finditer(rb"[\x20-\x7e]{4,}", img.data))
    return {p for rx, p in STRING_MAP if re.search(rx, text)}


def findcrypt_baseline(img, rules_path: Path) -> set[str] | None:
    if not rules_path.exists():
        return None
    import yara

    rules = yara.compile(filepath=str(rules_path))
    found = set()
    for m in rules.match(data=img.data):
        for rx, p in FINDCRYPT_MAP:
            if re.search(rx, m.rule):
                found.add(p)
    return found


def _as_inventory(prims: set[str]) -> dict:
    return {p: {"verdict": "CONFIRMED"} for p in prims}


def one(args) -> dict:
    item, data_dir = args
    d = Path(data_dir)
    base = d / item["release"] / item["name"]
    t0 = time.time()
    img = image.load(f"{base}.bin")
    tr = truth.parse_map(f"{base}.map.gz")
    tinv = tr.inventory()
    per_kind = {name: fn(img) for name, fn in detect.ALL_DETECTORS.items()}
    evidence = [e for ev in per_kind.values() for e in ev]
    cert_list = certs.find_certificates(img)
    inventory = fuse.fuse(evidence, cert_list)
    detect_time = time.time() - t0

    methods = {"iotruth": fuse.present(inventory), "iotruth-strict": fuse.present(inventory, strict=True)}
    methods["ablation: byte tables only"] = fuse.present(fuse.fuse(per_kind["table"]))
    methods["ablation: tables + literal pools"] = fuse.present(fuse.fuse(per_kind["table"] + per_kind["literal"]))
    fc = findcrypt_baseline(img, d / "baselines" / "findcrypt3.rules")
    if fc is not None:
        methods["baseline: findcrypt YARA"] = fc
    methods["baseline: name strings"] = strings_baseline(img)
    scores = {m: evaluate.primitive_scores(_as_inventory(p), tinv) for m, p in methods.items()}

    occ = evaluate.occurrence_scores(evidence, img, tr)
    stacks = sorted({lib for p, r in tinv.items() if p in truth.CONSTANT_BEARING and r["status"] == "core-linked"
                     for lib in r["libraries"] if lib in CRYPTO_STACKS})
    matter_test = [c["subject"] for c in cert_list if c["matter"] and ("=FFF1" in c["subject"] or "Dev " in c["subject"])]
    return {
        "id": item["id"], "split": item["split"], "chip": img.chip, "arch": img.arch,
        "idf": img.app_desc.get("idf_ver", ""), "size": len(img.data), "seconds": round(detect_time, 2),
        "scores": {m: {"counts": s["counts"], "rows": s["rows"]} for m, s in scores.items()},
        "attribution": occ["counts"], "stacks": stacks,
        "no_software_impl": {p: r["status"] for p, r in tinv.items() if r["status"] in ("rom-backed", "hardware-backed")},
        "discarded": sorted(p for p, r in tinv.items() if r["status"] == "discarded" and p in truth.CONSTANT_BEARING),
        "certificates": len(cert_list), "matter_test_certs": matter_test,
    }


def _pr(rows: list[Counter]) -> dict:
    c = Counter()
    for r in rows:
        c.update(r)
    tp, fn, fp = c["TP"], c["FN"], c["FP"] + c["FP-explained"]
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    return {"TP": tp, "FP": fp, "FN": fn, "precision": round(p, 3), "recall": round(r, 3),
            "f1": round(2 * p * r / (p + r), 3) if p + r else 0.0}


def summarise(results: list[dict]) -> dict:
    out = {}
    for split in ("dev", "heldout"):
        sub = [r for r in results if r["split"] == split]
        if not sub:
            continue
        methods = sub[0]["scores"].keys()
        out[split] = {"images": len(sub),
                      "methods": {m: _pr([Counter(r["scores"][m]["counts"]) for r in sub]) for m in methods}}
        by_arch = {}
        for a in sorted({r["arch"] for r in sub}):
            s = [r for r in sub if r["arch"] == a]
            by_arch[a] = {"images": len(s), **_pr([Counter(r["scores"]["iotruth"]["counts"]) for r in s])}
        out[split]["by_arch"] = by_arch
        per_prim = defaultdict(Counter)
        for r in sub:
            for row in r["scores"]["iotruth"]["rows"]:
                per_prim[row["primitive"]][row["outcome"]] += 1
        out[split]["by_primitive"] = {p: dict(c) for p, c in sorted(per_prim.items())}
        att = Counter()
        for r in sub:
            att.update(r["attribution"])
        exact = att["correct"] + att["wrong"]
        lto = att["correct-heuristic"] + att["wrong-heuristic"]
        out[split]["attribution"] = {
            **dict(att), "total": sum(att.values()),
            "exact_precision": round(att["correct"] / exact, 3) if exact else None,
            "lto_heuristic_precision": round(att["correct-heuristic"] / lto, 3) if lto else None,
            "share_needing_lto_heuristic": round((lto + att["lto-unattributable"]) / max(1, sum(att.values())), 3),
        }
        n = [len(r["stacks"]) for r in sub]
        out[split]["stacks"] = {"min": min(n), "max": max(n), "mean": round(sum(n) / len(n), 2),
                                "images_with_2_or_more": sum(x >= 2 for x in n)}
        out[split]["images_with_matter_test_certs"] = sum(bool(r["matter_test_certs"]) for r in sub)
        out[split]["mean_seconds"] = round(sum(r["seconds"] for r in sub) / len(sub), 1)
    return out


def to_markdown(summary: dict, results: list[dict]) -> str:
    lines = ["# Evaluation: crypto recovered from stripped images vs. linker-map truth", ""]
    for split, title in (("heldout", "Held-out images (rules frozen before download)"), ("dev", "Development images")):
        if split not in summary:
            continue
        s = summary[split]
        lines += [f"## {title}: {s['images']} images", "", "| Method | TP | FP | FN | Precision | Recall | F1 |",
                  "|---|---|---|---|---|---|---|"]
        for m, v in s["methods"].items():
            lines.append(f"| {m} | {v['TP']} | {v['FP']} | {v['FN']} | {v['precision']:.3f} | {v['recall']:.3f} | {v['f1']:.3f} |")
        lines += ["", "| Architecture | Images | Precision | Recall |", "|---|---|---|---|"]
        for a, v in s["by_arch"].items():
            lines.append(f"| {a} | {v['images']} | {v['precision']:.3f} | {v['recall']:.3f} |")
        lines += ["", "| Algorithm | " + "TP | FN | FP | FP (no software impl.) | TN |", "|---|---|---|---|---|---|"]
        for p, c in s["by_primitive"].items():
            lines.append(f"| {p} | {c.get('TP', 0)} | {c.get('FN', 0)} | {c.get('FP', 0)} | {c.get('FP-explained', 0)} | {c.get('TN', 0) + c.get('TN-invisible', 0)} |")
        a, st = s["attribution"], s["stacks"]
        lines += ["", f"- Hit attribution: {a['total']} hits; exact-section precision {a['exact_precision']}; "
                      f"LTO-heuristic precision {a['lto_heuristic_precision']}; {a['share_needing_lto_heuristic']:.0%} of hits fall in LTO partitions.",
                  f"- Independent crypto stacks per image: min {st['min']}, mean {st['mean']}, max {st['max']}; "
                  f"{st['images_with_2_or_more']}/{s['images']} images have two or more.",
                  f"- Images embedding Matter development attestation certificates: {s['images_with_matter_test_certs']}/{s['images']}.",
                  f"- Mean analysis time per image: {s['mean_seconds']} s.", ""]
    lines += ["## Per image", "", "| Image | Chip | TP | FP | FN | Crypto stacks | Matter test certs |", "|---|---|---|---|---|---|---|"]
    for r in results:
        c = r["scores"]["iotruth"]["counts"]
        lines.append(f"| {r['id']} ({r['split']}) | {r['chip']} | {c.get('TP', 0)} | {c.get('FP', 0) + c.get('FP-explained', 0)} "
                     f"| {c.get('FN', 0)} | {', '.join(r['stacks'])} | {len(r['matter_test_certs'])} |")
    return "\n".join(lines) + "\n"


def run(manifest: str, data_dir: str, out: Path) -> None:
    items = json.loads(Path(manifest).read_text())["images"]
    with ProcessPoolExecutor(max_workers=4) as ex:
        results = list(ex.map(one, [(i, data_dir) for i in items]))
    summary = summarise(results)
    (out / "results.json").write_text(json.dumps({"summary": summary, "images": results}, indent=2), encoding="utf-8")
    md = to_markdown(summary, results)
    (out / "evaluation.md").write_text(md, encoding="utf-8")
    print(md)
