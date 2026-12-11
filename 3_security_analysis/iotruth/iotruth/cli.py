"""Command line entry point.

  python -m iotruth analyze firmware.bin [--map build.map] [--cbom c.json] [--sbom s.json] [--aibom a.json] --out DIR
  python -m iotruth eval corpus.json --data DIR --out DIR
"""
from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

from . import cbom as cbom_mod
from . import certs, check, detect, fuse, image, truth


def analyze(path: str, map_path: str | None = None, declared_cbom: dict | None = None, sbom: dict | None = None,
            aibom: dict | None = None) -> dict:
    t0 = time.time()
    img = image.load(path)
    evidence = detect.run_all(img)
    cert_list = certs.find_certificates(img)
    keys = certs.find_private_keys(img)
    inventory = fuse.fuse(evidence, cert_list)
    tls = [s for e in evidence if e.kind == "tls" for s in e.extra.get("suites", [])]
    libraries = {e.primitive[4:]: "string" for e in evidence
                 if e.kind == "string" and e.primitive[4:] not in ("ESP-IDF",)}
    result = {"image": image.describe(img), "inventory": inventory, "certificates": cert_list,
              "private_keys": keys, "tls_suites": sorted(set(tls))}
    truth_inv = None
    if map_path:
        tr = truth.parse_map(map_path)
        truth_inv = tr.inventory()
        for rec in inventory.values():
            for e in rec["evidence"]:
                if e["kind"] in ("table", "literal", "immediate") and e["vaddr"]:
                    a = tr.attribute(int(e["vaddr"], 16))
                    if a.get("library"):
                        e["library"] = a["library"]
                        e["object"] = truth._short(a["object"])
                        e["attribution"] = a["status"]
        for p, r in truth_inv.items():
            if p in truth.CONSTANT_BEARING and r["status"] == "core-linked":
                for lib in r["libraries"]:
                    if lib in ("mbedTLS", "BearSSL", "wolfSSL", "OpenSSL", "wpa_supplicant", "tinycrypt"):
                        libraries[lib] = "linker-map"
        linked = sorted(p for p, r in truth_inv.items() if p in truth.CONSTANT_BEARING and r["status"] == "core-linked")
        found = [p for p in linked if p in fuse.present(inventory)]
        result["completeness"] = {
            "linked_constant_bearing": linked,
            "found": found,
            "missed": sorted(set(linked) - set(found)),
            "ratio": round(len(found) / len(linked), 3) if linked else None,
            "no_software_implementation": {p: r["status"] for p, r in sorted(truth_inv.items())
                                           if r["status"] in ("rom-backed", "hardware-backed")},
            "compiled_but_discarded": sorted(p for p, r in truth_inv.items() if r["status"] == "discarded"),
        }
        result["truth"] = {p: {"status": r["status"], "libraries": r["libraries"]} for p, r in truth_inv.items()}
    result["libraries"] = libraries
    result["findings"] = check.check(inventory, cert_list, keys, tls, libraries, img.chip,
                                     declared_cbom, sbom, aibom, truth_inv)
    result["cbom"] = cbom_mod.build_cbom(result["image"], inventory, cert_list, tls, keys)
    result["runtime_seconds"] = round(time.time() - t0, 2)
    return result


def to_markdown(r: dict) -> str:
    i = r["image"]
    out = [f"# Crypto inventory: {Path(i['path']).name}", "",
           f"- SHA-256: `{i['sha256']}`", f"- Format: {i['format']} ({i['chip'] or i['arch']})",
           f"- Build framework: ESP-IDF {i['app_desc']['idf_ver']}" if i.get("app_desc", {}).get("idf_ver") else "- Build framework: unknown",
           "", "## Recovered algorithms", "", "| Algorithm | Verdict | Copies (at least) | Signals | Linked by |",
           "|---|---|---|---|---|"]
    for p, v in sorted(r["inventory"].items()):
        libs = sorted({e["library"] for e in v["evidence"] if e.get("library")})
        out.append(f"| {p} | {v['verdict']} | {v['implementations_min']} | {', '.join(v['signals'])} | {', '.join(libs) or '-'} |")
    if r.get("completeness"):
        c = r["completeness"]
        out += ["", "## Completeness against the build", "",
                f"- Algorithms the linker map shows as implemented: {len(c['linked_constant_bearing'])}",
                f"- Recovered from the stripped image: {len(c['found'])}" + (f" ({c['ratio']:.0%})" if c["ratio"] is not None else ""),
                f"- Missed: {', '.join(c['missed']) or 'none'}",
                f"- No software implementation (ROM or hardware): {', '.join(c['no_software_implementation']) or 'none'}"]
    if r["certificates"]:
        out += ["", "## Certificates", ""]
        out += [f"- `{hex(c['file_off'])}` {c['subject']} ({c['key_type']} {c['key_bits']}, expires {c['not_after'][:10]})"
                for c in r["certificates"]]
    out += ["", "## Findings", "", "| Severity | Verdict | Rule | Subject | Detail |", "|---|---|---|---|---|"]
    for f in r["findings"]:
        out.append(f"| {f['severity']} | {f['verdict']} | {f['rule']} | {f['subject']} | {f['message']} |")
    return "\n".join(out) + "\n"


def _load_json(p):
    return json.loads(Path(p).read_text(encoding="utf-8")) if p else None


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="iotruth", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("analyze", help="inventory one firmware image and verify declared BOMs")
    a.add_argument("image")
    a.add_argument("--map", help="GNU ld map from the same build (enables completeness measurement)")
    a.add_argument("--cbom")
    a.add_argument("--sbom")
    a.add_argument("--aibom")
    a.add_argument("--out", default="results")
    e = sub.add_parser("eval", help="score the detector against build truth over a corpus")
    e.add_argument("manifest")
    e.add_argument("--data", required=True)
    e.add_argument("--out", default="results")
    args = ap.parse_args(argv)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    if args.cmd == "analyze":
        r = analyze(args.image, args.map, _load_json(args.cbom), _load_json(args.sbom), _load_json(args.aibom))
        (out / "cbom.cdx.json").write_text(json.dumps(r.pop("cbom"), indent=2), encoding="utf-8")
        (out / "findings.json").write_text(json.dumps(r, indent=2, default=str), encoding="utf-8")
        (out / "report.md").write_text(to_markdown(r), encoding="utf-8")
        sev = {}
        for f in r["findings"]:
            sev[f["severity"]] = sev.get(f["severity"], 0) + 1
        print(f"{len(r['inventory'])} algorithms, {len(r['certificates'])} certificates, {len(r['findings'])} findings {sev}")
        if r.get("completeness") and r["completeness"]["ratio"] is not None:
            print(f"completeness against linker map: {r['completeness']['ratio']:.0%}")
        print(f"wrote {out}/report.md, findings.json, cbom.cdx.json in {r['runtime_seconds']}s")
        return 0
    from .corpus_eval import run
    run(args.manifest, args.data, out)
    return 0
