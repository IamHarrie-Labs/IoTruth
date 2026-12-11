"""Score detector output against build-derived truth."""
from __future__ import annotations

from collections import Counter

from . import detect, fuse, image, truth
from .truth import CONSTANT_BEARING

CURVE_PRIMS = {"ECC-P-256", "ECC-P-384", "ECC-P-521", "ECC-secp256k1", "Curve25519", "ECC-P-224",
               "ECC-brainpoolP256r1"}


def primitive_scores(inv: dict, tinv: dict, strict: bool = False) -> dict:
    pred = fuse.present(inv, strict)
    rows = []
    universe = (set(pred) | {p for p in tinv if p in CONSTANT_BEARING}) & (CONSTANT_BEARING | {"ECC-P-224", "ECC-brainpoolP256r1"})
    tp = fp = fn = tn_explained = 0
    for p in sorted(universe):
        status = tinv.get(p, {}).get("status", "absent")
        det = p in pred
        if status == "core-linked":
            outcome = "TP" if det else "FN"
        elif status in ("absent", "discarded"):
            outcome = "FP" if det else "TN"
        else:  # rom-backed / hardware-backed / wrapper-only: no software implementation should be visible
            outcome = "FP-explained" if det else "TN-invisible"
        rows.append({"primitive": p, "truth": status, "detected": det,
                     "verdict": inv.get(p, {}).get("verdict", "-"), "outcome": outcome})
    c = Counter(r["outcome"] for r in rows)
    tp, fn = c["TP"], c["FN"]
    fp = c["FP"] + c["FP-explained"]
    prec = tp / (tp + fp) if tp + fp else 1.0
    rec = tp / (tp + fn) if tp + fn else 1.0
    return {"rows": rows, "counts": dict(c), "precision": prec, "recall": rec}


def occurrence_scores(evidence, img, tr: truth.Truth) -> dict:
    out = Counter()
    details = []
    for e in evidence:
        if e.kind not in detect_impl_kinds():
            continue
        a = tr.attribute(e.vaddr)
        p = fuse.canon(e.primitive)
        want = {p} if p != "MD5|SHA-1" else {"MD5", "SHA-1"}
        prims = set(a.get("primitives", []))
        if p in CURVE_PRIMS and prims & {"ECC"}:
            prims |= {p}
        st = a["status"]
        if st in ("exact", "lto-heuristic"):
            res = ("correct" if want & prims else "wrong") + ("" if st == "exact" else "-heuristic")
        elif st == "non-crypto-section":
            res = "wrong"
        else:
            res = st
        out[res] += 1
        details.append({"primitive": p, "kind": e.kind, "detail": e.detail, "file_off": e.file_off,
                        "result": res, "section": a.get("section"), "object": a.get("object"),
                        "nearest": a.get("nearest_symbols")})
    attributable = out["correct"] + out["wrong"] + out["correct-heuristic"] + out["wrong-heuristic"]
    return {"counts": dict(out), "details": details,
            "precision_exact": out["correct"] / (out["correct"] + out["wrong"]) if out["correct"] + out["wrong"] else None,
            "precision_all": (out["correct"] + out["correct-heuristic"]) / attributable if attributable else None,
            "lto_share": (out["correct-heuristic"] + out["wrong-heuristic"] + out["lto-unattributable"]) / max(1, sum(out.values()))}


def detect_impl_kinds():
    return {"table", "literal", "immediate"}


def evaluate(image_path: str, truth_path: str | None = None, only=None) -> dict:
    img = image.load(image_path)
    tr = truth.parse_map(truth_path) if truth_path else truth.from_elf_symbols(image.load(image_path))
    ev = detect.run_all(img, only)
    inv = fuse.fuse(ev)
    tinv = tr.inventory()
    return {
        "image": image.describe(img) | {"segments": len(img.segments)},
        "truth_source": tr.source,
        "truth": {p: {k: r[k] for k in ("status", "libraries", "core_objects", "rom_symbols")} for p, r in tinv.items()},
        "detected": {p: {k: r[k] for k in ("verdict", "implementations_min", "signals")} for p, r in inv.items()},
        "primitive": primitive_scores(inv, tinv),
        "primitive_strict": primitive_scores(inv, tinv, strict=True),
        "occurrence": occurrence_scores(ev, img, tr),
    }
