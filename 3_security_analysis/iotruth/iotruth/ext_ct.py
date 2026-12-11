"""Post-freeze extension: a fingerprint for constant-time GHASH (AES-GCM).

NOT covered by FROZEN.json and NOT part of the held-out result. It was written after the held-out error
analysis showed that every miss was BearSSL's br_ghash_ctmul32, which has no lookup table. It does have a
fixed instruction-level habit: its 32x32 carry-less multiply (bmul32) splits each operand with four masks,
0x11111111, 0x22222222, 0x44444444 and 0x88888888. On Xtensa the compiler keeps all four in one literal pool
(we require them within 256 bytes, any order; the rule was set before looking at the images). The masks come from the public BearSSL source, not from the corpus.

On RISC-V the four words never appear together (the compiler seems to derive them from one another), so this
extension finds nothing there. Evaluate it with `python -m iotruth ext-eval`.
"""
from __future__ import annotations

import struct
from pathlib import Path

from .detect import Evidence
from .image import Image

BMUL32_MASKS = (0x11111111, 0x22222222, 0x44444444, 0x88888888)
WINDOW = 256          # all four masks, any order, within this many bytes of literal pool


def scan(img: Image) -> list[Evidence]:
    from .detect import _literal_words

    pts = [(off, w) for off, w in _literal_words(img) if w in BMUL32_MASKS]
    out, i, last_end = [], 0, -1
    for j in range(len(pts)):
        while pts[j][0] - pts[i][0] > WINDOW:
            i += 1
        if len({w for _, w in pts[i:j + 1]}) == 4 and pts[i][0] > last_end:
            off = pts[i][0]
            out.append(Evidence("AES-GCM", "literal", "ct-ghash: bmul32 masks", off, img.vaddr_of(off),
                                pts[j][0] - off + 4, 2, {"extension": "ext_ct"}))
            last_end = pts[j][0] + WINDOW
    return out


def evaluate(results_json: str, data_dir: str, out: Path) -> dict:
    """Re-score the frozen held-out run with this extension added (post-hoc, labelled as such)."""
    import json
    from collections import Counter

    from . import image as image_mod
    from .corpus_eval import _pr

    res = json.loads(Path(results_json).read_text(encoding="utf-8"))
    per = {}
    for r in res["images"]:
        rel, name = r["id"].split("/")
        img = image_mod.load(str(Path(data_dir) / rel / f"{name}.bin"))
        hits = scan(img)
        c = Counter()
        for row in r["scores"]["iotruth"]["rows"]:
            det = row["detected"] or (row["primitive"] == "AES-GCM" and bool(hits))
            linked = row["truth"] == "core-linked"
            c["TP" if det and linked else "FN" if linked else "FP" if det else "TN"] += 1
        per[r["id"]] = {"split": r["split"], "arch": r["arch"], "hits": len(hits), "counts": dict(c),
                        "frozen": r["scores"]["iotruth"]["counts"]}
    summ = {}
    for split in ("dev", "heldout"):
        sub = [v for v in per.values() if v["split"] == split]
        summ[split] = {"frozen": _pr([Counter(v["frozen"]) for v in sub]),
                       "with_ext_ct": _pr([Counter(v["counts"]) for v in sub]),
                       "ext_hits_by_arch": {a: f"{sum(v['hits'] > 0 for v in sub if v['arch'] == a)}/"
                                               f"{sum(v['arch'] == a for v in sub)}" for a in sorted({v['arch'] for v in sub})}}
    (out / "ext_ct.json").write_text(json.dumps({"summary": summ, "images": per}, indent=2), encoding="utf-8")
    return summ
