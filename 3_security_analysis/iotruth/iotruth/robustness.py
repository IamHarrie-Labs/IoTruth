"""Robustness checks on the held-out results (post-freeze analysis; detection code unchanged).

1. Cluster bootstrap: images that share a release or a chip family are not independent, so we resample whole
   clusters, not images, and report percentile intervals for precision and recall.
2. Distinct crypto configurations: images whose linker maps give the same crypto ground truth and the same set
   of linked crypto stacks are one configuration. Results are also reported per configuration.
3. Negative control for the post-freeze AES-GCM rule: scan data that cannot contain BearSSL's GHASH.

    python -m iotruth robustness results.json --claims claims.json --control DIR [DIR ...] --out DIR
"""
from __future__ import annotations

import json
import os
import random
import struct
from collections import Counter, defaultdict
from pathlib import Path

from . import ext_ct, image


def _pr(counts) -> tuple[float, float]:
    c = Counter()
    for x in counts:
        c.update(x)
    fp = c["FP"] + c["FP-explained"]
    p = c["TP"] / (c["TP"] + fp) if c["TP"] + fp else 0.0
    r = c["TP"] / (c["TP"] + c["FN"]) if c["TP"] + c["FN"] else 0.0
    return p, r


def cluster_bootstrap(images: list[dict], key, n: int = 10000, seed: int = 7) -> dict:
    groups = defaultdict(list)
    for im in images:
        groups[key(im)].append(im["scores"]["iotruth"]["counts"])
    names = sorted(groups)
    rng = random.Random(seed)
    ps, rs = [], []
    for _ in range(n):
        pick = [rng.choice(names) for _ in names]
        p, r = _pr([c for g in pick for c in groups[g]])
        ps.append(p)
        rs.append(r)
    ps.sort()
    rs.sort()
    q = lambda v, a: round(v[int(a * (len(v) - 1))], 3)
    return {"clusters": len(names), "precision_ci95": [q(ps, .025), q(ps, .975)],
            "recall_ci95": [q(rs, .025), q(rs, .975)]}


def configurations(images: list[dict]) -> dict:
    cfg = defaultdict(list)
    for im in images:
        truth = tuple(sorted((r["primitive"], r["truth"]) for r in im["scores"]["iotruth"]["rows"]))
        cfg[(truth, tuple(im["stacks"]))].append(im)
    reps = [ims[0] for ims in cfg.values()]
    p, r = _pr([im["scores"]["iotruth"]["counts"] for im in reps])
    macro_p = sum(_pr([i["scores"]["iotruth"]["counts"] for i in ims])[0] for ims in cfg.values()) / len(cfg)
    macro_r = sum(_pr([i["scores"]["iotruth"]["counts"] for i in ims])[1] for ims in cfg.values()) / len(cfg)
    return {"distinct": len(cfg), "sizes": sorted((len(v) for v in cfg.values()), reverse=True),
            "one_per_configuration": {"precision": round(p, 3), "recall": round(r, 3)},
            "macro_over_configurations": {"precision": round(macro_p, 3), "recall": round(macro_r, 3)},
            "members": [[i["id"] for i in v] for v in cfg.values()]}


def negative_control(dirs: list[str], random_mb: int = 256, max_mb: int = 800) -> dict:
    out = {"random_bytes": random_mb * 2**20, "random_hits": 0, "files": 0, "file_bytes": 0, "file_hits": []}
    blob = os.urandom(random_mb * 2**20)
    img = image.Image("random", "raw", "unknown", blob, [image.Segment(0, 0, blob, "raw")])
    out["random_hits"] = len(ext_ct.scan(img))
    budget = max_mb * 2**20
    for d in dirs:
        for p in sorted(Path(d).rglob("*")):
            if out["file_bytes"] >= budget:
                break
            if p.suffix.lower() not in (".dll", ".exe", ".so", ".pyd", ".bin", ".sys") or not p.is_file():
                continue
            try:
                data = p.read_bytes()
            except OSError:
                continue
            data = data[: len(data) // 4 * 4]
            img = image.Image(p.name, "raw", "unknown", data, [image.Segment(0, 0, data, "raw")])
            hits = ext_ct.scan(img)
            out["files"] += 1
            out["file_bytes"] += len(data)
            if hits:
                out["file_hits"].append(str(p))
    return out


def claims_bootstrap(claims: dict, key, n: int = 10000, seed: int = 7) -> dict:
    groups = defaultdict(lambda: defaultdict(Counter))
    for im in claims["images"]:
        if im["split"] != "heldout":
            continue
        for row in im["rows"]:
            if row["source"] == "iotruth":
                groups[key(im)][row["case"]][row["outcome"]] += 1
    names = sorted(groups)
    rng = random.Random(seed)
    res = {}
    for case, good in (("phantom", "flagged"), ("omission (has constants, in software)", "flagged"),
                       ("honest-cbom", "clean")):
        vals = []
        for _ in range(n):
            c = Counter()
            for g in (rng.choice(names) for _ in names):
                c.update(groups[g][case])
            vals.append(c[good] / sum(c.values()) if c else 0)
        vals.sort()
        res[case] = [round(vals[int(.025 * (n - 1))], 3), round(vals[int(.975 * (n - 1))], 3)]
    return res


def run(results: str, claims: str | None, control: list[str], out: Path) -> dict:
    res = json.loads(Path(results).read_text(encoding="utf-8"))
    held = [im for im in res["images"] if im["split"] == "heldout"]
    release = lambda im: im["id"].split("/")[0]
    chip = lambda im: im["chip"]
    s = {"bootstrap_by_release": cluster_bootstrap(held, release),
         "bootstrap_by_chip": cluster_bootstrap(held, chip),
         "configurations": configurations(held)}
    if claims:
        cl = json.loads(Path(claims).read_text(encoding="utf-8"))
        chips = {im["id"]: im["chip"] for im in held}
        s["claims_bootstrap_by_chip"] = claims_bootstrap(cl, lambda im: chips.get(im["id"], "?"))
    s["ext_ct_negative_control"] = negative_control(control)
    (out / "robustness.json").write_text(json.dumps(s, indent=2), encoding="utf-8")
    return s
