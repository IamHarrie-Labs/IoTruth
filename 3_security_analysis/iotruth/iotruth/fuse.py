"""Fuse detector evidence into a per-primitive inventory with graded verdicts.

Verdict tiers
  CONFIRMED      implementation evidence from at least two independent signals
                 (two different constant tables, or a table plus a literal-pool,
                 immediate, OID or TLS signal)
  NEEDS_REVIEW   a single implementation signal, or only weak/ambiguous patterns
  REFERENCED     the algorithm is referenced (OID table, TLS suite list, certificate)
                 but no implementation is visible in the image: typical for
                 hardware-accelerated, ROM-resident or generic bignum code (RSA)
"""
from __future__ import annotations

from collections import defaultdict

from .consts import META
from .detect import Evidence, suite_primitives

CANON = {"SHA-224": "SHA-256", "SHA-384": "SHA-512"}
IMPL_KINDS = {"table", "literal", "immediate"}
REF_KINDS = {"oid", "tls", "cert"}


def canon(p: str) -> str:
    return CANON.get(p, p)


def fuse(evidence: list[Evidence], certs: list[dict] | None = None) -> dict:
    by = defaultdict(list)
    for e in evidence:
        if e.primitive.startswith("LIB:") or e.primitive in ("MATTER",):
            continue
        if e.primitive == "TLS":
            for name in e.extra.get("suites", []):
                for p in suite_primitives(name):
                    by[p].append(Evidence(p, "tls", name, e.file_off, e.vaddr, e.length, 1))
            continue
        by[canon(e.primitive)].append(e)
    for c in certs or []:
        for p in c.get("primitives", []):
            by[p].append(Evidence(p, "cert", c.get("subject", "certificate"), c["file_off"], c.get("vaddr"), c["length"], 1))

    # resolve the shared MD5/SHA-1 IV prefix
    amb = by.pop("MD5|SHA-1", [])
    if amb:
        if by.get("SHA-1"):
            by["SHA-1"] += amb
        if by.get("MD5"):
            by["MD5"] += amb
        if not by.get("SHA-1") and not by.get("MD5"):
            by["MD5|SHA-1"] = amb
    # the generic "ECC" OID only supports specific curves; keep it separate
    inv = {}
    for prim, evs in by.items():
        impl = [e for e in evs if e.kind in IMPL_KINDS]
        strong = [e for e in impl if e.strength >= 2]
        refs = [e for e in evs if e.kind in REF_KINDS]
        tables = {e.detail.split("/")[0] for e in strong if e.kind == "table"}
        kinds = {e.kind for e in impl} | ({"reference"} if refs else set())
        if strong and (len(tables) >= 2 or len(kinds) >= 2 or len(strong) >= 2):
            verdict = "CONFIRMED"
        elif impl:
            verdict = "NEEDS_REVIEW"
        elif refs:
            verdict = "REFERENCED"
        else:
            continue
        # lower bound on the number of distinct implementations: max copies of any one table
        copies = defaultdict(set)
        for e in strong:
            if e.kind == "table":
                copies[e.detail.split("/")[0]].add(e.file_off)
            else:
                copies[e.kind + e.detail.split(":")[0]].add(e.file_off)
        n_impl = max((len(v) for v in copies.values()), default=0)
        inv[prim] = {
            "primitive": prim,
            "verdict": verdict,
            "implementations_min": n_impl,
            "signals": sorted(kinds),
            "evidence": [{"kind": e.kind, "detail": e.detail, "file_off": e.file_off,
                          "vaddr": hex(e.vaddr) if e.vaddr is not None else None, "length": e.length}
                         for e in sorted(evs, key=lambda x: x.file_off)][:50],
            "evidence_count": len(evs),
            "meta": META.get(prim, {}),
        }
    return inv


def present(inv: dict, strict: bool = False) -> set[str]:
    ok = {"CONFIRMED"} if strict else {"CONFIRMED", "NEEDS_REVIEW"}
    return {p for p, r in inv.items() if r["verdict"] in ok}
