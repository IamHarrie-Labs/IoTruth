"""CycloneDX 1.6 CBOM output with byte-offset evidence."""
from __future__ import annotations

import datetime as dt
import uuid
from pathlib import Path

from . import __version__

PRIMITIVE_ENUM = {"block-cipher": "block-cipher", "stream-cipher": "stream-cipher", "hash": "hash", "ae": "ae",
                  "kem": "kem", "signature": "signature", "key-agree/signature": "key-agree", "pke/signature": "pke"}
FUNCTION_ENUM = {"keyagree": "keyderive"}


def _ref(name: str) -> str:
    return "crypto/algorithm/" + name.lower().replace("|", "-or-").replace(" ", "-")


def build_cbom(img_info: dict, inventory: dict, certs: list[dict], tls: list[str], keys: list[dict]) -> dict:
    name = Path(img_info["path"]).name
    components = []
    for prim, r in sorted(inventory.items()):
        meta = r.get("meta", {})
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": _ref(prim),
            "name": prim,
            "cryptoProperties": {
                "assetType": "algorithm",
                "algorithmProperties": {
                    "primitive": PRIMITIVE_ENUM.get(meta.get("kind", ""), "unknown"),
                    "cryptoFunctions": [FUNCTION_ENUM.get(f, f) for f in meta.get("functions", ["unknown"])],
                },
            },
            "evidence": {"occurrences": [
                {"location": name, "offset": e["file_off"], "additionalContext": f'{e["kind"]}: {e["detail"]}'}
                for e in r["evidence"][:20]]},
            "properties": [
                {"name": "iotruth:verdict", "value": r["verdict"]},
                {"name": "iotruth:implementationsLowerBound", "value": str(r["implementations_min"])},
                {"name": "iotruth:quantum", "value": meta.get("quantum", "unknown")},
                {"name": "iotruth:status", "value": meta.get("status", "unknown")},
            ],
        })
    for i, c in enumerate(certs):
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": f"crypto/certificate/{i}",
            "name": c["subject"] or f"certificate-{i}",
            "cryptoProperties": {"assetType": "certificate", "certificateProperties": {
                "subjectName": c["subject"], "issuerName": c["issuer"], "notValidBefore": c["not_before"],
                "notValidAfter": c["not_after"], "certificateFormat": "X.509"}},
            "evidence": {"occurrences": [{"location": name, "offset": c["file_off"],
                                          "additionalContext": c["format"]}]},
            "properties": [{"name": "iotruth:publicKey", "value": f'{c["key_type"]} {c["key_bits"]}'}],
        })
    if tls:
        components.append({
            "type": "cryptographic-asset", "bom-ref": "crypto/protocol/tls", "name": "TLS",
            "cryptoProperties": {"assetType": "protocol", "protocolProperties": {
                "type": "tls", "cipherSuites": [{"name": s} for s in sorted(set(tls))]}},
        })
    for i, k in enumerate(keys):
        components.append({
            "type": "cryptographic-asset", "bom-ref": f"crypto/key/{i}", "name": k["type"],
            "cryptoProperties": {"assetType": "related-crypto-material",
                                 "relatedCryptoMaterialProperties": {"type": "private-key"}},
            "evidence": {"occurrences": [{"location": name, "offset": k["file_off"]}]},
        })
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
        "metadata": {
            "timestamp": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "tools": {"components": [{"type": "application", "name": "iotruth", "version": __version__}]},
            "component": {"type": "firmware", "name": name,
                          "hashes": [{"alg": "SHA-256", "content": img_info["sha256"]}]},
        },
        "components": components,
    }
