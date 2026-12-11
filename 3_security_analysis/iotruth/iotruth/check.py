"""Verify declared SBOM / CBOM / AI-BOM claims against recovered evidence.

Verdicts follow one rule: absence of evidence is only reported as a violation
when the tool could have seen the thing. Otherwise the verdict is UNVERIFIABLE
and says why.
"""
from __future__ import annotations

import re

from .truth import CONSTANT_BEARING

HW_CAPABLE = {"AES", "AES-GCM", "SHA-1", "SHA-256", "SHA-512", "MD5", "RSA", "ECC-P-256"}
DEPRECATED = {"MD5": "high", "DES": "high", "SHA-1": "medium", "RC4": "high", "Blowfish": "low"}
PUBLIC_KEY = {"RSA", "ECC", "ECC-P-224", "ECC-P-256", "ECC-P-384", "ECC-P-521", "ECC-secp256k1", "Curve25519",
              "ECC-brainpoolP256r1"}
ALIASES = [
    (r"aes.*gcm|gcm.*aes", "AES-GCM"), (r"aes|rijndael", "AES"), (r"3des|tripledes|des-ede|^des\b", "DES"),
    (r"chacha", "ChaCha20"), (r"sha[-_]?1(?!\d)", "SHA-1"), (r"sha[-_]?(224|256)", "SHA-256"),
    (r"sha[-_]?(384|512)", "SHA-512"), (r"md5", "MD5"), (r"ml[-_]?kem|kyber", "ML-KEM"),
    (r"ml[-_]?dsa|dilithium", "ML-DSA"), (r"x25519|ed25519|curve25519", "Curve25519"),
    (r"p[-_]?256|secp256r1|prime256", "ECC-P-256"), (r"p[-_]?384|secp384r1", "ECC-P-384"),
    (r"p[-_]?521|secp521r1", "ECC-P-521"), (r"secp256k1", "ECC-secp256k1"), (r"rsa", "RSA"),
    (r"ecdsa|ecdh|elliptic", "ECC"), (r"blowfish", "Blowfish"), (r"camellia", "Camellia"), (r"rc4|arc4", "RC4"),
]
LIB_ALIASES = {"mbedtls": "mbedTLS", "mbed tls": "mbedTLS", "mbed-tls": "mbedTLS", "bearssl": "BearSSL",
               "wolfssl": "wolfSSL", "openssl": "OpenSSL", "wpa_supplicant": "wpa_supplicant",
               "wpa-supplicant": "wpa_supplicant", "tinycrypt": "tinycrypt", "wolfcrypt": "wolfSSL",
               "nimble": "Bluetooth stack", "bluedroid": "Bluetooth stack", "bluetooth": "Bluetooth stack",
               "esp_wifi": "Wi-Fi blob", "esp-wifi": "Wi-Fi blob", "net80211": "Wi-Fi blob"}


def normalise_algorithm(name: str) -> set[str]:
    n = name.lower()
    out = set()
    for rx, prim in ALIASES:
        if re.search(rx, n):
            out.add(prim)
    if "AES-GCM" in out:
        out.add("AES")
    if "ECC" in out and any(p.startswith("ECC-") for p in out):
        out.discard("ECC")
    return out


def declared_algorithms(cbom: dict) -> dict[str, str]:
    out = {}
    for c in cbom.get("components", []):
        props = c.get("cryptoProperties", {})
        if c.get("type") == "cryptographic-asset" and props.get("assetType", "algorithm") == "algorithm":
            for p in normalise_algorithm(c.get("name", "")):
                out[p] = c.get("name", "")
    return out


def declared_libraries(sbom: dict) -> dict[str, str]:
    out = {}
    items = sbom.get("components") or sbom.get("packages") or []
    for c in items:
        n = c.get("name", "").lower()
        for key, lib in LIB_ALIASES.items():
            if key in n:
                out[lib] = c.get("version") or c.get("versionInfo") or ""
    return out


def _f(rule, severity, verdict, subject, message, offsets=()):
    return {"rule": rule, "severity": severity, "verdict": verdict, "subject": subject, "message": message,
            "offsets": list(offsets)[:5]}


def _offs(inv, p):
    return [e["file_off"] for e in inv.get(p, {}).get("evidence", [])]


def check(inventory: dict, certs: list, keys: list, tls: list[str], libraries: dict[str, str], chip: str = "",
          cbom: dict | None = None, sbom: dict | None = None, aibom: dict | None = None,
          truth_inv: dict | None = None) -> list[dict]:
    findings = []
    seen = {p for p, r in inventory.items() if r["verdict"] in ("CONFIRMED", "NEEDS_REVIEW")}

    # -- declared vs recovered ---------------------------------------------
    if cbom is not None:
        declared = declared_algorithms(cbom)
        for p in sorted(seen - set(declared) - {"MD5|SHA-1"}):
            if p.startswith("ECC-") and "ECC" in declared:
                continue
            r = inventory[p]
            sev = DEPRECATED.get(p, "medium")
            findings.append(_f("undeclared-crypto", sev,
                               "CONFIRMED" if r["verdict"] == "CONFIRMED" else "NEEDS_REVIEW", p,
                               f"{p} is implemented in the image but missing from the declared CBOM.", _offs(inventory, p)))
        for p, label in sorted(declared.items()):
            if p in seen or (p == "ECC" and any(s.startswith("ECC-") for s in seen)):
                continue
            tstat = (truth_inv or {}).get(p, {}).get("status")
            if tstat == "core-linked":
                findings.append(_f("claim-supported-by-build", "info", "CONFIRMED", p,
                                   f"'{label}' is declared and the linker map shows it shipped, although it has no constant tables to find in the stripped image."))
            elif tstat == "discarded":
                findings.append(_f("phantom-claim", "medium", "CONFIRMED", p,
                                   f"'{label}' is declared, but the build compiled it and the linker removed it: it did not ship."))
            elif tstat in ("rom-backed", "hardware-backed"):
                findings.append(_f("claim-unverifiable", "info", "UNVERIFIABLE", p,
                                   f"'{label}' is declared; build outputs show it is {tstat}, so the image holds no software implementation."))
            elif p in inventory:
                findings.append(_f("claim-referenced-only", "low", "NEEDS_REVIEW", p,
                                   f"'{label}' is declared and referenced (OID/certificate/cipher suite) but no implementation is visible.", _offs(inventory, p)))
            elif p not in CONSTANT_BEARING:
                findings.append(_f("claim-unverifiable", "info", "UNVERIFIABLE", p,
                                   f"'{label}' has no distinctive constants; static scanning cannot confirm or refute it."))
            elif chip.startswith("ESP32") and p in HW_CAPABLE:
                findings.append(_f("claim-unverifiable", "info", "UNVERIFIABLE", p,
                                   f"'{label}' not found in software, but {chip} can run it in hardware or ROM."))
            else:
                findings.append(_f("phantom-claim", "medium", "NEEDS_REVIEW", p,
                                   f"'{label}' is declared but none of its constants are present in the image."))

    if sbom is not None:
        declared_libs = declared_libraries(sbom)
        for lib, how in sorted(libraries.items()):
            if lib not in declared_libs:
                findings.append(_f("undeclared-crypto-library", "high",
                                   "CONFIRMED" if how == "linker-map" else "NEEDS_REVIEW", lib,
                                   f"Crypto library {lib} is in the firmware ({how} evidence) but not in the SBOM."))
        n_impl, prim = max(((r.get("implementations_min", 0), p) for p, r in inventory.items()
                            if r.get("verdict") == "CONFIRMED"), default=(0, ""))
        if declared_libs and n_impl > len(declared_libs):
            findings.append(_f("sbom-too-few-crypto-libraries", "high", "NEEDS_REVIEW", prim,
                               f"{prim} is implemented at least {n_impl} separate times, but the SBOM declares only "
                               f"{len(declared_libs)} crypto librar{'y' if len(declared_libs) == 1 else 'ies'}.",
                               _offs(inventory, prim)))

    # -- policy -------------------------------------------------------------
    for p, sev in DEPRECATED.items():
        if p in seen:
            libs = [x for x in (truth_inv or {}).get(p, {}).get("libraries", [])
                    if x != "LTO partition" and not x.endswith(".o")]
            ctx = f" Linked by: {', '.join(libs)}." if libs else ""
            findings.append(_f("deprecated-primitive", sev, "CONFIRMED" if inventory[p]["verdict"] == "CONFIRMED" else "NEEDS_REVIEW",
                               p, f"{p} is shipped.{ctx} Check whether a protocol such as WPA2 requires it.", _offs(inventory, p)))
    pk = sorted((set(inventory) & PUBLIC_KEY))
    pq = seen & {"ML-KEM", "ML-DSA"}
    if pk and not pq:
        findings.append(_f("quantum-vulnerable-public-key", "medium", "CONFIRMED", ", ".join(pk),
                           "Only quantum-vulnerable public-key algorithms found; no ML-KEM or ML-DSA implementation."))
    for p, r in sorted(inventory.items()):
        if r["implementations_min"] >= 2:
            findings.append(_f("multiple-implementations", "low", "CONFIRMED", p,
                               f"At least {r['implementations_min']} separate copies of {p} constants: an upgrade or fix must reach each one.",
                               _offs(inventory, p)))
    for s in sorted(set(tls)):
        bad = [w for w in ("RC4", "3DES", "_MD5", "NULL") if w in s]
        if bad:
            findings.append(_f("weak-tls-suite", "high", "CONFIRMED", s, f"Weak TLS cipher suite compiled in ({bad[0].strip('_')})."))
    for c in certs:
        off = [c["file_off"]]
        if c["expired"]:
            findings.append(_f("expired-certificate", "high", "CONFIRMED", c["subject"], f"Certificate expired {c['not_after'][:10]}.", off))
        if c["key_type"] == "RSA" and c["key_bits"] and c["key_bits"] < 2048:
            findings.append(_f("weak-key", "high", "CONFIRMED", c["subject"], f"RSA-{c['key_bits']} is below the 112-bit security level.", off))
        if c["signature_hash"] in ("MD5", "SHA-1"):
            findings.append(_f("weak-certificate-signature", "medium", "CONFIRMED", c["subject"], f"Certificate signed with {c['signature_hash']}.", off))
        if c.get("matter") and ("Dev " in c["subject"] or "Test " in c["subject"] or "=FFF1" in c["subject"]):
            findings.append(_f("matter-test-credential", "high", "CONFIRMED", c["subject"],
                               "Matter development/test attestation certificate (test vendor ID range) shipped in firmware.", off))
        if c["self_signed"]:
            findings.append(_f("self-signed-certificate", "info", "NEEDS_REVIEW", c["subject"],
                               "Self-signed certificate embedded (expected for a root CA, a risk for a device identity).", off))
    for k in keys:
        findings.append(_f("embedded-private-key", "critical", "CONFIRMED", k["type"],
                           "A private key is stored in the firmware image.", [k["file_off"]]))

    # -- AI-BOM integrity claims ---------------------------------------------
    if aibom is not None:
        for c in aibom.get("components", []):
            if c.get("type") != "machine-learning-model":
                continue
            claim = " ".join(str(p.get("value", "")) for p in c.get("properties", [])
                             if "integrity" in p.get("name", "").lower() or "signature" in p.get("name", "").lower())
            if not claim:
                findings.append(_f("model-integrity-undeclared", "low", "NEEDS_REVIEW", c.get("name", "model"),
                                   "AI-BOM declares a model but no integrity mechanism for it."))
                continue
            needed = normalise_algorithm(claim)
            signature_needed = bool(needed & PUBLIC_KEY) or "sign" in claim.lower()
            missing = sorted(p for p in needed if p not in inventory and not (p == "ECC" and any(s.startswith("ECC-") for s in inventory)))
            if signature_needed and not (set(inventory) & PUBLIC_KEY):
                findings.append(_f("unsupported-integrity-claim", "high", "CONFIRMED", c.get("name", "model"),
                                   f"Claimed '{claim}', but the firmware contains no public-key primitive that could verify a signature."))
            elif missing:
                findings.append(_f("unsupported-integrity-claim", "medium", "NEEDS_REVIEW", c.get("name", "model"),
                                   f"Claimed '{claim}', but no evidence of {', '.join(missing)}."))
            else:
                findings.append(_f("integrity-claim-primitives-present", "info", "NEEDS_REVIEW", c.get("name", "model"),
                                   f"Primitives for '{claim}' are present. This does not prove the model is actually verified."))
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings.sort(key=lambda f: (order[f["severity"]], f["rule"], f["subject"]))
    return findings
