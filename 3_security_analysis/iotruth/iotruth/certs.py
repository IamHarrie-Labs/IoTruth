"""Carve X.509 certificates and private keys out of a firmware image."""
from __future__ import annotations

import base64
import binascii
import datetime as dt
import re
import struct

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, ed448, rsa

from .image import Image

CURVE_NAMES = {"secp256r1": "ECC-P-256", "secp384r1": "ECC-P-384", "secp521r1": "ECC-P-521",
               "secp224r1": "ECC-P-224", "secp256k1": "ECC-secp256k1", "brainpoolP256r1": "ECC-brainpoolP256r1"}
MATTER_OID_PREFIX = "1.3.6.1.4.1.37244."
_PEM_CERT = re.compile(rb"-----BEGIN CERTIFICATE-----\r?\n?(.*?)-----END CERTIFICATE-----", re.S)
_PEM_KEY = re.compile(rb"-----BEGIN ((?:RSA |EC |ENCRYPTED )?PRIVATE KEY)-----\r?\n?(.*?)-----END \1-----", re.S)


def _describe(cert: x509.Certificate, off: int, length: int, img: Image, form: str, now: dt.datetime) -> dict:
    prims, key_type, key_bits = [], "unknown", None
    try:
        pk = cert.public_key()
        if isinstance(pk, rsa.RSAPublicKey):
            key_type, key_bits = "RSA", pk.key_size
            prims.append("RSA")
        elif isinstance(pk, ec.EllipticCurvePublicKey):
            key_type, key_bits = "EC " + pk.curve.name, pk.curve.key_size
            prims.append(CURVE_NAMES.get(pk.curve.name, "ECC"))
        elif isinstance(pk, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
            key_type, key_bits = "EdDSA", 255
            prims.append("Curve25519")
        elif isinstance(pk, dsa.DSAPublicKey):
            key_type, key_bits = "DSA", pk.key_size
    except Exception:  # unsupported curve or malformed key
        pass
    try:
        h = cert.signature_hash_algorithm
        sig_hash = {"sha1": "SHA-1", "sha256": "SHA-256", "sha384": "SHA-512", "sha512": "SHA-512",
                    "md5": "MD5"}.get(h.name, h.name) if h else None
    except Exception:
        sig_hash = None
    if sig_hash:
        prims.append(sig_hash)

    def _name(n):
        try:
            return n.rfc4514_string()
        except Exception:
            return "?"

    subject, issuer = _name(cert.subject), _name(cert.issuer)
    not_after = cert.not_valid_after_utc
    matter = any(a.oid.dotted_string.startswith(MATTER_OID_PREFIX) for a in cert.subject)
    return {
        "subject": subject, "issuer": issuer, "self_signed": subject == issuer,
        "not_before": cert.not_valid_before_utc.isoformat(), "not_after": not_after.isoformat(),
        "expired": not_after < now, "key_type": key_type, "key_bits": key_bits, "signature_hash": sig_hash,
        "matter": matter, "format": form, "file_off": off, "length": length, "vaddr": img.vaddr_of(off),
        "primitives": prims,
    }


def find_certificates(img: Image, now: dt.datetime | None = None) -> list[dict]:
    now = now or dt.datetime.now(dt.timezone.utc)
    data = img.data
    out, seen = [], set()
    # DER: SEQUENCE(long len) whose first child is also a SEQUENCE (tbsCertificate)
    for m in re.finditer(rb"\x30\x82(?=..\x30\x82)", data, re.S):
        off = m.start()
        total = struct.unpack_from(">H", data, off + 2)[0] + 4
        if total < 200 or total > 8192 or off + total > len(data):
            continue
        blob = data[off: off + total]
        try:
            cert = x509.load_der_x509_certificate(blob)
            d = _describe(cert, off, total, img, "DER", now)
        except Exception:
            continue
        if blob not in seen:
            seen.add(blob)
            out.append(d)
    for m in _PEM_CERT.finditer(data):
        body = re.sub(rb"\\n|\s", b"", m.group(1))
        try:
            blob = base64.b64decode(body, validate=True)
            cert = x509.load_der_x509_certificate(blob)
            d = _describe(cert, m.start(), m.end() - m.start(), img, "PEM", now)
        except (binascii.Error, ValueError, Exception):
            continue
        if blob not in seen:
            seen.add(blob)
            out.append(d)
    return out


def find_private_keys(img: Image) -> list[dict]:
    out = []
    for m in _PEM_KEY.finditer(img.data):
        body = re.sub(rb"\\n|\s", b"", m.group(2))
        if len(body) < 64:          # format strings used by PEM parsers, not real keys
            continue
        try:
            base64.b64decode(body, validate=True)
        except (binascii.Error, ValueError):
            if b"Proc-Type" not in m.group(2):
                continue
        # never copy key material into reports: record location and type only
        out.append({"type": m.group(1).decode(), "file_off": m.start(), "length": m.end() - m.start(),
                    "vaddr": img.vaddr_of(m.start())})
    return out
