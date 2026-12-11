"""Independent crypto detectors (pipeline stage 3).

Each detector returns ``Evidence`` records. Detectors are deliberately
independent so that the fusion step can count how many *kinds* of evidence
agree on a primitive:

  table      byte-exact constant tables (S-boxes, round constants, curve params)
  literal    constant words co-located in literal pools (Xtensa l32r, ARM ldr)
  immediate  constants rebuilt from instruction immediates (RISC-V lui+addi,
             Thumb-2 movw+movt), which never appear as contiguous bytes
  tls        TLS cipher-suite ID lists
  oid        DER-encoded algorithm OIDs (X.509/PKCS parsing support)
  string     library identification strings
"""
from __future__ import annotations

import re
import struct
from collections import defaultdict
from dataclasses import dataclass, field

from .consts import SIGNATURES, WORDSETS
from .image import Image


@dataclass
class Evidence:
    primitive: str
    kind: str
    detail: str
    file_off: int
    vaddr: int | None
    length: int
    strength: int
    extra: dict = field(default_factory=dict)


# ---------------------------------------------------------------------------
# 1. constant tables


def scan_tables(img: Image) -> list[Evidence]:
    out = []
    data = img.data
    for sig in SIGNATURES:
        start = 0
        while True:
            i = data.find(sig.pattern, start)
            if i < 0:
                break
            out.append(Evidence(sig.primitive, "table", sig.table, i, img.vaddr_of(i), len(sig.pattern),
                                sig.strength))
            start = i + 1
    return out


# ---------------------------------------------------------------------------
# 2./3. word streams: literal pools and instruction immediates


def _literal_words(img: Image):
    """Aligned 32-bit little-endian words from every segment."""
    for seg in img.segments:
        d = seg.data
        n = len(d) // 4
        if n == 0:
            continue
        words = struct.unpack_from(f"<{n}I", d, 0)
        base = seg.file_off
        for k, w in enumerate(words):
            yield base + 4 * k, w


def _riscv_immediates(img: Image):
    """Rebuild 32-bit constants from LUI rd,imm20 ; ADDI rd,rd,imm12 pairs."""
    for seg in img.segments:
        if seg.executable is False:
            continue
        d = seg.data
        lui_at = {}
        for off in range(0, len(d) - 3, 2):
            ins = struct.unpack_from("<I", d, off)[0]
            if ins & 0x3 != 0x3:          # compressed instruction; still keep scanning
                continue
            op = ins & 0x7F
            rd = (ins >> 7) & 0x1F
            if op == 0x37 and rd:          # LUI
                lui_at[rd] = (off, ins & 0xFFFFF000)
            elif op == 0x13 and (ins >> 12) & 7 == 0:   # ADDI
                rs1 = (ins >> 15) & 0x1F
                if rs1 in lui_at:
                    loff, hi = lui_at.pop(rs1)
                    if off - loff <= 40:
                        imm = ins >> 20
                        if imm & 0x800:
                            imm -= 0x1000
                        yield seg.file_off + off, (hi + imm) & 0xFFFFFFFF


def _thumb_immediates(img: Image):
    """Rebuild constants from Thumb-2 MOVW/MOVT pairs."""
    for seg in img.segments:
        if seg.executable is False:
            continue
        d = seg.data
        movw = {}
        for off in range(0, len(d) - 3, 2):
            h1, h2 = struct.unpack_from("<HH", d, off)
            m = h1 & 0xFBF0
            if m not in (0xF240, 0xF2C0) or h2 & 0x8000:
                continue
            imm16 = ((h1 & 0xF) << 12) | (((h1 >> 10) & 1) << 11) | (((h2 >> 12) & 7) << 8) | (h2 & 0xFF)
            rd = (h2 >> 8) & 0xF
            if m == 0xF240:
                movw[rd] = (off, imm16)
            elif rd in movw and off - movw[rd][0] <= 24:
                loff, lo = movw.pop(rd)
                yield seg.file_off + loff, (imm16 << 16) | lo


def _wordset_hits(stream, label: str, img: Image) -> list[Evidence]:
    want = {}
    for ws in WORDSETS:
        for w in ws.words:
            want.setdefault(w, []).append(ws)
    hits = defaultdict(list)          # wordset name -> [(off, word)]
    for off, w in stream:
        for ws in want.get(w, ()):
            hits[(ws.primitive, ws.name)].append((off, w))
    out = []
    for ws in WORDSETS:
        pts = sorted(hits.get((ws.primitive, ws.name), []))
        i = 0
        last_end = -1
        for j in range(len(pts)):
            while pts[j][0] - pts[i][0] > ws.window:
                i += 1
            window = pts[i: j + 1]
            distinct = {w for _, w in window}
            if len(distinct) >= ws.need and window[0][0] > last_end:
                start = window[0][0]
                out.append(Evidence(ws.primitive, label, f"{ws.name}: {len(distinct)}/{len(ws.words)} words",
                                    start, img.vaddr_of(start), pts[j][0] - start + 4, 2,
                                    {"distinct": len(distinct)}))
                last_end = pts[j][0] + ws.window
    return out


def scan_literals(img: Image) -> list[Evidence]:
    return _wordset_hits(_literal_words(img), "literal", img)


def scan_immediates(img: Image) -> list[Evidence]:
    out = []
    if img.arch in ("riscv", "unknown"):
        out += _wordset_hits(_riscv_immediates(img), "immediate", img)
    if img.arch in ("arm", "unknown"):
        out += _wordset_hits(_thumb_immediates(img), "immediate", img)
    for e in out:
        e.extra["isa"] = img.arch
    return out


# ---------------------------------------------------------------------------
# 4. TLS cipher suites

TLS_SUITES = {
    0x0004: "TLS_RSA_WITH_RC4_128_MD5", 0x0005: "TLS_RSA_WITH_RC4_128_SHA", 0x000A: "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA", 0x0033: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
    0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA", 0x0039: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
    0x003C: "TLS_RSA_WITH_AES_128_CBC_SHA256", 0x003D: "TLS_RSA_WITH_AES_256_CBC_SHA256",
    0x0067: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256", 0x006B: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256",
    0x008C: "TLS_PSK_WITH_AES_128_CBC_SHA", 0x008D: "TLS_PSK_WITH_AES_256_CBC_SHA",
    0x009C: "TLS_RSA_WITH_AES_128_GCM_SHA256", 0x009D: "TLS_RSA_WITH_AES_256_GCM_SHA384",
    0x009E: "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", 0x009F: "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
    0x00A8: "TLS_PSK_WITH_AES_128_GCM_SHA256", 0x00A9: "TLS_PSK_WITH_AES_256_GCM_SHA384",
    0x00AE: "TLS_PSK_WITH_AES_128_CBC_SHA256", 0x00AF: "TLS_PSK_WITH_AES_256_CBC_SHA384",
    0x00FF: "TLS_EMPTY_RENEGOTIATION_INFO_SCSV",
    0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384", 0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0x1304: "TLS_AES_128_CCM_SHA256", 0x1305: "TLS_AES_128_CCM_8_SHA256",
    0xC003: "TLS_ECDH_ECDSA_WITH_3DES_EDE_CBC_SHA", 0xC004: "TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA",
    0xC005: "TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA", 0xC008: "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA",
    0xC009: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", 0xC00A: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
    0xC00D: "TLS_ECDH_RSA_WITH_3DES_EDE_CBC_SHA", 0xC00E: "TLS_ECDH_RSA_WITH_AES_128_CBC_SHA",
    0xC00F: "TLS_ECDH_RSA_WITH_AES_256_CBC_SHA", 0xC012: "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
    0xC013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", 0xC014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    0xC023: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", 0xC024: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
    0xC025: "TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA256", 0xC026: "TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA384",
    0xC027: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", 0xC028: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
    0xC029: "TLS_ECDH_RSA_WITH_AES_128_CBC_SHA256", 0xC02A: "TLS_ECDH_RSA_WITH_AES_256_CBC_SHA384",
    0xC02B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", 0xC02C: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    0xC02D: "TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256", 0xC02E: "TLS_ECDH_ECDSA_WITH_AES_256_GCM_SHA384",
    0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", 0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    0xC031: "TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256", 0xC032: "TLS_ECDH_RSA_WITH_AES_256_GCM_SHA384",
    0xC035: "TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA", 0xC036: "TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA",
    0xC037: "TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256", 0xC038: "TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA384",
    0xC09C: "TLS_RSA_WITH_AES_128_CCM", 0xC09D: "TLS_RSA_WITH_AES_256_CCM",
    0xC0A0: "TLS_RSA_WITH_AES_128_CCM_8", 0xC0A1: "TLS_RSA_WITH_AES_256_CCM_8",
    0xC0A4: "TLS_PSK_WITH_AES_128_CCM", 0xC0A5: "TLS_PSK_WITH_AES_256_CCM",
    0xC0A8: "TLS_PSK_WITH_AES_128_CCM_8", 0xC0A9: "TLS_PSK_WITH_AES_256_CCM_8",
    0xC0AC: "TLS_ECDHE_ECDSA_WITH_AES_128_CCM", 0xC0AD: "TLS_ECDHE_ECDSA_WITH_AES_256_CCM",
    0xC0AE: "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8", 0xC0AF: "TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8",
    0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", 0xCCA9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    0xCCAA: "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256", 0xCCAB: "TLS_PSK_WITH_CHACHA20_POLY1305_SHA256",
    0xCCAC: "TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256",
}
_MODERN = {k for k in TLS_SUITES if k >= 0x1300}


def suite_primitives(name: str) -> set[str]:
    p = set()
    if "AES" in name:
        p.add("AES")
    if "GCM" in name:
        p.add("AES-GCM")
    if "3DES" in name:
        p.add("DES")
    if "RC4" in name:
        p.add("RC4")
    if "CHACHA20" in name:
        p.add("ChaCha20")
    if name.endswith("_MD5"):
        p.add("MD5")
    if name.endswith("_SHA"):
        p.add("SHA-1")
    if "SHA256" in name:
        p.add("SHA-256")
    if "SHA384" in name:
        p.add("SHA-384")
    if "RSA" in name:
        p.add("RSA")
    if "ECDHE" in name or "ECDH_" in name or "ECDSA" in name:
        p.add("ECC")
    return p


def scan_tls_suites(img: Image, min_run: int = 4) -> list[Evidence]:
    out = []
    data = img.data
    for width, fmt in ((2, "<H"), (4, "<I"), (2, ">H")):
        n = len(data)
        for phase in range(width):
            run = []
            off = phase
            while off + width <= n:
                v = struct.unpack_from(fmt, data, off)[0]
                if v in TLS_SUITES:
                    run.append((off, v))
                else:
                    if len(run) >= min_run and len({v for _, v in run}) >= min_run and \
                            (any(v in _MODERN for _, v in run) or sum(v >= 0xC000 for _, v in run) >= 2):
                        ids = [v for _, v in run]
                        names = [TLS_SUITES[v] for v in ids]
                        out.append(Evidence("TLS", "tls", f"{len(ids)} cipher suites ({width * 8}-bit {fmt[0]})",
                                            run[0][0], img.vaddr_of(run[0][0]), len(ids) * width, 2,
                                            {"suites": names}))
                    run = []
                off += width
    # de-duplicate overlapping runs (prefer longest)
    out.sort(key=lambda e: -e.length)
    kept = []
    for e in out:
        if not any(k.file_off <= e.file_off < k.file_off + k.length for k in kept):
            kept.append(e)
    return kept


# ---------------------------------------------------------------------------
# 5. OIDs

OIDS = {
    "2a864886f70d010101": ("RSA", "rsaEncryption"),
    "2a864886f70d010105": ("SHA-1", "sha1WithRSAEncryption"),
    "2a864886f70d01010b": ("SHA-256", "sha256WithRSAEncryption"),
    "2a864886f70d01010c": ("SHA-384", "sha384WithRSAEncryption"),
    "2a864886f70d01010d": ("SHA-512", "sha512WithRSAEncryption"),
    "2a864886f70d010104": ("MD5", "md5WithRSAEncryption"),
    "2a864886f70d01010a": ("RSA", "RSASSA-PSS"),
    "2a8648ce3d0201": ("ECC", "ecPublicKey"),
    "2a8648ce3d040302": ("SHA-256", "ecdsa-with-SHA256"),
    "2a8648ce3d040303": ("SHA-384", "ecdsa-with-SHA384"),
    "2a8648ce3d030107": ("ECC-P-256", "prime256v1"),
    "2b81040022": ("ECC-P-384", "secp384r1"),
    "2b81040023": ("ECC-P-521", "secp521r1"),
    "2b8104000a": ("ECC-secp256k1", "secp256k1"),
    "2b6570": ("Curve25519", "Ed25519"),
    "2b656e": ("Curve25519", "X25519"),
    "608648016503040201": ("SHA-256", "id-sha256"),
    "608648016503040202": ("SHA-384", "id-sha384"),
    "608648016503040203": ("SHA-512", "id-sha512"),
    "2b0e03021a": ("SHA-1", "id-sha1"),
    "2a864886f70d0205": ("MD5", "id-md5"),
    "60864801650304012e": ("AES-GCM", "aes256-GCM"),
    "608648016503040106": ("AES-GCM", "aes128-GCM"),
    "2b0601040182a27c0201": ("MATTER", "Matter Vendor ID attribute"),
    "2b0601040182a27c0202": ("MATTER", "Matter Product ID attribute"),
}


def scan_oids(img: Image) -> list[Evidence]:
    out = []
    data = img.data
    for hexoid, (prim, name) in OIDS.items():
        body = bytes.fromhex(hexoid)
        pat = b"\x06" + bytes([len(body)]) + body      # DER-encoded OBJECT IDENTIFIER
        for m in re.finditer(re.escape(pat), data):
            out.append(Evidence(prim, "oid", name, m.start(), img.vaddr_of(m.start()), len(pat), 1))
        # mbedtls stores OIDs without the tag/length in its oid tables
        if len(body) >= 7:
            for m in re.finditer(re.escape(body), data):
                if data[m.start() - 2: m.start()] != pat[:2]:
                    out.append(Evidence(prim, "oid", name + " (raw)", m.start(), img.vaddr_of(m.start()),
                                        len(body), 1))
    return out


# ---------------------------------------------------------------------------
# 6. library strings

LIB_PATTERNS = [
    ("mbedTLS", rb"(?:Mbed TLS|mbed TLS|mbedtls)[ -]?v?(\d+\.\d+\.\d+)"),
    ("mbedTLS", rb"MBEDTLS_ERR_[A-Z_]{4,40}|SSL - [A-Z][a-z]"),
    ("wolfSSL", rb"wolfSSL[ _]?v?(\d+\.\d+\.\d+)?"),
    ("OpenSSL", rb"OpenSSL (\d+\.\d+\.\d+[a-z]?)"),
    ("BearSSL", rb"BearSSL"),
    ("tinycrypt", rb"tinycrypt|TC_CRYPTO"),
    ("micro-ecc", rb"uECC_"),
    ("wpa_supplicant", rb"wpa_supplicant|WPA: [A-Za-z]"),
    ("ESP-IDF", rb"esp-idf|ESP-IDF v?(\d+\.\d+(?:\.\d+)?)"),
    ("Monocypher", rb"monocypher"),
]


def scan_strings(img: Image) -> list[Evidence]:
    out = []
    seen = set()
    for lib, rx in LIB_PATTERNS:
        for m in re.finditer(rx, img.data):
            key = (lib, m.group(0)[:40])
            if key in seen:
                continue
            seen.add(key)
            ver = m.group(1).decode() if m.groups() and m.group(1) else ""
            out.append(Evidence("LIB:" + lib, "string", m.group(0)[:60].decode("latin1"), m.start(),
                                img.vaddr_of(m.start()), len(m.group(0)), 1, {"version": ver}))
    return out


ALL_DETECTORS = {
    "table": scan_tables, "literal": scan_literals, "immediate": scan_immediates,
    "tls": scan_tls_suites, "oid": scan_oids, "string": scan_strings,
}


def run_all(img: Image, only: list[str] | None = None) -> list[Evidence]:
    ev = []
    for name, fn in ALL_DETECTORS.items():
        if only and name not in only:
            continue
        ev += fn(img)
    return ev
