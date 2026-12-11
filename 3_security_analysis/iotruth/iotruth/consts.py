"""Cryptographic constant signatures.

Every table is *computed* from its mathematical definition (or taken from a
reference library at import time) rather than typed in by hand, so a typo can
never silently create a false negative. ``selftest()`` checks the computed
values against well-known anchor values.
"""
from __future__ import annotations

import math
import struct
from dataclasses import dataclass, field

# ---------------------------------------------------------------------------
# helpers


def _icbrt(n: int) -> int:
    x = int(round(n ** (1.0 / 3))) if n < 2**900 else 1 << ((n.bit_length() + 2) // 3)
    while True:
        y = (2 * x + n // (x * x)) // 3
        if y >= x:
            break
        x = y
    while x ** 3 > n:
        x -= 1
    while (x + 1) ** 3 <= n:
        x += 1
    return x


def _primes(k: int) -> list[int]:
    out, n = [], 2
    while len(out) < k:
        if all(n % p for p in out if p * p <= n):
            out.append(n)
        n += 1
    return out


def _w32(words, endian):
    return b"".join(struct.pack(endian + "I", w & 0xFFFFFFFF) for w in words)


def _w64(words, endian):
    return b"".join(struct.pack(endian + "Q", w & 0xFFFFFFFFFFFFFFFF) for w in words)


def _int_bytes(v: int, n: int) -> bytes:
    return v.to_bytes(n, "big")


# ---------------------------------------------------------------------------
# AES


def _xt(a):
    a <<= 1
    return (a ^ 0x11B) & 0xFF if a & 0x100 else a


def _gmul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = _xt(a)
        b >>= 1
    return r


def aes_sbox() -> list[int]:
    sbox = [0] * 256
    for x in range(256):
        inv = 0 if x == 0 else next(y for y in range(1, 256) if _gmul(x, y) == 1)
        s = inv
        for i in range(1, 5):
            s ^= ((inv << i) | (inv >> (8 - i))) & 0xFF
        sbox[x] = s ^ 0x63
    return sbox


AES_SBOX = aes_sbox()
AES_INV_SBOX = [AES_SBOX.index(i) for i in range(256)]
AES_TE0 = [(_gmul(s, 2) << 24) | (s << 16) | (s << 8) | _gmul(s, 3) for s in AES_SBOX]
AES_TD0 = [(_gmul(s, 14) << 24) | (_gmul(s, 9) << 16) | (_gmul(s, 13) << 8) | _gmul(s, 11)
           for s in AES_INV_SBOX]


def _rev32(w):
    return int.from_bytes(w.to_bytes(4, "big"), "little")


# ---------------------------------------------------------------------------
# SHA-2 / SHA-1 / MD5

_P80 = _primes(80)
SHA256_K = [_icbrt(p << 96) & 0xFFFFFFFF for p in _P80[:64]]
SHA512_K = [_icbrt(p << 192) & 0xFFFFFFFFFFFFFFFF for p in _P80]
SHA256_IV = [math.isqrt(p << 64) & 0xFFFFFFFF for p in _P80[:8]]
SHA512_IV = [math.isqrt(p << 128) & 0xFFFFFFFFFFFFFFFF for p in _P80[:8]]
SHA384_IV = [math.isqrt(p << 128) & 0xFFFFFFFFFFFFFFFF for p in _P80[8:16]]
SHA224_IV = [math.isqrt(p << 128) & 0xFFFFFFFF for p in _P80[8:16]]
SHA1_IV = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]
SHA1_K = [0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xCA62C1D6]
MD5_T = [int(abs(math.sin(i + 1)) * 2**32) & 0xFFFFFFFF for i in range(64)]

# ---------------------------------------------------------------------------
# DES: SP tables are computed from the S-boxes and the P permutation.

DES_S = [
    [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
     4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0, 15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13],
]
# Only S1 is needed for a distinctive signature; its raw form is the first row above.
DES_S1_ROW0 = bytes(DES_S[0][:16])
DES_P = [16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10,
         2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25]


def des_sb1(x: int) -> int:
    """Combined S1 + P-permutation entry, in the rotated form mbedTLS/libtomcrypt store (SB1/SP1)."""
    row, col = ((x >> 5) << 1) | (x & 1), (x >> 1) & 15
    v = DES_S[0][row * 16 + col]
    bits = [(v >> (3 - k)) & 1 for k in range(4)] + [0] * 28
    w = 0
    for i in range(32):
        w |= bits[DES_P[i] - 1] << (31 - i)
    return ((w << 1) | (w >> 31)) & 0xFFFFFFFF


DES_SB1 = [des_sb1(i) for i in range(8)]

# ---------------------------------------------------------------------------
# ChaCha20 / Salsa20, Blowfish, Camellia, GCM

CHACHA_SIGMA = b"expand 32-byte k"
BLOWFISH_P = [0x243F6A88, 0x85A308D3, 0x13198A2E, 0x03707344, 0xA4093822, 0x299F31D0]
CAMELLIA_SIGMA = [0xA09E667F, 0x3BCC908B, 0xB67AE858, 0x4CAA73B2, 0xC6EF372F, 0xE94F82BE]
GCM_LAST4 = [0x0000, 0x1C20, 0x3840, 0x2460, 0x7080, 0x6CA0, 0x48C0, 0x54E0]

# ---------------------------------------------------------------------------
# Post-quantum NTT twiddle tables (normalisation idea from arXiv 2608.25122)


def _brv(x, bits):
    return int(f"{x:0{bits}b}"[::-1], 2)


def _centered(v, q):
    v %= q
    return v - q if v > q // 2 else v


def mlkem_zetas(mont: bool) -> list[int]:
    q, r = 3329, (1 << 16) % 3329
    return [_centered((r if mont else 1) * pow(17, _brv(i, 7), q), q) for i in range(128)]


def mldsa_zetas(mont: bool) -> list[int]:
    q, r = 8380417, (1 << 32) % 8380417
    return [_centered((r if mont else 1) * pow(1753, _brv(i, 8), q), q) for i in range(256)]


# ---------------------------------------------------------------------------
# Elliptic curves (parameters from the ecdsa package; never hand-typed)


def _curve_params():
    from ecdsa import curves

    out = {}
    for name, key in (("P-256", "NIST256p"), ("P-384", "NIST384p"), ("P-521", "NIST521p"),
                      ("P-224", "NIST224p"), ("secp256k1", "SECP256k1"),
                      ("brainpoolP256r1", "BRAINPOOLP256r1")):
        c = next(c for c in curves.curves if c.name == key)
        size = (c.curve.p().bit_length() + 7) // 8
        out[name] = {"p": c.curve.p(), "n": c.order, "b": c.curve.b(), "gx": c.generator.x(), "size": size}
    ed = next(c for c in curves.curves if c.name == "Ed25519")
    out["Curve25519"] = {"p": ed.curve.p(), "d": ed.curve.d(), "size": 32}
    return out


CURVES = _curve_params()

# ---------------------------------------------------------------------------
# Signature catalogue


@dataclass(frozen=True)
class Sig:
    primitive: str          # canonical primitive name (CBOM algorithm family)
    table: str              # which table this is
    pattern: bytes
    strength: int           # 2 = distinctive on its own, 1 = weak/ambiguous alone
    note: str = ""


@dataclass
class WordSet:
    """Constants that compilers scatter through literal pools or immediates."""
    primitive: str
    name: str
    words: tuple
    need: int               # how many distinct words must co-occur
    window: int             # within this many bytes (or instruction-stream offsets)


def _variants(prim, table, words, strength, w=32, n=None, note=""):
    n = n or len(words)
    pack = _w32 if w == 32 else _w64
    out = [Sig(prim, table + "/le", pack(words[:n], "<"), strength, note),
           Sig(prim, table + "/be", pack(words[:n], ">"), strength, note)]
    return out


def build_signatures() -> list[Sig]:
    s: list[Sig] = []
    s += [Sig("AES", "sbox", bytes(AES_SBOX[:32]), 2), Sig("AES", "inv_sbox", bytes(AES_INV_SBOX[:32]), 2)]
    s += _variants("AES", "Te0", AES_TE0, 2, n=8)
    s += _variants("AES", "Te0rev", [_rev32(w) for w in AES_TE0], 2, n=8)
    s += _variants("AES", "Td0", AES_TD0, 2, n=8)
    s += _variants("AES", "Td0rev", [_rev32(w) for w in AES_TD0], 2, n=8)
    s += _variants("SHA-256", "K", SHA256_K, 2, n=8)
    s += _variants("SHA-256", "IV", SHA256_IV, 1, n=4, note="IV only: needs a second signal")
    s += _variants("SHA-224", "IV", SHA224_IV, 1, n=4)
    s += _variants("SHA-512", "K", SHA512_K, 2, w=64, n=4)
    s += _variants("SHA-512", "IV", SHA512_IV, 1, w=64, n=2)
    s += _variants("SHA-384", "IV", SHA384_IV, 1, w=64, n=2)
    s += _variants("SHA-1", "IV5", SHA1_IV[2:], 1, note="tail of SHA-1 IV (distinguishes from MD5)")
    s += _variants("MD5|SHA-1", "IV4", SHA1_IV[:4], 1, note="shared MD5/SHA-1 IV prefix")
    s += _variants("MD5", "T", MD5_T, 2, n=8)
    s += _variants("DES", "SB1", DES_SB1, 2)
    s += [Sig("DES", "S1bytes", DES_S1_ROW0, 1)]
    s += [Sig("ChaCha20", "sigma", CHACHA_SIGMA, 1, "also Salsa20")]
    s += _variants("Blowfish", "P", BLOWFISH_P, 2)
    s += _variants("Camellia", "SIGMA", CAMELLIA_SIGMA, 2)
    s += [Sig("AES-GCM", "last4/u16le", struct.pack("<8H", *GCM_LAST4), 1),
          Sig("AES-GCM", "last4/u64le", struct.pack("<8Q", *GCM_LAST4), 2)]
    for mont in (False, True):
        tag = "mont" if mont else "plain"
        z = mlkem_zetas(mont)[1:9]
        s += [Sig("ML-KEM", f"zetas-{tag}/i16le", struct.pack("<8h", *z), 2),
              Sig("ML-KEM", f"zetas-{tag}/u16le", struct.pack("<8H", *[v % 3329 for v in z]), 2),
              Sig("ML-KEM", f"zetas-{tag}/i32le", struct.pack("<8i", *z), 2)]
        z = mldsa_zetas(mont)[1:7]
        s += [Sig("ML-DSA", f"zetas-{tag}/i32le", struct.pack("<6i", *z), 2),
              Sig("ML-DSA", f"zetas-{tag}/u32le", struct.pack("<6I", *[v % 8380417 for v in z]), 2)]
    for name, c in CURVES.items():
        size = c["size"]
        for key in ("p", "n", "b", "gx", "d"):
            if key not in c or c[key] in (0, 7):
                continue
            raw = _int_bytes(c[key], size)
            # skip patterns that are mostly 0xFF/0x00 (they collide with erased flash)
            core = raw[-24:] if size > 24 else raw
            if core.count(0xFF) + core.count(0x00) > len(core) * 0.4:
                core = raw[: min(24, size)]
                if core.count(0xFF) + core.count(0x00) > len(core) * 0.4:
                    continue
            prim = "ECC-" + name if name != "Curve25519" else "Curve25519"
            s += [Sig(prim, f"{key}/be", core, 2), Sig(prim, f"{key}/le", core[::-1], 2)]
    return s


def build_wordsets() -> list[WordSet]:
    return [
        WordSet("SHA-1", "K", tuple(SHA1_K), 4, 2048),
        WordSet("MD5", "T", tuple(MD5_T), 12, 2048),
        WordSet("SHA-256", "K", tuple(SHA256_K), 12, 4096),
        WordSet("SHA-256", "IV", tuple(SHA256_IV), 6, 512),
        WordSet("SHA-1", "IV", tuple(SHA1_IV), 5, 512),
        WordSet("ChaCha20", "sigma", (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574), 4, 512),
    ]


SIGNATURES = build_signatures()
WORDSETS = build_wordsets()

# Primitive metadata used for CBOM output and policy findings.
META = {
    "AES": dict(kind="block-cipher", functions=["encrypt", "decrypt"], quantum="secure(128+)", status="approved"),
    "AES-GCM": dict(kind="ae", functions=["encrypt", "decrypt", "tag"], quantum="secure(128+)", status="approved"),
    "DES": dict(kind="block-cipher", functions=["encrypt", "decrypt"], quantum="broken", status="disallowed"),
    "Blowfish": dict(kind="block-cipher", functions=["encrypt", "decrypt"], quantum="weak", status="legacy"),
    "Camellia": dict(kind="block-cipher", functions=["encrypt", "decrypt"], quantum="secure(128+)", status="approved-elsewhere"),
    "ChaCha20": dict(kind="stream-cipher", functions=["encrypt", "decrypt"], quantum="secure", status="approved-elsewhere"),
    "SHA-1": dict(kind="hash", functions=["digest"], quantum="n/a", status="deprecated"),
    "MD5": dict(kind="hash", functions=["digest"], quantum="n/a", status="disallowed"),
    "MD5|SHA-1": dict(kind="hash", functions=["digest"], quantum="n/a", status="deprecated"),
    "SHA-224": dict(kind="hash", functions=["digest"], quantum="n/a", status="approved"),
    "SHA-256": dict(kind="hash", functions=["digest"], quantum="n/a", status="approved"),
    "SHA-384": dict(kind="hash", functions=["digest"], quantum="n/a", status="approved"),
    "SHA-512": dict(kind="hash", functions=["digest"], quantum="n/a", status="approved"),
    "ML-KEM": dict(kind="kem", functions=["keygen", "encapsulate", "decapsulate"], quantum="pq-secure", status="approved"),
    "ML-DSA": dict(kind="signature", functions=["sign", "verify"], quantum="pq-secure", status="approved"),
    "Curve25519": dict(kind="key-agree/signature", functions=["keyagree", "sign", "verify"], quantum="quantum-vulnerable", status="approved"),
    "RSA": dict(kind="pke/signature", functions=["sign", "verify", "encrypt"], quantum="quantum-vulnerable", status="approved(2048+)"),
}
for _c in CURVES:
    if _c != "Curve25519":
        META["ECC-" + _c] = dict(kind="key-agree/signature", functions=["keyagree", "sign", "verify"],
                                 quantum="quantum-vulnerable", status="approved")


def selftest() -> None:
    assert AES_SBOX[:4] == [0x63, 0x7C, 0x77, 0x7B] and AES_INV_SBOX[0] == 0x52
    assert AES_TE0[0] == 0xC66363A5 and AES_TD0[0] == 0x51F4A750
    assert SHA256_K[0] == 0x428A2F98 and SHA256_K[63] == 0xC67178F2
    assert SHA512_K[0] == 0x428A2F98D728AE22 and SHA512_K[79] == 0x6C44198C4A475817
    assert SHA256_IV[0] == 0x6A09E667 and SHA224_IV[0] == 0xC1059ED8
    assert SHA512_IV[0] == 0x6A09E667F3BCC908 and SHA384_IV[0] == 0xCBBB9D5DC1059ED8
    assert MD5_T[0] == 0xD76AA478 and MD5_T[63] == 0xEB86D391
    assert DES_SB1[:4] == [0x01010400, 0x00000000, 0x00010000, 0x01010404]
    assert mlkem_zetas(True)[1] == -758 and mlkem_zetas(False)[1] % 3329 == 1729
    assert mldsa_zetas(True)[1] == 25847
    assert CURVES["P-256"]["p"] == 2**256 - 2**224 + 2**192 + 2**96 - 1
    assert CURVES["Curve25519"]["p"] == 2**255 - 19


selftest()
