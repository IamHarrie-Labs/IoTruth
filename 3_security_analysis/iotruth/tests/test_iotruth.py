"""Unit tests on synthetic fixtures generated at test time (no firmware blobs committed)."""
import datetime as dt
import random
import struct
import sys
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from iotruth import certs, check, consts, detect, fuse, image, truth  # noqa: E402
from iotruth.cli import analyze  # noqa: E402


def noise(n, seed=1):
    r = random.Random(seed)
    return bytes(r.getrandbits(8) for _ in range(n))


def esp_image(payload: bytes, chip_id: int = 0) -> bytes:
    hdr = bytearray(24)
    hdr[0], hdr[1] = 0xE9, 1
    struct.pack_into("<H", hdr, 12, chip_id)
    return bytes(hdr) + struct.pack("<II", 0x3F400020, len(payload)) + payload


def old_cert() -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test-device")])
    c = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
         .serial_number(1).not_valid_before(dt.datetime(2015, 1, 1)).not_valid_after(dt.datetime(2016, 1, 1))
         .sign(key, hashes.SHA256()))
    return c.public_bytes(serialization.Encoding.DER)


def test_constants_match_definitions():
    consts.selftest()
    assert len(consts.SHA512_K) == 80 and len(consts.MD5_T) == 64


def test_noise_has_no_crypto(tmp_path):
    p = tmp_path / "noise.bin"
    p.write_bytes(esp_image(noise(300_000)))
    r = analyze(str(p))
    assert fuse.present(r["inventory"]) == set()


def test_erased_flash_has_no_crypto(tmp_path):
    p = tmp_path / "ff.bin"
    p.write_bytes(esp_image(b"\xff" * 100_000 + b"\x00" * 100_000))
    assert fuse.present(analyze(str(p))["inventory"]) == set()


def test_tables_are_found(tmp_path):
    payload = (noise(500) + bytes(consts.AES_SBOX) + bytes(consts.AES_INV_SBOX) + noise(500, 2)
               + b"".join(struct.pack("<I", w) for w in consts.SHA256_K) + noise(500, 3))
    p = tmp_path / "a.bin"
    p.write_bytes(esp_image(payload))
    inv = analyze(str(p))["inventory"]
    assert inv["AES"]["verdict"] == "CONFIRMED"
    assert inv["SHA-256"]["verdict"] == "CONFIRMED"
    assert "DES" not in inv and "MD5" not in inv


def test_riscv_split_immediates(tmp_path):
    """SHA-1 constants that only exist as LUI+ADDI pairs must still be found."""
    code = b""
    for rd, k in zip((10, 11, 12, 13), consts.SHA1_K):
        hi = (k + 0x800) & 0xFFFFF000
        lo = (k - hi) & 0xFFF
        code += struct.pack("<I", hi | (rd << 7) | 0x37)
        code += struct.pack("<I", (lo << 20) | (rd << 15) | (rd << 7) | 0x13)
    img = image.Image("x", "raw", "riscv", code, [image.Segment(0, 0x42000000, code, "text", True)])
    assert {e.primitive for e in detect.scan_immediates(img)} == {"SHA-1"}
    assert not [e for e in detect.scan_tables(img) if e.primitive == "SHA-1"]


def test_thumb_movw_movt():
    k = 0x5A827999

    def mov(op, rd, imm):
        h1 = op | ((imm >> 11) & 1) << 10 | (imm >> 12)
        h2 = ((imm >> 8) & 7) << 12 | rd << 8 | (imm & 0xFF)
        return struct.pack("<HH", h1, h2)

    code = mov(0xF240, 3, k & 0xFFFF) + mov(0xF2C0, 3, k >> 16)
    img = image.Image("x", "raw", "arm", code, [image.Segment(0, 0, code, "text", True)])
    assert [v for _, v in detect._thumb_immediates(img)] == [k]


def test_certificate_and_policy(tmp_path):
    p = tmp_path / "c.bin"
    p.write_bytes(esp_image(noise(100) + old_cert() + noise(100, 4)))
    r = analyze(str(p))
    rules = {f["rule"] for f in r["findings"]}
    assert len(r["certificates"]) == 1
    assert {"expired-certificate", "weak-key", "self-signed-certificate"} <= rules


def test_claim_checker_undeclared_phantom_unverifiable(tmp_path):
    p = tmp_path / "d.bin"
    payload = noise(100) + bytes(consts.DES_S1_ROW0) + b"".join(struct.pack("<I", w) for w in consts.MD5_T)
    p.write_bytes(esp_image(payload))
    declared = {"components": [{"type": "cryptographic-asset", "name": n} for n in ("AES-128-CBC", "ChaCha20", "HMAC-RSA")]}
    r = analyze(str(p), declared_cbom=declared)
    got = {(f["rule"], f["subject"]) for f in r["findings"]}
    assert ("undeclared-crypto", "MD5") in got
    assert ("phantom-claim", "ChaCha20") in got            # no hardware path, constants absent
    assert ("claim-unverifiable", "AES") in got            # ESP32 may run AES in hardware


def test_model_signature_claim_without_public_key(tmp_path):
    p = tmp_path / "e.bin"
    p.write_bytes(esp_image(noise(1000)))
    aibom = {"components": [{"type": "machine-learning-model", "name": "wake-word",
                             "properties": [{"name": "integrity", "value": "ECDSA P-256 signature"}]}]}
    r = analyze(str(p), aibom=aibom)
    assert any(f["rule"] == "unsupported-integrity-claim" and f["severity"] == "high" for f in r["findings"])


MAP = """Archive member included to satisfy reference by file (symbol)

lib/libx.a(sha1.c.obj)
                              main.o (sha1_init)

Discarded input sections

 .text.chacha20_run
                0x00000000       0x80 lib/libx.a(chacha.c.obj)

Memory Configuration

Linker script and memory map

 .rodata.Te0    0x3f400020      0x400 lib/libwpa_supplicant.a(aes-internal.c.obj)
 .text.SHA1Transform
                0x400d0020      0x200 lib/libwpa_supplicant.a(sha1-internal.c.obj)
                0x400d0020                SHA1Transform
 .text.hmac_md5
                0x400d0220       0x40 lib/libwpa_supplicant.a(md5.c.obj)
                0x400d0220                hmac_md5
                0x40000614                        MD5Init = 0x40000614

Cross Reference Table

Symbol                                            File
MD5Init                                           esp_rom.ld
                                                  lib/libwpa_supplicant.a(md5.c.obj)
"""


def test_map_truth_levels(tmp_path):
    m = tmp_path / "x.map"
    m.write_text(MAP)
    inv = truth.parse_map(str(m)).inventory()
    assert inv["AES"]["status"] == "core-linked"
    assert inv["SHA-1"]["status"] == "core-linked"
    assert inv["MD5"]["status"] == "rom-backed"          # wrapper in flash, implementation in ROM
    assert inv["ChaCha20"]["status"] == "discarded"


def test_attribution(tmp_path):
    m = tmp_path / "x.map"
    m.write_text(MAP)
    a = truth.parse_map(str(m)).attribute(0x3F400100)
    assert a["status"] == "exact" and a["primitives"] == ["AES"] and a["library"] == "wpa_supplicant"


def test_private_key_location_only(tmp_path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    img = image.Image("k", "raw", "unknown", pem, [image.Segment(0, 0, pem, "raw")])
    found = certs.find_private_keys(img)
    assert len(found) == 1 and set(found[0]) == {"type", "file_off", "length", "vaddr"}


def test_algorithm_names():
    assert check.normalise_algorithm("AES-256-GCM") == {"AES", "AES-GCM"}
    assert check.normalise_algorithm("ECDSA-P256") == {"ECC-P-256"}
    assert check.normalise_algorithm("SHA-1") == {"SHA-1"}


# -- post-freeze additions -------------------------------------------------------------------------

def _raw(data: bytes):
    return image.Image("t", "raw", "unknown", data, [image.Segment(0, 0, data, "raw")])


def test_ct_ghash_masks_any_order_within_window():
    from iotruth import ext_ct
    masks = struct.pack("<4I", 0x44444444, 0x88888888, 0x11111111, 0x22222222)
    assert len(ext_ct.scan(_raw(b"\0" * 64 + masks + b"\0" * 64))) == 1
    spread = struct.pack("<I", 0x11111111) + b"\x01" * 400 + struct.pack("<3I", 0x22222222, 0x44444444, 0x88888888)
    assert ext_ct.scan(_raw(spread)) == []          # too far apart
    assert ext_ct.scan(_raw(masks[:12] + b"\0" * 64)) == []   # only three masks


def test_library_names_ignore_case():
    from iotruth import libid
    assert libid.name_libraries(b"..internal bearssl error in mul()..") == {"BearSSL": "string"}
    assert libid.name_libraries(b"nothing here") == {}


def test_sbom_with_too_few_libraries():
    inv = {"SHA-256": {"verdict": "CONFIRMED", "implementations_min": 3, "evidence": []}}
    sbom = {"components": [{"name": "mbedtls"}]}
    f = check.check(inv, [], [], [], {}, sbom=sbom)
    assert any(x["rule"] == "sbom-too-few-crypto-libraries" for x in f)
    sbom3 = {"components": [{"name": "mbedtls"}, {"name": "bearssl"}, {"name": "wpa_supplicant"}]}
    assert not any(x["rule"] == "sbom-too-few-crypto-libraries" for x in check.check(inv, [], [], [], {}, sbom=sbom3))


def test_wilson_interval():
    from iotruth.claims_eval import wilson
    lo, hi = wilson(19, 21)
    assert 0.6 < lo < 0.8 and 0.95 < hi <= 1.0


def test_robustness_cluster_bootstrap_and_configs():
    from iotruth import robustness
    mk = lambda i, chip, tp, fn: {"id": f"r/{i}", "chip": chip, "stacks": ["bearssl"],
                                  "scores": {"iotruth": {"counts": {"TP": tp, "FN": fn},
                                                         "rows": [{"primitive": "AES", "truth": "core-linked"}]}}}
    ims = [mk(1, "esp32", 9, 1), mk(2, "esp32", 9, 1), mk(3, "c3", 8, 2)]
    b = robustness.cluster_bootstrap(ims, lambda im: im["chip"], n=200)
    assert b["clusters"] == 2 and 0.8 <= b["recall_ci95"][0] <= b["recall_ci95"][1] <= 0.9
    c = robustness.configurations(ims)
    assert c["distinct"] == 1 and c["sizes"] == [3]
