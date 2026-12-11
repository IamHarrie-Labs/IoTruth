"""Build-derived ground truth.

Turns the firmware's own build outputs into a crypto inventory that no detector
was involved in producing:

  compiled-in  archive members the linker pulled in, plus sdkconfig /
               mbedtls config switches when available
  linked       input sections that survived --gc-sections (GNU ld map)
  discarded    crypto sections that were compiled and pulled but garbage-collected
  rom          crypto entry points provided by mask ROM and referenced by the app
  symbols      for unstripped ELFs, the symbol table plays the role of the map

The same module also provides an address index used to attribute each detector
hit to the input section (object file) it falls in.
"""
from __future__ import annotations

import bisect
import gzip
import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

# ---------------------------------------------------------------------------
# name -> primitive rules (applied to object paths, section names and symbols)

_B = r"(?:^|[^a-z0-9])"   # left boundary
RULES = [
    ("AES-GCM", rf"gcm"),
    ("AES", rf"{_B}aes|rijndael|{_B}(?:fsb|rsb|ft[0-3]|rt[0-3]|te[0-4]|td[0-4]s?)(?:$|[^a-z0-9])"),
    ("DES", rf"{_B}(?:des|des3|3des|des_ede)(?:$|[^a-z0-9])|des-internal|{_B}des_"),
    ("SHA-1", r"sha1|sha_1(?!\d)"),
    ("SHA-256", r"sha256|sha224|sha2_256"),
    ("SHA-512", r"sha512|sha384"),
    ("MD5", r"md5"),
    ("MD4", r"md4"),
    ("ChaCha20", r"chacha"),
    ("Poly1305", r"poly1305"),
    ("RC4", rf"{_B}a?rc4"),
    ("Blowfish", r"blowfish"),
    ("Camellia", r"camellia"),
    ("ECC-P-256", r"secp256r1|ec_p256|p256_|_p256|nistp256"),
    ("ECC-P-384", r"secp384r1|p384"),
    ("ECC-P-521", r"secp521r1|p521"),
    ("ECC-secp256k1", r"secp256k1"),
    ("Curve25519", r"25519"),
    ("ECC", rf"{_B}ecp(?:_|\.|$)|ecdsa|ecdh|ec_prime|ec_all|uecc|{_B}ecc(?:_|\.|$)"),
    ("RSA", rf"{_B}rsa"),
    ("DH", rf"{_B}dhm|{_B}dh_"),
    ("HMAC", r"hmac"),
    ("CMAC", r"cmac"),
    ("AES-CCM", rf"{_B}ccm"),
    ("ML-KEM", r"kyber|mlkem|ml_kem"),
    ("ML-DSA", r"dilithium|mldsa|ml_dsa"),
]
_RULES = [(p, re.compile(rx)) for p, rx in RULES]
# Things that look like crypto words but are not.
_NOISE = re.compile(r"esp_rom_spiflash|desc|design|destroy|destin|deselect|deserial|rgb|description|arc4random")
# Sections that are not loaded into the device image.
_NONALLOC = (".debug", ".comment", ".riscv.attributes", ".xt.", ".xtensa", ".note", ".ARM.attributes", ".stab")
# Names that indicate the primitive's actual implementation (round function, tables, key schedule,
# curve arithmetic) rather than a wrapper that forwards to ROM, hardware or another library.
CORE_RX = re.compile(r"transform|process|compress|round|(?:^|_)block|(?:en|de)crypt(?!o)|crypt_(?:ecb|cbc|block)|setkey|key_?sched|expand|sbox|"
                     r"table|(?:^|[^a-z])k(?:$|[^a-z])|mul|ladder|point|_ct(?:_|$)|small|big|curve|domain|"
                     r"params|fsb|rsb|(?:^|[^a-z])(?:ft|rt|te|td)\d|_p$|_n$|_b$|_gx|ecp_|ec_prime|ec_c25519|"
                     r"chacha20_(?:run|ct|block)|ntt|zetas|keypair|encaps|decaps|update|starts|finish|_init$|"
                     r"secp\d+[rk]1|curve25519|br_ec_|rsa_i\d+|modpow|montgom|mpi_exp|_i31_|_i15_|_i32_")
WRAPPER_RX = re.compile(r"hmac|builder|(?:^|[^a-z])be_|m_md5|vector|mbedtls_md_|_wrap|esp_rom_|bootloader_|"
                        r"esp_aes|esp_sha|esp_mpi|psa_|pbkdf|hkdf|prf|kdf")
HW_RX = re.compile(r"esp_aes|esp_sha|esp_mpi|esp_ds_|esp_hmac|esp_ecc|esp_ecdsa|aes_hal|sha_hal|"
                   r"ecc_hal|ets_sha|ets_aes|ets_hmac|crypto_hal|esp_crypto_shared")

# Constant-bearing primitives: the ones a static constant scan can in principle see.
CONSTANT_BEARING = {"AES", "AES-GCM", "DES", "SHA-1", "SHA-256", "SHA-512", "MD5", "ChaCha20", "Blowfish",
                    "Camellia", "ECC-P-256", "ECC-P-384", "ECC-P-521", "ECC-secp256k1", "Curve25519",
                    "ML-KEM", "ML-DSA"}


def classify(text: str) -> set[str]:
    t = text.lower()
    t = _NOISE.sub(" ", t)
    out = set()
    for prim, rx in _RULES:
        if rx.search(t):
            out.add(prim)
    # GCM implies AES only when nothing else says so explicitly
    return out


def library_of(obj: str, syms: list[str]) -> str:
    o = obj.lower()
    for key, lib in (("libmbedcrypto", "mbedTLS"), ("libmbedtls", "mbedTLS"), ("libmbedx509", "mbedTLS"),
                     ("mbedtls", "mbedTLS"), ("tf-psa-crypto", "mbedTLS"), ("libwpa_supplicant", "wpa_supplicant"),
                     ("libbt.a", "Bluetooth stack"), ("libnimble", "Bluetooth stack"),
                     ("bearssl", "BearSSL"), ("wolfssl", "wolfSSL"), ("libberry", "Berry runtime"),
                     ("libbootloader_support", "bootloader_support"), ("libesp_rom", "ESP ROM glue"),
                     ("libmbedcrypto_hw", "ESP HW driver"), ("tinycrypt", "tinycrypt"),
                     ("libfreertos", "FreeRTOS"), ("libnet80211", "Wi-Fi blob"), ("libpp.a", "Wi-Fi blob"),
                     ("libframeworkarduino", "Arduino core"), ("libesp_hw_support", "ESP HW support"),
                     ("libesp_security", "ESP security")):
        if key in o:
            return lib
    if any(s.startswith("br_") for s in syms):
        return "BearSSL"
    if any(s.startswith("mbedtls_") for s in syms):
        return "mbedTLS"
    if any(s.startswith("wc_") or s.startswith("wolfSSL") for s in syms):
        return "wolfSSL"
    if "ltrans" in o:
        return "LTO partition"
    m = re.search(r"([^/\\]+\.a)\(", obj)
    return m.group(1) if m else Path(obj).name


# ---------------------------------------------------------------------------


@dataclass
class InputSection:
    name: str
    addr: int
    size: int
    obj: str
    symbols: list[tuple[int, str]] = field(default_factory=list)


@dataclass
class Truth:
    source: str
    linked: list[InputSection]
    discarded: list[tuple[str, str]]        # (section, obj)
    rom_refs: dict[str, int]                # rom symbol -> addr (referenced only)
    pulled_members: list[str]
    config: dict = field(default_factory=dict)
    _addrs: list[int] = field(default_factory=list, repr=False)

    def __post_init__(self):
        self.linked.sort(key=lambda s: s.addr)
        self._addrs = [s.addr for s in self.linked]

    # -- attribution -----------------------------------------------------
    def section_at(self, vaddr: int) -> InputSection | None:
        i = bisect.bisect_right(self._addrs, vaddr) - 1
        for j in range(i, max(i - 64, -1), -1):
            s = self.linked[j]
            if s.addr <= vaddr < s.addr + s.size:
                return s
        return None

    def nearest_symbols(self, vaddr: int, sec: InputSection | None, radius: int = 512) -> list[str]:
        cands = []
        pool = sec.symbols if sec else []
        for a, n in pool:
            if abs(a - vaddr) <= radius:
                cands.append((abs(a - vaddr), n))
        return [n for _, n in sorted(cands)[:3]]

    def attribute(self, vaddr: int | None) -> dict:
        if vaddr is None:
            return {"status": "no-vaddr"}
        sec = self.section_at(vaddr)
        if not sec:
            return {"status": "unmapped"}
        syms = self.nearest_symbols(vaddr, sec)
        if ".str1" in sec.name or ".cst" in sec.name:
            # SHF_MERGE sections are re-laid out by the linker; map addresses are not reliable
            return {"status": "merged-section", "section": sec.name, "object": sec.obj}
        prims = classify(f"{sec.obj} {sec.name}")
        if not prims and ("ltrans" in sec.obj or "debug.temp" in sec.obj):
            # LTO partition: file-local names are gone; use the partition's global symbols
            prims = set()
            for _, n in sec.symbols:
                prims |= classify(n)
            status = "lto-heuristic" if prims else "lto-unattributable"
        else:
            status = "exact" if prims else "non-crypto-section"
        return {"status": status, "section": sec.name, "object": sec.obj, "library": library_of(sec.obj, [n for _, n in sec.symbols]),
                "primitives": sorted(prims), "nearest_symbols": syms}

    # -- inventory -------------------------------------------------------
    def inventory(self) -> dict:
        """Primitive -> truth record."""
        inv: dict[str, dict] = defaultdict(lambda: {"linked": False, "kinds": set(), "libraries": set(),
                                                    "objects": set(), "discarded_objects": set(),
                                                    "rom_symbols": set(), "bytes": 0, "core": False,
                                                    "core_objects": set()})
        for s in self.linked:
            if s.name.startswith(_NONALLOC):
                continue
            syms = [n for _, n in s.symbols]
            label = f"{s.obj} {s.name}"
            prims = classify(label)
            if "ltrans" in s.obj or not prims:
                # LTO partitions and catch-all sections: classify by their global symbols
                prims = set()
                for n in syms:
                    prims |= classify(n)
            hw = bool(HW_RX.search(label.lower())) or any(HW_RX.search(n.lower()) for n in syms)
            names = [s.name.lower()] + [n.lower() for n in syms] + [_short(s.obj).lower()]
            for p in prims:
                r = inv[p]
                r["linked"] = True
                pr = [n for n in names if classify(n) & {p} or "ltrans" not in s.obj]
                if not hw and any(CORE_RX.search(n) and not WRAPPER_RX.search(n) for n in pr):
                    r["core"] = True
                    r["core_objects"].add(_short(s.obj) + ":" + s.name)
                r["libraries"].add(library_of(s.obj, syms))
                r["objects"].add(_short(s.obj))
                r["bytes"] += s.size
                r["kinds"].add("hardware-driver" if hw else ("data" if s.name.startswith((".rodata", ".srodata", ".data", ".sdata", ".flash.rodata")) else "code"))
        for sec, obj in self.discarded:
            for p in classify(f"{obj} {sec}"):
                inv[p]["discarded_objects"].add(_short(obj))
        for sym, addr in self.rom_refs.items():
            for p in classify(sym):
                r = inv[p]
                r["rom_symbols"].add(sym)
                r["kinds"].add("rom")
        out = {}
        for p, r in inv.items():
            out[p] = {k: (sorted(v) if isinstance(v, set) else v) for k, v in r.items()}
            out[p]["status"] = ("core-linked" if r["core"] else
                                "rom-backed" if r["rom_symbols"] else
                                "hardware-backed" if "hardware-driver" in r["kinds"] else
                                "wrapper-only" if r["linked"] else
                                "discarded" if r["discarded_objects"] else "absent")
            out[p]["constant_bearing"] = p in CONSTANT_BEARING
        return out


def _short(obj: str) -> str:
    m = re.search(r"([^/\\]+\.a\([^)]+\))", obj)
    return m.group(1) if m else Path(obj.strip()).name


# ---------------------------------------------------------------------------
# GNU ld map parser

_SEC_LINE = re.compile(r"^ (\.\S+|COMMON)?\s+0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+(\S.*)$")
_SYM_LINE = re.compile(r"^\s{16,}0x([0-9a-f]+)\s{2,}([^=\s][^=]*?)\s*$")
_ASSIGN = re.compile(r"^\s+0x([0-9a-f]+)\s+(?:PROVIDE \()?([A-Za-z_][\w.]*) = ")


def _open_text(path: str):
    p = str(path)
    if p.endswith(".gz"):
        return gzip.open(p, "rt", encoding="latin1")
    return open(p, encoding="latin1")


def parse_map(path: str) -> Truth:
    phase = "archive"
    linked: list[InputSection] = []
    discarded: list[tuple[str, str]] = []
    pulled: list[str] = []
    assigns: dict[str, int] = {}
    unreferenced: set[str] = set()
    cref: dict[str, int] = defaultdict(int)
    pending = None
    cur = None
    cref_sym = None
    with _open_text(path) as f:
        for line in f:
            if line.startswith("Discarded input sections"):
                phase = "discarded"; continue
            if line.startswith("Memory Configuration"):
                phase = "memcfg"; continue
            if line.startswith("Linker script and memory map"):
                phase = "map"; continue
            if line.startswith("Cross Reference Table"):
                phase = "cref"; continue
            if phase == "archive":
                if line and not line[0].isspace() and "(" in line and line.strip().endswith(")"):
                    pulled.append(line.strip())
                continue
            if phase == "cref":
                if line and not line[0].isspace():
                    parts = line.split()
                    cref_sym = parts[0] if parts else None
                    if len(parts) >= 2 and cref_sym:
                        cref[cref_sym] += 0      # definition line
                elif cref_sym and line.strip():
                    cref[cref_sym] += 1          # referencing file
                continue
            if phase not in ("discarded", "map"):
                continue
            stripped = line.rstrip("\n")
            if stripped.startswith(" .") and len(stripped.split()) == 1:
                pending = stripped.strip()
                continue
            m = _SEC_LINE.match(stripped)
            if m and not stripped.lstrip().startswith("*"):
                name = m.group(1) or pending or ""
                pending = None
                addr, size, obj = int(m.group(2), 16), int(m.group(3), 16), m.group(4).strip()
                if obj.startswith("load address"):
                    continue
                if phase == "discarded":
                    discarded.append((name, obj))
                    cur = None
                elif size and addr:
                    cur = InputSection(name, addr, size, obj)
                    linked.append(cur)
                else:
                    cur = None
                continue
            pending = None
            if phase == "map":
                a = _ASSIGN.match(stripped)
                if a:
                    nm = a.group(2)
                    if "[!provide]" in stripped:
                        unreferenced.add(nm)
                    else:
                        assigns[nm] = int(a.group(1), 16)
                    continue
                s = _SYM_LINE.match(stripped)
                if s and cur is not None:
                    cur.symbols.append((int(s.group(1), 16), s.group(2).strip()))
    # ROM references: linker-script assignments of crypto names that the app references.
    rom = {}
    for nm, addr in assigns.items():
        if nm in unreferenced or not classify(nm):
            continue
        if cref and cref.get(nm, 0) == 0:
            continue
        rom[nm] = addr
    return Truth(str(path), linked, discarded, rom, pulled)


def from_elf_symbols(img) -> Truth:
    """Unstripped ELF: each function/object symbol becomes a pseudo input section."""
    secs = [InputSection(".sym", a, max(sz, 1), n, [(a, n)]) for a, sz, n in img.symbols]
    return Truth(img.path + " (symtab)", secs, [], {}, [])


def parse_sdkconfig(path: str) -> dict:
    cfg = {}
    for line in Path(path).read_text(encoding="latin1").splitlines():
        if line.startswith("CONFIG_") and "=" in line:
            k, v = line.split("=", 1)
            cfg[k] = v.strip('"')
    return cfg


def config_crypto(cfg: dict) -> dict:
    """Map ESP-IDF/Zephyr mbedTLS switches to primitives that are compiled in."""
    m = {
        "AES": ["CONFIG_MBEDTLS_AES_C"], "DES": ["CONFIG_MBEDTLS_DES_C"], "AES-GCM": ["CONFIG_MBEDTLS_GCM_C"],
        "AES-CCM": ["CONFIG_MBEDTLS_CCM_C"], "ChaCha20": ["CONFIG_MBEDTLS_CHACHA20_C"],
        "Poly1305": ["CONFIG_MBEDTLS_POLY1305_C"], "SHA-1": ["CONFIG_MBEDTLS_SHA1_C"],
        "SHA-512": ["CONFIG_MBEDTLS_SHA512_C", "CONFIG_MBEDTLS_SHA384_C"], "MD5": ["CONFIG_MBEDTLS_MD5_C"],
        "ECC-P-256": ["CONFIG_MBEDTLS_ECP_DP_SECP256R1_ENABLED"], "ECC-P-384": ["CONFIG_MBEDTLS_ECP_DP_SECP384R1_ENABLED"],
        "ECC-P-521": ["CONFIG_MBEDTLS_ECP_DP_SECP521R1_ENABLED"], "ECC-secp256k1": ["CONFIG_MBEDTLS_ECP_DP_SECP256K1_ENABLED"],
        "Curve25519": ["CONFIG_MBEDTLS_ECP_DP_CURVE25519_ENABLED"], "RSA": ["CONFIG_MBEDTLS_RSA_C"],
        "Camellia": ["CONFIG_MBEDTLS_CAMELLIA_C"], "Blowfish": ["CONFIG_MBEDTLS_BLOWFISH_C"],
        "HW-AES": ["CONFIG_MBEDTLS_HARDWARE_AES"], "HW-SHA": ["CONFIG_MBEDTLS_HARDWARE_SHA"],
        "HW-MPI": ["CONFIG_MBEDTLS_HARDWARE_MPI"], "ROM-CRYPTO": ["CONFIG_MBEDTLS_USE_CRYPTO_ROM_IMPL"],
    }
    return {p: any(cfg.get(k) == "y" for k in keys) for p, keys in m.items()}
