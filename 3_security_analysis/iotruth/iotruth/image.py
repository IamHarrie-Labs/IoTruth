"""Firmware image loading (pipeline stage 2: preprocess).

Supports
  * ESP-IDF / Arduino-ESP32 application images (magic 0xE9), OTA ``.bin``
  * ESP "factory" flash images (bootloader + partition table + app)
  * ELF files (stripped or not)
  * raw binaries (one flat segment, optional base address)

Everything is reduced to a list of ``Segment`` objects with file offsets and
virtual addresses, so detections can be reported with both and mapped back to a
linker map later.
"""
from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field
from pathlib import Path

ESP_CHIPS = {0: ("ESP32", "xtensa"), 2: ("ESP32-S2", "xtensa"), 5: ("ESP32-C3", "riscv"),
             9: ("ESP32-S3", "xtensa"), 12: ("ESP32-C2", "riscv"), 13: ("ESP32-C6", "riscv"),
             16: ("ESP32-H2", "riscv"), 18: ("ESP32-P4", "riscv"), 20: ("ESP32-C61", "riscv"),
             23: ("ESP32-C5", "riscv")}
APP_DESC_MAGIC = 0xABCD5432


@dataclass
class Segment:
    file_off: int        # offset of the segment payload inside the input file
    vaddr: int           # load address
    data: bytes
    name: str = ""
    executable: bool | None = None


@dataclass
class Image:
    path: str
    fmt: str
    arch: str
    data: bytes
    segments: list[Segment]
    chip: str = ""
    app_desc: dict = field(default_factory=dict)
    symbols: list[tuple[int, int, str]] = field(default_factory=list)  # (addr, size, name)
    notes: list[str] = field(default_factory=list)

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest()

    def vaddr_of(self, file_off: int) -> int | None:
        for s in self.segments:
            if s.file_off <= file_off < s.file_off + len(s.data):
                return s.vaddr + (file_off - s.file_off)
        return None

    def segment_of(self, file_off: int) -> Segment | None:
        for s in self.segments:
            if s.file_off <= file_off < s.file_off + len(s.data):
                return s
        return None


def _cstr(b: bytes) -> str:
    return b.split(b"\0", 1)[0].decode("latin1", "replace")


def _parse_app_desc(seg: Segment) -> dict:
    d = seg.data
    if len(d) < 256 or struct.unpack_from("<I", d, 0)[0] != APP_DESC_MAGIC:
        return {}
    return {
        "secure_version": struct.unpack_from("<I", d, 4)[0],
        "version": _cstr(d[16:48]),
        "project_name": _cstr(d[48:80]),
        "time": _cstr(d[80:96]),
        "date": _cstr(d[96:112]),
        "idf_ver": _cstr(d[112:144]),
        "app_elf_sha256": d[144:176].hex(),
    }


def _is_exec_vaddr(chip_arch: str, vaddr: int) -> bool | None:
    # ESP32 family memory maps: instruction buses live in 0x4xxxxxxx; data in 0x3xxxxxxx.
    if chip_arch in ("xtensa", "riscv"):
        if 0x40000000 <= vaddr < 0x50000000:
            return True
        if 0x3C000000 <= vaddr < 0x40000000:
            return False
    return None


def parse_esp_app(data: bytes, base_off: int = 0, path: str = "") -> Image:
    hdr = data[base_off: base_off + 24]
    if len(hdr) < 24 or hdr[0] != 0xE9:
        raise ValueError("not an ESP application image")
    nseg = hdr[1]
    chip_id = struct.unpack_from("<H", hdr, 12)[0]
    chip, arch = ESP_CHIPS.get(chip_id, (f"ESP-chip-{chip_id}", "unknown"))
    off = base_off + 24
    segs = []
    for i in range(nseg):
        vaddr, ln = struct.unpack_from("<II", data, off)
        if ln > len(data) - off - 8:
            raise ValueError("truncated ESP segment")
        payload = data[off + 8: off + 8 + ln]
        segs.append(Segment(off + 8, vaddr, payload, f"seg{i}", _is_exec_vaddr(arch, vaddr)))
        off += 8 + ln
    desc = {}
    for s in segs:
        desc = _parse_app_desc(s)
        if desc:
            break
    img = Image(path, "esp-app", arch, data, segs, chip, desc)
    if base_off:
        img.notes.append(f"application found at flash offset {hex(base_off)}")
    return img


def _find_app_in_factory(data: bytes) -> int | None:
    # Partition table lives at 0x8000 by default; entries start with 0xAA 0x50.
    for pt in (0x8000, 0x9000, 0xC000):
        if data[pt: pt + 2] != b"\xAA\x50":
            continue
        best = None
        for i in range(0, 0xC00, 32):
            e = data[pt + i: pt + i + 32]
            if e[:2] != b"\xAA\x50":
                break
            ptype, subtype, poff, psize = e[2], e[3], *struct.unpack_from("<II", e, 4)
            if ptype == 0 and poff < len(data) and data[poff] == 0xE9:
                # prefer factory (0x00), then ota_0 (0x10)
                rank = 0 if subtype == 0 else (1 if subtype == 0x10 else 2)
                if best is None or rank < best[0]:
                    best = (rank, poff)
        if best:
            return best[1]
    return None


def parse_elf(data: bytes, path: str = "") -> Image:
    import io
    from elftools.elf.elffile import ELFFile
    from elftools.elf.sections import SymbolTableSection

    ef = ELFFile(io.BytesIO(data))
    machine = ef["e_machine"]
    arch = {"EM_XTENSA": "xtensa", "EM_RISCV": "riscv", "EM_ARM": "arm", "EM_AARCH64": "aarch64",
            "EM_MIPS": "mips", "EM_386": "x86", "EM_X86_64": "x86_64"}.get(machine, str(machine))
    segs = []
    for sec in ef.iter_sections():
        if sec["sh_flags"] & 0x2 and sec["sh_type"] != "SHT_NOBITS" and sec["sh_size"]:
            segs.append(Segment(sec["sh_offset"], sec["sh_addr"], sec.data(), sec.name,
                                bool(sec["sh_flags"] & 0x4)))
    syms = []
    for sec in ef.iter_sections():
        if isinstance(sec, SymbolTableSection):
            for s in sec.iter_symbols():
                if s.name and s["st_value"] and s["st_info"]["type"] in ("STT_FUNC", "STT_OBJECT"):
                    syms.append((s["st_value"], s["st_size"], s.name))
    img = Image(path, "elf", arch, data, segs, symbols=sorted(syms))
    if not syms:
        img.notes.append("ELF is stripped (no symbol table)")
    desc = {}
    for s in segs:
        if s.name.startswith(".flash.appdesc") or s.name == ".rodata_desc":
            desc = _parse_app_desc(s)
    img.app_desc = desc
    return img


def load(path: str | Path, raw_base: int = 0, arch: str = "unknown") -> Image:
    path = str(path)
    data = Path(path).read_bytes()
    if data[:4] == b"\x7fELF":
        return parse_elf(data, path)
    if data[:1] == b"\xE9":
        try:
            return parse_esp_app(data, 0, path)
        except ValueError:
            pass
    app = _find_app_in_factory(data)
    if app is not None:
        img = parse_esp_app(data, app, path)
        img.fmt = "esp-factory"
        return img
    img = Image(path, "raw", arch, data, [Segment(0, raw_base, data, "raw")])
    img.notes.append("unknown container: treated as one flat segment")
    return img


def describe(img: Image) -> dict:
    return {
        "path": img.path, "sha256": img.sha256, "format": img.fmt, "arch": img.arch, "chip": img.chip,
        "size": len(img.data),
        "segments": [{"name": s.name, "file_off": s.file_off, "vaddr": hex(s.vaddr), "size": len(s.data),
                      "executable": s.executable} for s in img.segments],
        "app_desc": img.app_desc, "symbols": len(img.symbols), "notes": img.notes,
    }
