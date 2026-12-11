"""Post-freeze: name crypto libraries in a stripped image without the linker map.

NOT covered by FROZEN.json. The frozen string scan looks for "BearSSL" with exact capitals and misses
BearSSL's own lowercase error text; the claim benchmark exposed this. Two library-agnostic signals:

1. Library names and component paths, matched without regard to case.
2. A counting argument: if one algorithm's constant table appears in N separate places, the image holds
   at least N independent implementations. An SBOM that declares fewer crypto libraries than that is
   incomplete, even when the missing library cannot be named.
"""
from __future__ import annotations

import re

NAME_PATTERNS = [
    ("BearSSL", rb"(?i)bearssl"),
    ("mbedTLS", rb"(?i)mbed ?tls"),
    ("wolfSSL", rb"(?i)wolfssl|wolfcrypt"),
    ("wpa_supplicant", rb"(?i)wpa_supplicant|esp_supplicant"),
    ("Bluetooth stack", rb"(?i)nimble|bluedroid"),
    ("OpenSSL", rb"OpenSSL \d"),
    ("tinycrypt", rb"(?i)tinycrypt"),
]


def name_libraries(data: bytes) -> dict[str, str]:
    return {lib: "string" for lib, rx in NAME_PATTERNS if re.search(rx, data)}


def min_implementations(inventory: dict) -> tuple[int, str]:
    best = (0, "")
    for p, r in inventory.items():
        if r.get("verdict") == "CONFIRMED" and r.get("implementations_min", 0) > best[0]:
            best = (r["implementations_min"], p)
    return best
