# Crypto inventory: tasmota32.bin

- SHA-256: `977fd69e58cbae01b8298dade7e7a30eefa5ac5c58b06e021ee63618bfc9add6`
- Format: esp-app (ESP32)
- Build framework: ESP-IDF 5.5.5

## Recovered algorithms

| Algorithm | Verdict | Copies (at least) | Signals | Linked by |
|---|---|---|---|---|
| AES | CONFIRMED | 3 | table | BearSSL, Bluetooth stack, LTO partition, wpa_supplicant |
| AES-GCM | NEEDS_REVIEW | 1 | literal | LTO partition |
| ECC | REFERENCED | 0 | reference | - |
| ECC-P-256 | CONFIRMED | 2 | reference, table | BearSSL |
| ECC-P-384 | CONFIRMED | 1 | table | BearSSL |
| ECC-P-521 | CONFIRMED | 1 | table | BearSSL |
| MD5 | CONFIRMED | 1 | literal, table | LTO partition, wpa_supplicant |
| RSA | REFERENCED | 0 | reference | - |
| SHA-1 | CONFIRMED | 2 | literal, reference, table | LTO partition, wpa_supplicant |
| SHA-256 | CONFIRMED | 3 | literal, reference, table | BearSSL, mbedTLS, wpa_supplicant |
| SHA-512 | REFERENCED | 0 | reference | - |

## Completeness against the build

- Algorithms the linker map shows as implemented: 8
- Recovered from the stripped image: 8 (100%)
- Missed: none
- No software implementation (ROM or hardware): none

## Certificates

- `0x6478c` 1.3.6.1.4.1.37244.2.2=8000,1.3.6.1.4.1.37244.2.1=FFF1,CN=Matter Dev DAC 0xFFF1/0x8000 (EC secp256r1 256, expires 9999-12-31)
- `0x64bb4` 1.3.6.1.4.1.37244.2.1=FFF1,CN=Matter Dev PAI 0xFFF1 no PID (EC secp256r1 256, expires 9999-12-31)

## Findings

| Severity | Verdict | Rule | Subject | Detail |
|---|---|---|---|---|
| high | CONFIRMED | deprecated-primitive | MD5 | MD5 is shipped. Linked by: BearSSL, wpa_supplicant. Check whether a protocol such as WPA2 requires it. |
| high | CONFIRMED | matter-test-credential | 1.3.6.1.4.1.37244.2.1=FFF1,CN=Matter Dev PAI 0xFFF1 no PID | Matter development/test attestation certificate (test vendor ID range) shipped in firmware. |
| high | CONFIRMED | matter-test-credential | 1.3.6.1.4.1.37244.2.2=8000,1.3.6.1.4.1.37244.2.1=FFF1,CN=Matter Dev DAC 0xFFF1/0x8000 | Matter development/test attestation certificate (test vendor ID range) shipped in firmware. |
| high | NEEDS_REVIEW | sbom-too-few-crypto-libraries | SHA-256 | SHA-256 is implemented at least 3 separate times, but the SBOM declares only 1 crypto library. |
| high | CONFIRMED | undeclared-crypto | MD5 | MD5 is implemented in the image but missing from the declared CBOM. |
| high | CONFIRMED | undeclared-crypto-library | mbedTLS | Crypto library mbedTLS is in the firmware (linker-map evidence) but not in the SBOM. |
| high | CONFIRMED | undeclared-crypto-library | wpa_supplicant | Crypto library wpa_supplicant is in the firmware (linker-map evidence) but not in the SBOM. |
| medium | CONFIRMED | deprecated-primitive | SHA-1 | SHA-1 is shipped. Linked by: BearSSL, wpa_supplicant. Check whether a protocol such as WPA2 requires it. |
| medium | CONFIRMED | phantom-claim | ChaCha20 | 'ChaCha20-Poly1305' is declared, but the build compiled it and the linker removed it: it did not ship. |
| medium | CONFIRMED | quantum-vulnerable-public-key | ECC, ECC-P-256, ECC-P-384, ECC-P-521, RSA | Only quantum-vulnerable public-key algorithms found; no ML-KEM or ML-DSA implementation. |
| medium | CONFIRMED | undeclared-crypto | ECC-P-384 | ECC-P-384 is implemented in the image but missing from the declared CBOM. |
| medium | CONFIRMED | undeclared-crypto | ECC-P-521 | ECC-P-521 is implemented in the image but missing from the declared CBOM. |
| medium | CONFIRMED | undeclared-crypto | SHA-1 | SHA-1 is implemented in the image but missing from the declared CBOM. |
| medium | NEEDS_REVIEW | unsupported-integrity-claim | wake-word (hypothetical) | Claimed 'Ed25519 signature', but no evidence of Curve25519. |
| low | CONFIRMED | multiple-implementations | AES | At least 3 separate copies of AES constants: an upgrade or fix must reach each one. |
| low | CONFIRMED | multiple-implementations | ECC-P-256 | At least 2 separate copies of ECC-P-256 constants: an upgrade or fix must reach each one. |
| low | CONFIRMED | multiple-implementations | SHA-1 | At least 2 separate copies of SHA-1 constants: an upgrade or fix must reach each one. |
| low | CONFIRMED | multiple-implementations | SHA-256 | At least 3 separate copies of SHA-256 constants: an upgrade or fix must reach each one. |
