# Claim verification: seeded misstatements on 21 held-out images

The verifier sees only the stripped image (no linker map). Rate = share flagged correctly; for honest documents, share with no false accusation. 95% Wilson intervals; cases within one image are not independent, so read the intervals as optimistic.

| Evidence source | Case | N | Flagged / clean | Abstained (UNVERIFIABLE) | Missed / falsely accused | Rate [95% CI] |
|---|---|---|---|---|---|---|
| findcrypt YARA | honest-cbom | 21 | 2 | 0 | 19 | 0.095 [0.03, 0.29] |
| findcrypt YARA | omission | 163 | 54 | 0 | 109 | 0.331 [0.26, 0.41] |
| findcrypt YARA | omission (has constants, in software) | 132 | 52 | 0 | 80 | 0.394 [0.32, 0.48] |
| findcrypt YARA | phantom | 159 | 149 | 10 | 0 | 0.937 [0.89, 0.96] |
| findcrypt YARA | phantom-discarded | 27 | 15 | 12 | 0 | 0.556 [0.37, 0.72] |
| frozen string scan | honest-sbom | 21 | 21 | 0 | 0 | 1.000 [0.84, 1.00] |
| frozen string scan | library-omission | 109 | 0 | 0 | 109 | 0.000 [0.00, 0.03] |
| iotruth | honest-cbom | 21 | 19 | 0 | 2 | 0.905 [0.71, 0.97] |
| iotruth | omission | 163 | 111 | 0 | 52 | 0.681 [0.61, 0.75] |
| iotruth | omission (has constants, in software) | 132 | 111 | 0 | 21 | 0.841 [0.77, 0.89] |
| iotruth | phantom | 159 | 145 | 10 | 4 | 0.912 [0.86, 0.95] |
| iotruth | phantom-discarded | 27 | 15 | 11 | 1 | 0.556 [0.37, 0.72] |
| iotruth + ext_ct (post-freeze) | honest-cbom | 21 | 19 | 0 | 2 | 0.905 [0.71, 0.97] |
| iotruth + ext_ct (post-freeze) | omission | 163 | 123 | 0 | 40 | 0.755 [0.68, 0.81] |
| iotruth + ext_ct (post-freeze) | omission (has constants, in software) | 132 | 123 | 0 | 9 | 0.932 [0.88, 0.96] |
| iotruth + ext_ct (post-freeze) | phantom | 159 | 145 | 10 | 4 | 0.912 [0.86, 0.95] |
| iotruth + ext_ct (post-freeze) | phantom-discarded | 27 | 15 | 11 | 1 | 0.556 [0.37, 0.72] |
| libid (post-freeze) | honest-sbom | 21 | 21 | 0 | 0 | 1.000 [0.84, 1.00] |
| libid (post-freeze) | library-omission | 109 | 17 | 0 | 92 | 0.156 [0.10, 0.24] |
| names in strings | honest-cbom | 21 | 0 | 0 | 21 | 0.000 [0.00, 0.15] |
| names in strings | omission | 163 | 63 | 0 | 100 | 0.387 [0.32, 0.46] |
| names in strings | omission (has constants, in software) | 132 | 53 | 0 | 79 | 0.402 [0.32, 0.49] |
| names in strings | phantom | 159 | 132 | 6 | 21 | 0.830 [0.76, 0.88] |
| names in strings | phantom-discarded | 27 | 2 | 2 | 23 | 0.074 [0.02, 0.23] |

## IoTruth outcome by subject

| Case:subject | Outcomes |
|---|---|
| library-omission:BearSSL | flagged 16, missed 5 |
| library-omission:Bluetooth stack | flagged 1, missed 9 |
| library-omission:Wi-Fi blob | missed 20 |
| library-omission:mbedTLS | missed 21 |
| library-omission:wolfSSL | missed 17 |
| library-omission:wpa_supplicant | missed 20 |
| omission:AES-GCM | missed 21 |
| omission:ECC-P-256 | flagged 20 |
| omission:ECC-P-384 | flagged 19 |
| omission:ECC-P-521 | flagged 19 |
| omission:MD5 | flagged 11, missed 10 |
| omission:RSA | missed 21 |
| omission:SHA-1 | flagged 21 |
| omission:SHA-256 | flagged 21 |
| phantom:Blowfish | flagged 21 |
| phantom:Camellia | flagged 21 |
| phantom:Curve25519 | flagged 19 |
| phantom:DES | flagged 21 |
| phantom:ECC-P-384 | missed 2 |
| phantom:ECC-P-521 | missed 2 |
| phantom:ECC-secp256k1 | flagged 21 |
| phantom:ML-DSA | flagged 21 |
| phantom:ML-KEM | flagged 21 |
| phantom:SHA-512 | abstained 10 |
| phantom-discarded:ChaCha20 | flagged 15 |
| phantom-discarded:ECC-P-256 | missed 1 |
| phantom-discarded:SHA-512 | abstained 11 |
