# Evaluation: crypto recovered from stripped images vs. linker-map truth

## Held-out images (rules frozen before download): 21 images

| Method | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| IoTruth | 132 | 5 | 21 | 0.964 | 0.863 | 0.910 |
| IoTruth-strict | 131 | 5 | 22 | 0.963 | 0.856 | 0.907 |
| ablation: byte tables only | 131 | 5 | 22 | 0.963 | 0.856 | 0.907 |
| ablation: tables + literal pools | 131 | 5 | 22 | 0.963 | 0.856 | 0.907 |
| baseline: findcrypt YARA | 73 | 2 | 80 | 0.973 | 0.477 | 0.640 |
| baseline: name strings | 74 | 62 | 79 | 0.544 | 0.484 | 0.512 |

| Architecture | Images | Precision | Recall |
|---|---|---|---|
| riscv | 9 | 0.945 | 0.852 |
| xtensa | 12 | 0.976 | 0.870 |

| Algorithm | TP | FN | FP | FP (no software impl.) | TN |
|---|---|---|---|---|---|
| AES | 21 | 0 | 0 | 0 | 0 |
| AES-GCM | 0 | 21 | 0 | 0 | 0 |
| ChaCha20 | 0 | 0 | 0 | 0 | 21 |
| Curve25519 | 0 | 0 | 0 | 0 | 2 |
| ECC-P-256 | 20 | 0 | 1 | 0 | 0 |
| ECC-P-384 | 19 | 0 | 2 | 0 | 0 |
| ECC-P-521 | 19 | 0 | 2 | 0 | 0 |
| MD5 | 11 | 0 | 0 | 0 | 10 |
| SHA-1 | 21 | 0 | 0 | 0 | 0 |
| SHA-256 | 21 | 0 | 0 | 0 | 0 |
| SHA-512 | 0 | 0 | 0 | 0 | 11 |

- Hit attribution: 667 hits; exact-section precision 0.994; LTO-heuristic precision 0.702; 46% of hits fall in LTO partitions.
- Independent crypto stacks per image: min 3, mean 4.52, max 5; 21/21 images have two or more.
- Images embedding Matter development attestation certificates: 16/21.
- Mean analysis time per image: 6.1 s.

## Development images: 2 images

| Method | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| IoTruth | 13 | 0 | 2 | 1.000 | 0.867 | 0.929 |
| IoTruth-strict | 13 | 0 | 2 | 1.000 | 0.867 | 0.929 |
| ablation: byte tables only | 13 | 0 | 2 | 1.000 | 0.867 | 0.929 |
| ablation: tables + literal pools | 13 | 0 | 2 | 1.000 | 0.867 | 0.929 |
| baseline: findcrypt YARA | 7 | 0 | 8 | 1.000 | 0.467 | 0.636 |
| baseline: name strings | 7 | 7 | 8 | 0.500 | 0.467 | 0.483 |

| Architecture | Images | Precision | Recall |
|---|---|---|---|
| riscv | 1 | 1.000 | 0.857 |
| xtensa | 1 | 1.000 | 0.875 |

| Algorithm | TP | FN | FP | FP (no software impl.) | TN |
|---|---|---|---|---|---|
| AES | 2 | 0 | 0 | 0 | 0 |
| AES-GCM | 0 | 2 | 0 | 0 | 0 |
| ChaCha20 | 0 | 0 | 0 | 0 | 2 |
| ECC-P-256 | 2 | 0 | 0 | 0 | 0 |
| ECC-P-384 | 2 | 0 | 0 | 0 | 0 |
| ECC-P-521 | 2 | 0 | 0 | 0 | 0 |
| MD5 | 1 | 0 | 0 | 0 | 1 |
| SHA-1 | 2 | 0 | 0 | 0 | 0 |
| SHA-256 | 2 | 0 | 0 | 0 | 0 |
| SHA-512 | 0 | 0 | 0 | 0 | 1 |

- Hit attribution: 67 hits; exact-section precision 1.0; LTO-heuristic precision 0.739; 45% of hits fall in LTO partitions.
- Independent crypto stacks per image: min 5, mean 5.0, max 5; 2/2 images have two or more.
- Images embedding Matter development attestation certificates: 2/2.
- Mean analysis time per image: 7.7 s.

## Per image

| Image | Chip | TP | FP | FN | Crypto stacks | Matter test certs |
|---|---|---|---|---|---|---|
| v16.0.0/tasmota32 (dev) | ESP32 | 7 | 0 | 1 | BearSSL, Bluetooth stack, Wi-Fi blob, mbedTLS, wpa_supplicant | 2 |
| v16.0.0/tasmota32c3 (dev) | ESP32-C3 | 6 | 0 | 1 | BearSSL, Bluetooth stack, Wi-Fi blob, mbedTLS, wpa_supplicant | 2 |
| v16.0.0/tasmota32s2 (heldout) | ESP32-S2 | 7 | 0 | 1 | BearSSL, Wi-Fi blob, mbedTLS, wpa_supplicant | 2 |
| v16.0.0/tasmota32s3 (heldout) | ESP32-S3 | 6 | 0 | 1 | BearSSL, Bluetooth stack, Wi-Fi blob, mbedTLS, wpa_supplicant | 2 |
| v16.0.0/tasmota32c2 (heldout) | ESP32-C2 | 7 | 0 | 1 | BearSSL, Bluetooth stack, Wi-Fi blob, mbedTLS, wpa_supplicant | 2 |
| v16.0.0/tasmota32c5 (heldout) | ESP32-C5 | 6 | 0 | 1 | BearSSL, Bluetooth stack, Wi-Fi blob, mbedTLS, wpa_supplicant | 2 |
| v16.0.0/tasmota32c6 (heldout) | ESP32-C6 | 6 | 0 | 1 | BearSSL, Bluetooth stack, Wi-Fi blob, mbedTLS, wpa_supplicant | 2 |
| v16.0.0/tasmota32c61 (heldout) | ESP32-C61 | 6 | 0 | 1 | BearSSL, Bluetooth stack, Wi-Fi blob, mbedTLS, wpa_supplicant | 2 |
| v16.0.0/tasmota32p4 (heldout) | ESP32-P4 | 6 | 0 | 1 | BearSSL, Bluetooth stack, mbedTLS | 2 |
| v16.0.0/tasmota32solo1 (heldout) | ESP32 | 7 | 0 | 1 | BearSSL, Bluetooth stack, Wi-Fi blob, mbedTLS, wpa_supplicant | 2 |
| v16.0.0/tasmota32-bluetooth (heldout) | ESP32 | 7 | 0 | 1 | BearSSL, Bluetooth stack, Wi-Fi blob, mbedTLS, wpa_supplicant | 0 |
| v16.0.0/tasmota32-webcam (heldout) | ESP32 | 7 | 0 | 1 | BearSSL, Wi-Fi blob, mbedTLS, wpa_supplicant | 0 |
| v16.0.0/tasmota32-lvgl (heldout) | ESP32 | 7 | 0 | 1 | BearSSL, Wi-Fi blob, mbedTLS, wpa_supplicant | 2 |
| v16.0.0/tasmota32-safeboot (heldout) | ESP32 | 5 | 2 | 1 | BearSSL, Wi-Fi blob, mbedTLS, wpa_supplicant | 0 |
| v16.0.0/tasmota32c3-safeboot (heldout) | ESP32-C3 | 3 | 3 | 1 | BearSSL, Wi-Fi blob, mbedTLS, wpa_supplicant | 0 |
| v16.0.0/tasmota32-zbbrdgpro (heldout) | ESP32 | 7 | 0 | 1 | BearSSL, Wi-Fi blob, mbedTLS, wpa_supplicant | 0 |
| v15.0.1/tasmota32 (heldout) | ESP32 | 7 | 0 | 1 | BearSSL, Wi-Fi blob, mbedTLS, wolfSSL, wpa_supplicant | 2 |
| v15.0.1/tasmota32c3 (heldout) | ESP32-C3 | 6 | 0 | 1 | BearSSL, Wi-Fi blob, mbedTLS, wolfSSL, wpa_supplicant | 2 |
| v15.0.1/tasmota32s3 (heldout) | ESP32-S3 | 6 | 0 | 1 | BearSSL, Wi-Fi blob, mbedTLS, wolfSSL, wpa_supplicant | 2 |
| v15.6.0/tasmota32 (heldout) | ESP32 | 7 | 0 | 1 | BearSSL, Bluetooth stack, Wi-Fi blob, mbedTLS, wpa_supplicant | 2 |
| v15.6.0/tasmota32c3 (heldout) | ESP32-C3 | 6 | 0 | 1 | BearSSL, Bluetooth stack, Wi-Fi blob, mbedTLS, wpa_supplicant | 2 |
| v15.2.0/tasmota32 (heldout) | ESP32 | 7 | 0 | 1 | BearSSL, Wi-Fi blob, mbedTLS, wpa_supplicant | 2 |
| v15.2.0/tasmota32c3 (heldout) | ESP32-C3 | 6 | 0 | 1 | BearSSL, Wi-Fi blob, mbedTLS, wpa_supplicant | 2 |
