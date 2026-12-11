# IoTruth harness

Verifies the crypto claims of an IoT product's BOMs against its stripped firmware.

| Stage | What happens |
|---|---|
| 1 analysis object | firmware image + declared SBOM, CBOM, AI-BOM (+ linker map when available) |
| 2 preprocess | download and checksum; split the image into segments |
| 3 security analysis | recover algorithms and certificates; fuse evidence; check claims |
| 4 analysis output | `report.md`, `findings.json`, `cbom.cdx.json` |

Prerequisites: Bash, Python 3.9+, network access.

```bash
./run.sh          # quick example
./run.sh --full   # full evaluation
```

Results are written to `results/` (ignored by git).
