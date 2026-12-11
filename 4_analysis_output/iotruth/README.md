# Output

- `evaluation.md`, `results.json`: the corpus evaluation (regenerate with `run.sh --full`).
- `claims.md`, `claims.json`: seeded-misstatement benchmark (does the verifier catch false BOM claims, and does it
  accuse honest ones?).
- `ext_ct.json`: the frozen held-out run re-scored with the post-freeze AES-GCM rule (labelled, not held-out).
- `example/`: report, findings and CycloneDX CBOM for Tasmota v16.0.0 (ESP32) checked against the illustrative
  vendor BOMs.
