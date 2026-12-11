# Analyzer

| Module | Role |
|---|---|
| `image.py` | split firmware into segments with virtual addresses |
| `consts.py` | crypto signatures, computed from their mathematical definitions and self-tested at import |
| `detect.py` | byte tables, literal pools, split instruction immediates, TLS suite lists, OIDs, library strings |
| `certs.py` | carve X.509 certificates and private keys (location only, never key material) |
| `fuse.py` | combine signals into CONFIRMED / NEEDS_REVIEW / REFERENCED |
| `truth.py` | build-derived ground truth from a GNU ld map: core-linked, wrapper-only, ROM-backed, discarded |
| `check.py` | verify declared SBOM / CBOM / AI-BOM claims |
| `cbom.py` | CycloneDX 1.6 CBOM with byte-offset evidence |
| `evaluate.py`, `corpus_eval.py` | scoring, ablations and baselines |
| `claims_eval.py` | seeded-misstatement benchmark for the claim checker |
| `ext_ct.py` | *post-freeze*: AES-GCM fingerprint for constant-time GHASH (bmul32 masks) |
| `libid.py` | *post-freeze*: crypto library names without the map, case-insensitive |

Files listed in `FROZEN.json` (consts, detect, fuse, truth, evaluate) are hashed; the held-out numbers were
produced by exactly those files. Anything marked post-freeze is evaluated and reported separately.

Tests: `pip install pytest && python -m pytest tests`

## Verification rules

undeclared-crypto, undeclared-crypto-library, phantom-claim, claim-supported-by-build, claim-unverifiable,
claim-referenced-only, deprecated-primitive, quantum-vulnerable-public-key, multiple-implementations,
weak-tls-suite, expired-certificate, weak-key, weak-certificate-signature, self-signed-certificate,
matter-test-credential, embedded-private-key, unsupported-integrity-claim, model-integrity-undeclared,
sbom-too-few-crypto-libraries.

A missing algorithm is reported as a violation only when the tool could have seen it. Otherwise the verdict is
UNVERIFIABLE with the reason (hardware, ROM, or no distinctive constants).

## Extending IoTruth

| To add | Where | Then |
|---|---|---|
| A chip or image format | `image.py`: return segments with file offsets and load addresses | add a fixture test |
| An algorithm signature | `consts.py` (`build_signatures` / `build_wordsets`), computed from the definition | extend `selftest()`; changing a frozen file means a new freeze and a new held-out set |
| A BOM format | `check.py`: `declared_algorithms`, `declared_libraries` (CycloneDX and SPDX shapes today) | add a test with a sample document |
| A verification rule | `check.py`: append a finding with rule, severity, verdict and offsets | add a test; document it above |
| Test firmware | `1_analysis_object/iotruth/corpus.json`: release, name, SHA-256, split | `run.sh --full` re-runs every evaluation |

## Limitations

- Hardware engines and ROM code cannot be recovered from the image. Constant-time GHASH is found on Xtensa
  through its masks (post-freeze rule), not on RISC-V.
- Without the linker map, most crypto libraries cannot be named: only BearSSL leaves its name.
- Presence of a primitive does not show that it is used at run time.
- Encrypted flash images cannot be analysed.
- RSA has no distinctive constants and is only reported as referenced (OIDs, certificates).
- The evaluation covers one firmware project (Tasmota) across many chips, variants and releases.
