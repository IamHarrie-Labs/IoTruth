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

Tests: `pip install pytest && python -m pytest tests`

## Verification rules

undeclared-crypto, undeclared-crypto-library, phantom-claim, claim-supported-by-build, claim-unverifiable,
claim-referenced-only, deprecated-primitive, quantum-vulnerable-public-key, multiple-implementations,
weak-tls-suite, expired-certificate, weak-key, weak-certificate-signature, self-signed-certificate,
matter-test-credential, embedded-private-key, unsupported-integrity-claim, model-integrity-undeclared.

A missing algorithm is reported as a violation only when the tool could have seen it. Otherwise the verdict is
UNVERIFIABLE with the reason (hardware, ROM, or no distinctive constants).

## Limitations

- Table-free implementations (constant-time GHASH, hardware engines, ROM code) cannot be recovered from the image.
- Presence of a primitive does not show that it is used at run time.
- Encrypted flash images cannot be analysed.
- RSA has no distinctive constants and is only reported as referenced (OIDs, certificates).
- The evaluation covers one firmware project (Tasmota) across many chips, variants and releases.
