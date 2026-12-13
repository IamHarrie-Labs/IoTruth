# IoTruth: what crypto actually shipped in that firmware?

**SafeIoT Hackathon, Track 2 (SBOM / CBOM / AI-BOM verification)**

IoTruth examines the compiled firmware of a smart device, identifies the cryptography it contains, and shows where the
vendor's own list gets things wrong.

- [The problem](#the-problem)
- [What IoTruth does](#what-iotruth-does)
- [How we know it works](#how-we-know-it-works)
- [What we found](#what-we-found)
- [Where it is blind](#where-it-is-blind)
- [Try it](#try-it)
- [How to read a report](#how-to-read-a-report)
- [Who this is for](#who-this-is-for)
- [Under the hood](#under-the-hood)
- [Limitations](#limitations)
- [Words used here](#words-used-here)

## The problem

![A vendor's list of crypto next to an unreadable blob of firmware](docs/sketches/1-problem.png)

Vendors are being asked to publish a **CBOM**, a list of the cryptography used inside a product. This matters because
some cryptographic algorithms, including RSA and elliptic curves, will be breakable by large quantum computers. You
can't replace what you don't know is there.

The problem is that a list is only a claim. Firmware for a small device comes as a single compiled file, with all the
original names removed. If you buy a smart plug, there's no easy way to open the file and see which algorithms it
uses.

## What IoTruth does

![Firmware goes in, fingerprints are matched, and the vendor's claims get a verdict](docs/sketches/2-how-it-works.png)

Cryptography leaves fingerprints behind. AES has a specific table of 256 numbers. SHA-256 uses a fixed set of
constants. Elliptic curves rely on particular very large numbers. These values have to stay the same for the
algorithms to work, so they remain in the firmware even after the names are removed.

IoTruth:

1. splits the firmware image into its memory segments;
2. searches for those fingerprints, including constants that the compiler chopped into pieces;
3. pulls out any certificates and private keys left inside;
4. compares all of it with the vendor's SBOM (software list), CBOM (crypto list) and AI-BOM (model list).

IoTruth gives each claim one of three results: it checks out, it doesn't, or **we can't tell**. That third result is
important. Some chips handle encryption in hardware, leaving no trace in the firmware file to find. When this happens,
IoTruth reports the uncertainty instead of accusing the vendor.

## How we know it works

![One build produces both the firmware and the linker map, which serves as the answer key](docs/sketches/3-answer-key.png)

When firmware is compiled, the build tool also produces a **linker map**. This records every piece of code included in
the final file. IoTruth doesn't use this map during detection. We only check it afterwards to see whether our findings
were correct.

We used official [Tasmota](https://github.com/arendst/Tasmota) releases, an open-source firmware used by many smart
plugs, bulbs and sensors. Each release includes a map file. We developed our detection rules using 2 builds, froze
them (see `3_security_analysis/iotruth/FROZEN.json`), and then downloaded 21 more to test them.

### Results on the 21 unseen builds

| Method | Precision | Recall | F1 |
|---|---|---|---|
| **IoTruth** (rules frozen before testing) | **0.964** | **0.863** | **0.910** |
| IoTruth + AES-GCM rule added afterwards* | 0.966 | 0.941 | 0.954 |
| findcrypt YARA rules (the usual tool) | 0.973 | 0.477 | 0.640 |
| Searching for algorithm names as text | 0.544 | 0.484 | 0.512 |

\* Added after the test, so it is not a fair "unseen" result; see [Where it is blind](#where-it-is-blind).

*Precision*: when it says something is there, how often it is. *Recall*: of the things that are there, how many it
finds. *F1* combines the two; 1.0 is perfect.

**Read this before quoting the table.** Most of the difference between our results and findcrypt comes from elliptic
curves, which its rules don't cover. For the algorithms both tools support (AES, SHA-1, SHA-2, MD5, DES, ChaCha20,
Blowfish), findcrypt performs almost as well, with an F1 of 0.980 against our 1.000. Our contribution isn't a better
scanner for classic constants. It's the added curve coverage, checking vendor lists against actual findings, and
comparing everything against build output.

### Does it catch false claims?

Finding crypto is only half the job. The other half is checking what a vendor *says*. So for each of the 21 builds
we wrote an honest crypto list and software list from the build's own record, then planted one mistake at a time:
458 planted mistakes in total. IoTruth only got the firmware file, like an outside auditor would.

| Test | IoTruth | Using findcrypt | Using name search |
|---|---|---|---|
| Honest lists with **no false accusation** | **19 of 21** | 2 of 21 | 0 of 21 |
| Listed algorithm that was never shipped | 91% caught | 94% | 83% |
| Shipped algorithm left off the list (ones with fingerprints) | 84% caught (93% with the AES-GCM rule) | 39% | 40% |
| Crypto library left off the software list | 16% caught | n/a | n/a |

The first row matters most. A checker that accuses honest vendors is useless in practice.

The last row is an honest limit, and it leads to our main recommendation. From the firmware alone, most libraries
leave no name behind (only BearSSL does). With the build's linker map, every library is named. **So a crypto list
should come with its linker map.** It costs the vendor nothing and reveals no source code. Full results are in
[`4_analysis_output/iotruth/claims.md`](4_analysis_output/iotruth/claims.md).

## What we found

### One device, many crypto libraries

![Five separate crypto libraries inside one firmware image, with only one on the vendor's list](docs/sketches/4-five-libraries.png)

Each of the 21 builds contained between 3 and 5 independent cryptography libraries, with an average of 4.5. If one has
a flaw or needs an upgrade for the quantum era, fixing "the TLS library" won't address the others.

The set also changes between releases while the list of algorithms stays the same: wolfSSL is in v15.0.1 and gone
by v15.2.0, and a Bluetooth crypto stack appears in v15.6.0. That is why a product should be re-checked on every
update, not once.

### No post-quantum crypto yet

None of the 21 builds contains ML-KEM or ML-DSA. All their public-key crypto is RSA and elliptic curves, which
quantum computers are expected to break.

### Test certificates in shipped builds

16 of the 21 builds contain Matter **development** certificates (test vendor ID `0xFFF1`). Matter is a shared standard
for smart home devices. This is expected in uncertified open-source firmware. But you wouldn't know from an ingredient
list alone. Finding the same certificates in a product claiming certification would be a serious issue.

## Where it is blind

![Table-based code leaves a fingerprint, constant-time code does not](docs/sketches/5-blind-spot.png)

All 21 missed detections involved the same algorithm: AES-GCM. The firmware uses a "constant-time" implementation,
which relies on ordinary arithmetic instead of table lookups. This helps protect against attackers who measure
execution time, but it also means there are no table values for our scanner to find.

It turned out not to be completely invisible. That code always uses four bit masks (`0x11111111`, `0x22222222`,
`0x44444444`, `0x88888888`), and on Xtensa chips they sit together in memory. We added a rule for them, taken
from the library's public source, **after** the test. It finds AES-GCM in all 12 Xtensa builds and none of the 9
RISC-V builds. Because we wrote it after seeing the misses, we report it separately and never mix it into the
frozen score (`3_security_analysis/iotruth/iotruth/ext_ct.py`).

We also had 5 false alarms, all from two stripped-down recovery builds. The curve numbers are present in those files,
but the compiler's optimiser removed every name from the map. This means the answer key can't confirm the findings. We
still count all 5 as errors on our side.

## Try it

You need Python 3.9 or newer, Bash, and an internet connection. Firmware is downloaded from the Tasmota project's
releases; we don't redistribute it.

```bash
bash pipeline_harness/iotruth/run.sh          # one firmware image, about 1 minute
bash pipeline_harness/iotruth/run.sh --full   # the whole evaluation, about 10 minutes
```

On your own firmware:

```bash
cd 3_security_analysis/iotruth
pip install -r requirements.txt
python -m iotruth analyze firmware.bin --cbom vendor.cbom.json --sbom vendor.sbom.json --out results
```

Add `--aibom file.json` to check model claims, or `--map build.map` if you have the linker map and want to measure
how much was found.

**As a release gate.** `--fail-on high` makes the command exit with code 2 when a confirmed finding is high severity
or worse, so a build pipeline can stop a firmware release whose crypto list doesn't match what was built:

```yaml
- run: python -m iotruth analyze build/firmware.bin --map build/firmware.map --cbom cbom.json --sbom sbom.json --out iotruth --fail-on high
```

You get three files: `report.md` (for people), `findings.json` (for scripts) and `cbom.cdx.json` (a CycloneDX 1.6
CBOM with the byte position of every item).

## How to read a report

Here are real findings from the quick run. The vendor lists it is checked against are **made up for this demo**
(`1_analysis_object/iotruth/examples/`).

| Finding | What it means |
|---|---|
| `undeclared-crypto-library`: mbedTLS | The firmware contains this library, but the software list doesn't mention it. |
| `undeclared-crypto`: MD5 | A broken algorithm is inside and wasn't listed. |
| `sbom-too-few-crypto-libraries` | SHA-256 is built in at least 3 separate times, but the software list names only 1 crypto library. |
| `phantom-claim`: ChaCha20 | It's on the list, but the build threw the code away. It never shipped. |
| `matter-test-credential` | A development certificate is in the image. |
| `quantum-vulnerable-public-key` | Only public-key methods that a quantum computer could break were found. |
| `unsupported-integrity-claim` | An AI model is said to be signature-checked, but there's no evidence of the needed crypto. |

Every finding also carries a confidence level: `CONFIRMED`, `NEEDS_REVIEW` or `UNVERIFIABLE`.

A full example is in [`4_analysis_output/iotruth/example/report.md`](4_analysis_output/iotruth/example/report.md).

## Who this is for

- **Buyers and procurement teams** checking a supplier's list before signing.
- **Manufacturers** who get chip-maker code they didn't write and need to know what's in it.
- **Auditors and certification labs** who want evidence, with byte positions, not a promise.
- **Security teams** planning the move to post-quantum cryptography, or reacting to a library flaw.

## Under the hood

The repository follows the four stages of the SafeIoT pipeline.

| Directory | Contents |
|---|---|
| `1_analysis_object/iotruth/` | which firmware to analyse (with pinned checksums) and example vendor lists |
| `2_preprocess/iotruth/` | scripts that download the firmware and the baseline rules |
| `3_security_analysis/iotruth/` | the analyzer and its tests |
| `4_analysis_output/iotruth/` | evaluation results and an example run |
| `pipeline_harness/iotruth/` | the single command that runs everything |
| `paper/` | the write-up |
| `docs/sketches/` | the drawings on this page, and the script that draws them |

Works on ESP32-family firmware, both Xtensa and RISC-V chips. Module-by-module notes, and how to add new chips,
BOM formats, rules and test firmware, are in [`3_security_analysis/iotruth/README.md`](3_security_analysis/iotruth/README.md).

## Are the results just repeated builds?

The 21 test builds share code, so we checked this three ways (`4_analysis_output/iotruth/robustness.json`,
`python -m iotruth robustness`):

- **Resampling whole chip families**, not single builds (9 families, 10,000 draws): precision 0.924 to 1.0,
  recall 0.849 to 0.870.
- **Distinct crypto builds.** The 21 builds reduce to 13 distinct crypto set-ups. Scoring one build per set-up gives
  precision 0.941 and recall 0.860, close to the full result.
- **False alarms from the AES-GCM rule.** It fired zero times on 256 MB of random data and on 1,670 unrelated
  Windows and Python program files (840 MB).

## Limitations

- IoTruth is built for crypto (CBOM) checks. Its AI-BOM checks are simple rules; it does not pull AI models out of
  firmware.
- All the evaluation firmware comes from one project (Tasmota). Its builds share code, so results may differ on
  other vendors' firmware.
- Finding an algorithm doesn't prove the device ever uses it.
- Hardware encryption and code stored in the chip's ROM can't be seen in the file. Constant-time AES-GCM is only
  found on Xtensa chips.
- Without the linker map, most crypto libraries can't be named.
- Encrypted firmware can't be analysed.
- RSA has no distinctive numbers, so it is only reported as "referenced".

## Words used here

| Word | Plain meaning |
|---|---|
| Firmware | The software built into a device. |
| Stripped | Compiled with all the human-readable names removed. |
| SBOM / CBOM / AI-BOM | Ingredient lists for a product's software / cryptography / AI models. |
| Linker map | The build tool's record of what went into the final file. |
| Matter | A shared standard that lets smart home devices from different brands work together. |
| Post-quantum | Cryptography designed to survive quantum computers. |

## License

MIT.
