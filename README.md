# IoTruth: what crypto actually shipped in that firmware?

**SafeIoT Hackathon, Track 2 (SBOM / CBOM / AI-BOM verification)**

**Watch the pitch:** https://youtu.be/PbL7b1Ozeq4 · **Slides:** [`submission/IoTruth pitch deck.pptx`](submission/IoTruth%20pitch%20deck.pptx) · **Paper:** [`paper/main.pdf`](paper/main.pdf) · **Demo clip:** [`submission/demo-terminal.mp4`](submission/demo-terminal.mp4)

Smart-device makers are now being asked to say which cryptography their products contain. IoTruth is an attempt to
answer a simple question about those statements: can someone outside the company check them? It reads the compiled
firmware of a device, finds the cryptography inside, and shows where the maker's own list disagrees with the file.

- [Why this question matters](#why-this-question-matters)
- [The idea: cryptography leaves fingerprints](#the-idea-cryptography-leaves-fingerprints)
- [How do we know the answers are right?](#how-do-we-know-the-answers-are-right)
- [What the firmware revealed](#what-the-firmware-revealed)
- [Where it is blind](#where-it-is-blind)
- [Try it](#try-it)
- [How to read a report](#how-to-read-a-report)
- [Who this is for](#who-this-is-for)
- [Under the hood](#under-the-hood)
- [Limitations](#limitations)
- [Words used here](#words-used-here)

## Why this question matters

![A vendor's list of crypto next to an unreadable blob of firmware](docs/sketches/1-problem.png)

Quantum computers, if they reach the scale many researchers expect, would break the public-key methods that protect
most devices today, RSA and elliptic curves among them. NIST has proposed retiring those methods from 2030. Before
anyone can replace weak cryptography, they need to know where it is. So manufacturers are being asked for a
**CBOM**, a cryptography bill of materials: a list of every algorithm, key and certificate in a product. Think of it
as the ingredients label on a packet of food.

A label, however, is only a claim. On food, an inspector can test the contents. On a smart plug, the firmware ships as
a single compiled file with every name removed. A buyer, an auditor or a regulator who receives the list has little
choice but to trust it. I do not think most manufacturers lie; but lists are written under deadlines, and software
changes faster than documents. A checker that works from the file itself seems worth having.

## The idea: cryptography leaves fingerprints

![Firmware goes in, fingerprints are matched, and the vendor's claims get a verdict](docs/sketches/2-how-it-works.png)

Most cryptographic algorithms depend on fixed numbers to work. AES needs a particular table of 256 values; SHA-256
needs a particular set of constants; every elliptic curve is defined by specific large numbers. These numbers cannot
change, so they stay in the firmware after the names are stripped, a little like a watermark that survives a
photocopy.

IoTruth:

1. splits the firmware image into its memory segments;
2. searches for those fingerprints, including constants that the compiler chopped into pieces;
3. pulls out any certificates and private keys left inside;
4. compares all of it with the vendor's SBOM (software list), CBOM (crypto list) and AI-BOM (model list).

Each claim receives one of three verdicts: it checks out, it does not, or **we can't tell**. The third matters more
than it may first appear. Some chips perform encryption in hardware and leave no trace in the file. A checker that
treated missing evidence as guilt would accuse honest companies, and people would soon learn to ignore it. So when
the evidence could not have been seen, IoTruth says so and accuses no one.

## How do we know the answers are right?

![One build produces both the firmware and the linker map, which serves as the answer key](docs/sketches/3-answer-key.png)

A tool like this is only useful if its answers can be trusted, which raises an awkward question: who checks the
checker? Labelling firmware by hand would be slow, and the labels would carry my own biases.

Fortunately, every firmware build already writes a **linker map**, the build tool's record of every piece of code that
went into the final file. It is like the receipt a kitchen keeps of every ingredient it used. IoTruth never reads this
file during detection; I use it only afterwards, as an answer key.

The test firmware is official [Tasmota](https://github.com/arendst/Tasmota) releases, an open-source firmware used by
many smart plugs, bulbs and sensors, which publishes a map with every release. I wrote the detection rules using 2
builds, froze them (see `3_security_analysis/iotruth/FROZEN.json`), and only then downloaded 21 more to test them.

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

**A caution before quoting this table.** Most of the gap between IoTruth and findcrypt comes from elliptic curves,
which findcrypt's rules do not cover. For the algorithms both tools support (AES, SHA-1, SHA-2, MD5, DES, ChaCha20,
Blowfish), findcrypt performs almost as well, with an F1 of 0.980 against 1.000. The contribution here is not a better
scanner for classic constants. It is the curve coverage, the checking of vendor lists against what was found, and
the comparison of everything against the build's own record.

### Are the results just repeated builds?

The 21 test builds share code, so a fair reader may suspect that 21 builds are really far fewer samples. I checked
this three ways (`4_analysis_output/iotruth/robustness.json`, `python -m iotruth robustness`):

- **Resampling whole chip families**, not single builds (9 families, 10,000 draws): precision 0.924 to 1.0,
  recall 0.849 to 0.870.
- **Distinct crypto builds.** The 21 builds reduce to 13 distinct crypto set-ups. Scoring one build per set-up gives
  precision 0.941 and recall 0.860, close to the full result.
- **False alarms from the AES-GCM rule.** It fired zero times on 256 MB of random data and on 1,670 unrelated
  Windows and Python program files (840 MB).

### Does it catch false claims?

Finding cryptography is only half the job. The other half is checking what a vendor *says*. For each of the 21
builds, I wrote an honest crypto list and software list from the build's own record, then planted one mistake at a
time: 458 planted mistakes in total. IoTruth received only the firmware file, as an outside auditor would.

| Test | IoTruth | Using findcrypt | Using name search |
|---|---|---|---|
| Honest lists with **no false accusation** | **19 of 21** | 2 of 21 | 0 of 21 |
| Listed algorithm that was never shipped | 91% caught | 94% | 83% |
| Shipped algorithm left off the list (ones with fingerprints) | 84% caught (93% with the AES-GCM rule) | 39% | 40% |
| Crypto library left off the software list | 16% caught | n/a | n/a |

In my view the first row is the one that counts. A checker that accuses honest vendors cannot be used in practice,
however much it catches.

The last row is a limit, and it leads to the main recommendation of this work. From the firmware alone, most
libraries leave no name behind (only BearSSL does). With the linker map, every library is named. This suggests a
simple change: **a crypto list should come with its linker map.** Every build already produces one; sharing it costs
the vendor nothing and reveals no source code, yet it turns a claim that must be trusted into one that can be checked.
Full results are in [`4_analysis_output/iotruth/claims.md`](4_analysis_output/iotruth/claims.md).

## What the firmware revealed

### One device, many crypto libraries

![Five separate crypto libraries inside one firmware image, with only one on the vendor's list](docs/sketches/4-five-libraries.png)

Each of the 21 builds contained between 3 and 5 independent cryptography libraries, 4.5 on average. If one of them has
a flaw, or needs upgrading for the quantum era, a fix applied to "the TLS library" on the label leaves the others
untouched.

The set also changes between releases while the list of algorithms stays the same: wolfSSL is in v15.0.1 and gone
by v15.2.0, and a Bluetooth crypto stack appears in v15.6.0. A product checked once is therefore not checked for
life; it needs checking on every update.

### No post-quantum crypto yet

None of the 21 builds contains ML-KEM or ML-DSA. All their public-key cryptography is RSA and elliptic curves, which
quantum computers are expected to break.

### Test certificates in shipped builds

16 of the 21 builds contain **development** certificates from Matter, a shared standard that lets smart-home devices
from different brands work together (test vendor ID `0xFFF1`). In uncertified open-source firmware this is expected,
but no ingredient list would tell you. The same certificates in a product claiming certification would be a serious
problem.

## Where it is blind

![Table-based code leaves a fingerprint, constant-time code does not](docs/sketches/5-blind-spot.png)

All 21 missed detections involved one algorithm, AES-GCM. The firmware uses a **constant-time** implementation, one
that relies on ordinary arithmetic instead of table lookups. This protects against attackers who measure how long
operations take, but it also leaves no table for a scanner to find. Careful engineering and visibility pull in
opposite directions here.

The code is not completely invisible, though. It always uses four bit masks (`0x11111111`, `0x22222222`,
`0x44444444`, `0x88888888`), and on Xtensa chips they sit together in memory. I added a rule for them, taken from the
library's public source, **after** the test. It finds AES-GCM in all 12 Xtensa builds and none of the 9 RISC-V
builds. Because it was written after seeing the misses, it is reported separately and never mixed into the frozen
score (`3_security_analysis/iotruth/iotruth/ext_ct.py`).

There were also 5 false alarms, all from two stripped-down recovery builds. The curve numbers are present in those
files, but the compiler's optimiser removed every name from the map, so the answer key cannot confirm them. I suspect
the answer key is wrong in these cases, but I count all 5 as errors anyway.

## Try it

You need Python 3.9 or newer, Bash, and an internet connection. Firmware is downloaded from the Tasmota project's
releases; it is not redistributed here.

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
or worse, so a build pipeline can stop a firmware release whose crypto list does not match what was built:

```yaml
- run: python -m iotruth analyze build/firmware.bin --map build/firmware.map --cbom cbom.json --sbom sbom.json --out iotruth --fail-on high
```

You get three files: `report.md` (for people), `findings.json` (for scripts) and `cbom.cdx.json` (a CycloneDX 1.6
CBOM with the byte position of every item).

## How to read a report

Here are real findings from the quick run. The vendor lists it is checked against are **made up for this demo**
(`1_analysis_object/iotruth/examples/`); the firmware is real.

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

- **Buyers and procurement teams** who want to check a supplier's list before signing.
- **Manufacturers** who ship chip-maker code they did not write and need to know what is in it.
- **Auditors and certification labs** who want evidence, with byte positions, in place of a promise.
- **Security teams** planning the move to post-quantum cryptography, or reacting to a flaw in a library.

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
| `submission/` | pitch slides, the demo clip and the evidence image from the video |
| `docs/sketches/` | the drawings on this page, and the script that draws them |

IoTruth works on ESP32-family firmware, both Xtensa and RISC-V chips. Module-by-module notes, and how to add new
chips, BOM formats, rules and test firmware, are in
[`3_security_analysis/iotruth/README.md`](3_security_analysis/iotruth/README.md).

## Limitations

These limits are as much a part of the result as the scores above.

- IoTruth is built for crypto (CBOM) checks. Its AI-BOM checks are simple rules; it does not pull AI models out of
  firmware.
- All the evaluation firmware comes from one project (Tasmota). Its builds share code, so results may differ on
  other vendors' firmware.
- Finding an algorithm does not prove the device ever uses it.
- Hardware encryption and code stored in the chip's ROM cannot be seen in the file. Constant-time AES-GCM is only
  found on Xtensa chips.
- Without the linker map, most crypto libraries cannot be named.
- Encrypted firmware cannot be analysed.
- RSA has no distinctive numbers, so it is only reported as "referenced".

I would welcome reports of where IoTruth fails on other firmware, chips or vendors; those failures are the most
useful thing anyone could add.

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
