# Preprocessing

- `fetch_corpus.py` downloads firmware images and linker maps from GitHub releases and verifies checksums.
- `fetch_baseline.py` downloads the findcrypt-yara rules used as a baseline.

Unpacking happens inside the analyzer (`image.py`): ESP application images, factory flash dumps (via the partition
table), ELF files and raw binaries.
