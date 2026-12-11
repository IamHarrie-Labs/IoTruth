"""Fetch the real-product corpus: official Tasmota release images with their linker maps.

Nothing is redistributed: files are downloaded from the project's GitHub releases into
corpus_data/ (gitignored) and checked against the SHA-256 pinned in the manifest.

    python fetch_corpus.py ../../1_analysis_object/iotruth/corpus.json ../../corpus_data
"""
import hashlib
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

BASE = "https://github.com/arendst/Tasmota/releases/download"


def get(url: str, dest: Path) -> bool:
    if dest.exists() and dest.stat().st_size:
        return True
    req = urllib.request.Request(url, headers={"User-Agent": "iotruth-corpus-fetch"})
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            dest.write_bytes(r.read())
    except urllib.error.HTTPError as e:
        print(f"  skip {url}: HTTP {e.code}")
        return False
    return True


def main(manifest_path: str, data_dir: str) -> int:
    manifest = json.loads(Path(manifest_path).read_text())
    data = Path(data_dir)
    ok = failed = 0
    for item in manifest["images"]:
        d = data / item["release"]
        d.mkdir(parents=True, exist_ok=True)
        files = {"bin": d / f"{item['name']}.bin", "map": d / f"{item['name']}.map.gz"}
        if not all(get(f"{BASE}/{item['release']}/{p.name}", p) for p in files.values()):
            failed += 1
            continue
        for key, p in files.items():
            digest = hashlib.sha256(p.read_bytes()).hexdigest()
            want = item.get(f"sha256_{key}")
            if want and want != digest:
                raise SystemExit(f"checksum mismatch for {p.name}")
            item[f"sha256_{key}"] = digest
        ok += 1
        print(f"  ok {item['release']}/{item['name']}")
    Path(manifest_path).write_text(json.dumps(manifest, indent=2) + "\n")
    print(f"{ok} images ready, {failed} unavailable")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(*sys.argv[1:3]))
