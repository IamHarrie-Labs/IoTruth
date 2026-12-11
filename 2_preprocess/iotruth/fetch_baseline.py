"""Fetch the findcrypt-yara rules (GPL-3.0, not redistributed here) used as a baseline."""
import hashlib
import sys
import urllib.request
from pathlib import Path

URL = "https://raw.githubusercontent.com/polymorf/findcrypt-yara/master/findcrypt3.rules"
SHA256 = "65c2315c3182d1ed8d7915c949a7c0d6e385399fe87dcb0b6bb4ef5aeb4ee886"

dest = Path(sys.argv[1]) / "baselines" / "findcrypt3.rules"
dest.parent.mkdir(parents=True, exist_ok=True)
if not dest.exists():
    with urllib.request.urlopen(URL, timeout=60) as r:
        dest.write_bytes(r.read())
if hashlib.sha256(dest.read_bytes()).hexdigest() != SHA256:
    raise SystemExit("findcrypt rules changed upstream: baseline numbers may differ")
print("baseline rules ready")
