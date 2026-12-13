#!/usr/bin/env bash
# iotruth end to end.
#   ./run.sh          analyse one official firmware image against example vendor BOMs (~1 min)
#   ./run.sh --full   reproduce the whole evaluation: 23 images, ablations and baselines (~10 min)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
OBJ="$ROOT/1_analysis_object/iotruth"
SRC="$ROOT/3_security_analysis/iotruth"
DATA="$HERE/results/data"
OUT="$HERE/results"
# pick the first interpreter that really runs (Windows ships a "python3" stub that does not)
PY="${PYTHON:-}"
if [ -z "$PY" ]; then
  for c in python3 python; do
    if "$c" -c 'import sys; sys.exit(sys.version_info < (3, 9))' >/dev/null 2>&1; then PY="$c"; break; fi
  done
fi
[ -n "$PY" ] || { echo "Python 3.9+ is required" >&2; exit 1; }

[ -d "$HERE/results/venv" ] || "$PY" -m venv "$HERE/results/venv"
if [ -x "$HERE/results/venv/bin/python" ]; then VPY="$HERE/results/venv/bin/python"; else VPY="$HERE/results/venv/Scripts/python"; fi
"$VPY" -m pip install -q -r "$SRC/requirements.txt"

mkdir -p "$DATA" "$OUT"
if [ "${1:-}" = "--full" ]; then
  "$VPY" -m pip install -q yara-python
  "$VPY" "$ROOT/2_preprocess/iotruth/fetch_corpus.py" "$OBJ/corpus.json" "$DATA"
  "$VPY" "$ROOT/2_preprocess/iotruth/fetch_baseline.py" "$DATA"
  cd "$SRC" && "$VPY" -m iotruth eval "$OBJ/corpus.json" --data "$DATA" --out "$OUT/evaluation"
  "$VPY" -m iotruth claims "$OBJ/corpus.json" --data "$DATA" --out "$OUT/evaluation"
  "$VPY" -m iotruth ext-eval "$OUT/evaluation/results.json" --data "$DATA" --out "$OUT/evaluation"
  "$VPY" -m iotruth robustness "$OUT/evaluation/results.json" --claims "$OUT/evaluation/claims.json" --out "$OUT/evaluation" >/dev/null
else
  "$VPY" "$ROOT/2_preprocess/iotruth/fetch_corpus.py" "$OBJ/sample.json" "$DATA"
  cd "$SRC" && "$VPY" -m iotruth analyze "$DATA/v16.0.0/tasmota32.bin" \
    --map "$DATA/v16.0.0/tasmota32.map.gz" \
    --cbom "$OBJ/examples/vendor.cbom.json" --sbom "$OBJ/examples/vendor.sbom.json" \
    --aibom "$OBJ/examples/vendor.aibom.json" --out "$OUT/example"
fi
