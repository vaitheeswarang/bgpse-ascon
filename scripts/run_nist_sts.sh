#!/usr/bin/env bash
# Official NIST SP 800-22 run (all 15 test families) on the exported bit streams, using the arcetri/sts
# implementation of the NIST Statistical Test Suite.
#
#   sudo apt install git libfftw3-dev        # once (without libfftw3 the script falls back to the `legacy` build)
#   scripts/run_nist_sts.sh <out_dir> [data_root=data] [n_sequences=1000]
#
# Steps: 1) clone + build STS into tools/sts (first run only)
#        2) export streams with experiments/export_streams.py (131,072 bytes = 1,048,576 bits per sequence)
#        3) run `sts -s -O -i <sequences> -w <out>/sts_<set> -F r <set>.bin` for every set
#        4) parse every finalAnalysisReport.txt into <out>/nist_sts_summary.{csv,md}
# Tested in the development sandbox with the `legacy` build (no FFTW) on small streams; the full 1000-sequence run was not.
# -s -O make STS write finalAnalysisReport.txt in the classic NIST table format. If something fails read tools/sts/README.md and the *.log files.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; cd "$ROOT"
OUT="${1:?usage: run_nist_sts.sh <out_dir> [data_root] [n_sequences]}"; DATA="${2:-data}"; N="${3:-1000}"
PY=python3; [ -x "$ROOT/.venv/bin/python" ] && PY="$ROOT/.venv/bin/python"
mkdir -p "$OUT" tools

if [ ! -d tools/sts ]; then
  git clone --depth 1 https://github.com/arcetri/sts.git tools/sts || { echo "git clone failed"; exit 1; }
fi
find_sts() { find tools/sts -maxdepth 2 -type f \( -name sts -o -name sts_legacy_fft \) -perm -u+x 2>/dev/null | head -1; }
STS="$(find_sts)"
if [ -z "$STS" ]; then
  # use the system compiler, not a foreign cross-compiler that may precede it on PATH
  ( cd tools/sts && ( PATH=/usr/bin:$PATH make -j"$(nproc)" || PATH=/usr/bin:$PATH make legacy ) )
  STS="$(find_sts)"
fi
[ -n "$STS" ] || { echo "could not build STS; see tools/sts/README.md (needs libfftw3-dev, or run 'make legacy' in tools/sts/src)"; exit 1; }
echo "using $STS"; git -C tools/sts rev-parse HEAD > "$OUT/sts_commit.txt" 2>/dev/null || true

"$PY" -m experiments.export_streams --config "${CONFIG:-full}" --data-root "$DATA" --out "$OUT/streams" --n "$N" || exit 1

for f in "$OUT"/streams/*.bin; do
  name="$(basename "$f" .bin)"; mkdir -p "$OUT/sts_$name"
  count="$("$PY" -c "import json; print(json.load(open('$OUT/streams/index.json'))['$name']['sequences'])")"
  echo "== $name ($count sequences)"
  "$STS" -v 1 -i "$count" -I 100 -s -O -w "$OUT/sts_$name" -F r "$f" > "$OUT/sts_$name.log" 2>&1 \
    || echo "   STS returned non-zero for $name; see $OUT/sts_$name.log"
done

"$PY" -m experiments.parse_sts "$OUT" "$OUT/nist_sts_summary"
echo "done: $OUT/nist_sts_summary.md   (raw reports in $OUT/sts_*/ ; keep $OUT/sts_commit.txt)"
