#!/usr/bin/env bash
# Measured UDP tile transfer through tc-netem.  Usage: sudo scripts/netns_run.sh <loss_pct> <frames> <size> <out.json>
# Runs the receiver in bgpse_rx and the sender in bgpse_tx using this repository's virtualenv/python.
set -euo pipefail
LOSS=${1:-0}; FRAMES=${2:-10}; SIZE=${3:-256}; OUT=${4:-netns_${LOSS}.json}
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PY=${PYTHON:-python3}
[ -x "$ROOT/.venv/bin/python" ] && PY="$ROOT/.venv/bin/python"
"$ROOT/scripts/netns_setup.sh" 20 20 4 "$LOSS" >/dev/null
cd "$ROOT"
ip netns exec bgpse_rx env PYTHONPATH="$ROOT" "$PY" -m bgpse.netemu.udp recv --port 9000 --frames "$FRAMES" --size "$SIZE" --out "$OUT" --timeout 3 &
RX=$!
sleep 1
ip netns exec bgpse_tx env PYTHONPATH="$ROOT" "$PY" -m bgpse.netemu.udp send --host 10.77.0.2 --port 9000 --frames "$FRAMES" --size "$SIZE" --rate 20e6
wait $RX
"$ROOT/scripts/netns_teardown.sh"
