#!/usr/bin/env bash
# One-time setup on Ubuntu 22.04 / 24.04.  Needs sudo only for the apt line.
set -euo pipefail
cd "$(dirname "$0")"
sudo apt-get update
sudo apt-get install -y build-essential python3-venv python3-dev iproute2 curl
python3 -m venv .venv
. .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
make -C . clean all
bash scripts/fetch_kats.sh
python3 -m experiments.run_all --config quick --only e04 --out results/setup_check
echo
echo "Setup finished. If e04 printed conformant=true in results/setup_check/e04_conformance.json you may continue (README.md section 3)."
