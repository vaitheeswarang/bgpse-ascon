#!/usr/bin/env python3
"""Download and prepare the public image sets (Kodak, USC-SIPI misc, BSDS500, DIV2K validation, MedMNIST PathMNIST-64).
Usage: python3 scripts/prepare_datasets.py --root data [--raw-dir /path/to/old/datasets/raw] [--only kodak,usc_sipi] [--seed 42]
Writes data/processed/<dataset>/<256|512>/*.png and data/manifest.csv.  Needs internet access on YOUR machine.
Check each dataset's licence/terms before redistributing any image."""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from bgpse.images import prepare_datasets  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--root", default="data"); ap.add_argument("--only", default="kodak,usc_sipi,bsds500,div2k,medmnist"); ap.add_argument("--seed", type=int, default=42)
ap.add_argument("--raw-dir", default=None, help="existing raw folder (e.g. old package datasets/raw); reused read-only, nothing re-downloaded")
a = ap.parse_args()
man = prepare_datasets(a.root, tuple(a.only.split(",")), seed=a.seed, raw_dir=a.raw_dir)
print("manifest:", man)
