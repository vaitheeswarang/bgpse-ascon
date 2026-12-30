# BGPSE-IoT v3 - Ascon-SIV-Tile: implementation and experiment package

Ubuntu 22.04 / 24.04, C (gcc, OpenMP) + Python 3.10+. Everything runs on one PC; no testbed, no Hyperledger Fabric.
What is in here: the cipher/codec (`csrc/`, `bgpse/`), a multi-process PBFT-style ledger emulation (`bgpse/ledger/`), network emulation
(`bgpse/netemu/`, `scripts/netns_*.sh`), 11 experiments (`experiments/e01 ... e11`), tests (`tests/`), and the official Ascon known-answer files (`kat/`).
Design summary: `docs/DESIGN.md`.

## 1. Install (once, about 3 minutes)
```bash
unzip BGPSE_IoT_v3_Ascon_Package.zip && cd bgpse_ascon
./setup_ubuntu.sh          # apt packages, .venv, pip install, make, KAT download, conformance check
source .venv/bin/activate
```
Without the script: `sudo apt install build-essential python3-venv python3-dev iproute2`, then `python3 -m venv .venv && . .venv/bin/activate &&
pip install -r requirements.txt && make && bash scripts/fetch_kats.sh`.
The Makefile builds with `-O3 -march=native -fopenmp`; the 8-lane Ascon kernel is auto-vectorised (AVX2 / AVX-512 on your Ryzen 9 7900).

## 2. Conformance first
```bash
python3 -m experiments.run_all --config quick --only e04 --out results/conformance
cat results/conformance/e04_conformance.json     # "conformant": true required
python3 -m pytest -q tests                       # about half a minute, includes the 4-validator ledger tests
```
E4 checks the C code against the official Ascon-AEAD128 (1089 vectors, enc + dec + tag rejection) and Ascon-Hash256 (1025 vectors) files,
against an independent pure-Python reference on random inputs, and runs the package tests. Optional extra cross-check against pyascon:
save `ascon.py` from https://github.com/meichlseder/pyascon and add `--pyascon /path/to/ascon.py` (uses variants `Ascon-AEAD128` / `Ascon-Hash256`;
if your copy only knows the older Ascon-128 variants it will report an error, which is not a failure of this package).
**Do not run the long experiments if E4 does not say `conformant: true`** (`run_all` stops by itself).

## 3. Run the experiments
```bash
# 3a. quick smoke run, synthetic images, about 1-2 minutes
python3 -m experiments.run_all --config quick

# 3b. real images (needs internet on your machine; Kodak, USC-SIPI, BSDS500, DIV2K-valid, PathMNIST-64; about 1 GB download)
python3 scripts/prepare_datasets.py --root data
# or reuse images you already downloaded with the old package (read-only, nothing is downloaded again):
python3 scripts/prepare_datasets.py --root data --raw-dir ../BGPSE_IoT_Benchmark_Q1_Full_Package/datasets/raw
python3 -m experiments.run_all --config quick --data-root data      # check the real-data path works

# 3c. timing-quality settings, then the full run (hours; run it when the PC is otherwise idle)
cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor        # note the current value
echo performance | sudo tee /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor
python3 -m experiments.run_all --config full --data-root data
```
`--only e06,e09` re-runs single experiments; results go to `results/<config>_<timestamp>/` with `report.md`, four PNG figures, all CSVs,
`sysinfo.json` and a SHA-256 `MANIFEST.json`. Rough full-run cost on a 12-core desktop (estimates, not measured here): E3 (1000 NIST sequences) ~30-60 min, E6 ~10 min,
E9 ~20-40 min, E10 ~20 min, the rest minutes. The ledger needs free TCP ports 20000-21500 on 127.0.0.1.

| Experiment | What it measures |
|---|---|
| E1 | NPCR/UACI for a one-byte plaintext change, all schemes, Wu et al. critical values, ideal-random reference |
| E2 | key-bit and counter sensitivity |
| E3 | entropy, local entropy, chi-square, correlation; NIST SP 800-22 subset (9 of 15 tests) on low-entropy inputs |
| E4 | conformance (official KATs, reference, pytest) |
| E5 | counter-reuse leaks, shared-content leak, tamper / splice / replay rejection, structured inputs |
| E6 | frame time vs AES-GCM, AES-GCM-SIV, ChaCha20-Poly1305, plain Ascon; threads; tile sizes; governance cost |
| E7 | loss tolerance without retransmission (tiles vs whole-frame AEAD), Bernoulli and burst loss, real UDP loopback |
| E8 | wire overhead, link model (20 Mbps, 20 ms, 4 ms jitter), optional measured netns/tc-netem path |
| E9 | PBFT-style ledger: saturation, open-loop latency, crash/silent/equivocating primary, attacks, epoch model |
| E10 | ablations: v2 chain core, no Pass 1, fast-SIV, reduced rounds (insecure), ML-KEM availability |
| E11 | Cortex-M code size (needs `gcc-arm-none-eabi`); code size only |
| E12 | baselines: Chaos-Based Ascon (Ozturk et al. 2025, re-implemented), generic chaos permutation-diffusion cipher (hash- and key-seeded), plain Ascon, AES-GCM: differential tests, initial-condition/key sensitivity, tamper, loss, speed, statistics (see `docs/BASELINES.md`) |

### 3d. Closing the two comparison gaps (E12 and the official NIST STS)
```bash
sudo apt install git libfftw3-dev                                   # once; fftw is needed by the STS build
python3 -m experiments.run_all --config full --data-root data --only e12 --out results/full_20261229_133148
bash scripts/run_nist_sts.sh results/nist_sts data 1000             # about 1-2 hours; clones and builds arcetri/sts into tools/sts
```
`--out` with an existing folder adds E12 to the earlier run (its `status.json` is merged and `report.md` is regenerated).
`run_nist_sts.sh` exports 1000 sequences of 1,048,576 bits per scheme (`experiments/export_streams.py`), runs the official 15-test suite on each
set plus a random positive control and a plaintext negative control, and summarises `finalAnalysisReport.txt` with `experiments/parse_sts.py`
(`results/nist_sts/nist_sts_summary.md` and `.csv`). The script was written from the STS README and could not be run against the real STS
binary where this package was written: if the build or a run fails, read `tools/sts/README.md` and the `results/nist_sts/sts_*.log` files and send them back.

### Optional: measured network path (needs sudo)
```bash
sudo scripts/netns_run.sh 3 20 256 netns_3pct.json     # 3 % loss, 20 frames, 256x256; creates and removes the namespaces itself
```
or set `"netns": true` in `configs/full.json` (run the whole suite with `sudo -E env PATH=$PATH python3 -m ...`).
`scripts/netns_*.sh` could not be executed in the environment where this package was written (no `ip`/`tc` there); read them once and try the 0 % case first.

## 4. What to send back
Zip the whole `results/<run>/` folder (the CSVs, `report.md`, `sysinfo.json`, `e04_conformance.json`) and attach it to the chat. The paper is written
from those files only. Please also say which CPU governor was active and whether anything else ran during E6.

## 5. Things you must know (limits of this package)
* **Speed.** Profile S is much slower than AES-256-GCM with AES-NI on a desktop CPU (E6 shows by how much on your machine). The design is argued on
  assurance (content-bound IV, nonce-misuse behaviour, tile independence, loss tolerance), not on desktop speed. Do not claim otherwise.
* **Sensitivity** of Profile S comes from the synthetic IV, not from diffusion in Ascon. It exists only across different plaintexts under the same key and counter.
  Plain Ascon over a whole frame also propagates a change forward (E1 row `Ascon-fixed-nonce`) but not to earlier bytes and it leaks equal prefixes (E5).
* **NIST SP 800-22:** E3 implements 9 of 15 tests. The official STS run (section 3d) covers all 15; report the STS numbers, not the subset.
* **E12 baselines are re-implementations.** Chaos-Based Ascon follows Algorithm 1 of the published paper; how that paper feeds an image to Ascon is not in the
  accessible text, so the whole image is one AEAD message (an assumption, stated in `docs/BASELINES.md`). The chaos permutation-diffusion cipher is a generic
  representative of the class, not a specific paper. Do not call either "the authors' code".
* **Ledger:** a faithful PBFT-style *emulation* on one host over loopback with the simplifications listed in `docs/DESIGN.md`. It is not Fabric, not a WAN.
* **Link model** (E8) is a model; only the netns path is a measurement, and it is also an emulation (tc-netem), not a testbed.
* **Hybrid ML-KEM** is not implemented (only a feature check); mention post-quantum only as future work.
* **E11** is code size only; no cycle or energy numbers.
* **Synthetic images:** if you run without `--data-root` the report says so; those numbers must not go in the paper.
* Python-thread-pool baselines (`tiled ... T=n`) are dominated by Python overhead; compare Ascon-SIV-Tile with the whole-frame AES-GCM row and say that the
  Ascon kernel is native C while OpenSSL is called through Python (same call overhead for both in the whole-frame rows).
* `-march=native` binaries are not portable to another CPU; rebuild with `make clean all` there (`make CFLAGS_ARCH=-mavx2` for a fixed target).

## 6. Layout
```
csrc/ascon_scalar.h  Ascon permutation, AEAD128, Hash256 (scalar)      csrc/ascon_tile.c  8-lane kernels, OpenMP tiles, SIV profiles
csrc/v2core.c        v2 chain core (ablation only)                     bgpse/scheme.py    Codec(profile, tile size, threads)
bgpse/keys.py        ECDH + HKDF session and frame keys                bgpse/packet.py    wire formats
bgpse/ledger/        PBFT-style validators, cluster driver, Merkle     bgpse/netemu/      link model, UDP tile transport
experiments/         e01..e12, export_streams.py, parse_sts.py, ...    kat/               official Ascon known-answer files (ascon-c, CC0)
scripts/             datasets, netns, KAT download                     tests/             pytest suite (core, metrics, ledger)
```
