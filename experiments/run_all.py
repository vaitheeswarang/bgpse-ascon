#!/usr/bin/env python3
"""Run the experiment suite.
  python3 -m experiments.run_all --config quick                       # minutes, synthetic images if no dataset is prepared
  python3 -m experiments.run_all --config full --data-root data       # hours
  python3 -m experiments.run_all --config full --data-root data --only e06,e09
Each experiment writes CSV/JSON into results/<run-id>/ ; system info and a SHA-256 manifest are written at the end.
E4 (conformance) runs first and aborts the run if it fails, unless --force is given."""
from __future__ import annotations
import argparse
import importlib
import json
import sys
import time
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from bgpse import benchlib, native   # noqa: E402
from experiments.common import load_cfg   # noqa: E402

ORDER = ["e04_conformance", "e01_sensitivity", "e02_key_counter", "e03_statistics", "e05_attacks", "e06_cost", "e07_loss", "e08_network",
         "e09_ledger", "e10_ablation", "e11_embedded", "e12_baselines"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default="quick"); ap.add_argument("--data-root", default=None); ap.add_argument("--out", default=None)
    ap.add_argument("--only", default=None, help="comma list, e.g. e01,e06"); ap.add_argument("--force", action="store_true")
    ap.add_argument("--pyascon", default=None, help="path to pyascon's ascon.py for the optional cross-check")
    a = ap.parse_args()
    cfg = load_cfg(a.config)
    run_id = a.out or time.strftime(f"{cfg['name']}_%Y%m%d_%H%M%S")
    out = ROOT / "results" / run_id if not Path(run_id).is_absolute() else Path(run_id)
    out.mkdir(parents=True, exist_ok=True)
    info = benchlib.sysinfo(); info["config"] = cfg; info["data_root"] = a.data_root; info["lanes"] = native.lanes(); info["max_threads"] = native.max_threads()
    (out / "sysinfo.json").write_text(json.dumps(info, indent=1))
    if info.get("governor") not in ("performance", "unknown"):
        print(f"WARNING: CPU governor is '{info['governor']}'. For timing experiments run: echo performance | sudo tee /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor")
    wanted = None if not a.only else {x.strip() for x in a.only.split(",")}
    status = json.loads((out / "status.json").read_text()) if (out / "status.json").exists() else {}
    for name in ORDER:
        if wanted and name.split("_")[0] not in wanted:
            continue
        mod = importlib.import_module(f"experiments.{name}")
        t0 = time.time(); print(f"[{name}] start", flush=True)
        try:
            res = mod.run(cfg, out, a.data_root, a.pyascon) if name == "e04_conformance" else mod.run(cfg, out, a.data_root)
            status[name] = dict(ok=True, seconds=round(time.time() - t0, 1))
            if name == "e04_conformance" and not res["conformant"] and not a.force:
                print("CONFORMANCE FAILED - see e04_conformance.json. Aborting (use --force to continue).")
                status[name]["ok"] = False; break
        except Exception as e:
            traceback.print_exc(); status[name] = dict(ok=False, error=str(e)[:300], seconds=round(time.time() - t0, 1))
        print(f"[{name}] {status[name]}", flush=True)
    (out / "status.json").write_text(json.dumps(status, indent=1))
    try:
        from experiments import make_report
        make_report.main_dir(out)
    except Exception:
        traceback.print_exc()
    benchlib.write_manifest(out)
    print("results in", out)


if __name__ == "__main__":
    main()
