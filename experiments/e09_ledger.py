"""E9 - permissioned-ledger emulation (multi-process PBFT-style protocol with ECDSA P-256 signatures; NOT Hyperledger Fabric).
 (a) saturation: closed-loop load, throughput and latency percentiles vs validators V and batch size;
 (b) open-loop latency vs offered rate;
 (c) faults: crash / silent / equivocating primary and silent backup (view change, liveness, safety = identical committed prefixes);
 (d) attacks on the ledger interface: forged signature, unauthorised device, tampered payload, replayed counter - all must be refused;
 (e) epoch checkpoint model: ledger load r = F/E transactions/s for frame rate F and checkpoint epoch E, and the F_max bound
     F_max = min(1/T_enc, C_net/(8 L_frame), mu_ledger/r)  (assembled in make_report.py).
All validators run on one host and talk over loopback TCP, so absolute numbers are a lower bound on network cost and an upper bound on
what a WAN deployment would reach."""
from __future__ import annotations
from pathlib import Path

from .common import write_csv
from bgpse.ledger.cluster import run_cluster


def _flat(r: dict, **extra):
    out = {k: v for k, v in r.items() if k not in ("attacks",)}
    for name, a in r.get("attacks", {}).items():
        out[f"attack_{name}_sent"] = a["sent"]; out[f"attack_{name}_accepted"] = a["accepted"]
    out.update(extra)
    return out


def run(cfg, out: Path, data_root=None):
    c = cfg["e09"]; rows = []; port = c.get("port_base", 20000); seed = cfg["seed"]
    # ports must stay below 32768 (Linux ephemeral range) and each cluster needs V consecutive ports (V <= 13)
    def nxt():
        nonlocal port
        port += 16
        if port > 32000:
            raise RuntimeError("port range exhausted")
        return port

    def safe_cluster(**kw):
        """Start a cluster; if validators cannot start (port clash), retry on fresh ports."""
        last = None
        for _ in range(4):
            try:
                return run_cluster(port0=nxt(), **kw)
            except Exception as e:   # noqa: BLE001
                last = e; print(f"  e09 cluster start failed ({type(e).__name__}); retrying on new ports", flush=True)
        raise last
    # (a) saturation
    for V in c["validators"]:
        for bm in c["batch_max"]:
            for rep in range(c["reps"]):
                r = safe_cluster(V=V, n_tx=c["n_tx"], mode="closed", inflight=128, batch_max=bm, attacks=(rep == 0 and bm == c["batch_max"][0]),
                                seed=seed + rep, startup=1.0 + 0.06 * V)
                rows.append(_flat(r, experiment="saturation", rep=rep))
                print(f"  e09 V={V} batch={bm} rep={rep}: {r['throughput_tps']:.0f} tps, p95 {r['lat_p95_ms']:.0f} ms, safe={r['safe']}", flush=True)
    write_csv(out / "e09_ledger.csv", rows)
    # (b) open loop
    # open loop at the batch size with the highest median saturation throughput (smallest V); offered load = fraction of THAT capacity
    v0 = min(c["validators"]); med = {}
    for r in rows:
        if r["experiment"] == "saturation" and r["V"] == v0:
            med.setdefault(r["batch_max"], []).append(r["throughput_tps"])
    best_b = max(med, key=lambda b: sorted(med[b])[len(med[b]) // 2]); mu = sorted(med[best_b])[len(med[best_b]) // 2]
    for frac in (0.25, 0.5, 0.75, 0.9, 1.1):
        r = safe_cluster(V=v0, n_tx=c["n_tx"], mode="open", rate=frac * mu, batch_max=best_b, attacks=False, seed=seed)
        rows.append(_flat(r, experiment="open_loop", offered_tps=frac * mu, offered_fraction=frac, capacity_ref_tps=mu))
    write_csv(out / "e09_ledger.csv", rows)
    # (c) faults
    for V in c["fault_validators"]:
        scen = {"none": {}, "silent_backup": {V - 1: {"kind": "silent"}}, "silent_primary": {0: {"kind": "silent"}},
                "crash_primary": {0: {"kind": "crash", "at": 1.0 + 0.06 * V + 0.5 + 1.0}}, "equivocating_primary": {0: {"kind": "equivocate"}}}
        for name, faults in scen.items():
            r = safe_cluster(V=V, n_tx=max(200, c["n_tx"] // 2), mode="open", rate=100, batch_max=c["batch_max"][0], faults=faults, view_timeout=0.6,
                             attacks=False, seed=seed, startup=1.0 + 0.06 * V)
            rows.append(_flat(r, experiment="faults", scenario=name))
            print(f"  e09 faults V={V} {name}: committed={r['committed']}/{r['n_tx']} safe={r['safe']} views={r['views']}", flush=True)
    # (e) epoch model - ledger transactions per second needed for frame rate F and epoch E
    model = [dict(experiment="epoch_model", frame_rate_fps=F, epoch_frames=E, ledger_tps=F / E) for F in (10, 30, 60, 120, 500) for E in c["epochs"]]
    write_csv(out / "e09_ledger.csv", rows + model)
    return rows
