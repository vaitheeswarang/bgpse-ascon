#!/usr/bin/env python3
"""Turn the CSV/JSON files of one run into report.md (tables + acceptance checks) and PNG figures.
Usage: python3 -m experiments.make_report results/<run-id>"""
from __future__ import annotations
import json
import math
import sys
from pathlib import Path

import numpy as np
import pandas as pd

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

PALETTE = ["#2a6f97", "#c8553d", "#6a994e", "#8d6a9f", "#d4a017", "#4d908e", "#7f7f7f"]


def _read(d: Path, name: str):
    p = d / name
    return pd.read_csv(p) if p.exists() and p.stat().st_size else None


def _md(df: pd.DataFrame, fmt="{:.4g}") -> str:
    if df is None or df.empty:
        return "_no data_\n"
    cols = list(df.columns)
    out = ["| " + " | ".join(map(str, cols)) + " |", "|" + "|".join("---" for _ in cols) + "|"]
    for _, r in df.iterrows():
        out.append("| " + " | ".join(fmt.format(v) if isinstance(v, (float, np.floating)) and not math.isnan(v) else ("" if (isinstance(v, float) and math.isnan(v)) else str(v)) for v in r) + " |")
    return "\n".join(out) + "\n"


def _lower(p, n):   # NIST-style 3-sigma lower acceptance bound of a pass proportion
    return p - 3 * math.sqrt(p * (1 - p) / max(n, 1))


def main_dir(d: Path):
    d = Path(d); L = []; checks = []
    add = L.append
    info = json.loads((d / "sysinfo.json").read_text()) if (d / "sysinfo.json").exists() else {}
    add(f"# BGPSE-IoT v3 (Ascon-SIV-Tile) - results report\n\nRun directory: `{d.name}`  \nConfig: `{info.get('config', {}).get('name', '?')}`  \n"
        f"CPU: {info.get('cpu_model', '?')} ({info.get('cpu_count', '?')} threads), governor `{info.get('governor', '?')}`, {info.get('platform', '')}  \n"
        f"Python {info.get('python', '?')}, OpenSSL {info.get('openssl', '?')}, gcc {info.get('gcc', '')}  \n"
        f"Images: {'prepared datasets' if info.get('data_root') else 'SYNTHETIC procedural images (no dataset prepared) - not valid for the paper'}\n")
    # ---------------------------------------------------------------- E4
    p = d / "e04_conformance.json"
    if p.exists():
        c = json.loads(p.read_text()); add("## E4 Conformance\n```json\n" + json.dumps(c, indent=1) + "\n```\n")
        checks.append(("E4 conformance (official KATs, reference, pytest)", bool(c.get("conformant"))))
    # ---------------------------------------------------------------- E1
    e1 = _read(d, "e01_sensitivity.csv")
    if e1 is not None:
        g = e1.groupby("scheme").agg(instances=("npcr", "size"), npcr_mean=("npcr", "mean"), uaci_mean=("uaci", "mean"),
                                    npcr_pass=("npcr_pass", "mean"), uaci_pass=("uaci_pass", "mean"), both_pass=("both_pass", "mean")).reset_index()
        g["npcr_pass_lower_bound"] = [_lower(0.95, n) for n in g.instances]
        g["consistent_with_ideal"] = [("n/a (<30 instances)" if n < 30 else bool(a and b)) for n, a, b in
                                      zip(g.instances, g.npcr_pass >= g.npcr_pass_lower_bound, g.uaci_pass >= g.npcr_pass_lower_bound)]
        add("## E1 Plaintext sensitivity (one-byte change, same key and counter)\n"
            "An ideal random source passes each test in ~95 % of instances; 'consistent_with_ideal' means both pass proportions are above the 3-sigma lower bound for p = 0.95.\n\n" + _md(g))
        for s in ("S", "F"):
            r = g[g.scheme == s]
            if len(r) and r.consistent_with_ideal.iloc[0] != "n/a (<30 instances)":
                checks.append((f"E1 profile {s} consistent with ideal NPCR/UACI pass rates", bool(r.consistent_with_ideal.iloc[0])))
        fig, ax = plt.subplots(figsize=(7.5, 3.6))
        ax.bar(g.scheme, g.npcr_mean, color=PALETTE[0]); ax.axhline(99.6094, color="#333", lw=1, ls="--"); ax.set_ylabel("mean NPCR (%)"); ax.set_ylim(0, 100)
        ax.set_title("NPCR for a one-byte plaintext change"); plt.xticks(rotation=25, ha="right"); plt.tight_layout(); fig.savefig(d / "fig_sensitivity.png", dpi=160); plt.close(fig)
    e2 = _read(d, "e02_key_counter.csv")
    if e2 is not None:
        g = e2.groupby(["scheme", "kind"]).agg(instances=("npcr", "size"), npcr_mean=("npcr", "mean"), uaci_mean=("uaci", "mean"), both_pass=("both_pass", "mean")).reset_index()
        add("## E2 Key-bit and counter sensitivity\n" + _md(g))
    # ---------------------------------------------------------------- E3
    e3 = _read(d, "e03_image_statistics.csv")
    if e3 is not None:
        g = e3[["cipher_entropy", "local_entropy", "chi2_p", "corr_h", "corr_v", "corr_d", "plain_corr_h"]].describe().loc[["mean", "min", "max"]].T.reset_index()
        add("## E3 Ciphertext statistics\n" + _md(g) + f"\nLocal-entropy within acceptance interval: {e3.local_entropy_ok.mean():.3f} of images; chi-square p>0.01: {(e3.chi2_p > 0.01).mean():.3f}\n")
    n3 = _read(d, "e03_nist.csv")
    if n3 is not None:
        add("## E3 NIST SP 800-22 (subset: 9 of 15 tests implemented here)\nThe remaining six tests (Universal, Overlapping/Non-overlapping template, Linear complexity, Random excursions, Random excursions variant) "
            "are NOT run by this package; run the official NIST STS on the same bit streams if the paper claims the full suite.\n\n" + _md(n3.drop(columns=["inputs"])))
        checks.append(("E3 NIST subset: proportions and uniformity acceptable", bool(n3.proportion_ok.all() and n3.uniformity_ok.all())))
    # ---------------------------------------------------------------- E5
    e5 = _read(d, "e05_attacks.csv")
    if e5 is not None:
        g = e5.groupby(["check", "scheme"]).value.agg(["mean", "min", "max", "count"]).reset_index()
        add("## E5 Attack-oriented checks\n" + _md(g))
        def val(chk, sch):
            r = e5[(e5.check == chk) & (e5.scheme == sch)].value
            return float(r.mean()) if len(r) else float("nan")
        checks.append(("E5 tamper detection = 100 %", val("tamper_detected_fraction", "S") == 1.0))
        checks.append(("E5 spliced tiles never accepted", val("splice_accepted_fraction", "S") == 0.0))
        checks.append(("E5 replay under a new counter never accepted", val("replay_under_new_counter_accepted", "S") == 0.0))
        checks.append(("E5 profile S hides shared content (<= 0.02) while whole-frame Ascon/AES-GCM do not", val("shared_content_leak", "S") <= 0.02 and val("shared_content_leak", "Ascon-fixed-nonce") > 0.9))
    # ---------------------------------------------------------------- E6
    e6 = _read(d, "e06_cost.csv")
    mu_ref = None
    if e6 is not None:
        f = e6[e6.experiment == "frame_time"][["size", "scheme", "threads", "median_ms", "q1_ms", "q3_ms", "mb_per_s"]]
        add("## E6 Frame time (ms), median with quartiles\n"
            "Rows 'tiled ... T=n' for AES-GCM/ChaCha use a Python thread pool and are dominated by Python overhead; compare against the whole-frame AES-GCM row, not against them.\n\n" + _md(f))
        t = e6[e6.experiment == "tile_sweep"][["size", "scheme", "threads", "tile", "median_ms", "q1_ms", "q3_ms", "overhead_bytes_per_frame"]]
        add("### Tile-size sweep\n" + _md(t))
        add("### Governance cost\n" + _md(e6[e6.experiment == "governance"][["scheme", "median_ms", "q1_ms", "q3_ms"]]))
        fig, ax = plt.subplots(figsize=(8.5, 4))
        sub = f[f["size"] == f["size"].max()].copy(); sub = sub[~sub.scheme.str.contains("tiled")].sort_values("median_ms")
        ax.barh(sub.scheme, sub.median_ms, color=PALETTE[0]); ax.set_xscale("log"); ax.set_xlabel("median frame time (ms, log scale)"); ax.set_title(f"{int(sub['size'].max())}x{int(sub['size'].max())}x3 frame")
        plt.tight_layout(); fig.savefig(d / "fig_cost.png", dpi=160); plt.close(fig)
    # ---------------------------------------------------------------- E7
    e7 = _read(d, "e07_loss.csv")
    if e7 is not None:
        g = e7.groupby(["scenario", "burst", "loss", "scheme"])[["authenticated_fraction", "psnr", "ssim"]].mean().reset_index()
        add("## E7 Loss tolerance without retransmission\nPSNR is capped at 99 dB (identical image). The advantage over whole-frame AEAD comes from TILING: any per-tile AEAD "
            "(for example tiled AES-GCM) loses the same tiles. What Profile S adds on top is the content-bound IV and the frame-level binding, at the cost shown in E6.\n\n" + _md(g))
        sub = e7[(e7.scenario == "still") & (~e7.burst)].groupby(["loss", "scheme"]).psnr.mean().unstack()
        fig, ax = plt.subplots(figsize=(6.5, 3.8))
        for i, c in enumerate(sub.columns):
            ax.plot(sub.index * 100, sub[c], marker="o", color=PALETTE[i], label=c)
        ax.set_xlabel("packet loss (%)"); ax.set_ylabel("PSNR (dB)"); ax.legend(); ax.set_title("Still images, Bernoulli loss"); plt.tight_layout(); fig.savefig(d / "fig_loss.png", dpi=160); plt.close(fig)
        hi = e7[(e7.loss >= 0.03) & (~e7.burst)].groupby("scheme").psnr.mean()
        if len(hi) == 2:
            checks.append(("E7 tiles give higher PSNR than whole-frame AEAD at >= 3 % loss", bool(hi["Ascon-SIV-Tile S (tiles)"] > hi["whole-frame AEAD"])))
    # ---------------------------------------------------------------- E8
    e8 = _read(d, "e08_network_model.csv")
    if e8 is not None:
        add("## E8 Wire cost and link model\n" + _md(e8))
    # ---------------------------------------------------------------- E9
    e9 = _read(d, "e09_ledger.csv")
    if e9 is not None:
        sat = e9[e9.experiment == "saturation"][["V", "f", "q", "batch_max", "rep", "committed", "throughput_tps", "lat_p50_ms", "lat_p95_ms", "lat_p99_ms", "views", "safe", "verifies_per_tx"]]
        add("## E9 Ledger emulation\n### Saturation\n" + _md(sat))
        add("### Open loop (batch size = best saturation configuration)\n" + _md(e9[e9.experiment == "open_loop"][["V", "batch_max", "offered_tps", "throughput_tps", "lat_p50_ms", "lat_p95_ms", "lat_p99_ms", "safe"]]))
        add("### Faults\n" + _md(e9[e9.experiment == "faults"][["V", "scenario", "committed", "n_tx", "timeouts", "lat_p50_ms", "lat_p95_ms", "lat_p99_ms", "views", "view_changes", "safe"]]))
        acols = [c for c in e9.columns if c.startswith("attack_")]
        if acols:
            add("### Attacks on the ledger interface (sent / accepted)\n" + _md(e9[e9[acols[0]].notna()][["V"] + acols].drop_duplicates()))
            acc = [c for c in acols if c.endswith("_accepted")]
            checks.append(("E9 no forged / unauthorised / tampered / replayed transaction accepted", bool((e9[acc].fillna(0).sum().sum()) == 0)))
        checks.append(("E9 safety (identical committed prefixes) in every run", bool(e9[e9.experiment != "epoch_model"].safe.all())))
        fl = e9[e9.experiment == "faults"]
        checks.append(("E9 liveness: all transactions committed under every fault scenario", bool((fl.committed == fl.n_tx).all())))
        sat4 = e9[(e9.experiment == "saturation")]
        if len(sat4):
            mu_ref = float(sat4[sat4.V == sat4.V.min()].groupby("batch_max").throughput_tps.median().max())
        fig, ax = plt.subplots(figsize=(6.2, 3.6))
        for i, (V, gg) in enumerate(sat.groupby("V")):
            ax.scatter([V] * len(gg), gg.throughput_tps, color=PALETTE[0])
        ax.set_xlabel("validators V"); ax.set_ylabel("throughput (tx/s)"); ax.set_title("Saturation throughput"); plt.tight_layout(); fig.savefig(d / "fig_ledger.png", dpi=160); plt.close(fig)
    # ---------------------------------------------------------------- F_max
    if e8 is not None and mu_ref is not None and e6 is not None:
        rows = []
        for size in sorted(e8["size"].unique()):
            r8 = e8[(e8["size"] == size) & (e8.scheme == "Ascon-SIV-Tile S")].iloc[0]
            cpu = e6[(e6.experiment == "frame_time") & (e6["size"] == size) & (e6.scheme.str.contains("Ascon-SIV-Tile S")) ]
            best = cpu.sort_values("median_ms").iloc[0]
            for E in (1, 4, 16, 64):
                rows.append(dict(size=size, epoch_E=E, fps_cpu=1e3 / best.median_ms, fps_link=r8.fps_link, fps_ledger=mu_ref * E,
                                 F_max=min(1e3 / best.median_ms, r8.fps_link, mu_ref * E),
                                 bottleneck=["CPU", "link", "ledger"][int(np.argmin([1e3 / best.median_ms, r8.fps_link, mu_ref * E]))]))
        add("## Sustainable frame rate  F_max = min(1/T_enc, C_net/(8 L_frame), mu_ledger * E)\n"
            f"T_enc: best measured Profile S thread count; link from E8 model; mu_ledger = {mu_ref:.0f} tx/s (V = smallest, saturation).\n\n" + _md(pd.DataFrame(rows)))
    # ---------------------------------------------------------------- E12
    s12 = _read(d, "e12_sensitivity.csv"); m12 = _read(d, "e12_misc.csv")
    if s12 is not None:
        g = s12.groupby(["kind", "scheme"]).agg(instances=("npcr", "size"), npcr_mean=("npcr", "mean"), uaci_mean=("uaci", "mean"), npcr_pass=("npcr_pass", "mean"),
                                                uaci_pass=("uaci_pass", "mean"), both_pass=("both_pass", "mean")).reset_index()
        add("## E12 Comparison with chaos-based and Ascon-based baselines\n"
            "C-Ascon = Chaos-Based Ascon variant C1 (Ozturk et al., Appl. Sci. 2025), re-implemented from its Algorithm 1 with the whole image as one AEAD message (assumption). "
            "PD-hash / PD-key = generic chaos permutation-diffusion cipher (2D-LSCM keystream), plaintext-hash-seeded / key-seeded. These are re-implementations, not the authors' code.\n\n"
            "### Differential tests (strict = same key and nonce; protocol = next counter)\n" + _md(g))
        st = g[(g.kind == "strict") & (g.scheme == "proposed")]
        if len(st) and int(st.instances.iloc[0]) >= 30:
            lb = _lower(0.95, int(st.instances.iloc[0]))
            checks.append(("E12 proposed scheme: strict differential pass rates consistent with ideal", bool(st.npcr_pass.iloc[0] >= lb and st.uaci_pass.iloc[0] >= lb)))
    if m12 is not None:
        t = m12[m12.check == "tamper_detected_fraction"][["scheme", "value", "mean_damage_if_undetected"]]
        add("### Tampering (one flipped ciphertext bit)\n" + _md(t))
        kc = m12[m12.check == "chaos_ascon_key_change_probability"][["perturbation", "trials", "value"]]
        add("### Chaos-Ascon C1: probability that a perturbation of the initial condition x0 changes key/nonce\n" + _md(kc))
        lp = m12[m12.check == "loss_psnr"].groupby(["loss", "scheme"]).value.mean().unstack().reset_index()
        add("### Loss without retransmission: mean PSNR (dB, capped at 99), 1 KiB datagrams\n" + _md(lp))
        ft = m12[m12.check == "frame_time_ms"].pivot_table(index="scheme", columns="size", values="value").reset_index()
        add("### Frame time (ms); the chaos cipher is single-threaded C including its sort, the AEADs are as in E6\n" + _md(ft))
        sc = m12[m12.check == "statistics"].groupby("scheme")[["entropy", "chi2_p", "corr_h"]].mean().reset_index()
        add("### Ciphertext statistics (mean over images)\n" + _md(sc))
        if len(lp) and "proposed" in lp.columns:
            hi = lp[lp.loss >= 0.03]
            others = [c for c in lp.columns if c not in ("loss", "proposed")]
            checks.append(("E12 proposed scheme has the highest PSNR of all schemes at >= 3 % loss", bool((hi["proposed"].values[:, None] >= hi[others].values).all())))
    p = d / "nist_sts_summary.md"
    if p.exists():
        add("## Official NIST STS (all 15 families)\n" + p.read_text())
    # ---------------------------------------------------------------- E10, E11
    e10 = _read(d, "e10_ablation.csv")
    if e10 is not None:
        add("## E10 Ablations\n" + _md(e10.dropna(axis=1, how="all")))
    p = d / "e11_embedded.json"
    if p.exists():
        add("## E11 Embedded code-size proxy\n```json\n" + p.read_text() + "\n```\n")
    # ---------------------------------------------------------------- checks
    add("## Acceptance checks\n" + "\n".join(f"- {'PASS' if ok else '**FAIL**'}  {name}" for name, ok in checks) + "\n")
    add("## Reading guide\n- Everything here comes from this run only. Do not quote a number in the paper that is not in a CSV of this folder.\n"
        "- Speed: Profile S is slower than AES-GCM with AES-NI by a large factor; the claim of the design is assurance and loss tolerance, not raw speed on this CPU.\n"
        "- Sensitivity of Profile S comes from the synthetic IV (one extra hash pass), not from diffusion in the cipher; describe it that way.\n")
    (d / "report.md").write_text("\n".join(L))
    return checks


if __name__ == "__main__":
    ch = main_dir(Path(sys.argv[1])); print("report written;", sum(ok for _, ok in ch), "of", len(ch), "checks pass")
