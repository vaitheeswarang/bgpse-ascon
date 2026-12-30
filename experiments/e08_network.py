"""E8 - wire cost and link model.  For each scheme: bytes on the wire per 256x256x3 / 512x512x3 frame (with 28 B IP+UDP per datagram),
serialisation time at the configured rate, latency distribution through the bottleneck-link model (bgpse.netemu.link: FIFO queue, tail drop,
20 Mbps, 20 ms, 4 ms jitter by default), measured encrypt+decrypt time, and the resulting sustainable frame rate
F_max = min(1/T_enc, C_net/(8 L_frame), mu_ledger/r) (the ledger term is added in make_report.py from E9).
The link is a MODEL; set e08.netns=true (needs sudo) to additionally run the measured netns/tc-netem path."""
from __future__ import annotations
import json
import os
import subprocess
from pathlib import Path

import numpy as np

from .common import ROOT, det_key, rng_for, write_csv
from bgpse import benchlib, packet, stats
from bgpse.baselines import plain_ascon, whole_frame
from bgpse.images import procedural
from bgpse.netemu.link import simulate_link
from bgpse.scheme import Codec

IPUDP = 28


def _wire(scheme: str, n: int, B: int, mtu_payload: int = 1024):
    """Datagram sizes (bytes on the wire) for one frame of n plaintext bytes."""
    if scheme.startswith("Ascon-SIV-Tile"):
        m = -(-n // B)
        sizes = [packet.TILE_HDR.size + min(B, n - i * B) + IPUDP for i in range(m)]
    elif scheme.startswith("per-frame governance"):
        extra = 65 + 72                        # ephemeral P-256 public key + DER ECDSA signature
        m = -(-(n + 16 + extra + 12) // mtu_payload)
        sizes = [mtu_payload + 12 + IPUDP] * (m - 1) + [(n + 16 + extra + 12) - mtu_payload * (m - 1) + IPUDP]
    else:                                      # whole-frame AEAD: 12 B nonce/ctr header + ct + 16 B tag, fragmented in mtu_payload chunks
        tot = n + 16 + 12
        m = -(-tot // mtu_payload)
        sizes = [mtu_payload + IPUDP] * (m - 1) + [tot - mtu_payload * (m - 1) + IPUDP]
    return sizes


def run(cfg, out: Path, data_root=None):
    c = cfg["e08"]; rows = []; rng = rng_for(cfg, "e08"); B = c["B"]; key = det_key(cfg, "e08")
    rate, delay, jit = c["rate_mbps"] * 1e6, c["delay_ms"] / 1e3, c["jitter_ms"] / 1e3
    for size in cfg["sizes"]:
        img = procedural(3, size); n = img.size
        cdc = Codec(key, profile="S", B=B, nthreads=1); cdc_big = Codec(key, profile="S", B=16384, nthreads=1)
        ef = cdc.encrypt(img, 1)
        t_enc = {"Ascon-SIV-Tile S": benchlib.time_ns(lambda: cdc.encrypt(img, 1), 7),
                 "whole-frame Ascon-AEAD128": benchlib.time_ns(lambda f=plain_ascon(): f(img), 7),
                 "whole-frame AES-256-GCM": benchlib.time_ns(lambda f=whole_frame("AES-256-GCM"): f(img), 7)}
        t_dec = {"Ascon-SIV-Tile S": benchlib.time_ns(lambda: cdc.decrypt(ef), 7)}
        for scheme, ns in t_enc.items():
            sizes = _wire(scheme, n, B)
            tot = sum(sizes)
            lat = []
            for _ in range(max(5, c["frames"])):
                d, arr = simulate_link(sizes, np.zeros(len(sizes)), rate, delay, jit, 0.0, 1 << 30, rng)
                lat.append(float(np.nanmax(arr)) * 1e3)
            s_enc = stats.summarize(np.array(ns) / 1e6, boot=500)["median"]
            s_dec = stats.summarize(np.array(t_dec[scheme]) / 1e6, boot=500)["median"] if scheme in t_dec else float("nan")   # decryption timed for the tile scheme only
            rows.append(dict(size=size, scheme=scheme, datagrams=len(sizes), wire_bytes=tot, plaintext_bytes=n, overhead_pct=100 * (tot - n) / n,
                             serialise_ms=tot * 8 / rate * 1e3, latency_p50_ms=float(np.median(lat)), latency_p95_ms=float(np.percentile(lat, 95)),
                             enc_ms=s_enc, dec_ms=s_dec, fps_cpu=1e3 / s_enc, fps_link=rate / (8 * tot)))
        sizes = _wire("per-frame governance", n, B); tot = sum(sizes)
        rows.append(dict(size=size, scheme="per-frame governance (ECDH+ECDSA bytes added)", datagrams=len(sizes), wire_bytes=tot, plaintext_bytes=n,
                         overhead_pct=100 * (tot - n) / n, serialise_ms=tot * 8 / rate * 1e3, fps_link=rate / (8 * tot)))
    write_csv(out / "e08_network_model.csv", rows)
    if c.get("netns"):
        nrows = []
        script = ROOT / "scripts" / "netns_run.sh"
        for loss in (0, 1, 3, 5):
            of = out / f"e08_netns_loss{loss}.json"
            cmd = [str(script), str(loss), str(c["frames"]), "256", str(of)]
            if os.geteuid() != 0:
                cmd = ["sudo", "-n"] + cmd
            r = subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT)
            if r.returncode == 0 and of.exists():
                for rr in json.loads(of.read_text()):
                    nrows.append(dict(loss_pct=loss, **rr))
            else:
                nrows.append(dict(loss_pct=loss, error=(r.stderr or r.stdout)[-200:]))
        write_csv(out / "e08_netns_measured.csv", nrows)
    return rows
