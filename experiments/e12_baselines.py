"""E12 - comparison with chaos-based and Ascon-based baselines under the SAME harness.
Schemes
  proposed   Ascon-SIV-Tile S (4 KiB tiles for loss, 16 KiB for speed/sensitivity as in E1/E6)
  C-Ascon    Chaos-Based Ascon, variant C1 (Ozturk et al. 2025), re-implemented from its Algorithm 1; whole image = ONE AEAD message (assumption)
  PD-hash    generic chaos permutation-diffusion, seed = SHA-256(K || SHA-256(plaintext))   (plaintext-dependent key)
  PD-key     same cipher, seed = SHA-256(K) only
  Ascon      plain Ascon-AEAD128, whole frame, one message
  AES-GCM    AES-256-GCM, whole frame
Checks
  (a) differential test, STRICT: same key, same nonce/counter, one-byte plaintext change (the usual attack model)
  (b) differential test, PROTOCOL: second encryption uses the next counter (what a counter-based protocol does); shows that NPCR/UACI then measure the nonce change, not diffusion
  (c) key sensitivity: one flipped key bit (C-Ascon: initial condition x0 shifted by 1e-15 / 1e-12)
  (d) tamper: one flipped ciphertext bit -> detected? (AEAD) or fraction of plaintext bytes damaged (unauthenticated PD)
  (e) packet loss, 1 KiB datagrams, no retransmission: PSNR of the received image
  (f) frame time (ms), 256x256x3 and 512x512x3
  (g) statistics: entropy, chi-square p, adjacent-byte correlation of ciphertext"""
from __future__ import annotations
import os
from pathlib import Path

import numpy as np
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .common import corpus, det_key, flip_bit, one_byte_change, rng_for, write_csv
from bgpse import baselines_chaos as bc, benchlib, metrics, native, stats
from bgpse.conceal import conceal_spatial, missing_mask
from bgpse.images import procedural
from bgpse.scheme import Codec, EncFrame

SCHEMES = ["proposed", "C-Ascon", "PD-hash", "PD-key", "Ascon", "AES-GCM"]


class _Ctx:
    """One keyed instance of every scheme; enc(img, ctr)->(ct_bytes_uint8, aux); dec(ct, aux, ctr, shape)->img or None."""

    def __init__(self, cfg, tag, n):
        k = det_key(cfg, tag); self.k = k; self.n = n
        self.tile = Codec(k, profile="S", B=16384, nthreads=1)
        rng = np.random.default_rng(int.from_bytes(k[:8], "little"))
        self.ca = bc.ChaosAscon(*rng.uniform(0.05, 0.95, 2))
        self.pdh, self.pdk = bc.ChaosPD(k, "hash"), bc.ChaosPD(k, "key")
        self.ak = np.frombuffer(k[:16], np.uint8).copy()
        self.aes = AESGCM(k)

    def nonce16(self, ctr): return (ctr.to_bytes(8, "little") + bytes(8))

    def enc(self, name, img, ctr):
        if name == "proposed":
            ef = self.tile.encrypt(img, ctr); return ef.ct, ef
        if name == "C-Ascon":
            return self.ca.encrypt(img, ctr)
        if name == "PD-hash": return self.pdh.encrypt(img)
        if name == "PD-key": return self.pdk.encrypt(img)
        if name == "Ascon":
            ct, tag = native.aead_enc(self.k[:16], self.nonce16(ctr), b"", np.ascontiguousarray(img).tobytes())
            return np.frombuffer(ct, np.uint8).copy(), tag
        c = self.aes.encrypt(ctr.to_bytes(12, "little"), np.ascontiguousarray(img).tobytes(), b"")
        return np.frombuffer(c[:-16], np.uint8).copy(), c[-16:]

    def dec(self, name, ct, aux, ctr, shape):
        if name == "proposed":
            ef = EncFrame(aux.ctr, aux.sigma, ct, aux.tags, aux.shape)
            img, ok, fok = self.tile.decrypt(ef); return img if fok else None
        if name == "C-Ascon": return self.ca.decrypt(ct, aux, ctr, shape)
        if name == "PD-hash": return self.pdh.decrypt(ct, aux, shape)
        if name == "PD-key": return self.pdk.decrypt(ct, aux, shape)
        if name == "Ascon":
            p = native.aead_dec(self.k[:16], self.nonce16(ctr), b"", ct.tobytes(), aux)
            return None if p is None else np.frombuffer(p, np.uint8).reshape(shape).copy()
        try:
            p = self.aes.decrypt(ctr.to_bytes(12, "little"), ct.tobytes() + aux, b"")
        except Exception:
            return None
        return np.frombuffer(p, np.uint8).reshape(shape).copy()


def run(cfg, out: Path, data_root=None):
    c = cfg["e12"]; rng = rng_for(cfg, "e12"); rows_sens, rows_misc = [], []
    imgs = corpus(cfg, data_root)
    # ------------------------------------------------------------------ (a)(b)(c)(g)
    for ds, nm, size, img in imgs:
        n = img.size
        for p in range(c["pairs_per_image"]):
            ctx = _Ctx(cfg, f"e12-{ds}-{nm}-{p}", n); img2 = one_byte_change(img, rng)
            for s in SCHEMES:
                a, _ = ctx.enc(s, img, 1)
                b_strict, _ = ctx.enc(s, img2, 1)
                b_proto, _ = ctx.enc(s, img2, 2)
                for kind, b in (("strict", b_strict), ("protocol_next_counter", b_proto)):
                    npcr, uaci = metrics.npcr_uaci(a, b); pn, pu = metrics.passes_npcr_uaci(npcr, uaci, n)
                    rows_sens.append(dict(scheme=s, kind=kind, dataset=ds, image=nm, size=size, pair=p, npcr=npcr, uaci=uaci, npcr_pass=bool(pn), uaci_pass=bool(pu), both_pass=bool(pn and pu)))
                # key sensitivity
                ctx2 = _Ctx(cfg, f"e12-{ds}-{nm}-{p}", n)
                if s == "C-Ascon":
                    d = 1e-15 if p % 2 == 0 else 1e-12
                    ctx2.ca = bc.ChaosAscon(ctx.ca.x0 + d, ctx.ca.y0); kind = f"key_x0_shift_{d:g}"
                elif s == "proposed":
                    ctx2.tile = Codec(flip_bit(det_key(cfg, f"e12-{ds}-{nm}-{p}"), int(rng.integers(0, 256))), profile="S", B=16384, nthreads=1); kind = "key_bit"
                elif s in ("PD-hash", "PD-key"):
                    kb = flip_bit(ctx.k, int(rng.integers(0, 256))); ctx2.pdh, ctx2.pdk = bc.ChaosPD(kb, "hash"), bc.ChaosPD(kb, "key"); kind = "key_bit"
                elif s == "Ascon":
                    ctx2.k = flip_bit(ctx.k, int(rng.integers(0, 128))); kind = "key_bit"
                else:
                    ctx2.aes = AESGCM(flip_bit(ctx.k, int(rng.integers(0, 256)))); kind = "key_bit"
                b, _ = ctx2.enc(s, img, 1)
                npcr, uaci = metrics.npcr_uaci(a, b); pn, pu = metrics.passes_npcr_uaci(npcr, uaci, n)
                rows_sens.append(dict(scheme=s, kind=kind, dataset=ds, image=nm, size=size, pair=p, npcr=npcr, uaci=uaci, npcr_pass=bool(pn), uaci_pass=bool(pu), both_pass=bool(pn and pu),
                                      key_changed=bool(np.any(a != b))))
            # statistics on the first pair only
            if p == 0:
                for s in SCHEMES:
                    ct, _ = ctx.enc(s, img, 1)
                    chi, pv = metrics.chi_square_uniform(ct)
                    rows_misc.append(dict(check="statistics", scheme=s, dataset=ds, image=nm, size=size, entropy=metrics.entropy(ct), chi2_p=pv,
                                          corr_h=metrics.correlation(ct.reshape(img.shape), "h", rng=rng)))
    write_csv(out / "e12_sensitivity.csv", rows_sens)
    # ------------------------------------------------------------------ (c') C-Ascon key-change probability vs perturbation
    kc = []
    r2 = np.random.default_rng(cfg["seed"] + 12)
    for d in (1e-16, 1e-15, 1e-14, 1e-13, 1e-12, 1e-10):
        ch = 0
        for _ in range(c["key_trials"]):
            x0, y0 = r2.uniform(0.05, 0.95, 2); a, b = bc.ChaosAscon(x0, y0), bc.ChaosAscon(x0 + d, y0)
            ch += int(a.key != b.key or a.nonce_c != b.nonce_c)
        kc.append(dict(check="chaos_ascon_key_change_probability", perturbation=d, trials=c["key_trials"], value=ch / c["key_trials"]))
    rows_misc += kc
    # ------------------------------------------------------------------ (d) tamper
    img = procedural(7, 128); ctx = _Ctx(cfg, "e12-tamper", img.size)
    for s in SCHEMES:
        det = 0; dmg = []
        for t in range(c["tamper_trials"]):
            ct, aux = ctx.enc(s, img, 1); ct = ct.copy(); i = int(rng.integers(0, ct.size)); ct[i] ^= np.uint8(1 << int(rng.integers(0, 8)))
            res = ctx.dec(s, ct, aux, 1, img.shape)
            if res is None: det += 1
            else: dmg.append(float((res != img).mean()))
        rows_misc.append(dict(check="tamper_detected_fraction", scheme=s, value=det / c["tamper_trials"], mean_damage_if_undetected=(float(np.mean(dmg)) if dmg else float("nan"))))
    # ------------------------------------------------------------------ (e) loss
    B = 1024
    for size in (256,):
        for ds, nm, sz, img in [x for x in imgs if x[2] == size][: c["loss_images"]]:
            n = img.size; m = -(-n // B)
            ctx = _Ctx(cfg, f"e12-loss-{ds}-{nm}", n)
            tile = Codec(ctx.k, profile="S", B=B, nthreads=1); ef = tile.encrypt(img, 1)
            for p in c["losses"]:
                for t in range(c["loss_trials"]):
                    lost = rng.random(m) < p; mask = np.repeat(lost, B)[:n]
                    tags = ef.tags.copy().reshape(-1, 16); tags[lost] ^= 1
                    o, ok, _ = tile.decrypt(EncFrame(ef.ctr, ef.sigma, ef.ct, tags.reshape(-1), ef.shape), verify_sigma=False)
                    rec = conceal_spatial(o.reshape(-1), missing_mask(n, B, ok), img.shape, None)
                    res = {"proposed": rec}
                    for s in ("PD-hash", "PD-key"):
                        ct, aux = ctx.enc(s, img, 1); ct = ct.copy(); ct[mask] = 0
                        res[s] = ctx.dec(s, ct, aux, 1, img.shape)
                    for s in ("C-Ascon", "Ascon", "AES-GCM"):      # authenticated whole-message AEAD: any loss => message rejected => grey frame
                        res[s] = img if not lost.any() else np.full_like(img, 128)
                    for s, r in res.items():
                        rows_misc.append(dict(check="loss_psnr", scheme=s, loss=p, dataset=ds, image=nm, trial=t, value=min(99.0, metrics.psnr(img, r)), ssim=metrics.ssim(img, r)))
    # ------------------------------------------------------------------ (f) speed
    for size in cfg["sizes"]:
        img = procedural(3, size); ctx = _Ctx(cfg, "e12-speed", img.size)
        cells = {s: (lambda s=s: ctx.enc(s, img, 1)) for s in SCHEMES}
        res = benchlib.run_matrix(cells, c["speed_reps"], 2, seed=cfg["seed"] + 5)
        for s, ns in res.items():
            sm = stats.summarize(np.array(ns) / 1e6, boot=500)
            rows_misc.append(dict(check="frame_time_ms", scheme=s, size=size, value=sm["median"], q1=sm["q1"], q3=sm["q3"]))
    write_csv(out / "e12_misc.csv", rows_misc)
    return rows_sens, rows_misc
