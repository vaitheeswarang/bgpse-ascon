"""Real UDP transport of encrypted tiles.  One datagram = TILE_HDR (48 B) + one tile.  With B = 1024 the datagram is
1072 B, below a 1500 B MTU.  Loss can be injected in software (`loss`) or by tc-netem on the path (loss=0 here).

CLI (used by scripts/netns_run.sh):
    python -m bgpse.netemu.udp recv --port 9000 --frames 10 --size 256 --out recv.json
    python -m bgpse.netemu.udp send --host 10.77.0.2 --port 9000 --frames 10 --size 256 [--loss 0.0] [--rate 20e6]
Both sides derive the session key from --key-hex and the test images from --seed, so the receiver can score PSNR/SSIM."""
from __future__ import annotations
import argparse
import json
import socket
import threading
import time

import numpy as np

from .. import packet
from ..conceal import conceal_spatial, missing_mask
from ..images import procedural
from ..metrics import psnr, ssim
from ..scheme import Codec

DEFAULT_KEY = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
FIN = b"BG3E"


def _sock(rcvbuf=8 << 20, sndbuf=8 << 20):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for opt, v in ((socket.SO_RCVBUF, rcvbuf), (socket.SO_SNDBUF, sndbuf)):
        try:
            s.setsockopt(socket.SOL_SOCKET, opt, v)
        except OSError:
            pass
    return s


def send_frame(sock, addr, codec: Codec, img: np.ndarray, ctr: int, loss: float = 0.0, rng=None, rate_bps: float | None = None):
    ef = codec.encrypt(img, ctr)
    rng = rng or np.random.default_rng(ctr)
    B, m = codec.B, codec.n_tiles(img.shape)
    sent = dropped = 0
    t0 = time.perf_counter(); bits = 0
    for t in range(m):
        ct = bytes(ef.ct[t * B:(t + 1) * B])
        pkt = packet.pack_tile(ctr, t, ef.sigma, ef.tags[t * 16:(t + 1) * 16].tobytes(), ct)
        if loss > 0 and rng.random() < loss:
            dropped += 1
        else:
            sock.sendto(pkt, addr); sent += 1
        bits += (len(pkt) + 28) * 8
        if rate_bps:
            ahead = t0 + bits / rate_bps - time.perf_counter()
            if ahead > 0:
                time.sleep(ahead)
        elif t % 32 == 31:
            time.sleep(0)
    for _ in range(3):
        sock.sendto(FIN + ctr.to_bytes(8, "little"), addr)
    return dict(tiles=m, sent=sent, injected_drops=dropped)


def recv_frame(sock, codec: Codec, shape, ctr: int, timeout: float = 1.0, prev=None):
    """Receive one frame's datagrams until FIN or `timeout` of silence; decrypt each tile independently; conceal the rest."""
    m, B = codec.n_tiles(shape), codec.B
    n = int(np.prod(shape))
    out = np.zeros(n, np.uint8); ok = np.zeros(m, bool)
    got = bad = 0
    sock.settimeout(timeout)
    while True:
        try:
            data, _ = sock.recvfrom(65535)
        except socket.timeout:
            break
        if data[:4] == FIN:
            if int.from_bytes(data[4:12], "little") == ctr:
                sock.settimeout(0.05)   # FIN of this frame: drain what is already queued, then stop
            continue
        try:
            c, t, sigma, tag, ct = packet.unpack_tile(data)
        except Exception:
            bad += 1; continue
        if c != ctr or t >= m:
            continue
        pt = codec.decrypt_tile(shape, c, t, sigma, tag, ct)
        if pt is None:
            bad += 1; continue
        lo = t * B
        out[lo:lo + len(pt)] = pt[: n - lo]
        ok[t] = True; got += 1
        if got == m:
            break
    miss = missing_mask(n, B, ok)
    img = conceal_spatial(out, miss, shape, prev)
    return img, dict(tiles=m, received=got, auth_fail=bad, ok=ok)


def loopback_roundtrip(codec: Codec, img: np.ndarray, ctr: int, loss: float, seed: int = 0, prev=None):
    rx = _sock(); rx.bind(("127.0.0.1", 0)); addr = rx.getsockname()
    tx = _sock()
    res = {}
    th = threading.Thread(target=lambda: res.update(zip(("img", "info"), recv_frame(rx, codec, img.shape, ctr, 0.5, prev))))
    th.start()
    info_tx = send_frame(tx, addr, codec, img, ctr, loss, np.random.default_rng(seed))
    th.join(); rx.close(); tx.close()
    info = res["info"]
    return res["img"], dict(info_tx, **{k: v for k, v in info.items() if k != "ok"}), info["ok"]


def _cli():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["send", "recv"])
    ap.add_argument("--host", default="127.0.0.1"); ap.add_argument("--port", type=int, default=9000)
    ap.add_argument("--frames", type=int, default=10); ap.add_argument("--size", type=int, default=256)
    ap.add_argument("--B", type=int, default=1024); ap.add_argument("--loss", type=float, default=0.0)
    ap.add_argument("--rate", type=float, default=None); ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--key-hex", default=DEFAULT_KEY); ap.add_argument("--out", default=None)
    ap.add_argument("--timeout", type=float, default=2.0)
    a = ap.parse_args()
    codec = Codec(bytes.fromhex(a.key_hex), profile="S", B=a.B, nthreads=1)
    imgs = [procedural(a.seed + i, a.size) for i in range(a.frames)]
    if a.mode == "recv":
        s = _sock(); s.bind(("0.0.0.0", a.port))
        rows = []; prev = None
        for i, im in enumerate(imgs):
            t0 = time.perf_counter()
            out, info = recv_frame(s, codec, im.shape, i + 1, a.timeout, prev)
            dt = time.perf_counter() - t0
            rows.append(dict(frame=i + 1, tiles=info["tiles"], received=info["received"], auth_fail=info["auth_fail"],
                             psnr=float(psnr(im, out)), ssim=float(ssim(im, out)), recv_time_s=dt))
            prev = out
            print(json.dumps(rows[-1]), flush=True)
        if a.out:
            json.dump(rows, open(a.out, "w"), indent=1)
    else:
        s = _sock(); rng = np.random.default_rng(a.seed)
        for i, im in enumerate(imgs):
            print(json.dumps(send_frame(s, (a.host, a.port), codec, im, i + 1, a.loss, rng, a.rate)), flush=True)
            time.sleep(0.05)


if __name__ == "__main__":
    _cli()
