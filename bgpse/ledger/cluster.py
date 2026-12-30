"""Start V validator processes, drive a signed workload, inject faults and attacks, return metrics."""
from __future__ import annotations
import asyncio
import multiprocessing as mp
import time

import numpy as np

from . import merkle
from .common import Signer, canon, frame, make_tx, read_msg, sha
from .node import node_main


def _ctx():
    return mp.get_context("spawn")


async def _client(cfg: dict, txs: list[dict], mode: str, inflight: int, rate: float, client_timeout: float, attacks: list[dict]):
    V, f, port0 = cfg["V"], (cfg["V"] - 1) // 3, cfg["port0"]
    conns = []
    for i in range(V):
        try:
            r, w = await asyncio.open_connection("127.0.0.1", port0 + i)
            w.write(frame({"t": "hello", "role": "client"})); await w.drain()
            conns.append((i, r, w))
        except OSError:
            pass
    replies: dict[str, dict] = {}
    done: dict[str, asyncio.Future] = {}
    view = [0]

    async def reader(i, r):
        try:
            while True:
                m = await read_msg(r)
                if m.get("t") != "reply":
                    continue
                view[0] = max(view[0], m["view"])
                d = replies.setdefault(m["id"], {})
                d[m["from"]] = (m["status"], m["why"])
                votes = {}
                for st in d.values():
                    votes[st] = votes.get(st, 0) + 1
                best = max(votes.items(), key=lambda kv: kv[1])
                if best[1] >= f + 1 and m["id"] in done and not done[m["id"]].done():
                    done[m["id"]].set_result(best[0])
        except (asyncio.IncompleteReadError, ConnectionError):
            pass

    readers = [asyncio.create_task(reader(i, r)) for i, r, _ in conns]
    writers = {i: w for i, _, w in conns}

    async def submit(tx):
        fut = asyncio.get_running_loop().create_future(); done[tx["id"]] = fut
        t0 = time.perf_counter()
        msg = frame({"t": "req", "tx": tx})
        for w in writers.values():
            w.write(msg)
        try:
            st = await asyncio.wait_for(asyncio.shield(fut), client_timeout)
        except asyncio.TimeoutError:
            for w in writers.values():
                w.write(msg)
            try:
                st = await asyncio.wait_for(fut, client_timeout * 20)
            except asyncio.TimeoutError:
                st = ("timeout", "")
        return st, (time.perf_counter() - t0) * 1000

    lat, status = [], []
    t_start = time.perf_counter()
    if mode == "closed":
        sem = asyncio.Semaphore(inflight)
        async def one(tx):
            async with sem:
                st, ms = await submit(tx)
            status.append(st); lat.append(ms)
        await asyncio.gather(*[one(tx) for tx in txs])
    else:
        tasks = []
        for k, tx in enumerate(txs):
            await asyncio.sleep(max(0.0, t_start + k / rate - time.perf_counter()))
            async def one(tx=tx):
                st, ms = await submit(tx); status.append(st); lat.append(ms)
            tasks.append(asyncio.create_task(one()))
        await asyncio.gather(*tasks)
    elapsed = time.perf_counter() - t_start
    attack_res = {}
    for a in attacks:
        outcomes = []
        for tx in a["txs"]:
            st, _ = await submit(tx)
            outcomes.append(st)
        attack_res[a["name"]] = dict(sent=len(outcomes), accepted=sum(1 for st in outcomes if st[0] == "ok"), rejected=sum(1 for st in outcomes if st[0] == "rejected"), other=sum(1 for st in outcomes if st[0] not in ("ok", "rejected")))
    for t in readers:
        t.cancel()
    for w in writers.values():
        w.close()
    ok = sum(1 for st in status if st[0] == "ok")
    return dict(committed=ok, rejected=sum(1 for st in status if st[0] == "rejected"), timeouts=sum(1 for st in status if st[0] == "timeout"),
                elapsed_s=elapsed, throughput_tps=ok / elapsed if elapsed > 0 else 0.0, lat_ms=lat, attacks=attack_res)


def run_cluster(V: int = 4, n_tx: int = 400, mode: str = "closed", inflight: int = 64, rate: float = 100.0, batch_max: int = 50,
                batch_wait: float = 0.005, alg: str = "ecdsa", faults: dict | None = None, view_timeout: float = 1.0,
                port0: int = 24000, devices: int = 8, tx_kind: str = "checkpoint", attacks: bool = True, seed: int = 0,
                verify_batch: bool = True, startup: float = 1.0) -> dict:
    """faults: {node_id: {"kind": "crash"|"silent"|"equivocate", "at": seconds}}"""
    faults = faults or {}
    ctx = _ctx()
    signers = [Signer(alg) for _ in range(V)]
    dev_keys = {d: Signer(alg) for d in range(1, devices + 1)}
    cfgs = []
    ready, results, stop = ctx.Queue(), ctx.Queue(), ctx.Event()
    for i in range(V):
        cfgs.append(dict(id=i, V=V, alg=alg, priv=signers[i].priv_hex(), pubs=[s.pub_hex() for s in signers],
                         devices={d: s.pub_hex() for d, s in dev_keys.items()}, port0=port0, batch_max=batch_max, batch_wait=batch_wait,
                         view_timeout=view_timeout, fault=faults.get(i), connect_delay=startup, stop_flag=stop, verify_batch=verify_batch))
    procs = [ctx.Process(target=node_main, args=(c, ready, results), daemon=True) for c in cfgs]
    for p in procs:
        p.start()
    try:
        for _ in procs:
            ready.get(timeout=30)
    except Exception:
        for p in procs:
            if p.is_alive():
                p.terminate()
        for p in procs:
            p.join(timeout=2)
        raise RuntimeError(f"validators did not start (port clash on {port0}..{port0 + V - 1}?)")
    time.sleep(startup + 0.5 + 0.02 * V)
    rng = np.random.default_rng(seed)
    ctr = {d: 0 for d in dev_keys}
    txs = []
    for k in range(n_tx):
        d = int(rng.integers(1, devices + 1)); ctr[d] += 1
        if tx_kind == "session":
            payload = {"session": f"{d}-{ctr[d]}", "eph_hash": sha(canon(k))[:32], "policy": 1, "valid_s": 3600}
        else:
            leaves = [rng.bytes(16) for _ in range(4)]
            payload = {"session": f"{d}-0", "first": ctr[d] * 16, "last": ctr[d] * 16 + 15, "root": merkle.root(leaves).hex()}
        txs.append(make_tx(dev_keys[d], d, ctr[d], tx_kind, payload))
    atk = []
    if attacks:
        d = 1
        base = ctr[d] + 1000
        valid = make_tx(dev_keys[d], d, base, "checkpoint", {"session": "a", "root": "00"})
        forged = [dict(make_tx(dev_keys[2], d, base + 1 + i, "checkpoint", {"session": "a", "root": "11"})) for i in range(10)]
        for t in forged:
            t["sig"] = make_tx(dev_keys[2], 2, 1, "checkpoint", {})["sig"]; t["id"] = sha(canon(t))[:24]
        unauth = [make_tx(Signer(alg), 99, 1 + i, "checkpoint", {"session": "x"}) for i in range(10)]
        tampered = []
        for i in range(10):
            t = make_tx(dev_keys[d], d, base + 20 + i, "checkpoint", {"session": "a", "root": "aa"})
            t["payload"] = {"session": "a", "root": "bb"}; t["id"] = sha(canon(t))[:24]; tampered.append(t)
        # a legitimate tx committed first, then replayed
        replay = [dict(txs[i]) for i in range(10)]
        for t in replay:
            t["id"] = t["id"] + "r"          # new request id, same (device, counter, signature) -> must be refused as replay
        atk = [dict(name="forged_signature", txs=forged), dict(name="unauthorised_device", txs=unauth), dict(name="tampered_payload", txs=tampered), dict(name="replay", txs=replay)]
    cl = dict(V=V, port0=port0)
    import logging
    logging.getLogger("asyncio").setLevel(logging.CRITICAL)
    res = asyncio.run(_client(cl, txs, mode, inflight, rate, client_timeout=max(1.5 * view_timeout, 2.0), attacks=atk))
    time.sleep(0.3)
    stop.set()
    nodes = {}
    deadline = time.time() + 20
    while len(nodes) < V and time.time() < deadline:
        try:
            i, r = results.get(timeout=1.0); nodes[i] = r
        except Exception:
            pass
    for p in procs:
        p.join(timeout=5)
        if p.is_alive():
            p.terminate()
    honest = [i for i in range(V) if i not in faults]
    chains = {i: nodes[i]["blocks"] for i in honest if i in nodes}
    lens = [len(c) for c in chains.values()]
    mn = min(lens) if lens else 0
    safe = all(c[:mn] == next(iter(chains.values()))[:mn] for c in chains.values()) if chains else False
    lat = np.array(res["lat_ms"]) if res["lat_ms"] else np.array([np.nan])
    verifies = sum(nodes[i]["stats"]["verifies"] for i in nodes)
    return dict(V=V, f=(V - 1) // 3, q=(2 * V) // 3 + 1, n_tx=n_tx, mode=mode, inflight=inflight, batch_max=batch_max, alg=alg, faults=str(faults),
                committed=res["committed"], rejected=res["rejected"], timeouts=res["timeouts"], elapsed_s=res["elapsed_s"], throughput_tps=res["throughput_tps"],
                lat_p50_ms=float(np.nanpercentile(lat, 50)), lat_p95_ms=float(np.nanpercentile(lat, 95)), lat_p99_ms=float(np.nanpercentile(lat, 99)),
                blocks=mn, safe=bool(safe), views=max([nodes[i].get("view", 0) for i in honest if i in nodes] + [0]),
                view_changes=max([nodes[i]["stats"]["view_changes"] for i in nodes] + [0]), verifies_total=verifies,
                verifies_per_tx=verifies / max(1, res["committed"]), attacks=res["attacks"])
