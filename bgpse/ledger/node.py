"""One validator process of the PBFT-style protocol (pre-prepare, prepare, commit, view change).

Simplifications (disclosed in the paper): view-change messages carry the sender's prepared batches without separate
prepared certificates; checkpoint/garbage collection and state transfer are not implemented; all validators run on
one host and talk over loopback TCP.  Faults: crash, silent, equivocating primary."""
from __future__ import annotations
import asyncio
import time
from dataclasses import dataclass, field

from .common import Signer, Verifier, canon, frame, make_tx, read_msg, sha, tx_body


@dataclass
class Slot:
    view: int = -1
    digest: str = ""
    batch: list = field(default_factory=list)
    prepares: dict = field(default_factory=dict)
    commits: dict = field(default_factory=dict)
    sent_prepare: bool = False
    sent_commit: bool = False
    prepared: bool = False
    committed: bool = False
    executed: bool = False


class Node:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.id, self.V = cfg["id"], cfg["V"]
        self.f = (self.V - 1) // 3
        self.q = (2 * self.V) // 3 + 1
        self.alg = cfg["alg"]
        self.signer = Signer.from_priv_hex(self.alg, cfg["priv"])
        self.vver = [Verifier(self.alg, p) for p in cfg["pubs"]]
        self.dev_ver = {int(d): Verifier(self.alg, p) for d, p in cfg["devices"].items()}
        self.fault = cfg.get("fault") or {}
        self.view = 0
        self.view_changing = False
        self.slots: dict[int, Slot] = {}
        self.exec_seq = 0
        self.next_seq = 1
        self.blocks: list[str] = []
        self.seen: dict[int, set] = {}
        self.sessions: dict = {}
        self.pending: dict[str, tuple[dict, float]] = {}
        self.queue: list[dict] = []
        self.queue_ids: set = set()
        self.executed_ids: set = set()
        self.client_w = None
        self.peers: dict[int, asyncio.StreamWriter] = {}
        self.vc: dict[int, dict[int, dict]] = {}
        self.vc_target = 0
        self.vc_started = 0.0
        self.timeout = cfg["view_timeout"]
        self.t0 = time.time()
        self.stats = dict(verifies=0, signs=0, msgs_in=0, rejected=0, equivocations_seen=0, view_changes=0, blocks=0, tx_committed=0)
        self.stop = asyncio.Event()
        self.future: list[dict] = []
        self.proposed: set = set()

    # ------------------------------------------------------------------ helpers
    def primary(self, view=None) -> int:
        return (self.view if view is None else view) % self.V

    def silent(self) -> bool:
        return self.fault.get("kind") == "silent"

    def verify_node(self, msg: dict) -> bool:
        self.stats["verifies"] += 1
        sig = msg.get("sig")
        body = canon({k: v for k, v in msg.items() if k != "sig"})
        return 0 <= msg.get("from", -1) < self.V and self.vver[msg["from"]].verify(body, sig)

    def signed(self, msg: dict) -> dict:
        msg["from"] = self.id
        self.stats["signs"] += 1
        msg["sig"] = self.signer.sign(canon({k: v for k, v in msg.items() if k != "sig"}))
        return msg

    async def send(self, to: int, msg: dict):
        w = self.peers.get(to)
        if w is None:
            return
        try:
            w.write(frame(msg)); await w.drain()
        except Exception:
            self.peers.pop(to, None)

    async def broadcast(self, msg: dict, include_self=False):
        data = frame(msg)
        for i, w in list(self.peers.items()):
            if i == self.id:
                continue
            try:
                w.write(data)
            except Exception:
                self.peers.pop(i, None)
        for w in list(self.peers.values()):
            try:
                await w.drain()
            except Exception:
                pass
        if include_self:
            await self.handle(msg)

    def check_tx(self, tx: dict) -> str | None:
        """None if acceptable, else a rejection reason."""
        v = self.dev_ver.get(tx.get("dev"))
        if v is None:
            return "unauthorised-device"
        self.stats["verifies"] += 1
        if not v.verify(tx_body(tx), tx.get("sig", "")):
            return "bad-signature"
        if tx["ctr"] in self.seen.get(tx["dev"], ()):
            return "replay"
        return None

    # ------------------------------------------------------------------ client requests
    async def on_request(self, tx: dict, writer):
        why = self.check_tx(tx)
        if why:
            self.stats["rejected"] += 1
            await self.reply(tx["id"], "rejected", why)
            return
        if tx["id"] in self.executed_ids:
            await self.reply(tx["id"], "ok", "")
            return
        if tx["id"] not in self.pending:
            self.pending[tx["id"]] = (tx, time.time())
        if self.id == self.primary() and not self.view_changing:
            if tx["id"] not in self.queue_ids and tx["id"] not in self.proposed:
                self.queue.append(tx); self.queue_ids.add(tx["id"])
        elif not self.view_changing and not self.silent():
            await self.send(self.primary(), {"t": "fwd", "tx": tx, "from": self.id})

    async def reply(self, tid: str, status: str, why: str):
        w = self.client_w
        if w is None:
            return
        try:
            w.write(frame({"t": "reply", "id": tid, "status": status, "why": why, "from": self.id, "view": self.view})); await w.drain()
        except Exception:
            pass

    # ------------------------------------------------------------------ primary
    async def propose_loop(self):
        wait = self.cfg["batch_wait"]
        while not self.stop.is_set():
            await asyncio.sleep(wait)
            if self.id != self.primary() or self.view_changing or self.silent() or not self.queue:
                continue
            batch, self.queue = self.queue[: self.cfg["batch_max"]], self.queue[self.cfg["batch_max"]:]
            for t in batch:
                self.queue_ids.discard(t["id"])
            batch = [t for t in batch if t["id"] not in self.executed_ids and t["id"] not in self.proposed]
            if not batch:
                continue
            self.proposed.update(t["id"] for t in batch)
            seq = self.next_seq; self.next_seq += 1
            if self.fault.get("kind") == "equivocate" and len(batch) > 0:
                other = batch[::-1] if len(batch) > 1 else []
                others = [i for i in range(self.V) if i != self.id]
                half = others[: len(others) // 2]
                for i in others:
                    b = batch if i in half else other
                    await self.send(i, self.signed({"t": "pp", "v": self.view, "n": seq, "d": sha(canon(b)), "b": b}))
                continue
            msg = self.signed({"t": "pp", "v": self.view, "n": seq, "d": sha(canon(batch)), "b": batch})
            await self.broadcast(msg)
            await self.on_preprepare(msg, own=True)

    # ------------------------------------------------------------------ protocol handlers
    async def on_preprepare(self, m: dict, own=False):
        if self.view_changing and not m.get("nv"):
            return
        if m["v"] != self.view or m["from"] != self.primary(m["v"]):
            return
        if not own and not self.verify_node(m):
            return
        s = self.slots.setdefault(m["n"], Slot())
        if s.view == m["v"] and s.digest and s.digest != m["d"]:
            self.stats["equivocations_seen"] += 1
            return
        if sha(canon(m["b"])) != m["d"]:
            return
        if not own and self.cfg.get("verify_batch", True):
            for tx in m["b"]:
                v = self.dev_ver.get(tx["dev"])
                self.stats["verifies"] += 1
                if v is None or not v.verify(tx_body(tx), tx["sig"]):
                    return  # a primary that orders an invalid transaction is ignored
        if s.view < m["v"]:
            s.view, s.digest, s.batch = m["v"], m["d"], m["b"]
            s.sent_prepare = s.sent_commit = s.prepared = s.committed = False
        for tx in m["b"]:
            self.pending.setdefault(tx["id"], (tx, time.time()))
        if self.id != self.primary() and not s.sent_prepare and not self.silent():
            s.sent_prepare = True
            s.prepares[(m["v"], self.id)] = m["d"]
            await self.broadcast(self.signed({"t": "pr", "v": m["v"], "n": m["n"], "d": m["d"]}))
        await self.advance(m["n"])

    async def on_prepare(self, m: dict):
        if m["v"] != self.view or not self.verify_node(m):
            return
        s = self.slots.setdefault(m["n"], Slot())
        s.prepares[(m["v"], m["from"])] = m["d"]
        await self.advance(m["n"])

    async def on_commit(self, m: dict):
        if m["v"] != self.view or not self.verify_node(m):
            return
        s = self.slots.setdefault(m["n"], Slot())
        s.commits[(m["v"], m["from"])] = m["d"]
        await self.advance(m["n"])

    async def advance(self, n: int):
        s = self.slots[n]
        if not s.digest or s.view != self.view:
            return
        prim = self.primary(s.view)
        npre = sum(1 for (v, k), d in s.prepares.items() if v == s.view and d == s.digest and k != prim)
        if not s.prepared and npre >= self.q - 1:
            s.prepared = True
        if s.prepared and not s.sent_commit and not self.silent():
            s.sent_commit = True; s.commits[(s.view, self.id)] = s.digest
            await self.broadcast(self.signed({"t": "cm", "v": s.view, "n": n, "d": s.digest}))
        ncom = sum(1 for (v, k), d in s.commits.items() if v == s.view and d == s.digest)
        if s.prepared and not s.committed and ncom >= self.q:
            s.committed = True
        await self.execute()

    async def execute(self):
        while True:
            s = self.slots.get(self.exec_seq + 1)
            if not s or not s.committed or s.executed:
                break
            s.executed = True; self.exec_seq += 1
            self.blocks.append(s.digest)
            self.stats["blocks"] += 1
            for tx in s.batch:
                status, why = "ok", ""
                if tx["id"] in self.executed_ids:
                    pass  # same request ordered twice: idempotent, report the original outcome
                elif tx["ctr"] in self.seen.get(tx["dev"], ()):
                    status, why = "rejected", "replay"
                else:
                    self.seen.setdefault(tx["dev"], set()).add(tx["ctr"])
                    if tx["kind"] == "session":
                        self.sessions[tx["payload"]["session"]] = tx["payload"]
                    self.stats["tx_committed"] += 1
                self.executed_ids.add(tx["id"]); self.pending.pop(tx["id"], None)
                await self.reply(tx["id"], status, why)

    # ------------------------------------------------------------------ view change
    async def timer_loop(self):
        while not self.stop.is_set():
            await asyncio.sleep(0.05)
            if self.silent():
                continue
            now = time.time()
            if not self.view_changing:
                if any(now - t > self.timeout for _, t in self.pending.values()):
                    await self.start_view_change(self.view + 1)
            elif now - self.vc_started > self.timeout * (2 ** (self.vc_target - self.view)):
                await self.start_view_change(self.vc_target + 1)

    async def start_view_change(self, target: int):
        self.view_changing = True; self.vc_target = target; self.vc_started = time.time()
        self.stats["view_changes"] += 1
        prepared = {str(n): {"v": s.view, "d": s.digest, "b": s.batch} for n, s in self.slots.items() if s.prepared and not s.executed}
        msg = self.signed({"t": "vc", "nv": target, "exec": self.exec_seq, "prep": prepared})
        self.vc.setdefault(target, {})[self.id] = msg
        for tid in list(self.pending):
            tx, _ = self.pending[tid]; self.pending[tid] = (tx, time.time())
        await self.broadcast(msg)
        await self.maybe_new_view(target)

    async def on_view_change(self, m: dict):
        if not self.verify_node(m) or m["nv"] <= self.view:
            return
        self.vc.setdefault(m["nv"], {})[m["from"]] = m
        floor = max(self.view, self.vc_target if self.view_changing else self.view)
        senders = {}
        for v, d in self.vc.items():
            if v > floor:
                for k in d:
                    senders[k] = min(senders.get(k, v), v)
        if not self.silent() and len(senders) >= self.f + 1:
            await self.start_view_change(min(senders.values()))
        await self.maybe_new_view(m["nv"])

    async def maybe_new_view(self, target: int):
        if self.silent() or self.primary(target) != self.id or target <= self.view:
            return
        vcs = self.vc.get(target, {})
        if len(vcs) < self.q or self.view >= target:
            return
        lo = min(v["exec"] for v in vcs.values())
        claims: dict[int, dict] = {}
        for v in vcs.values():
            for n, c in v["prep"].items():
                n = int(n)
                if n > lo and (n not in claims or c["v"] > claims[n]["v"]):
                    claims[n] = c
        top = max(list(claims) + [lo])
        pps = []
        for n in range(lo + 1, top + 1):
            b = claims[n]["b"] if n in claims else []
            pps.append({"n": n, "d": sha(canon(b)), "b": b})
        nv = self.signed({"t": "nv", "v": target, "vcs": [{"from": k, "exec": v["exec"], "sig": v["sig"]} for k, v in vcs.items()], "pps": pps})
        await self.broadcast(nv)
        await self.install_view(target, pps, nv, own=True)

    async def on_new_view(self, m: dict):
        if m["v"] <= self.view or m["from"] != self.primary(m["v"]) or not self.verify_node(m) or len(m["vcs"]) < self.q:
            return
        await self.install_view(m["v"], m["pps"], m, own=False)

    async def install_view(self, target: int, pps: list, nv: dict, own: bool):
        self.view = target; self.view_changing = False; self.vc_target = target
        self.proposed = set()
        in_pps = {t["id"] for p in pps for t in p["b"]}
        self.queue = [t for t, _ in self.pending.values() if t["id"] not in self.executed_ids and t["id"] not in in_pps] if self.id == self.primary() else []
        self.queue_ids = {t["id"] for t in self.queue}
        now = time.time()
        for tid in list(self.pending):
            tx, _ = self.pending[tid]; self.pending[tid] = (tx, now)
        self.next_seq = max([self.exec_seq] + [p["n"] for p in pps]) + 1
        for p in pps:
            s = self.slots.setdefault(p["n"], Slot())
            if s.executed:
                continue
            msg = {"t": "pp", "v": target, "n": p["n"], "d": p["d"], "b": p["b"], "from": nv["from"], "nv": True}
            if s.view < target:
                s.view, s.digest, s.batch = target, p["d"], p["b"]
                s.sent_prepare = s.sent_commit = s.prepared = s.committed = False
            if self.id != self.primary() and not self.silent():
                s.sent_prepare = True; s.prepares[(target, self.id)] = p["d"]
                await self.broadcast(self.signed({"t": "pr", "v": target, "n": p["n"], "d": p["d"]}))
            await self.advance(p["n"])
        buffered, self.future = self.future, []
        for m in buffered:
            await self.handle(m)

    # ------------------------------------------------------------------ dispatch / networking
    async def handle(self, m: dict, writer=None):
        self.stats["msgs_in"] += 1
        t = m.get("t")
        if t == "req":
            await self.on_request(m["tx"], writer)
        elif t == "fwd":
            tx = m["tx"]
            if self.id == self.primary() and not self.view_changing and tx["id"] not in self.queue_ids and tx["id"] not in self.executed_ids and tx["id"] not in self.proposed and not self.check_tx(tx):
                self.queue.append(tx); self.queue_ids.add(tx["id"])
                self.pending.setdefault(tx["id"], (tx, time.time()))
        elif self.silent() and t in ("pp", "pr", "cm", "vc", "nv"):
            return
        elif t in ("pp", "pr", "cm") and m.get("v", 0) > self.view and len(self.future) < 20000:
            self.future.append(m)
        elif t == "pp":
            await self.on_preprepare(m)
        elif t == "pr":
            await self.on_prepare(m)
        elif t == "cm":
            await self.on_commit(m)
        elif t == "vc":
            await self.on_view_change(m)
        elif t == "nv":
            await self.on_new_view(m)

    async def serve_conn(self, reader, writer):
        try:
            while True:
                m = await read_msg(reader)
                if m.get("t") == "hello":
                    if m.get("role") == "client":
                        self.client_w = writer
                    continue
                await self.handle(m, writer)
        except (asyncio.IncompleteReadError, ConnectionError):
            pass

    async def connect_peers(self):
        for i in range(self.V):
            if i == self.id:
                continue
            for _ in range(200):
                try:
                    _, w = await asyncio.open_connection("127.0.0.1", self.cfg["port0"] + i)
                    self.peers[i] = w; break
                except OSError:
                    await asyncio.sleep(0.05)

    async def run(self, ready, results):
        server = await asyncio.start_server(self.serve_conn, "127.0.0.1", self.cfg["port0"] + self.id)
        ready.put(self.id)
        await asyncio.sleep(self.cfg["connect_delay"])
        await self.connect_peers()
        tasks = [asyncio.create_task(self.propose_loop()), asyncio.create_task(self.timer_loop())]
        crash_at = self.fault.get("at") if self.fault.get("kind") == "crash" else None
        while not self.stop.is_set():
            await asyncio.sleep(0.05)
            if crash_at is not None and time.time() - self.t0 >= crash_at:
                import os
                results.put((self.id, {"crashed": True, "blocks": self.blocks, "stats": self.stats}))
                results.close(); results.join_thread()
                os._exit(0)
            if self.cfg["stop_flag"].is_set():
                self.stop.set()
        for t in tasks:
            t.cancel()
        server.close()
        results.put((self.id, {"crashed": False, "blocks": self.blocks, "stats": self.stats, "view": self.view, "sessions": len(self.sessions)}))


def node_main(cfg, ready, results):
    import logging
    logging.getLogger("asyncio").setLevel(logging.CRITICAL)
    asyncio.run(Node(cfg).run(ready, results))
