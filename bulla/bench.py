"""Latency measurement on the local machine. Numbers depend on disk and CPU."""

from __future__ import annotations

import platform
import statistics
import tempfile
import time
from pathlib import Path

import json

from . import hufu, merkle
from .core import Bulla
from .kautilya import Gate, make_request

BENCH_POLICY = {"version": 1, "default": "deny", "rules": [
    {"id": "B1-bench", "effect": "allow", "roles": ["bench"], "tenants": ["demo"], "classes": ["pan"],
     "purposes": ["bench"], "max_records": 1,
     "rate": {"window_s": 60, "max_requests": 10 ** 9, "max_records": 10 ** 9}}]}


def _pct(xs: list[float], p: float) -> float:
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(round(p / 100 * (len(xs) - 1))))]


def _line(name: str, xs: list[float]) -> str:
    ms = [x * 1000 for x in xs]
    return (f"  {name:<20} n={len(ms):<5} p50={_pct(ms, 50):7.3f} ms  p95={_pct(ms, 95):7.3f} ms  "
            f"p99={_pct(ms, 99):7.3f} ms  mean={statistics.fmean(ms):7.3f} ms")


def run(n: int = 1000, durable: bool = True) -> None:
    print(f"BULLA bench  n={n}  fsync={'on' if durable else 'off'}  "
          f"python={platform.python_version()}  os={platform.system()} {platform.release()}  "
          f"cpu={platform.processor() or platform.machine()}")
    with tempfile.TemporaryDirectory(prefix="bulla-bench-", ignore_cleanup_errors=True) as d:
        home = Path(d)
        b, res = Bulla.init(home, durable=durable)
        b.close()
        shares = res.custody_shares[:3]
        core, full = [], []
        for _ in range(50):
            t0 = time.perf_counter()
            kr, _ = hufu.unseal(home, shares)
            core.append(time.perf_counter() - t0)
            kr.wipe()
            t0 = time.perf_counter()
            b = Bulla.open(home, shares, durable=durable)
            full.append(time.perf_counter() - t0)
            b.close()
        print(_line("unseal 3-of-5", core) + "   (check shares, interpolate, open keyring)")
        print(_line("unseal + open", full) + "   (plus open vault and ledger, log the unseal)")
        b = Bulla.open(home, shares, durable=durable)
        try:
            res: dict[str, list[float]] = {k: [] for k in ("tokenize vault", "detokenize vault",
                                                            "tokenize ff1", "detokenize ff1")}
            vt, ft = [], []
            for i in range(n):
                pan = f"4111{i:012d}"
                t0 = time.perf_counter(); tok, _ = b.tokenize(pan, mode="vault")
                res["tokenize vault"].append(time.perf_counter() - t0); vt.append(tok)
                t0 = time.perf_counter(); tok, _ = b.tokenize(pan, mode="ff1")
                res["tokenize ff1"].append(time.perf_counter() - t0); ft.append(tok)
            for tok in vt:
                t0 = time.perf_counter(); b.detokenize(tok)
                res["detokenize vault"].append(time.perf_counter() - t0)
            for tok in ft:
                t0 = time.perf_counter(); b.detokenize(tok)
                res["detokenize ff1"].append(time.perf_counter() - t0)
            for k, xs in res.items():
                print(_line(k, xs))
            total = sum(len(x) for x in res.values())
            spent = sum(sum(x) for x in res.values())
            print(f"  throughput (all ops, single thread, incl. ledger append): {total / spent:,.0f} ops/s")

            rep = b.ledger.verify()
            print(f"  ledger verify       entries={rep.size}  ok={rep.ok}  {rep.seconds * 1000:.1f} ms")

            size = len(b.ledger.leaves)
            idx = size // 3
            proof = merkle.inclusion_proof(idx, b.ledger.leaves)
            root = b.ledger.frontier.root()
            t0 = time.perf_counter()
            for _ in range(1000):
                merkle.verify_inclusion(idx, size, b.ledger.leaves[idx], proof, root)
            per = (time.perf_counter() - t0) / 1000
            print(f"  inclusion proof     tree={size}  hashes={len(proof)}  bytes={32 * len(proof)}  "
                  f"verify={per * 1e6:.1f} us")
            old = size // 2
            cproof = merkle.consistency_proof(old, b.ledger.leaves)
            old_root = merkle.root(b.ledger.leaves[:old])
            t0 = time.perf_counter()
            ok = merkle.verify_consistency(old, size, old_root, root, cproof)
            print(f"  consistency proof   {old}->{size}  hashes={len(cproof)}  bytes={32 * len(cproof)}  "
                  f"verify={(time.perf_counter() - t0) * 1e6:.1f} us  ok={ok}")

            t0 = time.perf_counter()
            v, k = b.rotate()
            print(f"  KEK rotation        re-wrapped {k} DEKs to v{v} in {(time.perf_counter() - t0) * 1000:.1f} ms")

            pol = home / "bench-policy.json"
            pol.write_text(json.dumps(BENCH_POLICY), encoding="utf-8")
            b.load_policy(pol)
            key = b.add_caller("bench-1", "bench", "demo")
            pans = [b.tokenize(f"5555{i:012d}", cls="pan")[0] for i in range(min(n, 200))]
            gate = Gate(b)
            reqs = [make_request("bench-1", key, "demo", "bench", [pans[i % len(pans)]]) for i in range(2 * n)]
            pure, logged = [], []
            allowed = 0
            for r in reqs[:n]:
                t0 = time.perf_counter(); d, _ = gate.decide(r)
                pure.append(time.perf_counter() - t0); allowed += d.allow
            for r in reqs[n:]:
                t0 = time.perf_counter(); d = gate.evaluate(r)
                logged.append(time.perf_counter() - t0); allowed += d.allow
            print(_line("policy decide", pure) + "   (auth, replay, rules, rate; no ledger write)")
            print(_line("policy decision", logged) + "   (same, plus the KHIPU append)")
            print(f"  policy decisions allowed: {allowed}/{2 * n}")
        finally:
            b.close()
