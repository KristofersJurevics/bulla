"""python -m bulla tokenize|detokenize|verify|rotate|retire|demo|bench"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .core import Bulla, CommitmentMismatch
from .ff1 import FF1Error
from .keyring import UnknownKeyVersion
from .vault import TokenNotFound, VaultIntegrityError


def _home(args) -> Path:
    return Path(args.home or os.environ.get("BULLA_HOME") or ".bulla")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="bulla", description="Offline tokenization with a sealed vault and a tamper-evident ledger.")
    ap.add_argument("--home", help="state directory (default $BULLA_HOME or ./.bulla)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("tokenize", help="tokenize a value")
    p.add_argument("value")
    p.add_argument("--tenant", default="demo")
    p.add_argument("--mode", choices=["vault", "ff1"], default="vault",
                   help="vault = random token (default); ff1 = format-preserving, digits only")

    p = sub.add_parser("detokenize", help="recover a value from a token")
    p.add_argument("token")
    p.add_argument("--tenant", default="demo")
    p.add_argument("--key-version", type=int, help="FF1 tokens only (vault tokens carry it)")

    p = sub.add_parser("verify", help="verify the KHIPU ledger, optionally a receipt")
    p.add_argument("--receipt", help="receipt JSON returned by tokenize/detokenize")

    sub.add_parser("rotate", help="new KEK version, re-wrap all DEKs")
    p = sub.add_parser("retire", help="delete an unused KEK version")
    p.add_argument("version", type=int)

    p = sub.add_parser("demo", help="run the tamper demo in a temp directory")
    p.add_argument("--keep", help="run in this directory and keep it")

    p = sub.add_parser("bench", help="measure latency on this machine")
    p.add_argument("-n", type=int, default=1000)
    p.add_argument("--no-fsync", action="store_true")

    args = ap.parse_args(argv)

    if args.cmd == "demo":
        from . import demo
        return demo.run(Path(args.keep) if args.keep else None)
    if args.cmd == "bench":
        from . import bench
        bench.run(args.n, durable=not args.no_fsync)
        return 0

    b = Bulla(_home(args))
    try:
        if args.cmd == "tokenize":
            try:
                token, receipt = b.tokenize(args.value, args.tenant, args.mode)
            except FF1Error as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 2
            print(json.dumps({"token": token, "receipt": receipt}))
        elif args.cmd == "detokenize":
            try:
                value, receipt = b.detokenize(args.token, args.tenant, args.key_version)
            except (VaultIntegrityError, TokenNotFound, UnknownKeyVersion, FF1Error, CommitmentMismatch) as exc:
                print(f"error: {type(exc).__name__}: {exc}", file=sys.stderr)
                return 2
            print(json.dumps({"value": value, "receipt": receipt}))
        elif args.cmd == "verify":
            rep = b.ledger.verify()
            out = {"ok": rep.ok, "entries": rep.size, "root": rep.root,
                   "first_bad_seq": rep.first_bad_seq, "problems": rep.problems,
                   "ms": round(rep.seconds * 1000, 2)}
            if args.receipt:
                out["receipt_ok"] = b.ledger.check_receipt(json.loads(args.receipt))
            print(json.dumps(out, indent=2))
            return 0 if rep.ok and out.get("receipt_ok", True) else 1
        elif args.cmd == "rotate":
            v, n = b.rotate()
            print(json.dumps({"active_version": v, "rewrapped": n}))
        elif args.cmd == "retire":
            try:
                b.retire(args.version)
            except ValueError as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 2
            print(json.dumps({"retired": args.version}))
    finally:
        b.close()
    return 0
