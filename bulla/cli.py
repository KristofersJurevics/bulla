"""python -m bulla <command>

Custody:   init | status | unseal (interactive session) | seal
Data:      tokenize | detokenize (through KAUTILYA) | verify (public key only)
Keys:      rotate | retire
Policy:    caller-add | policy-load
AI:        firewall-load | redact | ingest | ask | gateway | eval-ai
Other:     demo | bench

Commands that need keys take --share PATH (repeat it t times) or BULLA_SHARES
(paths joined with the OS path separator). One-shot commands unseal, run and
seal in the same process. `unseal` keeps the keys in memory for a session that
reads commands from stdin until `seal` or end of input.
"""

from __future__ import annotations

import argparse
import json
import os
import shlex
import sys
from pathlib import Path

from . import hufu
from .core import Bulla, CommitmentMismatch, KeyringRollback
from .ff1 import FF1Error
from .kautilya import Gate, PolicyError, approve, load_key_file, make_request, write_key_file
from .keyring import KeyringError, Sealed, UnknownKeyVersion, public_key_fp
from .khipu import Khipu
from .vault import TokenNotFound, VaultIntegrityError

NEEDS_KEYS = {"tokenize", "detokenize", "rotate", "retire", "caller-add", "policy-load",
              "firewall-load", "redact", "ingest", "ask", "gateway"}
SESSION_CMDS = (NEEDS_KEYS - {"gateway"}) | {"verify", "status", "seal"}


def _home(args) -> Path:
    return Path(args.home or os.environ.get("BULLA_HOME") or ".bulla")


def _shares(args) -> list[Path]:
    s = list(args.share or [])
    if not s and os.environ.get("BULLA_SHARES"):
        s = [p for p in os.environ["BULLA_SHARES"].split(os.pathsep) if p]
    return [Path(p) for p in s]


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="bulla", description="Offline tokenization with split key custody, "
                                 "a detokenization policy engine and a tamper-evident ledger.")
    ap.add_argument("--home", help="state directory (default $BULLA_HOME or ./.bulla)")
    ap.add_argument("--share", action="append", help="custodian share file (repeat t times)")
    ap.add_argument("--breakglass", action="store_true", help="unseal with the recovery quorum instead")
    ap.add_argument("--reason", help="required with --breakglass; written to the ledger")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("init", help="create custody: split root keys into share files")
    p.add_argument("-t", "--threshold", type=int, default=3)
    p.add_argument("-n", "--custodians", type=int, default=5)
    p.add_argument("--recovery-threshold", type=int, default=4)
    p.add_argument("--recovery-custodians", type=int, default=5)

    sub.add_parser("status", help="custody and ledger summary (no shares needed)")
    sub.add_parser("unseal", help="unseal and read commands from stdin until 'seal'")
    sub.add_parser("seal", help="inside a session: log the seal and wipe keys")

    p = sub.add_parser("tokenize", help="tokenize a value")
    p.add_argument("value")
    p.add_argument("--tenant", default="demo")
    p.add_argument("--mode", choices=["vault", "ff1"], default="vault",
                   help="vault = random token (default); ff1 = format-preserving, digits only")
    p.add_argument("--class", dest="cls", default="generic", help="token class for policy (pan, email, ...)")

    p = sub.add_parser("detokenize", help="signed request through the KAUTILYA policy gate")
    p.add_argument("tokens", nargs="+")
    p.add_argument("--tenant", default="demo")
    p.add_argument("--caller", required=True)
    p.add_argument("--purpose", required=True)
    p.add_argument("--key", help="caller key file (default <home>/callers/<caller>.key)")
    p.add_argument("--approver-key", help="second person's key file, for two-person rules")

    p = sub.add_parser("verify", help="verify the KHIPU ledger with the public key")
    p.add_argument("--receipt", help="receipt JSON returned by tokenize/detokenize")
    p.add_argument("--pin", help="ledger key fingerprint recorded out of band")

    sub.add_parser("rotate", help="new KEK version, re-wrap all DEKs")
    p = sub.add_parser("retire", help="delete an unused KEK version")
    p.add_argument("version", type=int)

    p = sub.add_parser("caller-add", help="register an API caller; writes its key file")
    p.add_argument("caller")
    p.add_argument("--role", required=True)
    p.add_argument("--tenant", required=True)

    p = sub.add_parser("policy-load", help="validate, pin and log a policy file")
    p.add_argument("file")

    p = sub.add_parser("firewall-load", help="validate, pin and log an AI firewall config")
    p.add_argument("file")

    p = sub.add_parser("redact", help="tokenize sensitive values in text (stdin if no text)")
    p.add_argument("text", nargs="?")
    p.add_argument("--tenant", default="demo")

    p = sub.add_parser("ingest", help="tokenize documents, then chunk them into the local RAG index")
    p.add_argument("files", nargs="+")
    p.add_argument("--tenant", required=True)
    p.add_argument("--index", help="index file (default <home>/rag-index.json)")

    p = sub.add_parser("ask", help="RAG question through the firewall (offline mock model by default)")
    p.add_argument("question")
    p.add_argument("--caller", required=True)
    p.add_argument("--purpose", required=True)
    p.add_argument("--detokenize", action="store_true", help="ask KAUTILYA to reveal tokens in the answer")
    p.add_argument("--index")
    p.add_argument("-k", type=int, default=3)
    p.add_argument("--upstream-url", help="OpenAI-compatible base URL (default: offline mock model)")
    p.add_argument("--upstream-key-env", help="environment variable holding the upstream API key")

    p = sub.add_parser("gateway", help="run the HTTP gateway until interrupted, then seal")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8088)
    p.add_argument("--upstream-url", help="OpenAI-compatible base URL (default: offline mock model)")
    p.add_argument("--upstream-key-env", help="environment variable holding the upstream API key")

    p = sub.add_parser("eval-ai", help="AI firewall evaluation on a synthetic corpus (temp dir, offline)")
    p.add_argument("--docs", type=int, default=400)
    p.add_argument("--seed", type=int, default=1177)
    p.add_argument("--runs", type=int, default=200, help="latency samples for 1 KB prompts")
    p.add_argument("--json", help="also write the full report here")

    p = sub.add_parser("demo", help="run the attack demo in a temp directory")
    p.add_argument("--keep", help="run in this directory and keep it")

    p = sub.add_parser("bench", help="measure latency on this machine")
    p.add_argument("-n", type=int, default=1000)
    p.add_argument("--no-fsync", action="store_true")
    return ap


def _err(msg: str) -> None:
    print(f"error: {msg}", file=sys.stderr)


def _verify(home: Path, args) -> int:
    man = hufu.load_manifest(home)
    led = Khipu(home / "khipu.jsonl", public_key=bytes.fromhex(man["ledger_public_key"]))
    rep = led.verify(pinned_fp=args.pin)
    out = {"ok": rep.ok, "entries": rep.size, "root": rep.root, "ledger_key_fp": man["ledger_key_fp"],
           "first_bad_seq": rep.first_bad_seq, "problems": rep.problems, "ms": round(rep.seconds * 1000, 2)}
    if args.receipt:
        out["receipt_ok"] = led.check_receipt(json.loads(args.receipt))
    print(json.dumps(out, indent=2))
    return 0 if rep.ok and out.get("receipt_ok", True) else 1


def _status(home: Path) -> int:
    man = hufu.load_manifest(home)
    kr = json.loads((home / hufu.KEYRING).read_text(encoding="utf-8"))
    led = Khipu(home / "khipu.jsonl", public_key=bytes.fromhex(man["ledger_public_key"]))
    print(json.dumps({"custody": {k: man["sets"]["custody"][k] for k in ("set_id", "t", "n")},
                      "recovery": {k: man["sets"]["recovery"][k] for k in ("set_id", "t", "n")},
                      "ledger_key_fp": man["ledger_key_fp"], "keyring_generation": kr["generation"],
                      "ledger_entries": len(led.leaves)}, indent=2))
    return 0


def run_command(args, b: Bulla) -> int:
    """Commands that need an unsealed Bulla."""
    if args.cmd == "tokenize":
        try:
            token, receipt = b.tokenize(args.value, args.tenant, args.mode, args.cls)
        except FF1Error as exc:
            _err(str(exc))
            return 2
        print(json.dumps({"token": token, "receipt": receipt}))
    elif args.cmd == "detokenize":
        try:
            caller, key = load_key_file(Path(args.key) if args.key else b.home / "callers" / f"{args.caller}.key")
        except (OSError, ValueError, KeyError) as exc:
            _err(f"cannot read caller key file ({exc.__class__.__name__})")
            return 2
        if caller != args.caller:
            _err(f"key file belongs to {caller!r}, not {args.caller!r}")
            return 2
        req = make_request(caller, key, args.tenant, args.purpose, args.tokens)
        if args.approver_key:
            who, akey = load_key_file(Path(args.approver_key))
            req = approve(req, who, akey)
        d = Gate(b).detokenize(req)
        print(json.dumps({"decision": {"allow": d.allow, "rule": d.rule, "reason": d.reason, "seq": d.seq},
                          "values": d.values}))
        if not d.allow:
            return 3
        return 2 if any(isinstance(v, dict) for v in d.values.values()) else 0
    elif args.cmd == "rotate":
        v, n = b.rotate()
        print(json.dumps({"active_version": v, "rewrapped": n}))
    elif args.cmd == "retire":
        try:
            b.retire(args.version)
        except ValueError as exc:
            _err(str(exc))
            return 2
        print(json.dumps({"retired": args.version}))
    elif args.cmd == "caller-add":
        key = b.add_caller(args.caller, args.role, args.tenant)
        path = b.home / "callers" / f"{args.caller}.key"
        write_key_file(path, args.caller, key)
        print(json.dumps({"caller": args.caller, "role": args.role, "tenant": args.tenant, "key_file": str(path)}))
    elif args.cmd == "policy-load":
        try:
            digest = b.load_policy(args.file)
        except (OSError, PolicyError) as exc:
            _err(str(exc))
            return 2
        print(json.dumps({"policy_sha256": digest}))
    elif args.cmd in ("firewall-load", "redact", "ingest", "ask", "gateway"):
        return _ai_command(args, b)
    return 0


def _upstream(args):
    from .firewall import HTTPUpstream, MockLLM
    if getattr(args, "upstream_url", None):
        return HTTPUpstream(args.upstream_url, args.upstream_key_env)
    return MockLLM()


def _ai_command(args, b: Bulla) -> int:
    from .detect import ConfigError
    from .firewall import Firewall, FirewallError
    from . import rag
    if args.cmd == "firewall-load":
        try:
            digest = b.load_firewall_config(args.file)
        except (OSError, ConfigError) as exc:
            _err(str(exc))
            return 2
        print(json.dumps({"firewall_sha256": digest}))
        return 0
    try:
        fw = Firewall(b, upstream=_upstream(args))
    except FirewallError as exc:
        _err(str(exc))
        return 2
    if args.cmd == "redact":
        text = args.text if args.text is not None else sys.stdin.read()
        r = fw.redact(text, args.tenant, "cli")
        print(json.dumps({"text": r.text, "entities": [{"type": e["type"], "surface": e["surface"]}
                                                       for e in r.entities], "new_tokens": r.new_tokens}))
    elif args.cmd == "ingest":
        idx = rag.Index(Path(args.index) if args.index else b.home / "rag-index.json")
        docs = [(Path(f).name, Path(f).read_text(encoding="utf-8")) for f in args.files]
        print(json.dumps(rag.ingest(fw, idx, docs, args.tenant)))
    elif args.cmd == "ask":
        idx = rag.Index(Path(args.index) if args.index else b.home / "rag-index.json")
        try:
            r = rag.ask(fw, idx, args.caller, args.purpose, args.question, k=args.k, detokenize=args.detokenize)
        except FirewallError as exc:
            _err(str(exc))
            return 2
        print(json.dumps({"answer": r["choices"][0]["message"].get("content"), "retrieved": r["retrieved"],
                          "bulla": r["bulla"]}))
    elif args.cmd == "gateway":
        from .gateway import Gateway, make_server
        srv = make_server(Gateway(fw), args.host, args.port)
        print(json.dumps({"listening": f"http://{args.host}:{srv.server_address[1]}",
                          "upstream": fw.upstream.name}), flush=True)
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            srv.server_close()
    return 0


def _open(home: Path, args) -> Bulla | None:
    try:
        return Bulla.open(home, _shares(args), breakglass=args.breakglass, reason=args.reason)
    except (hufu.ShareError, KeyringError, KeyringRollback, ValueError, FileNotFoundError) as exc:
        _err(f"{type(exc).__name__}: {exc}")
        return None


def _session(home: Path, args, ap: argparse.ArgumentParser) -> int:
    b = _open(home, args)
    if b is None:
        return 2
    tty = sys.stdin.isatty()
    print(json.dumps({"unsealed": True, "mode": b.keyring.mode}), flush=True)
    rc = 0
    try:
        while True:
            if tty:
                print("bulla> ", end="", flush=True)
            line = sys.stdin.readline()
            if not line:
                break
            words = [w.strip("'\"") for w in shlex.split(line, posix=False)]
            if not words or words[0].startswith("#"):
                continue
            try:
                sargs = ap.parse_args(words)
            except SystemExit:
                continue
            if sargs.cmd == "seal":
                break
            if sargs.cmd not in SESSION_CMDS:
                _err(f"{sargs.cmd} is not available inside a session")
                continue
            try:
                if sargs.cmd == "verify":
                    rc = _verify(home, sargs)
                elif sargs.cmd == "status":
                    rc = _status(home)
                else:
                    rc = run_command(sargs, b)
            except Sealed as exc:
                _err(f"Sealed: {exc}")
                return 2
            sys.stdout.flush()
    finally:
        b.seal()
        print(json.dumps({"sealed": True}), flush=True)
    return rc


def main(argv: list[str] | None = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)

    if args.cmd == "demo":
        from . import demo
        return demo.run(Path(args.keep) if args.keep else None)
    if args.cmd == "eval-ai":
        from . import evalai
        return evalai.run(args.docs, args.seed, args.runs, args.json)
    if args.cmd == "bench":
        from . import bench
        bench.run(args.n, durable=not args.no_fsync)
        return 0

    home = _home(args)
    if args.cmd == "init":
        try:
            b, res = Bulla.init(home, args.threshold, args.custodians,
                                args.recovery_threshold, args.recovery_custodians)
        except (FileExistsError, ValueError) as exc:
            _err(str(exc))
            return 2
        b.seal()
        print(json.dumps({"custody": f"{args.threshold}-of-{args.custodians}",
                          "recovery": f"{args.recovery_threshold}-of-{args.recovery_custodians}",
                          "custodian_shares": [str(p) for p in res.custody_shares],
                          "recovery_shares": [str(p) for p in res.recovery_shares],
                          "ledger_key_fp": res.ledger_key_fp,
                          "next": "hand each share file to its custodian and delete the local copy; "
                                  "record ledger_key_fp somewhere the host cannot edit"}, indent=2))
        return 0
    if not (home / hufu.MANIFEST).exists():
        _err(f"no custody at {home}; run `bulla init` first")
        return 2
    if args.cmd == "status":
        return _status(home)
    if args.cmd == "verify":
        return _verify(home, args)
    if args.cmd == "seal":
        print(json.dumps({"sealed": True, "note": "one-shot commands seal on exit; nothing held"}))
        return 0
    if args.cmd == "unseal":
        return _session(home, args, ap)

    b = _open(home, args)
    if b is None:
        return 2
    try:
        return run_command(args, b)
    except (VaultIntegrityError, TokenNotFound, UnknownKeyVersion, CommitmentMismatch, Sealed) as exc:
        _err(f"{type(exc).__name__}: {exc}")
        return 2
    finally:
        b.seal()
