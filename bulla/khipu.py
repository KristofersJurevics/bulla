"""KHIPU: tamper-evident ledger of every tokenize / detokenize event.

Two structures over the same entries, the way khipu cords carried both the
individual counts and the summed totals that a supervisor could re-add:

  * a hash chain:  chain[i] = SHA-256(chain[i-1] || leaf[i])
  * an RFC 6962 Merkle tree over the leaves, for O(log n) inclusion and
    consistency proofs (receipts)

The latest tree head (size, Merkle root, chain head) is MAC'd with a ledger key
from the keyring and stored next to the log. Someone who can edit the log but
does not hold the keyring cannot produce a matching head. Phase 6 replaces
the MAC with signed tree heads co-signed by independent witnesses.

Entries never contain plaintext values. They carry a keyed commitment (HMAC)
to the value so an auditor holding the commitment key can check that a
detokenize returned the same value that was tokenized.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import merkle
from .keyring import Keyring

GENESIS = "0" * 64


def _canon(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def _chain(prev_hex: str, leaf: bytes) -> str:
    return hashlib.sha256(bytes.fromhex(prev_hex) + leaf).hexdigest()


@dataclass
class VerifyReport:
    ok: bool
    size: int
    root: str
    problems: list[str] = field(default_factory=list)
    first_bad_seq: int | None = None
    seconds: float = 0.0


class Khipu:
    def __init__(self, path: Path | str, keyring: Keyring, durable: bool = True):
        self.path = Path(path)
        self.head_path = self.path.with_name(self.path.name + ".head.json")
        self.keyring = keyring
        self.durable = durable
        self.leaves: list[bytes] = []
        self.frontier = merkle.Frontier()
        self.last_chain = GENESIS
        self.commits: dict[tuple[str, str], str] = {}  # (tenant, token) -> tokenize commitment
        self._log = None  # append handle, opened on first write
        self._head = None
        if self.path.exists():
            for line in self.path.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    e = json.loads(line)
                    # Recompute rather than trust the stored "leaf" field.
                    body = {k: v for k, v in e.items() if k not in ("leaf", "chain")}
                    lh = merkle.leaf_hash(_canon(body))
                    self.leaves.append(lh)
                    self.frontier.append(lh)
                    self.last_chain = e["chain"]
                    self._index(e)

    # --- append -----------------------------------------------------------
    def append(self, op: str, **fields) -> dict:
        body = {"seq": len(self.leaves), "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "op": op, "prev": self.last_chain, **fields}
        lh = merkle.leaf_hash(_canon(body))
        entry = {**body, "leaf": lh.hex(), "chain": _chain(self.last_chain, lh)}
        if self._log is None:
            # Handles stay open: on Windows, open/close per event costs more than the crypto.
            self._log = open(self.path, "ab")
            self._head = open(self.head_path, "r+b" if self.head_path.exists() else "w+b")
        self._log.write((json.dumps(entry, sort_keys=True) + "\n").encode())
        self._log.flush()
        if self.durable:
            os.fsync(self._log.fileno())
        self.leaves.append(lh)
        self.frontier.append(lh)
        self.last_chain = entry["chain"]
        self._index(entry)
        self._write_head()
        return {"seq": body["seq"], "leaf": lh.hex(), "size": self.frontier.size,
                "root": self.frontier.root().hex()}

    def _index(self, e: dict) -> None:
        if e.get("op") == "tokenize" and e.get("commit"):
            self.commits[(e.get("tenant"), e.get("token"))] = e["commit"]

    def _head_body(self) -> dict:
        return {"size": self.frontier.size, "root": self.frontier.root().hex(), "chain": self.last_chain}

    def _write_head(self) -> None:
        head = self._head_body()
        head["mac"] = self.keyring.ledger_mac(_canon(head))
        # Rewritten in place. A torn or stale head shows up in verify and can be
        # rebuilt from the log by someone holding the ledger key.
        self._head.seek(0)
        self._head.write(json.dumps(head).encode())
        self._head.truncate()
        self._head.flush()
        # Only the log is fsync'd. The head is derived data: after a crash it can be
        # stale (verify flags it) and is rebuilt from the durable log.

    def close(self) -> None:
        for f in (self._log, self._head):
            if f is not None:
                f.close()
        self._log = self._head = None

    def entries(self) -> list[dict]:
        if not self.path.exists():
            return []
        return [json.loads(l) for l in self.path.read_text(encoding="utf-8").splitlines() if l.strip()]

    # --- verification -----------------------------------------------------
    def verify(self) -> VerifyReport:
        t0 = time.perf_counter()
        problems: list[str] = []
        first_bad: int | None = None

        def bad(seq, msg):
            nonlocal first_bad
            problems.append(msg)
            if first_bad is None and seq is not None:
                first_bad = seq

        leaves: list[bytes] = []
        prev = GENESIS
        commits: dict[tuple[str, str], str] = {}
        lines = self.path.read_text(encoding="utf-8").splitlines() if self.path.exists() else []
        for i, line in enumerate(lines):
            try:
                e = json.loads(line)
                body = {k: v for k, v in e.items() if k not in ("leaf", "chain")}
                lh = merkle.leaf_hash(_canon(body))
            except (ValueError, TypeError, AttributeError) as exc:
                bad(i, f"line {i}: unparseable ({exc.__class__.__name__})")
                leaves.append(b"\x00" * 32)
                continue
            if e.get("seq") != i:
                bad(i, f"line {i}: seq is {e.get('seq')!r}, expected {i}")
            if lh.hex() != e.get("leaf"):
                bad(i, f"seq {i}: entry body does not match its leaf hash")
            if e.get("prev") != prev:
                bad(i, f"seq {i}: prev link broken")
            if _chain(prev, lh) != e.get("chain"):
                bad(i, f"seq {i}: chain hash mismatch")
            prev = _chain(prev, lh)
            leaves.append(lh)
            # Bulla rule: what comes out must match the commitment made on the way in.
            key = (e.get("tenant"), e.get("token"))
            if e.get("op") == "tokenize" and e.get("commit"):
                commits[key] = e["commit"]
            elif e.get("op") == "detokenize" and e.get("outcome") == "ok":
                if key in commits and commits[key] != e.get("commit"):
                    bad(i, f"seq {i}: detokenize marked ok but its commitment is missing or differs from the tokenize commitment")

        root = merkle.root(leaves)
        try:
            head = json.loads(self.head_path.read_text(encoding="utf-8"))
            mac = head.pop("mac")
            if self.keyring.ledger_mac(_canon(head)) != mac:
                bad(None, "tree head MAC invalid (head forged or ledger key changed)")
            if head.get("size") != len(leaves):
                bad(min(head.get("size", 0), len(leaves)),
                    f"tree head size {head.get('size')} != ledger size {len(leaves)} (truncation or append)")
            if head.get("root") != root.hex():
                bad(None, "Merkle root does not match the MAC'd tree head")
            if head.get("chain") != prev:
                bad(None, "chain head does not match the MAC'd tree head")
        except FileNotFoundError:
            if leaves:
                bad(None, "tree head missing")
        except (ValueError, KeyError) as exc:
            bad(None, f"tree head unreadable ({exc.__class__.__name__})")

        return VerifyReport(not problems, len(leaves), root.hex(), problems, first_bad,
                            time.perf_counter() - t0)

    # --- receipts ---------------------------------------------------------
    def inclusion(self, seq: int, size: int | None = None) -> list[str]:
        n = len(self.leaves) if size is None else size
        return [h.hex() for h in merkle.inclusion_proof(seq, self.leaves[:n])]

    def check_receipt(self, receipt: dict) -> bool:
        """A receipt is the client's half of the tally: (seq, leaf, size, root).
        Valid if the leaf is in the tree it names and today's tree extends that
        tree without rewriting it."""
        seq, size = receipt["seq"], receipt["size"]
        if size > len(self.leaves):
            return False
        old_root = bytes.fromhex(receipt["root"])
        incl = [bytes.fromhex(h) for h in self.inclusion(seq, size)]
        if not merkle.verify_inclusion(seq, size, bytes.fromhex(receipt["leaf"]), incl, old_root):
            return False
        cons = merkle.consistency_proof(size, self.leaves)
        return merkle.verify_consistency(size, len(self.leaves), old_root, self.frontier.root(), cons)
