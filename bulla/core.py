"""Token core: ties the unsealed keyring, the sealed vault and the KHIPU ledger together.

A Bulla object only exists unsealed. Get one from `Bulla.init` (first run) or
`Bulla.open` (custodian quorum, or break-glass with the recovery quorum).
`seal()` logs the event and wipes the keyring.

`detokenize` here is the in-process primitive. The authorization boundary is
KAUTILYA (kautilya.Gate); the CLI only reaches detokenize through the gate.
"""

from __future__ import annotations

import base64
import json
import secrets
import time
from pathlib import Path

from . import hufu
from .ff1 import FF1, FF1Error
from .keyring import Keyring, Sealed, UnknownKeyVersion
from .khipu import Khipu
from .vault import TokenNotFound, Vault, VaultIntegrityError

ALG_VAULT = "vault/aes-256-gcm"
ALG_FF1 = "ff1/aes-256"
TOKEN_PREFIX = "tok_"


ATTEMPTS = "custody-attempts.jsonl"


class CommitmentMismatch(Exception):
    """The value that came out does not match the commitment logged when it went in."""


class KeyringRollback(Exception):
    """keyring.sealed is older than a generation the ledger has already recorded."""


def new_vault_token() -> str:
    """160 random bits. No mathematical link to the value."""
    return TOKEN_PREFIX + base64.b32encode(secrets.token_bytes(20)).decode().lower()


class Bulla:
    def __init__(self, home: Path | str, durable: bool = True, keyring: Keyring | None = None):
        if keyring is None or keyring.sealed:
            raise Sealed("BULLA is sealed: unseal with a custodian quorum (Bulla.open)")
        self.home = Path(home)
        self.home.mkdir(parents=True, exist_ok=True)
        self.keyring = keyring
        self.vault = Vault(self.home / "vault.db", self.keyring)
        self.ledger = Khipu(self.home / "khipu.jsonl", self.keyring, durable=durable)
        if keyring.generation < self.ledger.kr_gen:
            self.close()
            raise KeyringRollback(f"keyring.sealed is generation {keyring.generation}, the ledger has "
                                  f"seen generation {self.ledger.kr_gen}: an older keyring was restored")

    # --- custody lifecycle --------------------------------------------------
    @classmethod
    def init(cls, home: Path | str, t: int = 3, n: int = 5, rt: int = 4, rn: int = 5,
             durable: bool = True) -> tuple["Bulla", hufu.InitResult]:
        """Create custody (shares, sealed keyring) and write the ledger's genesis entry."""
        res = hufu.init(Path(home), t, n, rt, rn)
        b = cls(home, durable, res.keyring)
        sets = res.manifest["sets"]
        b.ledger.append("init", custody={k: sets["custody"][k] for k in ("set_id", "t", "n")},
                        recovery={k: sets["recovery"][k] for k in ("set_id", "t", "n")},
                        ledger_key_fp=res.ledger_key_fp, manifest=res.manifest_sha256,
                        kr_gen=res.keyring.generation, outcome="ok")
        return b, res

    @classmethod
    def open(cls, home: Path | str, shares: list, durable: bool = True, *, breakglass: bool = False,
             reason: str | None = None, ttl: float | None = None, clock=time.time) -> "Bulla":
        """Unseal with t custodian shares, or break-glass with the recovery quorum.
        Break-glass is written to KHIPU before this returns; if that write fails,
        the keyring is wiped and nothing is handed out."""
        home = Path(home)
        if breakglass and not (reason and reason.strip()):
            raise ValueError("break-glass needs a reason; it is written to the ledger")
        try:
            kr, used = hufu.unseal(home, [Path(p) for p in shares], breakglass=breakglass,
                                   ttl=ttl, clock=clock)
        except hufu.ShareError as exc:
            # No signing key yet, so the failure is queued and signed into KHIPU by
            # the next successful unseal.
            with open(home / ATTEMPTS, "a", encoding="utf-8") as f:
                f.write(json.dumps({"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                                    "path": "breakglass" if breakglass else "custody",
                                    "error": type(exc).__name__, "bad": exc.bad,
                                    "presented": len(shares)}) + "\n")
            raise
        try:
            b = cls(home, durable, kr)
            pending = home / ATTEMPTS
            if pending.exists():
                for line in pending.read_text(encoding="utf-8").splitlines():
                    if line.strip():
                        b.ledger.append("unseal-failed", attempt=json.loads(line), outcome="logged")
                pending.unlink()
            if breakglass:
                b.ledger.append("breakglass", custodians=used, reason=reason.strip(),
                                expires=round(kr.expires_at - clock(), 3), outcome="ok")
            else:
                b.ledger.append("unseal", custodians=used, outcome="ok")
        except BaseException:
            kr.wipe()
            raise
        return b

    def seal(self) -> None:
        """Log the seal, wipe every key from memory, close the stores."""
        if not self.keyring.sealed:
            self.ledger.append("seal", mode=self.keyring.mode, outcome="ok")
        self.close()

    def close(self) -> None:
        self.keyring.wipe()
        self.vault.close()
        self.ledger.close()

    # --- tokenize ---------------------------------------------------------
    def tokenize(self, value: str, tenant: str = "demo", mode: str = "vault",
                 cls: str = "generic", **ctx) -> tuple[str, dict]:
        """`cls` is the token class (pan, email, ...) KAUTILYA policies match on.
        `ctx` (for example via=firewall) goes into the ledger entry."""
        kv = self.keyring.active_version
        commit = self.keyring.commitment(tenant, value)
        if mode == "vault":
            token = new_vault_token()
            self.vault.seal(token, tenant, ALG_VAULT, value)
            alg = ALG_VAULT
        elif mode == "ff1":
            if not value.isdigit():
                raise FF1Error("ff1 mode takes digits only (radix 10)")
            token = FF1(self.keyring.ff1_key(tenant, kv), 10).encrypt(value, tenant.encode())
            alg = ALG_FF1
        else:
            raise ValueError(f"unknown mode {mode!r}")
        receipt = self.ledger.append("tokenize", tenant=tenant, token=token, alg=alg, kv=kv,
                                     cls=cls, commit=commit, outcome="ok", **ctx)
        return token, receipt

    # --- detokenize -------------------------------------------------------
    def detokenize(self, token: str, tenant: str = "demo", key_version: int | None = None,
                   **ctx) -> tuple[str, dict]:
        """Vault tokens carry their key version in the record. FF1 tokens cannot
        carry metadata without breaking the format, so the caller supplies the
        version (default: active). `ctx` (caller, decision seq) goes into the ledger."""
        try:
            if token.startswith(TOKEN_PREFIX):
                value, rec = self.vault.open(token, tenant)
                alg, kv = rec.alg, rec.kek_version
            else:
                if (tenant, token) not in self.ledger.commits:
                    # Refuse to act as a free FF1 decryption oracle for strings we never issued.
                    raise TokenNotFound(token)
                kv = self.keyring.active_version if key_version is None else key_version
                alg = ALG_FF1
                value = FF1(self.keyring.ff1_key(tenant, kv), 10).decrypt(token, tenant.encode())
            commit = self.keyring.commitment(tenant, value)
            expected = self.ledger.commits.get((tenant, token))
            if expected is not None and expected != commit:
                raise CommitmentMismatch(f"{token}: output does not match the tokenize commitment "
                                         f"(wrong key version for an FF1 token?)")
        except (VaultIntegrityError, TokenNotFound, UnknownKeyVersion, FF1Error, CommitmentMismatch) as exc:
            # Failures are evidence too: they go in the ledger before the error surfaces.
            self.ledger.append("detokenize", tenant=tenant, token=token, outcome=type(exc).__name__, **ctx)
            raise
        receipt = self.ledger.append("detokenize", tenant=tenant, token=token, alg=alg, kv=kv,
                                     commit=commit, outcome="ok", **ctx)
        return value, receipt

    # --- key versions -----------------------------------------------------
    def rotate(self) -> tuple[int, int]:
        """New KEK version, then re-wrap every DEK under it. Values are untouched."""
        new = self.keyring.rotate()
        n = self.vault.rewrap(new)
        self.ledger.append("rotate", kv=new, rewrapped=n, kr_gen=self.keyring.generation, outcome="ok")
        return new, n

    def retire(self, version: int) -> None:
        in_use = self.vault.count_by_version().get(version, 0)
        if in_use:
            raise ValueError(f"KEK v{version} still wraps {in_use} records; rotate first")
        self.keyring.retire(version)
        self.ledger.append("retire", kv=version, kr_gen=self.keyring.generation, outcome="ok")

    # --- KAUTILYA administration ---------------------------------------------
    def add_caller(self, caller_id: str, role: str, tenant: str) -> bytes:
        """Register an API caller. The HMAC key is stored only inside the sealed
        keyring; the returned copy is the caller's."""
        key = self.keyring.add_caller(caller_id, role, tenant)
        self.ledger.append("caller-add", caller=caller_id, role=role, tenant=tenant,
                           kr_gen=self.keyring.generation, outcome="ok")
        return key

    def load_policy(self, src: Path | str) -> str:
        """Validate a policy file, copy it into home, pin its SHA-256 in the sealed
        keyring and log it. Returns the hash."""
        import hashlib
        from .kautilya import POLICY_FILE, parse_policy
        raw = Path(src).read_bytes()
        pol = parse_policy(raw)
        digest = hashlib.sha256(raw).hexdigest()
        (self.home / POLICY_FILE).write_bytes(raw)
        self.keyring.pin_policy(digest)
        self.ledger.append("policy", sha256=digest, rules=[r["id"] for r in pol["rules"]],
                           kr_gen=self.keyring.generation, outcome="ok")
        return digest

    def load_firewall_config(self, src: Path | str) -> str:
        """Phase 3: validate an AI firewall config, copy it into home, pin its
        SHA-256 in the sealed keyring and log it. Turning a detector off is then
        a quorum operation that leaves a ledger entry."""
        import hashlib
        from .detect import CONFIG_FILE, Detector
        raw = Path(src).read_bytes()
        cfg = Detector.parse_config(raw)
        digest = hashlib.sha256(raw).hexdigest()
        (self.home / CONFIG_FILE).write_bytes(raw)
        self.keyring.pin_firewall(digest)
        self.ledger.append("firewall-config", sha256=digest, enabled=sorted(cfg["enabled"]),
                           kr_gen=self.keyring.generation, outcome="ok")
        return digest
