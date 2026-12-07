"""Token core: ties the keyring, the sealed vault and the KHIPU ledger together."""

from __future__ import annotations

import base64
import secrets
from pathlib import Path

from .ff1 import FF1, FF1Error
from .keyring import Keyring, UnknownKeyVersion
from .khipu import Khipu
from .vault import TokenNotFound, Vault, VaultIntegrityError

ALG_VAULT = "vault/aes-256-gcm"
ALG_FF1 = "ff1/aes-256"
TOKEN_PREFIX = "tok_"


class CommitmentMismatch(Exception):
    """The value that came out does not match the commitment logged when it went in."""


def new_vault_token() -> str:
    """160 random bits. No mathematical link to the value."""
    return TOKEN_PREFIX + base64.b32encode(secrets.token_bytes(20)).decode().lower()


class Bulla:
    def __init__(self, home: Path | str, durable: bool = True):
        self.home = Path(home)
        self.home.mkdir(parents=True, exist_ok=True)
        self.keyring = Keyring.open_or_create(self.home / "keyring.json")
        self.vault = Vault(self.home / "vault.db", self.keyring)
        self.ledger = Khipu(self.home / "khipu.jsonl", self.keyring, durable=durable)

    def close(self) -> None:
        self.vault.close()
        self.ledger.close()

    # --- tokenize ---------------------------------------------------------
    def tokenize(self, value: str, tenant: str = "demo", mode: str = "vault") -> tuple[str, dict]:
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
                                     commit=commit, outcome="ok")
        return token, receipt

    # --- detokenize -------------------------------------------------------
    def detokenize(self, token: str, tenant: str = "demo", key_version: int | None = None) -> tuple[str, dict]:
        """Vault tokens carry their key version in the record. FF1 tokens cannot
        carry metadata without breaking the format, so the caller supplies the
        version (default: active)."""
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
            self.ledger.append("detokenize", tenant=tenant, token=token, outcome=type(exc).__name__)
            raise
        receipt = self.ledger.append("detokenize", tenant=tenant, token=token, alg=alg, kv=kv,
                                     commit=commit, outcome="ok")
        return value, receipt

    # --- key versions -----------------------------------------------------
    def rotate(self) -> tuple[int, int]:
        """New KEK version, then re-wrap every DEK under it. Values are untouched."""
        new = self.keyring.rotate()
        n = self.vault.rewrap(new)
        self.ledger.append("rotate", kv=new, rewrapped=n, outcome="ok")
        return new, n

    def retire(self, version: int) -> None:
        in_use = self.vault.count_by_version().get(version, 0)
        if in_use:
            raise ValueError(f"KEK v{version} still wraps {in_use} records; rotate first")
        self.keyring.retire(version)
        self.ledger.append("retire", kv=version, outcome="ok")
