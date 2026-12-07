"""Local key store for Phase 1.

Holds versioned key-encryption keys (KEKs), the ledger head MAC key and the
commitment key. In Phase 1 this is a JSON file kept apart from the vault and
ledger (default ./.bulla/keyring.json, git-ignored). Phase 2 replaces it with a
Shamir-split root KEK unsealed into SoftHSM2; nothing outside this module reads
key bytes directly, so that swap stays local.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


class UnknownKeyVersion(LookupError):
    """Requested key version is unknown or retired."""


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _unb64(s: str) -> bytes:
    return base64.b64decode(s)


class Keyring:
    def __init__(self, path: Path, data: dict):
        self.path = path
        self._d = data

    # --- lifecycle --------------------------------------------------------
    @classmethod
    def create(cls, path: Path) -> "Keyring":
        data = {
            "format": "bulla-keyring/1",
            "active": 1,
            "keks": {"1": _b64(secrets.token_bytes(32))},
            "ledger_key": _b64(secrets.token_bytes(32)),
            "commit_key": _b64(secrets.token_bytes(32)),
        }
        kr = cls(path, data)
        kr.save()
        return kr

    @classmethod
    def load(cls, path: Path) -> "Keyring":
        return cls(path, json.loads(path.read_text(encoding="utf-8")))

    @classmethod
    def open_or_create(cls, path: Path) -> "Keyring":
        return cls.load(path) if path.exists() else cls.create(path)

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self._d, indent=2), encoding="utf-8")
        try:
            os.chmod(tmp, 0o600)  # no-op beyond read-only flag on Windows
        except OSError:
            pass
        os.replace(tmp, self.path)

    # --- KEK versions -----------------------------------------------------
    @property
    def active_version(self) -> int:
        return int(self._d["active"])

    def versions(self) -> list[int]:
        return sorted(int(v) for v in self._d["keks"])

    def kek(self, version: int) -> bytes:
        try:
            return _unb64(self._d["keks"][str(version)])
        except KeyError:
            raise UnknownKeyVersion(f"KEK version {version} is unknown or retired") from None

    def rotate(self) -> int:
        new = max(self.versions()) + 1
        self._d["keks"][str(new)] = _b64(secrets.token_bytes(32))
        self._d["active"] = new
        self.save()
        return new

    def retire(self, version: int) -> None:
        if version == self.active_version:
            raise ValueError("cannot retire the active KEK version")
        self._d["keks"].pop(str(version), None)
        self.save()

    # --- derived keys -----------------------------------------------------
    def ff1_key(self, tenant: str, version: int) -> bytes:
        """Per-tenant FF1 key derived from a KEK version with HKDF-SHA256."""
        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b"bulla/ff1/v1/" + tenant.encode(),
        ).derive(self.kek(version))

    def ledger_mac(self, data: bytes) -> str:
        return hmac.new(_unb64(self._d["ledger_key"]), data, hashlib.sha256).hexdigest()

    def commitment(self, tenant: str, value: str) -> str:
        """Keyed commitment to a value. Keyed because a plain hash of a PAN can be
        brute-forced from the small PAN space."""
        msg = len(tenant).to_bytes(2, "big") + tenant.encode() + value.encode()
        return hmac.new(_unb64(self._d["commit_key"]), msg, hashlib.sha256).hexdigest()
