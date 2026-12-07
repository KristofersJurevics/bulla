"""Sealed vault: each value is an AES-256-GCM envelope (the bulla).

Per record:
  DEK        = 32 random bytes, used once for this record
  ciphertext = AES-256-GCM(DEK, nonce, value,  AAD = data_aad(token, tenant, alg))
  wrapped    = AES-256-GCM(KEK[v], wnonce, DEK, AAD = wrap_aad(token, tenant, v))

The GCM tag is the unbroken clay. Moving a ciphertext or wrapped DEK to another
row, changing the tenant column, or editing the key-version column all break a
tag, because those fields are inside the AAD.

The key version sits in the wrap AAD and not the data AAD on purpose: rotating
the KEK then re-wraps 32-byte DEKs and never decrypts or re-encrypts a stored
value.
"""

from __future__ import annotations

import secrets
import sqlite3
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .keyring import Keyring

SCHEMA = """
CREATE TABLE IF NOT EXISTS records (
    token        TEXT PRIMARY KEY,
    tenant       TEXT NOT NULL,
    alg          TEXT NOT NULL,
    kek_version  INTEGER NOT NULL,
    wrap_nonce   BLOB NOT NULL,
    wrapped_dek  BLOB NOT NULL,
    nonce        BLOB NOT NULL,
    ciphertext   BLOB NOT NULL
);
"""


class VaultIntegrityError(Exception):
    """A record failed authentication: tampered, moved, or wrong key/tenant."""


class TokenNotFound(LookupError):
    pass


def _enc(*fields) -> bytes:
    out = bytearray()
    for f in fields:
        b = str(f).encode()
        out += len(b).to_bytes(4, "big") + b
    return bytes(out)


def data_aad(token: str, tenant: str, alg: str) -> bytes:
    return _enc("bulla/data/v1", token, tenant, alg)


def wrap_aad(token: str, tenant: str, kek_version: int) -> bytes:
    return _enc("bulla/wrap/v1", token, tenant, kek_version)


@dataclass
class Record:
    token: str
    tenant: str
    alg: str
    kek_version: int
    wrap_nonce: bytes
    wrapped_dek: bytes
    nonce: bytes
    ciphertext: bytes


class Vault:
    def __init__(self, path: Path | str, keyring: Keyring):
        self.keyring = keyring
        # check_same_thread off for the Phase 3 gateway, which serves requests on
        # worker threads but runs every vault call under one lock.
        self.db = sqlite3.connect(str(path), check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)

    def close(self) -> None:
        self.db.close()

    # --- seal / open ------------------------------------------------------
    def seal(self, token: str, tenant: str, alg: str, value: str) -> Record:
        v = self.keyring.active_version
        dek = AESGCM.generate_key(bit_length=256)
        nonce, wnonce = secrets.token_bytes(12), secrets.token_bytes(12)
        ct = AESGCM(dek).encrypt(nonce, value.encode(), data_aad(token, tenant, alg))
        wrapped = AESGCM(self.keyring.kek(v)).encrypt(wnonce, dek, wrap_aad(token, tenant, v))
        rec = Record(token, tenant, alg, v, wnonce, wrapped, nonce, ct)
        with self.db:
            self.db.execute(
                "INSERT INTO records VALUES (?,?,?,?,?,?,?,?)",
                (rec.token, rec.tenant, rec.alg, rec.kek_version, rec.wrap_nonce,
                 rec.wrapped_dek, rec.nonce, rec.ciphertext),
            )
        return rec

    def get(self, token: str, tenant: str) -> Record:
        row = self.db.execute(
            "SELECT * FROM records WHERE token=? AND tenant=?", (token, tenant)
        ).fetchone()
        if row is None:
            raise TokenNotFound(token)
        return Record(*row)

    def _unwrap(self, rec: Record, tenant: str) -> bytes:
        kek = self.keyring.kek(rec.kek_version)
        try:
            return AESGCM(kek).decrypt(rec.wrap_nonce, rec.wrapped_dek,
                                       wrap_aad(rec.token, tenant, rec.kek_version))
        except InvalidTag:
            raise VaultIntegrityError(f"wrapped DEK failed authentication for {rec.token}") from None

    def open_record(self, rec: Record, tenant: str) -> str:
        """Unseal a record. `tenant` is the caller's tenant, not the stored column."""
        dek = self._unwrap(rec, tenant)
        try:
            pt = AESGCM(dek).decrypt(rec.nonce, rec.ciphertext, data_aad(rec.token, tenant, rec.alg))
        except InvalidTag:
            raise VaultIntegrityError(f"ciphertext failed authentication for {rec.token}") from None
        return pt.decode()

    def open(self, token: str, tenant: str) -> tuple[str, Record]:
        rec = self.get(token, tenant)
        return self.open_record(rec, tenant), rec

    # --- key version handling ---------------------------------------------
    def rewrap(self, to_version: int | None = None) -> int:
        """Re-wrap every DEK not already under `to_version` (default: active).
        Values are never decrypted. Returns the number of records re-wrapped."""
        to_v = self.keyring.active_version if to_version is None else to_version
        new_kek = AESGCM(self.keyring.kek(to_v))
        rows = self.db.execute("SELECT * FROM records WHERE kek_version != ?", (to_v,)).fetchall()
        updates = []
        for row in rows:
            rec = Record(*row)
            dek = self._unwrap(rec, rec.tenant)
            wn = secrets.token_bytes(12)
            updates.append((to_v, wn, new_kek.encrypt(wn, dek, wrap_aad(rec.token, rec.tenant, to_v)), rec.token))
        with self.db:
            self.db.executemany(
                "UPDATE records SET kek_version=?, wrap_nonce=?, wrapped_dek=? WHERE token=?", updates
            )
        return len(updates)

    def count_by_version(self) -> dict[int, int]:
        return dict(self.db.execute("SELECT kek_version, COUNT(*) FROM records GROUP BY kek_version"))

    def tokens(self) -> list[str]:
        return [r[0] for r in self.db.execute("SELECT token FROM records ORDER BY rowid")]
