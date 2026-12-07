"""Unsealed keyring: the keys BULLA needs while it is running, held in memory only.

Phase 1 kept these in a plain JSON file. Phase 2 keeps them in `keyring.sealed`:

  keyring.sealed = {
    wraps: { custody:  AES-256-GCM(RK,  KDK, AAD = "bulla/kdk/v1" | "custody"  | set_id),
             recovery: AES-256-GCM(RRK, KDK, AAD = "bulla/kdk/v1" | "recovery" | set_id) },
    body:  AES-256-GCM(KDK, keyring JSON, AAD = "bulla/keyring/v2" | generation)
  }

RK and RRK exist only as Shamir shares (see hufu.py). KDK is a random keyring
data key; it lets either unseal path open and re-save the same keyring without
the other root key. The body holds the versioned KEKs, the commitment key, the
Ed25519 ledger signing key, caller API keys and the pinned policy hash.

Secrets are decoded into bytearrays so `wipe()` can zero them. That is best
effort: `cryptography` and the interpreter make their own copies, and Python
gives no way to scrub those.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

FORMAT = "bulla-keyring/2"


class UnknownKeyVersion(LookupError):
    """Requested key version is unknown or retired."""


class Sealed(RuntimeError):
    """The keyring is sealed (never unsealed, wiped, or its break-glass window expired)."""


class KeyringError(Exception):
    """The sealed keyring could not be opened with the reconstructed key."""


def enc(*fields) -> bytes:
    """Length-prefixed concatenation, so field boundaries cannot shift."""
    out = bytearray()
    for f in fields:
        b = f if isinstance(f, (bytes, bytearray)) else str(f).encode()
        out += len(b).to_bytes(4, "big") + b
    return bytes(out)


def b64(b: bytes) -> str:
    return base64.b64encode(bytes(b)).decode()


def unb64(s: str) -> bytearray:
    return bytearray(base64.b64decode(s))


def kdk_aad(set_name: str, set_id: str) -> bytes:
    return enc("bulla/kdk/v1", set_name, set_id)


def public_key_fp(pub: bytes) -> str:
    """Short fingerprint an auditor can pin: first 16 bytes of SHA-256, hex."""
    return hashlib.sha256(b"bulla/ledger-key/v1" + pub).hexdigest()[:32]


def _zero(b: bytearray | None) -> None:
    if b is not None:
        for i in range(len(b)):
            b[i] = 0


class Keyring:
    def __init__(self, path: Path, body: dict, kdk: bytearray, generation: int, *,
                 mode: str = "custody", expires_at: float | None = None, clock=time.time):
        self.path = Path(path)
        self.generation = generation
        self.mode = mode
        self.expires_at = expires_at
        self._clock = clock
        self._kdk = kdk
        self._active = int(body["active"])
        self._keks = {int(v): unb64(k) for v, k in body["keks"].items()}
        self._commit = unb64(body["commit_key"])
        self._ledger_sk = unb64(body["ledger_sk"])
        self._callers = {cid: {"role": c["role"], "tenant": c["tenant"], "key": unb64(c["key"])}
                         for cid, c in body.get("callers", {}).items()}
        self.policy_sha256: str | None = body.get("policy_sha256")
        self.firewall_sha256: str | None = body.get("firewall_sha256")
        self._signer = Ed25519PrivateKey.from_private_bytes(bytes(self._ledger_sk))
        self._wiped = False

    # --- lifecycle --------------------------------------------------------
    @classmethod
    def new(cls, path: Path) -> "Keyring":
        sk = Ed25519PrivateKey.generate().private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
        body = {"active": 1, "keks": {"1": b64(secrets.token_bytes(32))},
                "commit_key": b64(secrets.token_bytes(32)), "ledger_sk": b64(sk), "callers": {}}
        return cls(path, body, bytearray(secrets.token_bytes(32)), 0)

    @classmethod
    def open_sealed(cls, path: Path, set_name: str, set_id: str, root_key: bytes, **kw) -> "Keyring":
        f = json.loads(Path(path).read_text(encoding="utf-8"))
        if f.get("format") != FORMAT:
            raise KeyringError(f"unexpected keyring format {f.get('format')!r}")
        w = f["wraps"][set_name]
        if w["set_id"] != set_id:
            raise KeyringError(f"{set_name} shares belong to set {set_id}, keyring expects {w['set_id']}")
        try:
            kdk = bytearray(AESGCM(bytes(root_key)).decrypt(
                unb64(w["nonce"]), bytes(unb64(w["ct"])), kdk_aad(set_name, set_id)))
        except InvalidTag:
            raise KeyringError("reconstructed root key does not open the sealed keyring") from None
        gen = int(f["generation"])
        try:
            pt = AESGCM(bytes(kdk)).decrypt(unb64(f["nonce"]), bytes(unb64(f["ct"])),
                                            enc("bulla/keyring/v2", gen))
        except InvalidTag:
            _zero(kdk)
            raise KeyringError("sealed keyring body failed authentication") from None
        body = json.loads(pt)
        return cls(path, body, kdk, gen, **kw)

    def wrap_kdk(self, set_name: str, set_id: str, root_key: bytes) -> dict:
        nonce = secrets.token_bytes(12)
        ct = AESGCM(bytes(root_key)).encrypt(nonce, bytes(self._kdk), kdk_aad(set_name, set_id))
        return {"set_id": set_id, "nonce": b64(nonce), "ct": b64(ct)}

    def _body(self) -> dict:
        return {"active": self._active,
                "keks": {str(v): b64(k) for v, k in self._keks.items()},
                "commit_key": b64(self._commit), "ledger_sk": b64(self._ledger_sk),
                "callers": {cid: {"role": c["role"], "tenant": c["tenant"], "key": b64(c["key"])}
                            for cid, c in self._callers.items()},
                "policy_sha256": self.policy_sha256, "firewall_sha256": self.firewall_sha256}

    def save(self, wraps: dict | None = None) -> None:
        """Re-encrypt the body under the KDK with generation + 1. Wraps are kept."""
        self._live()
        if wraps is None:
            wraps = json.loads(self.path.read_text(encoding="utf-8"))["wraps"]
        self.generation += 1
        nonce = secrets.token_bytes(12)
        ct = AESGCM(bytes(self._kdk)).encrypt(nonce, json.dumps(self._body()).encode(),
                                              enc("bulla/keyring/v2", self.generation))
        out = {"format": FORMAT, "generation": self.generation, "wraps": wraps,
               "nonce": b64(nonce), "ct": b64(ct)}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(out, indent=2), encoding="utf-8")
        os.replace(tmp, self.path)

    def wipe(self) -> None:
        """Seal: zero every secret this object holds and refuse further use."""
        for k in self._keks.values():
            _zero(k)
        for c in self._callers.values():
            _zero(c["key"])
        _zero(self._commit)
        _zero(self._ledger_sk)
        _zero(self._kdk)
        self._keks.clear()
        self._callers.clear()
        self._signer = None
        self._wiped = True

    @property
    def sealed(self) -> bool:
        if not self._wiped and self.expires_at is not None and self._clock() >= self.expires_at:
            self.wipe()
        return self._wiped

    def _live(self) -> None:
        if self.sealed:
            why = "the session window expired" if self.expires_at is not None else "the keyring is sealed"
            raise Sealed(f"{why}; unseal again with a quorum of shares")

    # --- KEK versions -----------------------------------------------------
    @property
    def active_version(self) -> int:
        self._live()
        return self._active

    def versions(self) -> list[int]:
        self._live()
        return sorted(self._keks)

    def kek(self, version: int) -> bytes:
        self._live()
        try:
            return bytes(self._keks[int(version)])
        except KeyError:
            raise UnknownKeyVersion(f"KEK version {version} is unknown or retired") from None

    def rotate(self) -> int:
        self._live()
        new = max(self._keks) + 1
        self._keks[new] = bytearray(secrets.token_bytes(32))
        self._active = new
        self.save()
        return new

    def retire(self, version: int) -> None:
        self._live()
        if version == self._active:
            raise ValueError("cannot retire the active KEK version")
        _zero(self._keks.pop(int(version), None))
        self.save()

    # --- derived keys -----------------------------------------------------
    def ff1_key(self, tenant: str, version: int) -> bytes:
        """Per-tenant FF1 key derived from a KEK version with HKDF-SHA256."""
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                    info=b"bulla/ff1/v1/" + tenant.encode()).derive(self.kek(version))

    def commitment(self, tenant: str, value: str) -> str:
        """Keyed commitment to a value. Keyed because a plain hash of a PAN can be
        brute-forced from the small PAN space."""
        self._live()
        msg = len(tenant).to_bytes(2, "big") + tenant.encode() + value.encode()
        return hmac.new(bytes(self._commit), msg, hashlib.sha256).hexdigest()

    # --- ledger signing ---------------------------------------------------
    def sign_head(self, msg: bytes) -> str:
        self._live()
        return self._signer.sign(msg).hex()

    @property
    def ledger_public_key(self) -> bytes:
        self._live()
        return self._signer.public_key().public_bytes(serialization.Encoding.Raw,
                                                      serialization.PublicFormat.Raw)

    # --- callers and policy (KAUTILYA) ------------------------------------
    def add_caller(self, caller_id: str, role: str, tenant: str) -> bytes:
        self._live()
        key = secrets.token_bytes(32)
        self._callers[caller_id] = {"role": role, "tenant": tenant, "key": bytearray(key)}
        self.save()
        return key

    def caller(self, caller_id: str) -> dict | None:
        self._live()
        return self._callers.get(caller_id)

    def callers(self) -> dict[str, tuple[str, str]]:
        self._live()
        return {cid: (c["role"], c["tenant"]) for cid, c in self._callers.items()}

    def pin_policy(self, sha256_hex: str) -> None:
        self._live()
        self.policy_sha256 = sha256_hex
        self.save()

    def pin_firewall(self, sha256_hex: str) -> None:
        """Phase 3: the AI firewall's detection config is pinned like the policy."""
        self._live()
        self.firewall_sha256 = sha256_hex
        self.save()
