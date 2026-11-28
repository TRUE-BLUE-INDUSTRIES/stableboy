"""Local keystore for one-time signing keys.

Keys are the only secret in the system. They live in a separate JSON file from
the receipt chain so a verifier can be given the chain alone. The keystore
tracks which keys are spent, which gives a second layer of replay protection
on the issuing side.

This is a local reference implementation, not a KMS: no encryption at rest,
no HSM, no rotation policy. See SECURITY.md.
"""
from __future__ import annotations

import json
from pathlib import Path

from .lamport import KeyPair, SignatureError


class KeystoreError(ValueError):
    """Raised for a corrupt or unusable keystore."""


class Keystore:
    def __init__(self, keys: list | None = None):
        self._keys: list = list(keys or [])

    def __len__(self) -> int:
        return len(self._keys)

    @classmethod
    def create(cls, count: int = 4) -> "Keystore":
        if not isinstance(count, int) or count < 1 or count > 256:
            raise KeystoreError("count must be between 1 and 256")
        return cls([KeyPair.generate() for _ in range(count)])

    def unspent(self) -> list:
        return [k for k in self._keys if not k.used]

    def take(self) -> KeyPair:
        """Return the next unused key (does not mark it used; signing does)."""
        for key in self._keys:
            if not key.used:
                return key
        raise KeystoreError("no unspent one-time keys left; extend the keystore")

    def next_pair(self) -> tuple:
        """Return ``(signing_key, next_key)`` for the next receipt.

        The chain embeds ``next_key``'s public half in the receipt it signs
        with ``signing_key``, so the following receipt must be signed by that
        exact key. Returning the pair from the keystore keeps those two in
        sync; signing consumes only ``signing_key``.
        """
        unspent = self.unspent()
        if len(unspent) < 2:
            self.extend(2)
            unspent = self.unspent()
        return unspent[0], unspent[1]

    def extend(self, count: int = 4) -> None:
        for _ in range(count):
            self._keys.append(KeyPair.generate())

    def to_dict(self) -> dict:
        return {"version": "1", "algorithm": "lamport-sha256-256",
                "keys": [k.private_dict() for k in self._keys]}

    def save(self, path) -> None:
        p = Path(path)
        p.write_text(json.dumps(self.to_dict(), separators=(",", ":")), encoding="utf-8")
        # Best-effort owner-only on POSIX; Windows uses ACLs and ignores bits.
        try:
            import os
            if os.name == "posix":
                os.chmod(p, 0o600)
        except OSError:
            pass

    @classmethod
    def from_dict(cls, data: dict) -> "Keystore":
        if not isinstance(data, dict) or data.get("version") != "1":
            raise KeystoreError("unsupported keystore version")
        raw = data.get("keys")
        if not isinstance(raw, list) or not raw:
            raise KeystoreError("keystore has no keys")
        try:
            return cls([KeyPair.from_private_dict(k) for k in raw])
        except (SignatureError, ValueError, TypeError) as exc:
            raise KeystoreError(f"corrupt keystore: {exc}") from exc

    @classmethod
    def load(cls, path) -> "Keystore":
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise KeystoreError(f"cannot read keystore: {exc}") from exc
        return cls.from_dict(data)
