"""Lamport one-time signatures, implemented with only SHA-256 and stdlib.

Why this is here
----------------
An autonomous agent that commits to an economic action needs a signature a
counterparty can verify *offline*, years later, without calling home, without
a certificate authority, and ideally without assuming elliptic-curve
cryptography survives a large quantum computer. Lamport's 1979 one-time
signature scheme is built purely from a hash function: if SHA-256 still
resists preimages, the signature still holds. There are no curves, no
libraries, and no network.

The trade-off is honest and unavoidable: **a key signs exactly one message,
once**. Keys are single-use and bulky (256 pairs of 32-byte values). This
module enforces single use with an explicit ``used`` flag, and the receipt
chain commits to the *next* public key in every receipt so a spent key
cannot be swapped in later.

This is a research-grade implementation of a textbook scheme, not a
production KMS. See SECURITY.md.
"""
from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass, field
from typing import Any

from .canonical import CanonicalError, canonical_json

BITS = 256  # SHA-256 digest length in bits
SECRET_BYTES = 32


class SignatureError(ValueError):
    """Raised for invalid keys, signatures, or attempts to reuse a key."""


def _h(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _bits_of_digest(digest: bytes) -> list:
    if len(digest) * 8 != BITS:
        raise SignatureError("digest must be 32 bytes")
    return [(digest[i // 8] >> (7 - (i % 8))) & 1 for i in range(BITS)]


@dataclass
class KeyPair:
    """A single-use Lamport key pair. Hex-encoded so it serializes cleanly."""
    public: list = field(default_factory=list)   # 256 x [hex, hex]
    private: list = field(default_factory=list)  # 256 x [hex, hex]
    used: bool = False

    @classmethod
    def generate(cls) -> "KeyPair":
        private, public = [], []
        for _ in range(BITS):
            a = secrets.token_bytes(SECRET_BYTES)
            b = secrets.token_bytes(SECRET_BYTES)
            private.append([a.hex(), b.hex()])
            public.append([_h(a).hex(), _h(b).hex()])
        return cls(public=public, private=private)

    def public_dict(self) -> dict:
        """The public half only — safe to embed in a receipt."""
        return {"algorithm": "lamport-sha256-256", "bits": BITS,
                "pairs": self.public}

    def private_dict(self) -> dict:
        # Spent keys are persisted as a tombstone: the secret material is
        # discarded, but the "used" flag survives so replay protection holds
        # across save/load cycles.
        if self.used:
            return {"algorithm": "lamport-sha256-256", "bits": BITS,
                    "pairs": None, "used": True}
        return {"algorithm": "lamport-sha256-256", "bits": BITS,
                "pairs": self.private, "used": False}

    @classmethod
    def from_private_dict(cls, data: dict) -> "KeyPair":
        if not isinstance(data, dict) or data.get("bits") != BITS:
            raise SignatureError("invalid private key")
        if data.get("used") and data.get("pairs") is None:
            return cls(public=[], private=[], used=True)
        pairs = data.get("pairs")
        if not isinstance(pairs, list) or len(pairs) != BITS:
            raise SignatureError("private key must have 256 pairs")
        priv = []
        pub = []
        for pair in pairs:
            if not isinstance(pair, list) or len(pair) != 2:
                raise SignatureError("malformed key pair")
            a, b = bytes.fromhex(pair[0]), bytes.fromhex(pair[1])
            priv.append([a.hex(), b.hex()])
            pub.append([_h(a).hex(), _h(b).hex()])
        return cls(public=pub, private=priv, used=bool(data.get("used", False)))


def sign(keypair: KeyPair, payload: Any) -> dict:
    """Sign *payload* with a one-time key. Consumes the key."""
    if keypair.used:
        raise SignatureError("one-time key already used; generate a new one")
    digest = hashlib.sha256(canonical_json(payload).encode("utf-8")).digest()
    bits = _bits_of_digest(digest)
    revealed = [keypair.private[i][bit] for i, bit in enumerate(bits)]
    keypair.used = True
    return {"algorithm": "lamport-sha256-256",
            "public": keypair.public_dict(),
            "revealed": revealed}


def verify(signature: dict, payload: Any) -> bool:
    """Verify a Lamport signature against *payload*. Never raises on bad input."""
    try:
        if not isinstance(signature, dict):
            return False
        if signature.get("algorithm") != "lamport-sha256-256":
            return False
        public = signature.get("public")
        revealed = signature.get("revealed")
        if not isinstance(public, dict) or not isinstance(revealed, list):
            return False
        pairs = public.get("pairs")
        if public.get("bits") != BITS or not isinstance(pairs, list) or len(pairs) != BITS:
            return False
        if len(revealed) != BITS:
            return False
        digest = hashlib.sha256(canonical_json(payload).encode("utf-8")).digest()
        bits = _bits_of_digest(digest)
        for i, bit in enumerate(bits):
            pair = pairs[i]
            if not isinstance(pair, list) or len(pair) != 2:
                return False
            value = bytes.fromhex(revealed[i])
            if _h(value).hex() != pair[bit]:
                return False
        return True
    except (CanonicalError, ValueError, TypeError, KeyError, IndexError):
        return False
