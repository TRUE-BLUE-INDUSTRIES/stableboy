"""Receipts: the atomic unit of an agent's economic commitment.

A receipt records *what* an agent committed to, *who* it committed to, *how
much*, and *what evidence* it relied on. Amounts are integer minor units
(cents) so there is no float ambiguity. Each receipt is hash-chained to the
previous one and signed with a single-use key.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from .canonical import GENESIS_HASH, CanonicalError, canonical_json, sha256_hex
from .lamport import KeyPair, SignatureError, sign, verify

SCHEMA_VERSION = "1"
_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")


class ReceiptError(ValueError):
    """Raised when a receipt is malformed."""


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_ts(value: str) -> datetime:
    if not isinstance(value, str) or not _ISO_RE.match(value):
        raise ReceiptError(f"timestamp is not ISO-8601 UTC: {value!r}")
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError as exc:
        raise ReceiptError(f"invalid timestamp: {value!r}") from exc


@dataclass
class Receipt:
    seq: int
    actor: str
    counterparty: str
    action: str                 # quote | purchase_order | change_order | invoice | ...
    amount_minor: int           # integer minor units; never a float
    currency: str
    reference: str              # external PO / bid / spec identifier
    evidence_sha256: str        # hash of the supporting artifact (may be GENESIS_HASH)
    terms_sha256: str           # hash of the terms document (may be GENESIS_HASH)
    issued_at: str
    nonce: str                  # unique per actor; replay guard
    prev_hash: str
    next_public_key: dict       # commitment to the key that will sign the next receipt
    signature: dict = field(default_factory=dict)

    def __post_init__(self):
        for name, value in (("actor", self.actor), ("counterparty", self.counterparty),
                            ("action", self.action), ("currency", self.currency),
                            ("nonce", self.nonce)):
            if not isinstance(value, str) or not value or len(value) > 128:
                raise ReceiptError(f"{name} must be a non-empty string <=128 chars")
        if not isinstance(self.amount_minor, int) or isinstance(self.amount_minor, bool):
            raise ReceiptError("amount_minor must be an integer number of minor units")
        if self.amount_minor < 0:
            raise ReceiptError("amount_minor must be >= 0")
        if not isinstance(self.seq, int) or self.seq < 0:
            raise ReceiptError("seq must be a non-negative integer")
        _parse_ts(self.issued_at)
        for name in ("evidence_sha256", "terms_sha256", "prev_hash"):
            value = getattr(self, name)
            if not isinstance(value, str) or len(value) != 64 or not re.fullmatch(r"[0-9a-f]{64}", value):
                raise ReceiptError(f"{name} must be a 64-char lowercase sha256 hex")
        if not isinstance(self.next_public_key, dict):
            raise ReceiptError("next_public_key must be an object")

    # ---- serialization -------------------------------------------------
    def _body(self) -> dict:
        """Everything that is signed (all fields except the signature)."""
        return {
            "schema": SCHEMA_VERSION,
            "seq": self.seq,
            "actor": self.actor,
            "counterparty": self.counterparty,
            "action": self.action,
            "amount_minor": self.amount_minor,
            "currency": self.currency,
            "reference": self.reference,
            "evidence_sha256": self.evidence_sha256,
            "terms_sha256": self.terms_sha256,
            "issued_at": self.issued_at,
            "nonce": self.nonce,
            "prev_hash": self.prev_hash,
            "next_public_key": self.next_public_key,
        }

    def body_hash(self) -> str:
        return sha256_hex(self._body())

    def to_dict(self) -> dict:
        return {**self._body(), "signature": self.signature}

    def to_json(self) -> str:
        return canonical_json(self.to_dict())

    @classmethod
    def from_dict(cls, data: dict) -> "Receipt":
        if not isinstance(data, dict):
            raise ReceiptError("receipt must be a JSON object")
        if data.get("schema") != SCHEMA_VERSION:
            raise ReceiptError(f"unsupported schema version: {data.get('schema')!r}")
        try:
            return cls(
                seq=data["seq"], actor=data["actor"],
                counterparty=data["counterparty"], action=data["action"],
                amount_minor=data["amount_minor"], currency=data["currency"],
                reference=data.get("reference", ""),
                evidence_sha256=data["evidence_sha256"],
                terms_sha256=data["terms_sha256"],
                issued_at=data["issued_at"], nonce=data["nonce"],
                prev_hash=data["prev_hash"],
                next_public_key=data["next_public_key"],
                signature=data.get("signature", {}),
            )
        except KeyError as exc:
            raise ReceiptError(f"receipt missing field: {exc}") from exc

    # ---- signing -------------------------------------------------------
    def sign_with(self, keypair: KeyPair) -> None:
        """Sign this receipt with a fresh one-time key. Consumes the key."""
        if self.signature:
            raise ReceiptError("receipt already has a signature")
        try:
            self.signature = sign(keypair, self._body())
        except (CanonicalError, SignatureError) as exc:
            raise ReceiptError(f"cannot sign receipt: {exc}") from exc

    def signature_valid(self) -> bool:
        return bool(self.signature) and verify(self.signature, self._body())

    def hash(self) -> str:
        """Chain hash includes the signature, so a re-signed receipt changes."""
        return sha256_hex(self.to_dict())

    # ---- economics -----------------------------------------------------
    def commitment_key(self) -> tuple:
        """Identity of the economic commitment; used for double-spend checks."""
        return (self.actor, self.counterparty, self.action,
                self.amount_minor, self.currency, self.reference,
                self.terms_sha256)

    def replay_key(self) -> tuple:
        return (self.actor, self.nonce)


def make_receipt(*, seq: int, actor: str, counterparty: str, action: str,
                 amount_minor: int, currency: str, reference: str,
                 evidence_sha256: str, terms_sha256: str, nonce: str,
                 prev_hash: str, next_public_key: dict,
                 issued_at: str = "") -> Receipt:
    return Receipt(
        seq=seq, actor=actor, counterparty=counterparty, action=action,
        amount_minor=amount_minor, currency=currency, reference=reference,
        evidence_sha256=evidence_sha256, terms_sha256=terms_sha256,
        issued_at=issued_at or utc_now(), nonce=nonce, prev_hash=prev_hash,
        next_public_key=next_public_key,
    )
