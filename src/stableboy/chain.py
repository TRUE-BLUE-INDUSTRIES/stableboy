"""Append-only hash chain of receipts with offline verification.

Verification is deliberately strict and fully offline. It checks, in order:

1. sequence continuity (0, 1, 2, ... with no gaps or duplicates)
2. hash links (each ``prev_hash`` equals the previous receipt's hash)
3. one-time signatures (Lamport/SHA-256)
4. forward key commitments (the signing key was the one committed to earlier)
5. replay (unique actor+nonce) and double-spend (unique commitment) guards
6. timestamp monotonicity and non-future issuance
7. optional deterministic policy gates

Any failure is reported with a code and a human-readable reason. A verifier
needs only the exported JSONL file — no secret, no network, no trusted third
party.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from .canonical import GENESIS_HASH, canonical_json, sha256_hex
from .lamport import KeyPair, sign, verify
from .receipt import Receipt, ReceiptError, make_receipt, utc_now


class ChainError(ValueError):
    """Raised on structural chain problems that prevent appending."""


@dataclass
class Finding:
    code: str
    ok: bool
    detail: str = ""

    def to_dict(self) -> dict:
        return {"code": self.code, "ok": self.ok, "detail": self.detail}


@dataclass
class VerificationReport:
    ok: bool
    receipt_count: int
    findings: list = field(default_factory=list)
    head_hash: str = ""

    def to_dict(self) -> dict:
        return {"ok": self.ok, "receipt_count": self.receipt_count,
                "head_hash": self.head_hash,
                "findings": [f.to_dict() for f in self.findings]}

    def failures(self) -> list:
        return [f for f in self.findings if not f.ok]

    def to_json(self) -> str:
        return canonical_json(self.to_dict())


class ReceiptChain:
    """An in-memory append-only chain. Export/import via newline-delimited JSON."""

    def __init__(self, receipts: Iterable[Receipt] | None = None):
        self._receipts: list = list(receipts or [])
        # next_public_key committed by the head receipt; the genesis key is
        # supplied by the caller at append time.
        self._pending_key: dict | None = None

    # ---- construction --------------------------------------------------
    def __len__(self) -> int:
        return len(self._receipts)

    @property
    def receipts(self) -> list:
        return list(self._receipts)

    @property
    def head(self) -> Receipt | None:
        return self._receipts[-1] if self._receipts else None

    def head_hash(self) -> str:
        return self.head.hash() if self.head else GENESIS_HASH

    def prime(self, keypair: KeyPair) -> None:
        """Commit to the first signing key (the genesis key commitment)."""
        if self._receipts:
            raise ChainError("cannot prime a non-empty chain")
        self._pending_key = keypair.public_dict()

    def append(self, *, signing_key: KeyPair, next_key: KeyPair | None = None,
               **fields) -> Receipt:
        """Append and sign one receipt, consuming ``signing_key``.

        ``next_key`` is the fresh key that will sign the following receipt; its
        public half is embedded now so the chain commits forward.
        """
        if self._pending_key is None:
            self.prime(signing_key)
        expected_public = self._pending_key
        if signing_key.public_dict() != expected_public:
            raise ChainError(
                "signing key does not match the key committed by the previous receipt"
            )
        if next_key is None:
            next_key = KeyPair.generate()
        if next_key.used:
            raise ChainError("next key is already used")
        receipt = make_receipt(
            seq=len(self._receipts),
            prev_hash=self.head_hash(),
            next_public_key=next_key.public_dict(),
            **fields,
        )
        receipt.sign_with(signing_key)
        self._receipts.append(receipt)
        self._pending_key = next_key.public_dict()
        return receipt

    # ---- serialization -------------------------------------------------
    def to_jsonl(self) -> str:
        return "\n".join(r.to_json() for r in self._receipts) + (
            "\n" if self._receipts else ""
        )

    def save(self, path) -> None:
        Path(path).write_text(self.to_jsonl(), encoding="utf-8")

    @classmethod
    def from_jsonl(cls, text: str) -> "ReceiptChain":
        receipts = []
        for lineno, line in enumerate(text.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                data = json.loads(line)
                receipts.append(Receipt.from_dict(data))
            except (json.JSONDecodeError, ReceiptError) as exc:
                raise ChainError(f"line {lineno}: {exc}") from exc
        chain = cls(receipts)
        if receipts:
            # The head receipt committed to the key that must sign the next
            # one. Restoring it here is what stops a reloaded chain from being
            # extended with an arbitrary key.
            chain._pending_key = receipts[-1].next_public_key
        return chain

    @classmethod
    def load(cls, path) -> "ReceiptChain":
        return cls.from_jsonl(Path(path).read_text(encoding="utf-8"))

    # ---- verification --------------------------------------------------
    def verify(self, *, policy=None, now: str = "",
               expected_head_hash: str = "") -> VerificationReport:
        findings: list = []
        head_hash = ""

        def check(code: str, ok: bool, detail: str = "") -> None:
            findings.append(Finding(code, bool(ok), detail))

        if not self._receipts:
            check("non_empty", False, "chain contains no receipts")
            return VerificationReport(False, 0, findings, GENESIS_HASH)

        check("non_empty", True, f"{len(self._receipts)} receipts")

        # 1. sequence continuity
        seqs = [r.seq for r in self._receipts]
        check("sequence_continuity",
              seqs == list(range(len(self._receipts))),
              f"observed seqs {seqs[:6]}{'...' if len(seqs) > 6 else ''}")

        # 2. hash links
        link_ok, link_detail = True, "all links intact"
        prev = GENESIS_HASH
        for r in self._receipts:
            if r.prev_hash != prev:
                link_ok = False
                link_detail = f"broken link at seq {r.seq}: prev_hash {r.prev_hash[:12]} != {prev[:12]}"
                break
            prev = r.hash()
        check("hash_links", link_ok, link_detail)
        head_hash = prev

        # 2b. External head anchor. A hash chain alone cannot detect truncation
        # of its tail: dropping the last N receipts leaves a perfectly valid
        # shorter chain. The counterparty must commit to a head hash (or a
        # Merkle root) out of band. When supplied, this check closes that gap.
        if expected_head_hash:
            check("head_anchor", head_hash == expected_head_hash,
                  "head matches committed anchor" if head_hash == expected_head_hash
                  else f"head {head_hash[:12]}... != anchor {expected_head_hash[:12]}...")

        # 3. signatures
        bad_sig = [r.seq for r in self._receipts if not r.signature_valid()]
        check("signatures", not bad_sig,
              "all signatures valid" if not bad_sig else f"invalid at seqs {bad_sig}")

        # 4. forward key commitments: the key that signed receipt i must be
        #    the public key embedded in receipt i-1. For receipt 0 the caller
        #    has no prior receipt, so we check that every later receipt's
        #    signing public key equals its predecessor's next_public_key.
        key_ok, key_detail = True, "key commitments consistent"
        for i in range(1, len(self._receipts)):
            signed_pub = self._receipts[i].signature.get("public")
            committed = self._receipts[i - 1].next_public_key
            if signed_pub != committed:
                key_ok = False
                key_detail = f"key substitution at seq {i}: signing key != committed key"
                break
        if len(self._receipts) > 1:
            check("key_commitments", key_ok, key_detail)
        else:
            check("key_commitments", True, "single receipt; no forward link to check")

        # 5. replay and double-spend
        seen_replay, dup_replay = set(), []
        seen_commit, dup_commit = set(), []
        for r in self._receipts:
            if r.replay_key() in seen_replay:
                dup_replay.append(r.seq)
            seen_replay.add(r.replay_key())
            if r.commitment_key() in seen_commit:
                dup_commit.append(r.seq)
            seen_commit.add(r.commitment_key())
        check("replay_guard", not dup_replay,
              "no replayed nonces" if not dup_replay else f"replay at seqs {dup_replay}")
        check("double_spend_guard", not dup_commit,
              "no duplicate commitments" if not dup_commit else f"duplicate at seqs {dup_commit}")

        # 6. timestamps: non-decreasing, not in the future
        try:
            reference_now = _parse(now) if now else datetime.now(timezone.utc)
            ts_ok, ts_detail = True, "timestamps ordered and not in the future"
            previous = None
            for r in self._receipts:
                current = _dt(r.issued_at)
                if current > reference_now:
                    ts_ok, ts_detail = False, f"future timestamp at seq {r.seq}"
                    break
                if previous is not None and current < previous:
                    ts_ok, ts_detail = False, f"timestamp went backwards at seq {r.seq}"
                    break
                previous = current
        except ReceiptError as exc:
            ts_ok, ts_detail = False, str(exc)
        check("timestamps", ts_ok, ts_detail)

        # 7. optional policy
        if policy is not None:
            for gate in policy.evaluate(self._receipts):
                check(f"policy:{gate['id']}", gate["ok"], gate["detail"])

        ok = all(f.ok for f in findings)
        return VerificationReport(ok, len(self._receipts), findings, head_hash)


def _dt(value: str) -> datetime:
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def _parse(value: str) -> datetime:
    return _dt(value)
