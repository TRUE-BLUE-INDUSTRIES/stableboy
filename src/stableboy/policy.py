"""Deterministic policy gates for economic receipts.

These are the "governance as code" layer: plain, reviewable rules evaluated
over the chain with no model in the loop. Inspired by the tracegate suite
format so the two tools can share a policy file.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .canonical import GENESIS_HASH


class PolicyError(ValueError):
    """Raised for an invalid policy document."""


_POLICY_KEYS = frozenset({
    "max_amount_minor", "allowed_currencies", "allowed_actions",
    "blocked_counterparties", "require_evidence", "require_terms",
    "max_receipts", "gates",
})


@dataclass
class Policy:
    max_amount_minor: int | None = None
    allowed_currencies: list = field(default_factory=list)
    allowed_actions: list = field(default_factory=list)
    blocked_counterparties: list = field(default_factory=list)
    require_evidence: bool = False
    require_terms: bool = False
    max_receipts: int | None = None
    gates: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "max_amount_minor": self.max_amount_minor,
            "allowed_currencies": self.allowed_currencies,
            "allowed_actions": self.allowed_actions,
            "blocked_counterparties": self.blocked_counterparties,
            "require_evidence": self.require_evidence,
            "require_terms": self.require_terms,
            "max_receipts": self.max_receipts,
        }

    @classmethod
    def from_dict(cls, data: Any) -> "Policy":
        if not isinstance(data, dict):
            raise PolicyError("policy must be a JSON object")
        unknown = set(data) - _POLICY_KEYS
        if unknown:
            raise PolicyError(f"unknown policy keys: {sorted(unknown)}")
        p = cls()
        for key in ("max_amount_minor", "max_receipts"):
            value = data.get(key)
            if value is not None:
                if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                    raise PolicyError(f"{key} must be a non-negative integer")
                setattr(p, key, value)
        for key in ("allowed_currencies", "allowed_actions", "blocked_counterparties"):
            value = data.get(key, [])
            if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
                raise PolicyError(f"{key} must be a list of strings")
            setattr(p, key, list(value))
        for key in ("require_evidence", "require_terms"):
            value = data.get(key, False)
            if not isinstance(value, bool):
                raise PolicyError(f"{key} must be a boolean")
            setattr(p, key, value)
        gates = data.get("gates", [])
        if not isinstance(gates, list):
            raise PolicyError("gates must be a list")
        p.gates = list(gates)
        return p

    @classmethod
    def load(cls, path) -> "Policy":
        import json
        from pathlib import Path
        return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))

    def evaluate(self, receipts: list) -> list:
        results = []

        def add(gate_id: str, ok: bool, detail: str) -> None:
            results.append({"id": gate_id, "ok": ok, "detail": detail})

        if self.max_receipts is not None:
            add("max_receipts", len(receipts) <= self.max_receipts,
                f"{len(receipts)} receipts / cap {self.max_receipts}")
        if self.max_amount_minor is not None:
            over = [r.seq for r in receipts if r.amount_minor > self.max_amount_minor]
            add("max_amount", not over,
                f"cap {self.max_amount_minor} minor units" if not over
                else f"over cap at seqs {over}")
        if self.allowed_currencies:
            bad = [r.seq for r in receipts if r.currency not in self.allowed_currencies]
            add("allowed_currencies", not bad,
                f"allowed {self.allowed_currencies}" if not bad else f"bad currency at seqs {bad}")
        if self.allowed_actions:
            bad = [r.seq for r in receipts if r.action not in self.allowed_actions]
            add("allowed_actions", not bad,
                f"allowed {self.allowed_actions}" if not bad else f"bad action at seqs {bad}")
        if self.blocked_counterparties:
            bad = [r.seq for r in receipts
                   if r.counterparty in self.blocked_counterparties]
            add("blocked_counterparties", not bad,
                "no blocked counterparty" if not bad else f"blocked at seqs {bad}")
        if self.require_evidence:
            bad = [r.seq for r in receipts if r.evidence_sha256 == GENESIS_HASH]
            add("require_evidence", not bad,
                "all receipts have evidence" if not bad else f"missing evidence at seqs {bad}")
        if self.require_terms:
            bad = [r.seq for r in receipts if r.terms_sha256 == GENESIS_HASH]
            add("require_terms", not bad,
                "all receipts have terms" if not bad else f"missing terms at seqs {bad}")
        return results
