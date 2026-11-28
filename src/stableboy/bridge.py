"""Bridge between stableboy and the tracegate / specground ecosystem.

An agent run produces a tracegate JSONL trace. A receipt commits to the
*hash* of that trace as evidence, plus the grounded spans it cited. That
links "what the agent did" to "what the agent committed to" without putting
the trace inside the ledger.

Two directions:
- ``evidence_from_trace`` -> evidence descriptor for a receipt
- ``chain_to_trace``      -> a tracegate-format export of the ledger for
                             traceviz / tracegate tooling
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .canonical import sha256_bytes, sha256_hex


class BridgeError(ValueError):
    """Raised when a trace cannot be read or interpreted."""


def evidence_from_trace(trace_path) -> dict:
    """Summarize a tracegate JSONL trace into a receipt evidence descriptor."""
    try:
        raw = Path(trace_path).read_bytes()
        text = raw.decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise BridgeError(f"cannot read trace: {exc}") from exc
    steps = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            steps.append(json.loads(line))
        except json.JSONDecodeError as exc:
            raise BridgeError(f"trace line {lineno}: invalid JSON: {exc}") from exc
    spans = []
    citations = []
    tool_calls = []
    for step in steps:
        if not isinstance(step, dict):
            continue
        if step.get("type") == "retrieval":
            for span in step.get("spans", []) or []:
                if isinstance(span, dict) and span.get("id"):
                    spans.append(str(span["id"]))
        if step.get("type") == "assistant":
            citations.extend(str(c) for c in (step.get("citations") or []))
        if step.get("type") == "tool_call":
            tool_calls.append(str(step.get("name", "")))
    return {
        "trace_sha256": sha256_bytes(raw),
        "step_count": len(steps),
        "retrieved_span_ids": sorted(set(spans)),
        "citation_ids": sorted(set(citations)),
        "tool_calls": tool_calls,
        "all_citations_resolve": bool(citations) and set(citations) <= set(spans),
    }


def chain_to_trace(receipts: list) -> str:
    """Export receipts as a tracegate-format JSONL trace for rendering."""
    lines = []
    for r in receipts:
        lines.append(json.dumps({
            "type": "tool_call",
            "name": "economic_commitment",
            "arguments": {
                "seq": r.seq,
                "actor": r.actor,
                "counterparty": r.counterparty,
                "action": r.action,
                "amount_minor": r.amount_minor,
                "currency": r.currency,
                "reference": r.reference,
                "receipt_hash": r.hash()[:16],
            },
        }, separators=(",", ":"), ensure_ascii=False))
    lines.append(json.dumps({
        "type": "assistant",
        "content": f"{len(receipts)} economic commitments recorded in an "
                   "append-only, hash-chained ledger.",
        "citations": [],
    }, separators=(",", ":"), ensure_ascii=False))
    return "\n".join(lines) + "\n"
