"""Tests for the tracegate / specground bridge."""
import json

import pytest

from stableboy.bridge import BridgeError, chain_to_trace, evidence_from_trace
from stableboy.canonical import GENESIS_HASH, sha256_bytes
from stableboy.chain import ReceiptChain
from stableboy.keystore import Keystore


TRACE = """\
{"type":"meta","run_id":"run-1","agent":"scripted","model":"local"}
{"type":"user","content":"When are submittals due?"}
{"type":"retrieval","spans":[{"id":"spec-01","source":"Section 01 33 00","text":"Submittals are due 14 days before work."}]}
{"type":"tool_call","name":"search_specs","arguments":{"query":"submittal deadline"}}
{"type":"assistant","content":"14 days before work.","citations":["spec-01"]}
"""


@pytest.fixture()
def trace_file(tmp_path):
    p = tmp_path / "trace.jsonl"
    p.write_text(TRACE, encoding="utf-8")
    return p


def test_evidence_hash_matches_file(trace_file):
    info = evidence_from_trace(trace_file)
    assert info["trace_sha256"] == sha256_bytes(trace_file.read_bytes())


def test_evidence_counts_steps(trace_file):
    assert evidence_from_trace(trace_file)["step_count"] == 5


def test_evidence_extracts_span_ids(trace_file):
    assert evidence_from_trace(trace_file)["retrieved_span_ids"] == ["spec-01"]


def test_evidence_extracts_citations(trace_file):
    assert evidence_from_trace(trace_file)["citation_ids"] == ["spec-01"]


def test_evidence_extracts_tool_calls(trace_file):
    assert evidence_from_trace(trace_file)["tool_calls"] == ["search_specs"]


def test_all_citations_resolve(trace_file):
    assert evidence_from_trace(trace_file)["all_citations_resolve"] is True


def test_unresolved_citation_flagged(tmp_path):
    p = tmp_path / "bad.jsonl"
    p.write_text(TRACE.replace('"citations":["spec-01"]', '"citations":["spec-99"]'),
                 encoding="utf-8")
    assert evidence_from_trace(p)["all_citations_resolve"] is False


def test_missing_file_raises(tmp_path):
    with pytest.raises(BridgeError):
        evidence_from_trace(tmp_path / "nope.jsonl")


def test_bad_json_raises(tmp_path):
    p = tmp_path / "bad.jsonl"
    p.write_text("not json\n", encoding="utf-8")
    with pytest.raises(BridgeError):
        evidence_from_trace(p)


def test_non_object_lines_ignored(tmp_path):
    p = tmp_path / "mixed.jsonl"
    p.write_text("[1,2]\n" + TRACE, encoding="utf-8")
    info = evidence_from_trace(p)
    assert info["step_count"] == 6


def test_chain_to_trace_is_valid_jsonl():
    store = Keystore.create(3)
    chain = ReceiptChain()
    signing, nxt = store.next_pair()
    chain.append(signing_key=signing, next_key=nxt, actor="a", counterparty="b",
                 action="quote", amount_minor=100, currency="USD", reference="r",
                 evidence_sha256=GENESIS_HASH, terms_sha256=GENESIS_HASH,
                 nonce="n", issued_at="2026-01-01T00:00:00Z")
    lines = [json.loads(x) for x in chain_to_trace(chain.receipts).splitlines()]
    assert lines[0]["type"] == "tool_call"
    assert lines[-1]["type"] == "assistant"


def test_chain_to_trace_includes_amount():
    store = Keystore.create(3)
    chain = ReceiptChain()
    signing, nxt = store.next_pair()
    chain.append(signing_key=signing, next_key=nxt, actor="a", counterparty="b",
                 action="quote", amount_minor=12345, currency="USD", reference="r",
                 evidence_sha256=GENESIS_HASH, terms_sha256=GENESIS_HASH,
                 nonce="n", issued_at="2026-01-01T00:00:00Z")
    first = json.loads(chain_to_trace(chain.receipts).splitlines()[0])
    assert first["arguments"]["amount_minor"] == 12345


def test_chain_to_trace_empty():
    import json
    lines = [json.loads(x) for x in chain_to_trace([]).splitlines()]
    assert len(lines) == 1 and lines[0]["type"] == "assistant"


def test_chain_to_trace_renderable_by_traceviz():
    """The export must be consumable by the sibling traceviz renderer."""
    import sys
    from pathlib import Path
    tv = Path(__file__).resolve().parents[1].parent / "traceviz" / "src"
    if not tv.exists():
        pytest.skip("traceviz checkout not present")
    sys.path.insert(0, str(tv))
    from traceviz.model import Trace
    store = Keystore.create(3)
    chain = ReceiptChain()
    signing, nxt = store.next_pair()
    chain.append(signing_key=signing, next_key=nxt, actor="a", counterparty="b",
                 action="quote", amount_minor=1, currency="USD", reference="r",
                 evidence_sha256=GENESIS_HASH, terms_sha256=GENESIS_HASH,
                 nonce="n", issued_at="2026-01-01T00:00:00Z")
    parsed = Trace.from_jsonl(chain_to_trace(chain.receipts))
    assert parsed.step_count == 2
