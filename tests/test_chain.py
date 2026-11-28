"""Tests for the hash chain and offline verification."""
import copy

import pytest

from stableboy.canonical import GENESIS_HASH
from stableboy.chain import ChainError, ReceiptChain
from stableboy.keystore import Keystore
from stableboy.lamport import KeyPair
from stableboy.policy import Policy


def _build(count=3, *, unique=True):
    store = Keystore.create(count + 2)
    chain = ReceiptChain()
    for i in range(count):
        signing, nxt = store.next_pair()
        chain.append(
            signing_key=signing, next_key=nxt,
            actor="agent-1", counterparty="vendor-1", action="quote",
            amount_minor=1000 + i, currency="USD",
            reference=f"PO-{i}" if unique else "PO-SAME",
            evidence_sha256=GENESIS_HASH, terms_sha256=GENESIS_HASH,
            nonce=f"n-{i}", issued_at="2026-01-01T00:00:00Z",
        )
    return chain


def test_fresh_chain_is_empty():
    assert len(ReceiptChain()) == 0
    assert ReceiptChain().head is None


def test_head_hash_of_empty_is_genesis():
    assert ReceiptChain().head_hash() == GENESIS_HASH


def test_build_and_verify():
    chain = _build()
    report = chain.verify(now="2026-06-01T00:00:00Z")
    assert report.ok is True
    assert report.receipt_count == 3


def test_all_core_checks_present():
    report = _build().verify(now="2026-06-01T00:00:00Z")
    codes = {f.code for f in report.findings}
    assert {"non_empty", "sequence_continuity", "hash_links", "signatures",
            "key_commitments", "replay_guard", "double_spend_guard",
            "timestamps"} <= codes


def test_empty_chain_fails():
    report = ReceiptChain().verify()
    assert report.ok is False
    assert report.failures()[0].code == "non_empty"


def test_head_hash_matches_last_receipt():
    chain = _build()
    assert chain.head_hash() == chain.head.hash()


def test_seq_is_contiguous():
    assert [r.seq for r in _build(4).receipts] == [0, 1, 2, 3]


def test_prev_hash_links():
    chain = _build(3)
    for i in range(1, 3):
        assert chain.receipts[i].prev_hash == chain.receipts[i - 1].hash()


# ---- tampering ---------------------------------------------------------
def test_amount_tamper_breaks_hash_links():
    chain = _build()
    chain.receipts[1].amount_minor += 1
    report = chain.verify(now="2026-06-01T00:00:00Z")
    assert report.ok is False
    assert "hash_links" in {f.code for f in report.failures()}


def test_amount_tamper_breaks_signature():
    chain = _build()
    chain.receipts[1].amount_minor += 1
    report = chain.verify(now="2026-06-01T00:00:00Z")
    assert "signatures" in {f.code for f in report.failures()}


def test_counterparty_tamper_detected():
    chain = _build()
    chain.receipts[0].counterparty = "attacker"
    assert chain.verify(now="2026-06-01T00:00:00Z").ok is False


def test_reference_tamper_detected():
    chain = _build()
    chain.receipts[2].reference = "PO-HACKED"
    assert chain.verify(now="2026-06-01T00:00:00Z").ok is False


def test_issuing_time_tamper_detected():
    chain = _build()
    chain.receipts[0].issued_at = "2020-01-01T00:00:00Z"
    assert chain.verify(now="2026-06-01T00:00:00Z").ok is False


def test_signature_removal_detected():
    chain = _build()
    chain.receipts[1].signature = {}
    assert chain.verify(now="2026-06-01T00:00:00Z").ok is False


def test_sequence_gap_detected():
    chain = _build(3)
    chain.receipts[2].seq = 9
    codes = {f.code for f in chain.verify(now="2026-06-01T00:00:00Z").failures()}
    assert "sequence_continuity" in codes


def test_reordered_chain_detected():
    chain = _build(3)
    chain._receipts = [chain.receipts[0], chain.receipts[2], chain.receipts[1]]
    codes = {f.code for f in chain.verify(now="2026-06-01T00:00:00Z").failures()}
    assert "hash_links" in codes


def test_truncated_chain_undetected_without_anchor():
    # Honest limitation: a shorter chain is still internally valid. This is
    # exactly why the head anchor exists.
    chain = _build(3)
    chain._receipts = chain.receipts[:2]
    assert chain.verify(now="2026-06-01T00:00:00Z").ok is True


def test_truncated_chain_detected_with_head_anchor():
    chain = _build(3)
    anchor = chain.head_hash()
    chain._receipts = chain.receipts[:2]
    report = chain.verify(now="2026-06-01T00:00:00Z",
                          expected_head_hash=anchor)
    assert report.ok is False
    assert "head_anchor" in {f.code for f in report.failures()}


def test_head_anchor_matches_full_chain():
    chain = _build(3)
    report = chain.verify(now="2026-06-01T00:00:00Z",
                          expected_head_hash=chain.head_hash())
    assert report.ok is True
    assert any(f.code == "head_anchor" and f.ok for f in report.findings)


def test_replay_detected():
    chain = _build(3)
    chain.receipts[2].nonce = chain.receipts[1].nonce
    codes = {f.code for f in chain.verify(now="2026-06-01T00:00:00Z").failures()}
    assert "replay_guard" in codes


def test_double_spend_detected():
    # Two receipts with identical commitment fields (same actor, counterparty,
    # action, amount, reference, terms) but different nonces: the chain is
    # structurally valid, but the economics are a duplicate commitment.
    store = Keystore.create(4)
    chain = ReceiptChain()
    for nonce in ("n-a", "n-b"):
        signing, nxt = store.next_pair()
        chain.append(
            signing_key=signing, next_key=nxt,
            actor="agent-1", counterparty="vendor-1", action="purchase_order",
            amount_minor=5000, currency="USD", reference="PO-DUP",
            evidence_sha256=GENESIS_HASH, terms_sha256=GENESIS_HASH,
            nonce=nonce, issued_at="2026-01-01T00:00:00Z",
        )
    report = chain.verify(now="2026-06-01T00:00:00Z")
    assert report.ok is False
    assert any(f.code == "double_spend_guard" and not f.ok for f in report.findings)


def test_future_timestamp_detected():
    chain = _build(1)
    report = chain.verify(now="2026-01-01T00:00:00Z")
    assert report.ok is True
    later = chain.verify(now="2025-01-01T00:00:00Z")
    assert any(f.code == "timestamps" and not f.ok for f in later.findings)


def test_backwards_timestamp_detected():
    chain = _build(3)
    chain.receipts[1].issued_at = "2025-01-01T00:00:00Z"
    chain.receipts[2].issued_at = "2024-01-01T00:00:00Z"
    # Re-signing is impossible, so hash_links also fails; timestamps is the
    # check we care about here.
    report = chain.verify(now="2026-06-01T00:00:00Z")
    assert report.ok is False


# ---- key commitments ---------------------------------------------------
def test_wrong_signing_key_rejected_on_append():
    chain = ReceiptChain()
    with pytest.raises(ChainError):
        # prime with key A, then try to sign with key B
        a = KeyPair.generate()
        chain.prime(a)
        b = KeyPair.generate()
        chain.append(
            signing_key=b, next_key=KeyPair.generate(),
            actor="a", counterparty="b", action="quote", amount_minor=1,
            currency="USD", reference="r", evidence_sha256=GENESIS_HASH,
            terms_sha256=GENESIS_HASH, nonce="n",
            issued_at="2026-01-01T00:00:00Z",
        )


def test_reloaded_chain_preserves_key_commitment():
    chain = _build(2)
    restored = ReceiptChain.from_jsonl(chain.to_jsonl())
    assert restored._pending_key == chain.head.next_public_key


def test_cannot_prime_nonempty_chain():
    chain = _build(1)
    with pytest.raises(ChainError):
        chain.prime(KeyPair.generate())


def test_key_substitution_detected_in_verification():
    chain = _build(3)
    # Point receipt 2's committed key at a different key than the one that
    # actually signed receipt 2.
    chain.receipts[1].next_public_key = KeyPair.generate().public_dict()
    report = chain.verify(now="2026-06-01T00:00:00Z")
    assert any(f.code == "key_commitments" and not f.ok for f in report.findings)


# ---- serialization -----------------------------------------------------
def test_jsonl_roundtrip():
    chain = _build(3)
    restored = ReceiptChain.from_jsonl(chain.to_jsonl())
    assert restored.verify(now="2026-06-01T00:00:00Z").ok is True
    assert restored.head_hash() == chain.head_hash()


def test_save_load(tmp_path):
    path = tmp_path / "chain.jsonl"
    chain = _build(2)
    chain.save(path)
    assert ReceiptChain.load(path).verify(now="2026-06-01T00:00:00Z").ok is True


def test_from_jsonl_rejects_bad_json():
    with pytest.raises(ChainError):
        ReceiptChain.from_jsonl("not json\n")


def test_from_jsonl_skips_blank_lines():
    chain = _build(1)
    text = "\n\n" + chain.to_jsonl() + "\n"
    assert len(ReceiptChain.from_jsonl(text)) == 1


def test_report_to_json():
    import json
    report = _build(1).verify(now="2026-06-01T00:00:00Z")
    data = json.loads(report.to_json())
    assert data["ok"] is True and data["receipt_count"] == 1


def test_report_failures_method():
    report = ReceiptChain().verify()
    assert report.failures()


# ---- policy ------------------------------------------------------------
def test_policy_amount_cap_fails():
    chain = _build(3)
    report = chain.verify(policy=Policy(max_amount_minor=1000),
                          now="2026-06-01T00:00:00Z")
    assert any(f.code == "policy:max_amount" and not f.ok for f in report.findings)


def test_policy_allowed_currency():
    chain = _build(1)
    ok = chain.verify(policy=Policy(allowed_currencies=["USD"]),
                      now="2026-06-01T00:00:00Z")
    bad = chain.verify(policy=Policy(allowed_currencies=["EUR"]),
                       now="2026-06-01T00:00:00Z")
    assert ok.ok is True and bad.ok is False


def test_policy_blocked_counterparty():
    chain = _build(1)
    report = chain.verify(policy=Policy(blocked_counterparties=["vendor-1"]),
                          now="2026-06-01T00:00:00Z")
    assert any(f.code == "policy:blocked_counterparties" and not f.ok
               for f in report.findings)


def test_policy_require_evidence():
    chain = _build(1)
    report = chain.verify(policy=Policy(require_evidence=True),
                          now="2026-06-01T00:00:00Z")
    assert any(f.code == "policy:require_evidence" and not f.ok
               for f in report.findings)
