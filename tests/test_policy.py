"""Tests for policy gates."""
import json

import pytest

from stableboy.canonical import GENESIS_HASH
from stableboy.keystore import Keystore
from stableboy.chain import ReceiptChain
from stableboy.policy import Policy, PolicyError


def _receipts():
    store = Keystore.create(4)
    chain = ReceiptChain()
    for i, (amount, currency, action, party) in enumerate([
        (1000, "USD", "quote", "vendor-1"),
        (9000, "EUR", "invoice", "vendor-2"),
    ]):
        signing, nxt = store.next_pair()
        chain.append(
            signing_key=signing, next_key=nxt,
            actor="agent-1", counterparty=party, action=action,
            amount_minor=amount, currency=currency, reference=f"R-{i}",
            evidence_sha256=GENESIS_HASH, terms_sha256=GENESIS_HASH,
            nonce=f"n-{i}", issued_at="2026-01-01T00:00:00Z",
        )
    return chain.receipts


def _gate(results, gate_id):
    return [g for g in results if g["id"] == gate_id][0]


def test_from_dict_defaults():
    p = Policy.from_dict({})
    assert p.max_amount_minor is None and p.gates == []


def test_from_dict_all_fields():
    p = Policy.from_dict({
        "max_amount_minor": 100, "allowed_currencies": ["USD"],
        "allowed_actions": ["quote"], "blocked_counterparties": ["x"],
        "require_evidence": True, "require_terms": True, "max_receipts": 5,
    })
    assert p.max_amount_minor == 100 and p.require_evidence is True


def test_unknown_key_rejected():
    with pytest.raises(PolicyError):
        Policy.from_dict({"bogus": 1})


def test_non_object_rejected():
    with pytest.raises(PolicyError):
        Policy.from_dict([])


def test_negative_cap_rejected():
    with pytest.raises(PolicyError):
        Policy.from_dict({"max_amount_minor": -1})


def test_bool_cap_rejected():
    with pytest.raises(PolicyError):
        Policy.from_dict({"max_receipts": True})


def test_bad_currency_list_rejected():
    with pytest.raises(PolicyError):
        Policy.from_dict({"allowed_currencies": [1, 2]})


def test_bad_bool_rejected():
    with pytest.raises(PolicyError):
        Policy.from_dict({"require_evidence": "yes"})


def test_bad_gates_rejected():
    with pytest.raises(PolicyError):
        Policy.from_dict({"gates": "not a list"})


def test_max_amount_gate():
    results = Policy(max_amount_minor=5000).evaluate(_receipts())
    assert _gate(results, "max_amount")["ok"] is False


def test_max_amount_gate_pass():
    results = Policy(max_amount_minor=10000).evaluate(_receipts())
    assert _gate(results, "max_amount")["ok"] is True


def test_allowed_currencies_gate():
    results = Policy(allowed_currencies=["USD"]).evaluate(_receipts())
    assert _gate(results, "allowed_currencies")["ok"] is False


def test_allowed_actions_gate():
    results = Policy(allowed_actions=["quote"]).evaluate(_receipts())
    assert _gate(results, "allowed_actions")["ok"] is False


def test_blocked_counterparty_gate():
    results = Policy(blocked_counterparties=["vendor-2"]).evaluate(_receipts())
    assert _gate(results, "blocked_counterparties")["ok"] is False


def test_require_evidence_gate():
    results = Policy(require_evidence=True).evaluate(_receipts())
    assert _gate(results, "require_evidence")["ok"] is False


def test_require_terms_gate():
    results = Policy(require_terms=True).evaluate(_receipts())
    assert _gate(results, "require_terms")["ok"] is False


def test_max_receipts_gate():
    results = Policy(max_receipts=1).evaluate(_receipts())
    assert _gate(results, "max_receipts")["ok"] is False


def test_no_policy_produces_no_gates():
    assert Policy().evaluate(_receipts()) == []


def test_gate_results_have_id_ok_detail():
    results = Policy(max_receipts=5).evaluate(_receipts())
    assert all(set(g) == {"id", "ok", "detail"} for g in results)


def test_load_from_file(tmp_path):
    path = tmp_path / "policy.json"
    path.write_text(json.dumps({"max_amount_minor": 42}), encoding="utf-8")
    assert Policy.load(path).max_amount_minor == 42


def test_to_dict_roundtrip():
    p = Policy.from_dict({"max_amount_minor": 7, "allowed_currencies": ["USD"]})
    assert Policy.from_dict(p.to_dict()).max_amount_minor == 7
