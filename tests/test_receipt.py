"""Tests for the receipt model."""
import copy

import pytest

from stableboy.canonical import GENESIS_HASH
from stableboy.lamport import KeyPair
from stableboy.receipt import Receipt, ReceiptError, make_receipt, utc_now


def _receipt(**kw):
    base = dict(
        seq=0, actor="agent-1", counterparty="vendor-1", action="quote",
        amount_minor=10000, currency="USD", reference="PO-1",
        evidence_sha256=GENESIS_HASH, terms_sha256=GENESIS_HASH,
        nonce="n1", prev_hash=GENESIS_HASH,
        issued_at="2026-01-01T00:00:00Z",
        next_public_key=KeyPair.generate().public_dict(),
    )
    base.update(kw)
    return Receipt(**base)


def test_valid_receipt():
    assert _receipt().seq == 0


def test_body_excludes_signature():
    body = _receipt()._body()
    assert "signature" not in body
    assert body["schema"] == "1"


def test_body_hash_is_64_hex():
    h = _receipt().body_hash()
    assert len(h) == 64


def test_roundtrip():
    r = _receipt()
    restored = Receipt.from_dict(r.to_dict())
    assert restored._body() == r._body()
    assert restored.hash() == r.hash()


def test_sign_and_verify():
    r = _receipt()
    assert r.signature_valid() is False
    r.sign_with(KeyPair.generate())
    assert r.signature_valid() is True


def test_cannot_sign_twice():
    r = _receipt()
    r.sign_with(KeyPair.generate())
    with pytest.raises(ReceiptError):
        r.sign_with(KeyPair.generate())


def test_tampered_body_invalidates_signature():
    r = _receipt()
    r.sign_with(KeyPair.generate())
    r.amount_minor += 1
    assert r.signature_valid() is False


def test_hash_changes_when_signed():
    r = _receipt()
    before = r.hash()
    r.sign_with(KeyPair.generate())
    assert r.hash() != before


def test_float_amount_rejected():
    with pytest.raises(ReceiptError):
        _receipt(amount_minor=1.5)


def test_negative_amount_rejected():
    with pytest.raises(ReceiptError):
        _receipt(amount_minor=-1)


def test_bool_amount_rejected():
    with pytest.raises(ReceiptError):
        _receipt(amount_minor=True)


def test_bad_hash_length_rejected():
    with pytest.raises(ReceiptError):
        _receipt(prev_hash="abc")


def test_uppercase_hash_rejected():
    with pytest.raises(ReceiptError):
        _receipt(prev_hash="A" * 64)


def test_bad_timestamp_rejected():
    with pytest.raises(ReceiptError):
        _receipt(issued_at="not-a-date")


def test_naive_timestamp_without_z_rejected():
    with pytest.raises(ReceiptError):
        _receipt(issued_at="2026-01-01T00:00:00")


def test_empty_actor_rejected():
    with pytest.raises(ReceiptError):
        _receipt(actor="")


def test_negative_seq_rejected():
    with pytest.raises(ReceiptError):
        _receipt(seq=-1)


def test_commitment_key_fields():
    r = _receipt()
    key = r.commitment_key()
    assert key[0] == "agent-1" and key[3] == 10000


def test_replay_key():
    assert _receipt().replay_key() == ("agent-1", "n1")


def test_from_dict_missing_field():
    with pytest.raises(ReceiptError):
        Receipt.from_dict({"schema": "1"})


def test_from_dict_bad_schema():
    with pytest.raises(ReceiptError):
        Receipt.from_dict({"schema": "99"})


def test_from_dict_non_object():
    with pytest.raises(ReceiptError):
        Receipt.from_dict([])


def test_make_receipt_uses_utc_now():
    r = make_receipt(
        seq=0, actor="a", counterparty="b", action="quote", amount_minor=1,
        currency="USD", reference="r", evidence_sha256=GENESIS_HASH,
        terms_sha256=GENESIS_HASH, nonce="n", prev_hash=GENESIS_HASH,
        next_public_key=KeyPair.generate().public_dict(),
    )
    assert r.issued_at.endswith("Z")


def test_utc_now_format():
    assert utc_now().endswith("Z") and "T" in utc_now()


def test_to_json_is_canonical():
    import json
    r = _receipt()
    assert json.loads(r.to_json())["seq"] == 0


def test_to_dict_has_signature_key():
    assert "signature" in _receipt().to_dict()


def test_currency_and_action_are_strings():
    r = _receipt()
    assert isinstance(r.currency, str) and isinstance(r.action, str)


def test_next_public_key_is_dict():
    assert isinstance(_receipt().next_public_key, dict)


def test_signature_public_matches_key():
    k = KeyPair.generate()
    pub = k.public_dict()
    r = _receipt()
    r.sign_with(k)
    assert r.signature["public"] == pub
