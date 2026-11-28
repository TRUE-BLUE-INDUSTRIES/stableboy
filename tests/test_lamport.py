"""Tests for Lamport one-time signatures."""
import copy

import pytest

from stableboy.lamport import (
    BITS, KeyPair, SignatureError, sign, verify,
)


@pytest.fixture()
def keypair():
    return KeyPair.generate()


def test_key_shape(keypair):
    assert len(keypair.public) == BITS
    assert len(keypair.private) == BITS
    assert all(len(p) == 2 for p in keypair.public)
    assert all(len(p) == 2 for p in keypair.private)


def test_public_is_hash_of_private(keypair):
    import hashlib
    for i in range(BITS):
        assert keypair.public[i][0] == hashlib.sha256(bytes.fromhex(keypair.private[i][0])).hexdigest()


def test_private_and_public_differ(keypair):
    assert keypair.public != keypair.private


def test_sign_and_verify(keypair):
    payload = {"amount_minor": 12345, "currency": "USD"}
    sig = sign(keypair, payload)
    assert verify(sig, payload) is True


def test_signature_has_256_revealed_values(keypair):
    sig = sign(keypair, {"x": 1})
    assert len(sig["revealed"]) == BITS


def test_signature_consumes_key(keypair):
    sign(keypair, {"x": 1})
    assert keypair.used is True


def test_cannot_sign_twice(keypair):
    sign(keypair, {"x": 1})
    with pytest.raises(SignatureError):
        sign(keypair, {"x": 2})


def test_tampered_payload_fails(keypair):
    sig = sign(keypair, {"amount": 100})
    assert verify(sig, {"amount": 101}) is False


def test_tampered_signature_fails(keypair):
    sig = sign(keypair, {"amount": 100})
    broken = copy.deepcopy(sig)
    i = 0
    broken["revealed"][i] = "00" * 32
    assert verify(broken, {"amount": 100}) is False


def test_swapped_revealed_value_fails(keypair):
    sig = sign(keypair, {"amount": 100})
    broken = copy.deepcopy(sig)
    broken["revealed"][0], broken["revealed"][1] = broken["revealed"][1], broken["revealed"][0]
    assert verify(broken, {"amount": 100}) is False


def test_wrong_algorithm_fails(keypair):
    sig = sign(keypair, {"x": 1})
    sig["algorithm"] = "rsa"
    assert verify(sig, {"x": 1}) is False


def test_verify_never_raises_on_garbage():
    for bad in (None, [], "", 42, {}, {"algorithm": "lamport-sha256-256"}):
        assert verify(bad, {"x": 1}) is False


def test_verify_bad_revealed_length(keypair):
    sig = sign(keypair, {"x": 1})
    sig["revealed"] = sig["revealed"][:10]
    assert verify(sig, {"x": 1}) is False


def test_verify_bad_hex(keypair):
    sig = sign(keypair, {"x": 1})
    sig["revealed"][0] = "nothex"
    assert verify(sig, {"x": 1}) is False


def test_verify_bad_public_bits(keypair):
    sig = sign(keypair, {"x": 1})
    sig["public"]["bits"] = 128
    assert verify(sig, {"x": 1}) is False


def test_public_dict_excludes_private(keypair):
    pub = keypair.public_dict()
    assert "pairs" in pub
    assert "private" not in pub


def test_private_dict_roundtrip(keypair):
    restored = KeyPair.from_private_dict(keypair.private_dict())
    assert restored.public == keypair.public
    assert restored.private == keypair.private
    assert restored.used is False


def test_spent_key_is_tombstoned(keypair):
    payload = {"x": 1}
    sig = sign(keypair, payload)
    data = keypair.private_dict()
    assert data["used"] is True and data["pairs"] is None
    restored = KeyPair.from_private_dict(data)
    assert restored.used is True
    assert verify(sig, payload) is True


def test_from_private_dict_rejects_bad_version():
    with pytest.raises(SignatureError):
        KeyPair.from_private_dict({"bits": 128, "pairs": []})


def test_from_private_dict_rejects_short_pairs(keypair):
    data = keypair.private_dict()
    data["pairs"] = data["pairs"][:5]
    with pytest.raises(SignatureError):
        KeyPair.from_private_dict(data)


def test_from_private_dict_rejects_bad_hex():
    with pytest.raises(ValueError):
        KeyPair.from_private_dict({"bits": BITS, "pairs": [["zz", "yy"]] * BITS})


def test_different_keys_produce_different_signatures():
    a, b = KeyPair.generate(), KeyPair.generate()
    assert sign(a, {"x": 1})["public"] != sign(b, {"x": 1})["public"]


def test_same_payload_different_keys_both_verify():
    for _ in range(3):
        k = KeyPair.generate()
        s = sign(k, {"x": 1})
        assert verify(s, {"x": 1}) is True


def test_signature_is_json_serialisable(keypair):
    import json
    sig = sign(keypair, {"x": 1})
    assert verify(json.loads(json.dumps(sig)), {"x": 1}) is True


def test_bits_constant():
    assert BITS == 256
