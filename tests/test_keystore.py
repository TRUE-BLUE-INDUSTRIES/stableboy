"""Tests for the one-time keystore."""
import json

import pytest

from stableboy.keystore import Keystore, KeystoreError
from stableboy.lamport import KeyPair, sign, verify


def test_create_count():
    assert len(Keystore.create(5)) == 5


def test_create_rejects_zero():
    with pytest.raises(KeystoreError):
        Keystore.create(0)


def test_create_rejects_over_256():
    with pytest.raises(KeystoreError):
        Keystore.create(300)


def test_take_returns_unspent():
    store = Keystore.create(2)
    key = store.take()
    assert key.used is False


def test_next_pair_returns_two_distinct_keys():
    store = Keystore.create(4)
    a, b = store.next_pair()
    assert a is not b
    assert a.public != b.public


def test_next_pair_advances_after_signing():
    store = Keystore.create(4)
    a, b = store.next_pair()
    sign(a, {"x": 1})
    c, d = store.next_pair()
    assert c.public == b.public


def test_extend_adds_keys():
    store = Keystore.create(2)
    store.extend(3)
    assert len(store) == 5


def test_save_and_load_roundtrip(tmp_path):
    path = tmp_path / "keys.json"
    store = Keystore.create(3)
    store.save(path)
    loaded = Keystore.load(path)
    assert len(loaded) == 3
    assert loaded.unspent()[0].public == store.unspent()[0].public


def test_spent_key_is_tombstoned_on_disk(tmp_path):
    path = tmp_path / "keys.json"
    store = Keystore.create(3)
    a, _ = store.next_pair()
    sign(a, {"x": 1})
    store.save(path)
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["keys"][0]["used"] is True
    assert data["keys"][0]["pairs"] is None
    loaded = Keystore.load(path)
    assert len(loaded.unspent()) == 2
    assert loaded.unspent()[0].public != a.public


def test_spent_private_material_not_on_disk(tmp_path):
    path = tmp_path / "keys.json"
    store = Keystore.create(2)
    a, _ = store.next_pair()
    secret = a.private[0][0]
    sign(a, {"x": 1})
    store.save(path)
    assert secret not in path.read_text(encoding="utf-8")


def test_signature_survives_keystore_rotation(tmp_path):
    path = tmp_path / "keys.json"
    store = Keystore.create(3)
    a, _ = store.next_pair()
    payload = {"amount": 7}
    sig = sign(a, payload)
    store.save(path)
    assert verify(sig, payload) is True


def test_load_corrupt_json(tmp_path):
    path = tmp_path / "keys.json"
    path.write_text("not json", encoding="utf-8")
    with pytest.raises(KeystoreError):
        Keystore.load(path)


def test_load_missing_file(tmp_path):
    with pytest.raises(KeystoreError):
        Keystore.load(tmp_path / "nope.json")


def test_from_dict_bad_version():
    with pytest.raises(KeystoreError):
        Keystore.from_dict({"version": "99", "keys": []})


def test_from_dict_empty_keys():
    with pytest.raises(KeystoreError):
        Keystore.from_dict({"version": "1", "keys": []})


def test_from_dict_corrupt_key():
    with pytest.raises(KeystoreError):
        Keystore.from_dict({"version": "1", "keys": [{"bits": 256, "pairs": []}]})


def test_exhausted_store_auto_extends():
    store = Keystore.create(2)
    for _ in range(3):
        a, b = store.next_pair()
        sign(a, {"x": 1})
    # next_pair() must keep working past the original key count: it extends
    # the keystore whenever fewer than two unspent keys remain.
    a, b = store.next_pair()
    assert a is not b and not a.used
    assert len(store.unspent()) >= 2


def test_private_keys_are_unique():
    store = Keystore.create(3)
    privs = [k.private[0][0] for k in store._keys]
    assert len(set(privs)) == 3


def test_to_dict_has_algorithm():
    assert Keystore.create(1).to_dict()["algorithm"] == "lamport-sha256-256"
