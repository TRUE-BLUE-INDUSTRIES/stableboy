"""Tests for canonical serialization and hashing."""
import hashlib

import pytest

from stableboy.canonical import (
    GENESIS_HASH, CanonicalError, canonical_json, sha256_bytes, sha256_hex,
)


def test_sorted_keys():
    assert canonical_json({"b": 1, "a": 2}) == '{"a":2,"b":1}'


def test_no_whitespace():
    assert canonical_json({"a": [1, 2]}) == '{"a":[1,2]}'


def test_nested_sorting():
    a = {"z": {"y": 1, "x": 2}, "a": 1}
    b = {"a": 1, "z": {"x": 2, "y": 1}}
    assert canonical_json(a) == canonical_json(b)


def test_insertion_order_irrelevant():
    assert canonical_json({"a": 1, "b": 2}) == canonical_json({"b": 2, "a": 1})


def test_unicode_stable():
    assert canonical_json({"k": "café"}) == '{"k":"café"}'


def test_float_rejected():
    with pytest.raises(CanonicalError):
        canonical_json({"amount": 1.5})


def test_nan_rejected():
    with pytest.raises(CanonicalError):
        canonical_json({"x": float("nan")})


def test_inf_rejected():
    with pytest.raises(CanonicalError):
        canonical_json({"x": float("inf")})


def test_bytes_rejected():
    with pytest.raises(CanonicalError):
        canonical_json({"x": b"abc"})


def test_non_string_dict_key_rejected():
    with pytest.raises(CanonicalError):
        canonical_json({1: "a"})


def test_object_rejected():
    with pytest.raises(CanonicalError):
        canonical_json({"x": object()})


def test_tuple_normalised_to_list():
    assert canonical_json({"x": (1, 2)}) == '{"x":[1,2]}'


def test_bools_and_none():
    assert canonical_json({"a": True, "b": False, "c": None}) == '{"a":true,"b":false,"c":null}'


def test_sha256_hex_matches_manual():
    expected = hashlib.sha256(b'{"a":1}').hexdigest()
    assert sha256_hex({"a": 1}) == expected


def test_sha256_hex_is_deterministic():
    assert sha256_hex({"b": 2, "a": 1}) == sha256_hex({"a": 1, "b": 2})


def test_sha256_hex_is_lowercase_64():
    h = sha256_hex({"x": 1})
    assert len(h) == 64 and h == h.lower()


def test_sha256_bytes():
    assert sha256_bytes(b"hello") == hashlib.sha256(b"hello").hexdigest()


def test_genesis_hash():
    assert GENESIS_HASH == "0" * 64


def test_canonical_json_is_str():
    assert isinstance(canonical_json({"a": 1}), str)


def test_deep_nesting():
    value = {"a": {"b": {"c": [1, {"d": 2}]}}}
    assert canonical_json(value) == '{"a":{"b":{"c":[1,{"d":2}]}}}'


def test_list_of_dicts_sorted_internally():
    assert canonical_json([{"b": 1, "a": 2}]) == '[{"a":2,"b":1}]'
