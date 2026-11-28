"""Deterministic serialization and hashing for stableboy.

A hash chain is only as trustworthy as its byte encoding. Python dicts have
insertion order and floats have platform-dependent representations, so we
canonicalize everything to sorted-key compact UTF-8 JSON before hashing.

Money is always an integer number of minor units (cents). Floats are rejected
in canonical payloads to make "the same receipt" mean the same bytes on every
platform and Python version.
"""
from __future__ import annotations

import hashlib
import json
import math
from typing import Any


class CanonicalError(ValueError):
    """Raised when a value cannot be serialized deterministically."""


def canonical_json(value: Any) -> str:
    """Return a deterministic JSON string for *value*.

    - dict keys are sorted by their string form
    - no insignificant whitespace
    - floats are rejected (use integer minor units or strings)
    - non-finite numbers, bytes and unknown types are rejected
    """
    def _norm(v: Any, path: str) -> Any:
        if v is None or isinstance(v, bool) or isinstance(v, int):
            return v
        if isinstance(v, float):
            if not math.isfinite(v):
                raise CanonicalError(f"non-finite float at {path}")
            raise CanonicalError(
                f"float at {path} is not allowed; use integer minor units or a string"
            )
        if isinstance(v, str):
            return v
        if isinstance(v, (list, tuple)):
            return [_norm(x, f"{path}[{i}]") for i, x in enumerate(v)]
        if isinstance(v, dict):
            out = {}
            for key in sorted(v.keys(), key=lambda k: str(k)):
                if not isinstance(key, str):
                    raise CanonicalError(f"non-string dict key at {path}: {key!r}")
                out[key] = _norm(v[key], f"{path}.{key}")
            return out
        raise CanonicalError(f"unsupported type at {path}: {type(v).__name__}")

    normalized = _norm(value, "$")
    return json.dumps(normalized, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False)


def sha256_hex(value: Any) -> str:
    """Hash a canonicalized value and return lowercase hex digest."""
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def sha256_bytes(data: bytes) -> str:
    """Hash raw bytes (for file contents) and return lowercase hex digest."""
    return hashlib.sha256(data).hexdigest()


GENESIS_HASH = "0" * 64
