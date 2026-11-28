"""Merkle inclusion proofs over receipt hashes.

Why this matters for commerce: a counterparty should be able to prove that
one specific commitment was part of a published batch *without* receiving the
whole ledger. Commit to a single 32-byte root (say, in a signed email or a
public notice), then hand over a compact proof per receipt.

This is a plain binary Merkle tree over SHA-256, not a blockchain: no
consensus, no mining, no coin. Just an integrity commitment.
"""
from __future__ import annotations

import hashlib
from typing import Any

from .canonical import canonical_json


class MerkleError(ValueError):
    """Raised for an invalid proof or tree."""


def _leaf(data: Any) -> str:
    return hashlib.sha256(canonical_json({"leaf": data}).encode("utf-8")).hexdigest()


def _parent(left: str, right: str) -> str:
    return hashlib.sha256((left + right).encode("ascii")).hexdigest()


def build_tree(leaves: list) -> dict:
    """Return ``{'root', 'count', 'levels'}`` for *leaves* (any JSON values)."""
    if not leaves:
        raise MerkleError("cannot build a Merkle tree over zero leaves")
    level = [_leaf(x) for x in leaves]
    levels = [level]
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else level[i]
            nxt.append(_parent(left, right))
        levels.append(nxt)
        level = nxt
    return {"root": level[0], "count": len(leaves), "levels": levels}


def proof(tree: dict, index: int) -> dict:
    """Build an inclusion proof for leaf *index*."""
    if not isinstance(index, int) or not (0 <= index < tree["count"]):
        raise MerkleError("index out of range")
    path = []
    idx = index
    for level in tree["levels"][:-1]:
        sibling = idx ^ 1
        if sibling >= len(level):
            sibling = idx  # odd node duplicated
        side = "left" if sibling < idx else "right"
        path.append({"hash": level[sibling], "side": side})
        idx //= 2
    return {"index": index, "leaf_hash": tree["levels"][0][index],
            "root": tree["root"], "count": tree["count"], "path": path}


def verify_proof(leaf_value: Any, proof_obj: dict, root: str = "") -> bool:
    """Verify *leaf_value* is included under ``root`` (or the proof's root)."""
    try:
        if not isinstance(proof_obj, dict):
            return False
        expected_root = root or proof_obj["root"]
        computed = _leaf(leaf_value)
        if computed != proof_obj.get("leaf_hash"):
            return False
        idx = proof_obj["index"]
        for step in proof_obj["path"]:
            sibling = step["hash"]
            if step["side"] == "left":
                computed = _parent(sibling, computed)
            else:
                computed = _parent(computed, sibling)
            idx //= 2
        return computed == expected_root
    except (KeyError, TypeError, IndexError, ValueError):
        return False


def root_for_receipts(receipts: list) -> dict:
    """Convenience: Merkle tree over receipt hash strings."""
    return build_tree([r.hash() for r in receipts])
