"""Tests for Merkle inclusion proofs."""
import pytest

from stableboy.merkle import (
    MerkleError, build_tree, proof, verify_proof,
)


@pytest.mark.parametrize("n", [1, 2, 3, 4, 5, 7, 8, 9])
def test_every_leaf_has_a_valid_proof(n):
    leaves = [f"leaf-{i}" for i in range(n)]
    tree = build_tree(leaves)
    for i, leaf in enumerate(leaves):
        p = proof(tree, i)
        assert verify_proof(leaf, p, tree["root"]) is True


def test_root_is_64_hex():
    root = build_tree(["a", "b"])["root"]
    assert len(root) == 64 and root == root.lower()


def test_different_leaves_different_root():
    assert build_tree(["a"])["root"] != build_tree(["b"])["root"]


def test_wrong_leaf_fails():
    tree = build_tree(["a", "b", "c"])
    assert verify_proof("WRONG", proof(tree, 1), tree["root"]) is False


def test_wrong_root_fails():
    tree = build_tree(["a", "b", "c"])
    assert verify_proof("b", proof(tree, 1), "0" * 64) is False


def test_proof_for_other_index_fails():
    tree = build_tree(["a", "b", "c"])
    p = proof(tree, 0)
    assert verify_proof("b", p, tree["root"]) is False


def test_empty_tree_raises():
    with pytest.raises(MerkleError):
        build_tree([])


def test_proof_index_out_of_range():
    tree = build_tree(["a", "b"])
    for idx in (-1, 2, 99):
        with pytest.raises(MerkleError):
            proof(tree, idx)


def test_odd_leaf_is_duplicated():
    a = build_tree(["a", "b", "c"])
    b = build_tree(["a", "b", "c", "c"])
    assert a["root"] == b["root"]


def test_levels_count():
    tree = build_tree([str(i) for i in range(5)])
    assert tree["levels"][-1][0] == tree["root"]
    assert tree["count"] == 5


def test_verify_proof_never_raises_on_garbage():
    for bad in (None, [], "", {}, {"index": 0}):
        assert verify_proof("x", bad) is False


def test_tampered_proof_fails():
    tree = build_tree(["a", "b", "c", "d"])
    p = proof(tree, 2)
    p["path"][0]["hash"] = "0" * 64
    assert verify_proof("c", p, tree["root"]) is False


def test_tampered_leaf_hash_fails():
    tree = build_tree(["a", "b"])
    p = proof(tree, 0)
    p["leaf_hash"] = "0" * 64
    assert verify_proof("a", p, tree["root"]) is False


def test_proof_is_json_serialisable():
    import json
    tree = build_tree(["a", "b", "c"])
    p = proof(tree, 1)
    assert verify_proof("b", json.loads(json.dumps(p)), tree["root"]) is True


def test_proof_contains_index_and_root():
    tree = build_tree(["a", "b"])
    p = proof(tree, 1)
    assert p["index"] == 1 and p["root"] == tree["root"]


def test_single_leaf_path_is_empty():
    tree = build_tree(["only"])
    assert proof(tree, 0)["path"] == []
    assert verify_proof("only", proof(tree, 0)) is True
