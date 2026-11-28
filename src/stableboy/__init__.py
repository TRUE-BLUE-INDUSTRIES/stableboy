"""stableboy — offline, tamper-evident receipts for autonomous agents.

Pure Python standard library. No network, no blockchain, no consensus, no
elliptic curves. A verifier needs only the exported receipt chain.
"""
from __future__ import annotations

from .canonical import GENESIS_HASH, CanonicalError, canonical_json, sha256_bytes, sha256_hex
from .chain import ChainError, Finding, ReceiptChain, VerificationReport
from .lamport import KeyPair, SignatureError, sign, verify
from .merkle import MerkleError, build_tree, proof, root_for_receipts, verify_proof
from .policy import Policy, PolicyError
from .receipt import Receipt, ReceiptError, make_receipt, utc_now
from .keystore import Keystore, KeystoreError
from .bridge import BridgeError, chain_to_trace, evidence_from_trace
from .report import render_report

__version__ = "0.1.0"

__all__ = [
    "GENESIS_HASH", "CanonicalError", "canonical_json", "sha256_bytes", "sha256_hex",
    "ChainError", "Finding", "ReceiptChain", "VerificationReport",
    "KeyPair", "SignatureError", "sign", "verify",
    "MerkleError", "build_tree", "proof", "root_for_receipts", "verify_proof",
    "Policy", "PolicyError",
    "Receipt", "ReceiptError", "make_receipt", "utc_now",
    "Keystore", "KeystoreError",
    "BridgeError", "chain_to_trace", "evidence_from_trace",
    "render_report",
    "__version__",
]
