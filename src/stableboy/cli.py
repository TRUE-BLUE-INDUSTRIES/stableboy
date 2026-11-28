"""Command-line interface for stableboy."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .bridge import BridgeError, chain_to_trace, evidence_from_trace
from .canonical import GENESIS_HASH, sha256_bytes
from .chain import ChainError, ReceiptChain
from .keystore import Keystore, KeystoreError
from .lamport import KeyPair
from .merkle import proof as merkle_proof, root_for_receipts, verify_proof
from .policy import Policy, PolicyError
from .receipt import ReceiptError
from .report import render_report

_ROOT = Path(__file__).resolve().parents[2]


def _die(msg: str) -> int:
    print(f"error: {msg}", file=sys.stderr)
    return 2


def _json(path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _cmd_init(args) -> int:
    try:
        store = Keystore.create(args.keys)
        store.save(args.keystore)
        ReceiptChain().save(args.chain)
    except (OSError, KeystoreError, ChainError) as exc:
        return _die(str(exc))
    print(f"Created keystore with {args.keys} one-time keys: {args.keystore}")
    print(f"Created empty receipt chain: {args.chain}")
    print("Keep the keystore private. The chain alone is safe to share.")
    return 0


def _cmd_issue(args) -> int:
    try:
        store = Keystore.load(args.keystore)
        chain = ReceiptChain.load(args.chain)
        signing, nxt = store.next_pair()
        evidence = (sha256_bytes(Path(args.evidence).read_bytes())
                    if args.evidence else GENESIS_HASH)
        terms = (sha256_bytes(Path(args.terms).read_bytes())
                 if args.terms else GENESIS_HASH)
        receipt = chain.append(
            signing_key=signing, next_key=nxt,
            actor=args.actor, counterparty=args.counterparty,
            action=args.action, amount_minor=args.amount,
            currency=args.currency, reference=args.reference,
            evidence_sha256=evidence, terms_sha256=terms,
            nonce=args.nonce, issued_at=args.issued_at or "",
        )
        chain.save(args.chain)
        store.save(args.keystore)
    except (OSError, KeystoreError, ChainError, ReceiptError, ValueError) as exc:
        return _die(str(exc))
    print(f"seq={receipt.seq} action={receipt.action} "
          f"amount={receipt.amount_minor} {receipt.currency} "
          f"hash={receipt.hash()[:16]}... signed=ok")
    return 0


def _cmd_verify(args) -> int:
    try:
        chain = ReceiptChain.load(args.chain)
        policy = Policy.load(args.policy) if args.policy else None
        report = chain.verify(policy=policy, now=args.now or "",
                              expected_head_hash=args.head or "")
    except (OSError, ChainError, PolicyError, ValueError) as exc:
        return _die(str(exc))
    if args.json:
        print(report.to_json())
    else:
        print(f"Chain: {args.chain}")
        print(f"Receipts: {report.receipt_count}  Head: {report.head_hash[:16]}...")
        for f in report.findings:
            print(f"  [{'PASS' if f.ok else 'FAIL'}] {f.code:<28} {f.detail}")
        print(f"RESULT: {'PASS' if report.ok else 'FAIL'}")
    return 0 if report.ok else 1


def _cmd_show(args) -> int:
    try:
        chain = ReceiptChain.load(args.chain)
    except (OSError, ChainError, ValueError) as exc:
        return _die(str(exc))
    if not len(chain):
        print("chain is empty")
        return 0
    for r in chain.receipts:
        print(f"#{r.seq:<3} {r.issued_at}  {r.actor} -> {r.counterparty}  "
              f"{r.action:<16} {r.amount_minor:>10} {r.currency}  "
              f"ref={r.reference}  hash={r.hash()[:12]}")
    return 0


def _cmd_root(args) -> int:
    try:
        chain = ReceiptChain.load(args.chain)
        tree = root_for_receipts(chain.receipts)
    except (OSError, ChainError, ValueError) as exc:
        return _die(str(exc))
    print(tree["root"])
    return 0


def _cmd_proof(args) -> int:
    try:
        chain = ReceiptChain.load(args.chain)
        tree = root_for_receipts(chain.receipts)
        obj = merkle_proof(tree, args.seq)
        obj["receipt_hash"] = chain.receipts[args.seq].hash()
    except (OSError, ChainError, ValueError, IndexError) as exc:
        return _die(str(exc))
    text = json.dumps(obj, indent=2)
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
        print(f"wrote proof for seq {args.seq} to {args.output}")
    else:
        print(text)
    return 0


def _cmd_verify_proof(args) -> int:
    try:
        obj = _json(args.proof)
        ok = verify_proof(obj["receipt_hash"], obj, root=args.root or "")
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return _die(str(exc))
    print(f"proof: {'VALID' if ok else 'INVALID'}")
    return 0 if ok else 1


def _cmd_tamper_demo(args) -> int:
    """Show that editing any historical receipt breaks verification."""
    try:
        chain = ReceiptChain.load(args.chain)
        if not len(chain):
            return _die("chain is empty; run demo first")
    except (OSError, ChainError, ValueError) as exc:
        return _die(str(exc))
    clean = chain.verify()
    target = 0 if len(chain) == 1 else len(chain) // 2
    victim = chain.receipts[target]
    original = victim.amount_minor
    victim.amount_minor = original + 1
    broken = chain.verify()
    victim.amount_minor = original
    print(f"Original chain:  {'PASS' if clean.ok else 'FAIL'}")
    print(f"Edited seq {target} amount {original} -> {original + 1}")
    print(f"Edited chain:    {'PASS' if broken.ok else 'FAIL'}")
    if broken.ok:
        print("Tamper detection: MISSED")
        print("ERROR: tampering was NOT detected")
        return 1
    codes = [f.code for f in broken.failures()]
    print(f"Tamper detection: DETECTED")
    print(f"Detected by:     {', '.join(codes)}")
    print("The edit was reverted in memory; the file on disk is unchanged.")
    return 0


def _cmd_audit(args) -> int:
    try:
        chain = ReceiptChain.load(args.chain)
        policy = Policy.load(args.policy) if args.policy else None
        report = chain.verify(policy=policy)
        document = render_report(report, chain.receipts, title=args.title)
        Path(args.output).write_text(document, encoding="utf-8")
    except (OSError, ChainError, PolicyError, ValueError) as exc:
        return _die(str(exc))
    print(f"wrote audit report to {args.output} "
          f"({'PASS' if report.ok else 'FAIL'}, {report.receipt_count} receipts)")
    return 0


def _cmd_from_trace(args) -> int:
    try:
        info = evidence_from_trace(args.trace)
    except (OSError, BridgeError, ValueError) as exc:
        return _die(str(exc))
    print(json.dumps(info, indent=2))
    return 0


def _cmd_export_trace(args) -> int:
    try:
        chain = ReceiptChain.load(args.chain)
        text = chain_to_trace(chain.receipts)
        Path(args.output).write_text(text, encoding="utf-8")
    except (OSError, ChainError, ValueError) as exc:
        return _die(str(exc))
    print(f"wrote tracegate-format export to {args.output}")
    return 0


def _cmd_demo(args) -> int:
    """Scripted construction procurement scenario, fully offline."""
    work = Path(args.output_dir)
    work.mkdir(parents=True, exist_ok=True)
    chain_path = work / "chain.jsonl"
    store_path = work / "keystore.json"
    policy_path = work / "policy.json"
    evidence_path = work / "submittal-terms.txt"
    trace_path = work / "receipts-trace.jsonl"

    evidence_path.write_text(
        "Submittals shall be submitted at least 14 days prior to the work. "
        "Concrete shall attain 4000 psi at 28 days.", encoding="utf-8")
    policy_path.write_text(json.dumps({
        "max_amount_minor": 50000000,
        "allowed_currencies": ["USD"],
        "allowed_actions": ["quote", "purchase_order", "change_order", "invoice"],
        "require_evidence": False,
        "require_terms": False,
    }, indent=2), encoding="utf-8")

    store = Keystore.create(8)
    chain = ReceiptChain()
    terms_hash = None
    events = [
        ("quote", "True Blue Industries", "Cascade Concrete", 12500000,
         "BID-2026-014", "n-001"),
        ("purchase_order", "True Blue Industries", "Cascade Concrete", 12500000,
         "PO-2026-088", "n-002"),
        ("change_order", "True Blue Industries", "Cascade Concrete", 875000,
         "CO-2026-003", "n-003"),
        ("invoice", "Cascade Concrete", "True Blue Industries", 13375000,
         "INV-2026-117", "n-004"),
    ]
    for i, (action, actor, counterparty, amount, ref, nonce) in enumerate(events):
        signing, nxt = store.next_pair()
        evidence = (sha256_bytes(evidence_path.read_bytes())
                    if i == 0 else GENESIS_HASH)
        chain.append(
            signing_key=signing, next_key=nxt,
            actor=actor, counterparty=counterparty, action=action,
            amount_minor=amount, currency="USD", reference=ref,
            evidence_sha256=evidence, terms_sha256=GENESIS_HASH,
            nonce=nonce,
        )
    chain.save(chain_path)
    store.save(store_path)
    try:
        policy = Policy.load(policy_path)
        report = chain.verify(policy=policy)
    except (PolicyError, ValueError) as exc:
        return _die(str(exc))
    if not report.ok:
        print("demo verification FAILED:", file=sys.stderr)
        for f in report.failures():
            print(f"  {f.code}: {f.detail}", file=sys.stderr)
        return 1

    tree = root_for_receipts(chain.receipts)
    Path(work / "merkle-root.txt").write_text(tree["root"] + "\n", encoding="utf-8")
    Path(trace_path).write_text(chain_to_trace(chain.receipts), encoding="utf-8")
    report_path = work / "audit.html"
    Path(report_path).write_text(
        render_report(report, chain.receipts,
                      title="Stableboy demo — construction procurement"),
        encoding="utf-8")

    # Tamper detection demonstration (in memory only).
    victim = chain.receipts[1]
    original = victim.amount_minor
    victim.amount_minor = original + 1
    broken = chain.verify(policy=policy)
    victim.amount_minor = original

    print("stableboy demo — construction procurement")
    print("=" * 47)
    print(f"Receipts issued : {len(chain)}")
    print(f"Total committed: {sum(r.amount_minor for r in chain.receipts)} minor units")
    print(f"Merkle root    : {tree['root'][:24]}...")
    print(f"Verification   : {'PASS' if report.ok else 'FAIL'} "
          f"({len(report.findings)} checks)")
    print(f"Tamper test    : {'DETECTED' if not broken.ok else 'MISSED'} "
          f"({', '.join(f.code for f in broken.failures())})")
    print(f"Chain          : {chain_path}")
    print(f"Keystore       : {store_path} (keep private)")
    print(f"Trace export   : {trace_path}")
    print(f"Audit report   : {report_path}")
    if broken.ok:
        return 1
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(
        prog="stableboy",
        description="Offline, tamper-evident receipts for autonomous economic agents.")
    p.add_argument("--version", action="version", version=f"stableboy {__version__}")
    sub = p.add_subparsers(dest="command")

    q = sub.add_parser("init", help="create a keystore and empty chain")
    q.add_argument("--keystore", required=True)
    q.add_argument("--chain", required=True)
    q.add_argument("--keys", type=int, default=4)
    q.set_defaults(func=_cmd_init)

    q = sub.add_parser("issue", help="sign and append one receipt")
    for flag in ("keystore", "chain", "actor", "counterparty", "action",
                 "currency", "reference", "nonce"):
        q.add_argument(f"--{flag}", required=True)
    q.add_argument("--amount", type=int, required=True, help="integer minor units")
    q.add_argument("--evidence", help="file whose hash becomes evidence_sha256")
    q.add_argument("--terms", help="file whose hash becomes terms_sha256")
    q.add_argument("--issued-at", default="")
    q.set_defaults(func=_cmd_issue)

    q = sub.add_parser("verify", help="verify a chain offline")
    q.add_argument("--chain", required=True)
    q.add_argument("--policy")
    q.add_argument("--now", default="", help="fixed UTC timestamp for testing")
    q.add_argument("--head", default="", help="committed head hash (detects truncation)")
    q.add_argument("--json", action="store_true")
    q.set_defaults(func=_cmd_verify)

    q = sub.add_parser("show", help="list receipts")
    q.add_argument("--chain", required=True)
    q.set_defaults(func=_cmd_show)

    q = sub.add_parser("root", help="print the Merkle root")
    q.add_argument("--chain", required=True)
    q.set_defaults(func=_cmd_root)

    q = sub.add_parser("proof", help="build an inclusion proof")
    q.add_argument("--chain", required=True)
    q.add_argument("--seq", type=int, required=True)
    q.add_argument("--output")
    q.set_defaults(func=_cmd_proof)

    q = sub.add_parser("verify-proof", help="verify an inclusion proof")
    q.add_argument("--proof", required=True)
    q.add_argument("--root", default="")
    q.set_defaults(func=_cmd_verify_proof)

    q = sub.add_parser("tamper-demo", help="demonstrate tamper detection")
    q.add_argument("--chain", required=True)
    q.set_defaults(func=_cmd_tamper_demo)

    q = sub.add_parser("audit", help="write a self-contained HTML audit report")
    q.add_argument("--chain", required=True)
    q.add_argument("--output", required=True)
    q.add_argument("--policy")
    q.add_argument("--title", default="Stableboy audit")
    q.set_defaults(func=_cmd_audit)

    q = sub.add_parser("from-trace", help="summarize a tracegate trace as evidence")
    q.add_argument("--trace", required=True)
    q.set_defaults(func=_cmd_from_trace)

    q = sub.add_parser("export-trace", help="export receipts as a tracegate trace")
    q.add_argument("--chain", required=True)
    q.add_argument("--output", required=True)
    q.set_defaults(func=_cmd_export_trace)

    q = sub.add_parser("demo", help="run the offline construction scenario")
    q.add_argument("--output-dir", default=str(_ROOT / "examples" / "demo"))
    q.set_defaults(func=_cmd_demo)

    args = p.parse_args(argv)
    if not getattr(args, "func", None):
        p.print_help(sys.stderr)
        return 2
    try:
        return args.func(args)
    except Exception as exc:  # never surface a traceback to an operator
        return _die(f"{type(exc).__name__}: {exc}")
