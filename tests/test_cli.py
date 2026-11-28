"""Tests for the CLI."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import issue as _issue, run_cli as _run

ROOT = Path(__file__).resolve().parents[1]


def test_version():
    r = _run("--version")
    assert r.returncode == 0 and "0.1.0" in r.stdout


def test_no_args_returns_2():
    assert _run().returncode == 2


def test_init_creates_files(workspace):
    _, chain, keys = workspace
    assert chain.exists() and keys.exists()


def test_init_returns_2_on_bad_count(tmp_path):
    r = _run("init", "--keystore", tmp_path / "k", "--chain", tmp_path / "c",
             "--keys", "0", cwd=tmp_path)
    assert r.returncode == 2


def test_issue_and_verify(workspace):
    tmp_path, chain, keys = workspace
    assert _issue(tmp_path, chain, keys).returncode == 0
    r = _run("verify", "--chain", chain, cwd=tmp_path)
    assert r.returncode == 0 and "RESULT: PASS" in r.stdout


def test_issue_twice(workspace):
    tmp_path, chain, keys = workspace
    assert _issue(tmp_path, chain, keys).returncode == 0
    assert _issue(tmp_path, chain, keys, nonce="n-2", reference="PO-2").returncode == 0
    r = _run("verify", "--chain", chain, cwd=tmp_path)
    assert r.returncode == 0


def test_show(workspace):
    tmp_path, chain, keys = workspace
    _issue(tmp_path, chain, keys)
    r = _run("show", "--chain", chain, cwd=tmp_path)
    assert r.returncode == 0 and "agent-1" in r.stdout


def test_verify_json(workspace):
    tmp_path, chain, keys = workspace
    _issue(tmp_path, chain, keys)
    r = _run("verify", "--chain", chain, "--json", cwd=tmp_path)
    assert json.loads(r.stdout)["ok"] is True


def test_verify_missing_chain_returns_2(tmp_path):
    assert _run("verify", "--chain", tmp_path / "nope", cwd=tmp_path).returncode == 2


def test_issue_missing_keystore_returns_2(tmp_path):
    r = _issue(tmp_path, tmp_path / "c", tmp_path / "missing")
    assert r.returncode == 2


def test_root(workspace):
    tmp_path, chain, keys = workspace
    _issue(tmp_path, chain, keys)
    r = _run("root", "--chain", chain, cwd=tmp_path)
    assert r.returncode == 0 and len(r.stdout.strip()) == 64


def test_proof_and_verify_proof(workspace, tmp_path):
    tmp_path, chain, keys = workspace
    _issue(tmp_path, chain, keys)
    _issue(tmp_path, chain, keys, nonce="n-2", reference="PO-2")
    root = _run("root", "--chain", chain, cwd=tmp_path).stdout.strip()
    pfile = tmp_path / "proof.json"
    assert _run("proof", "--chain", chain, "--seq", 1, "--output", pfile,
                cwd=tmp_path).returncode == 0
    r = _run("verify-proof", "--proof", pfile, "--root", root, cwd=tmp_path)
    assert r.returncode == 0 and "VALID" in r.stdout


def test_verify_proof_wrong_root_fails(workspace, tmp_path):
    tmp_path, chain, keys = workspace
    _issue(tmp_path, chain, keys)
    pfile = tmp_path / "proof.json"
    _run("proof", "--chain", chain, "--seq", 0, "--output", pfile, cwd=tmp_path)
    r = _run("verify-proof", "--proof", pfile, "--root", "0" * 64, cwd=tmp_path)
    assert r.returncode == 1


def test_tamper_demo(workspace):
    tmp_path, chain, keys = workspace
    _issue(tmp_path, chain, keys)
    _issue(tmp_path, chain, keys, nonce="n-2", reference="PO-2")
    r = _run("tamper-demo", "--chain", chain, cwd=tmp_path)
    assert r.returncode == 0 and "DETECTED" in r.stdout


def test_tamper_demo_empty_chain_returns_2(workspace):
    tmp_path, chain, _ = workspace
    assert _run("tamper-demo", "--chain", chain, cwd=tmp_path).returncode == 2


def test_verify_with_head_anchor(workspace):
    tmp_path, chain, keys = workspace
    _issue(tmp_path, chain, keys)
    head = _run("show", "--chain", chain, cwd=tmp_path)
    # get the head hash via root-style: recompute from show is not exposed,
    # so use the json report's head_hash instead
    r = _run("verify", "--chain", chain, "--json", cwd=tmp_path)
    anchor = json.loads(r.stdout)["head_hash"]
    ok = _run("verify", "--chain", chain, "--head", anchor, cwd=tmp_path)
    bad = _run("verify", "--chain", chain, "--head", "0" * 64, cwd=tmp_path)
    assert ok.returncode == 0 and bad.returncode == 1


def test_from_trace(workspace, tmp_path):
    trace = tmp_path / "t.jsonl"
    trace.write_text('{"type":"user","content":"hi"}\n', encoding="utf-8")
    r = _run("from-trace", "--trace", trace, cwd=tmp_path)
    assert r.returncode == 0 and "trace_sha256" in r.stdout


def test_from_trace_bad_file_returns_2(tmp_path):
    assert _run("from-trace", "--trace", tmp_path / "nope", cwd=tmp_path).returncode == 2


def test_export_trace(workspace, tmp_path):
    tmp_path, chain, keys = workspace
    _issue(tmp_path, chain, keys)
    out = tmp_path / "export.jsonl"
    r = _run("export-trace", "--chain", chain, "--output", out, cwd=tmp_path)
    assert r.returncode == 0 and out.exists()
    assert json.loads(out.read_text().splitlines()[0])["type"] == "tool_call"


def test_demo(tmp_path):
    r = _run("demo", "--output-dir", tmp_path / "demo", cwd=tmp_path)
    assert r.returncode == 0, r.stderr
    assert "DETECTED" in r.stdout
    assert (tmp_path / "demo" / "chain.jsonl").exists()
    assert (tmp_path / "demo" / "merkle-root.txt").exists()


def test_demo_chain_verifies(tmp_path):
    _run("demo", "--output-dir", tmp_path / "demo", cwd=tmp_path)
    r = _run("verify", "--chain", tmp_path / "demo" / "chain.jsonl",
             "--policy", tmp_path / "demo" / "policy.json", cwd=tmp_path)
    assert r.returncode == 0


def test_demo_trace_export_consumable_by_tracegate(tmp_path):
    _run("demo", "--output-dir", tmp_path / "demo", cwd=tmp_path)
    import sys
    tg = ROOT.parent / "tracegate" / "src"
    if not tg.exists():
        pytest.skip("tracegate checkout not present")
    sys.path.insert(0, str(tg))
    from tracegate.trace import Trace
    text = (tmp_path / "demo" / "receipts-trace.jsonl").read_text(encoding="utf-8")
    assert Trace.from_jsonl(text).step_count == 5


def test_cli_never_leaks_traceback(workspace):
    tmp_path, chain, keys = workspace
    _issue(tmp_path, chain, keys)
    r = _run("verify", "--chain", tmp_path / "nope", cwd=tmp_path)
    assert "Traceback" not in r.stderr
