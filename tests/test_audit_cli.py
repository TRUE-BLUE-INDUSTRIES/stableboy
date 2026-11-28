from conftest import issue as _issue, run_cli as _run


def test_audit_command(workspace, tmp_path):
    tmp_path, chain, keys = workspace
    _issue(tmp_path, chain, keys)
    out = tmp_path / "audit.html"
    r = _run("audit", "--chain", chain, "--output", out, cwd=tmp_path)
    assert r.returncode == 0 and out.exists()
    text = out.read_text(encoding="utf-8")
    assert "<!DOCTYPE html>" in text and "PASS" in text


def test_audit_report_has_no_external_assets(workspace, tmp_path):
    tmp_path, chain, keys = workspace
    _issue(tmp_path, chain, keys)
    out = tmp_path / "audit.html"
    _run("audit", "--chain", chain, "--output", out, cwd=tmp_path)
    text = out.read_text(encoding="utf-8")
    assert "http://" not in text and "<script" not in text


def test_demo_writes_audit_report(tmp_path):
    _run("demo", "--output-dir", tmp_path / "demo", cwd=tmp_path)
    out = tmp_path / "demo" / "audit.html"
    assert out.exists() and "<!DOCTYPE html>" in out.read_text(encoding="utf-8")


def test_audit_missing_chain_returns_2(tmp_path):
    r = _run("audit", "--chain", tmp_path / "nope",
             "--output", tmp_path / "out.html", cwd=tmp_path)
    assert r.returncode == 2
