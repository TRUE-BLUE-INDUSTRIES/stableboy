"""Tests for the self-contained HTML audit report."""
import re

import pytest

from stableboy.canonical import GENESIS_HASH
from stableboy.chain import ReceiptChain
from stableboy.keystore import Keystore
from stableboy.report import render_report


@pytest.fixture()
def fixture_chain():
    store = Keystore.create(4)
    chain = ReceiptChain()
    for i in range(2):
        signing, nxt = store.next_pair()
        chain.append(
            signing_key=signing, next_key=nxt,
            actor="agent-1", counterparty="vendor-1", action="quote",
            amount_minor=1000 + i, currency="USD", reference=f"PO-{i}",
            evidence_sha256=GENESIS_HASH, terms_sha256=GENESIS_HASH,
            nonce=f"n-{i}", issued_at="2026-01-01T00:00:00Z",
        )
    return chain


def test_complete_document(fixture_chain):
    html = render_report(fixture_chain.verify(), fixture_chain.receipts)
    assert html.startswith("<!DOCTYPE html>")
    assert "<html" in html and "</html>" in html
    assert "<style>" in html


def test_no_external_assets(fixture_chain):
    html = render_report(fixture_chain.verify(), fixture_chain.receipts)
    assert "http://" not in html and "https://" not in html
    assert "<script" not in html and "<link" not in html
    assert "url(" not in html and "@import" not in html


def test_verdict_pass(fixture_chain):
    html = render_report(fixture_chain.verify(), fixture_chain.receipts)
    assert 'class="verdict pass">PASS' in html


def test_verdict_fail_on_empty():
    html = render_report(ReceiptChain().verify(), [])
    assert 'class="verdict fail">FAIL' in html


def test_checks_rendered(fixture_chain):
    report = fixture_chain.verify()
    html = render_report(report, fixture_chain.receipts)
    for f in report.findings:
        assert f.code in html


def test_receipts_rendered(fixture_chain):
    html = render_report(fixture_chain.verify(), fixture_chain.receipts)
    assert "PO-0" in html and "PO-1" in html
    assert "agent-1" in html


def test_amounts_formatted(fixture_chain):
    html = render_report(fixture_chain.verify(), fixture_chain.receipts)
    assert "1,000" in html or "1000" in html


def test_html_escaped(fixture_chain):
    fixture_chain.receipts[0].actor = "<script>alert(1)</script>"
    html = render_report(fixture_chain.verify(), fixture_chain.receipts)
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html


def test_title_escaped(fixture_chain):
    html = render_report(fixture_chain.verify(), fixture_chain.receipts,
                         title="<b>x</b>")
    assert "<b>x</b>" not in html and "&lt;b&gt;" in html


def test_deterministic(fixture_chain):
    report = fixture_chain.verify()
    assert render_report(report, fixture_chain.receipts) == render_report(
        report, fixture_chain.receipts)


def test_empty_receipts_placeholder():
    html = render_report(ReceiptChain().verify(), [])
    assert "No receipts." in html


def test_head_hash_shown(fixture_chain):
    report = fixture_chain.verify()
    html = render_report(report, fixture_chain.receipts)
    assert report.head_hash[:24] in html


def test_signature_status_shown(fixture_chain):
    html = render_report(fixture_chain.verify(), fixture_chain.receipts)
    assert "valid" in html.lower()


def test_report_is_str(fixture_chain):
    assert isinstance(render_report(fixture_chain.verify(), fixture_chain.receipts), str)


def test_no_remote_reference_pattern(fixture_chain):
    html = render_report(fixture_chain.verify(), fixture_chain.receipts)
    assert not re.search(r'(?:src|href)\s*=\s*["\']https?:', html)
