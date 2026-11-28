# Contributing

Thanks for looking at stableboy.

## Ground rules

- `src/` uses **only the Python standard library**. No third-party imports in
  runtime code; pytest appears in `tests/` only.
- **Canonical serialization is a compatibility boundary.** Any change to
  `canonical_json` changes every receipt hash ever produced. It requires a
  schema version bump and a migration note.
- Every behavior change ships with tests. Run `python -m pytest tests -q`
  before opening a PR.
- Security-relevant changes need a corresponding update to `SECURITY.md`.
- Keep limitations honest. Do not add claims about legal standing, payment
  settlement, or production-readiness that the code does not support.

## Setup

```bash
python -m venv .venv
./.venv/Scripts/python -m pip install -e ".[dev]"   # Windows
. .venv/bin/activate && pip install -e ".[dev]"      # POSIX
python -m pytest tests -q
python -m stableboy demo
```

## Adding a verification check

Add it to `ReceiptChain.verify` in `chain.py` with a stable `code`, a boolean,
and a human-readable detail. Add a passing case and at least one tamper case
in `tests/test_chain.py`. Document it in the README's verification table.

## Commit style

Short imperative subject, then a body explaining *why*. Note the platform and
Python version when a fix is platform-specific — the CI matrix covers Ubuntu
and Windows on Python 3.10-3.13, and portability bugs often only appear there.
