---
name: Bug report
about: Report a verification, serialization, or CLI problem
title: ''
labels: bug
assignees: ''
---

**What happened**

A clear description of the incorrect verdict, error, or output.

**What you expected**

**Reproduction**

```bash
python -m stableboy demo
python -m stableboy verify --chain examples/demo/chain.jsonl --json
```

Please attach a minimal **chain.jsonl** only if it contains no real keys or
counterparty data. Never attach a `keystore.json` — it holds private signing
material. Redact `actor`, `counterparty`, and `reference` values if needed.

**Environment**

- OS and version:
- Python version:
- stableboy version (`python -m stableboy --version`):

**Additional context**

If a chain fails verification, include the `verify --json` findings.
