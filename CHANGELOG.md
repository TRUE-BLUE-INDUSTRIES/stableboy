# Changelog

## v0.1.0

Initial release.

- Canonical deterministic JSON serialization; floats rejected, money as
  integer minor units.
- Lamport one-time SHA-256 signatures with single-use enforcement and forward
  key commitments embedded in every receipt.
- Append-only hash chain with offline verification: sequence continuity, hash
  links, signatures, key commitments, replay and double-spend guards,
  timestamp ordering, optional external head anchor.
- Deterministic policy gates (amount caps, currency/action allowlists,
  blocked counterparties, evidence/terms requirements).
- Merkle inclusion proofs with a compact proof/verify CLI.
- Local keystore with spent-key tombstones so private material is discarded
  after use while replay protection survives save/load.
- Bridge to the tracegate ecosystem: commit to an agent trace's hash as
  evidence, and export the ledger as a tracegate-format trace.
- Self-contained HTML audit report with no external assets or JavaScript.
- CLI: `init`, `issue`, `verify`, `show`, `root`, `proof`, `verify-proof`,
  `tamper-demo`, `audit`, `from-trace`, `export-trace`, `demo`.
- 231 tests; CI matrix on Ubuntu and Windows across Python 3.10-3.13.

Known limitations are documented in README.md and SECURITY.md — most
importantly that a hash chain alone cannot detect tail truncation, and that
an issuer holding the keystore can construct a different valid chain.
