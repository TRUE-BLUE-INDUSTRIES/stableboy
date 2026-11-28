# Security

## Reporting a vulnerability

Please open a private security advisory on the repository rather than a public
issue. Do not include real keys, receipts, or counterparty data.

## Threat model

stableboy protects **integrity of a recorded chain**, not the honesty of
the party that created it.

What it does defend against, given an exported chain:

- editing, deleting, or reordering historical receipts (hash links + signatures)
- substituting a different signing key (forward key commitments)
- replaying a nonce or duplicating an economic commitment (explicit guards)
- silently dropping tail receipts, **if** the verifier has an out-of-band head
  hash or Merkle root (the `head_anchor` check / `verify-proof --root`)

What it does **not** defend against:

- **A malicious issuer building a fresh chain from genesis.** The issuer holds
  the keystore and can produce a different, equally internally-consistent
  chain. Only an out-of-band, independently published head anchor distinguishes
  them. This is the single most important limitation.
- **Stolen keystore material.** There is no encryption at rest, no HSM, no OS
  keychain integration, and no rotation policy. `Keystore.save()` makes a
  best-effort `0600` on POSIX; Windows relies on ACLs. Treat the keystore file
  as a secret and keep it off shared storage.
- **Key reuse enforced only by convention.** The in-memory `used` flag and the
  chain's commitment structure make reuse detectable, but a caller who
  deliberately reuses a private key before saving is outside the model.
- **False actor identities.** `actor` and `counterparty` are plain strings.
- **Untrusted timestamps.** `issued_at` is self-reported.
- **Side channels in the Lamport implementation.** It is a textbook,
  research-grade implementation with no constant-time guarantees, no
  hardening against fault injection, and no formal verification.

## Cryptographic choices

Lamport one-time signatures over SHA-256 were chosen because they are
post-quantum in the sense that they rely only on preimage resistance of a hash
function, and because they need nothing outside the Python standard library.
They are **not** a drop-in replacement for Ed25519: keys are single-use, large,
and must never be reused. Reusing a Lamport key leaks enough information to
forge signatures on other messages. The code marks keys used and discards
spent private material on save; do not work around that.

## Operational guidance

- Publish the head hash or Merkle root through a channel the counterparty
  already trusts, at the time of settlement. Without it, tail truncation is
  undetectable.
- Keep the keystore separate from the chain. A verifier should receive only the
  chain and (optionally) a proof and a root.
- Retain the original evidence files whose hashes appear in receipts; the
  chain proves the hash, not the content.
- Do not treat a `verify` pass as legal proof of a contract or a transfer of
  value. It is an integrity check.
