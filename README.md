# stableboy

**Offline, tamper-evident receipts for autonomous economic agents.**

*Why "stableboy"?* A stable boy's job is to keep valuable, restless things
accounted for and where they belong. That's the whole product: no grand
financial infrastructure, just careful custody of commitments that would
otherwise wander off. It's also a plain dictionary word, not a regulated
financial term.

![CI](https://img.shields.io/github/actions/workflow/status/TRUE-BLUE-INDUSTRIES/stableboy/ci.yml?branch=main)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)
![Zero dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen)
![Post-quantum signatures](https://img.shields.io/badge/signatures-Lamport%2FSHA--256-purple)

## The problem

When an AI agent quotes a price, issues a purchase order, or approves a change
order, someone eventually has to answer: *what exactly did it commit to, and
can we prove it wasn't edited afterwards?*

Today the answer is usually a log file, a database row, or a screenshot — all
of which the agent's operator can rewrite. For agent-mediated commerce to move
beyond low-stakes tasks, a counterparty needs a record they can verify
**without trusting the agent, its vendor, or a network service**.

stableboy is a reference implementation of that record. An agent signs
each economic commitment into an append-only hash chain. Any counterparty with
the exported file can verify it years later, offline, with no secret, no
certificate authority, and no blockchain.

> **Honest framing:** this is infrastructure research and a working reference
> implementation, not a deployed payment rail, a legal framework, or a
> consensus protocol. It does not move money. It makes a specific class of
> audit and dispute questions answerable. Whether that reduces transaction
> costs in the real economy is a hypothesis, not a result.

## What it actually does

```mermaid
flowchart LR
    A[Agent commits<br/>quote / PO / change order] --> B[Canonical JSON<br/>integer minor units]
    B --> C[Hash chain<br/>prev_hash + signature]
    C --> D[Receipt ledger<br/>JSONL]
    D --> E[Offline verifier<br/>8 structural checks]
    D --> F[Merkle root<br/>out-of-band anchor]
    D --> G[HTML audit report<br/>self-contained]
    T[tracegate agent trace] -->|evidence_sha256| C
```

- **Canonical serialization** — sorted keys, compact UTF-8, floats rejected.
  Money is always an integer number of minor units. The same commitment means
  the same bytes on every platform.
- **Hash chain** — every receipt includes the previous receipt's hash. Editing
  any historical field breaks the link and the signature.
- **Lamport one-time signatures** — 1979 hash-based signatures, built from
  SHA-256 alone. No elliptic curves, which means the scheme is not known to be
  broken by a large quantum computer. Each key signs exactly one receipt and
  is then destroyed. Every receipt commits to the *next* key, so a spent key
  cannot be swapped back in.
- **Replay and double-spend guards** — unique `actor+nonce` and unique
  economic commitment per chain.
- **Deterministic policy gates** — amount caps, currency/action allowlists,
  blocked counterparties, evidence requirements. Reviewable JSON, no model in
  the loop.
- **Merkle inclusion proofs** — prove one receipt was in a published batch
  without handing over the whole ledger.
- **Self-contained HTML audit report** — no external assets, no JavaScript,
  safe to attach to a CI job or open on an air-gapped machine.
- **Interoperable** — commits to the hash of a
  [tracegate](https://github.com/TRUE-BLUE-INDUSTRIES/tracegate) agent trace as
  evidence, and exports the ledger as a tracegate-format trace that
  [traceviz](https://github.com/TRUE-BLUE-INDUSTRIES/traceviz) can render.

The whole runtime is **Python standard library only**. No pip install at
runtime, no network calls, no services.

## Quickstart

```bash
pip install -e .

# Run a full offline construction-procurement scenario
python -m stableboy demo

# Or build your own chain
python -m stableboy init --keystore keys.json --chain chain.jsonl --keys 8
python -m stableboy issue \
  --keystore keys.json --chain chain.jsonl \
  --actor "True Blue Industries" --counterparty "Cascade Concrete" \
  --action quote --amount 12500000 --currency USD \
  --reference BID-2026-014 --nonce n-001 \
  --evidence submittal-terms.txt

# Verify offline — no keystore needed
python -m stableboy verify --chain chain.jsonl --policy policy.json

# Prove one receipt was in the published batch
python -m stableboy root --chain chain.jsonl
python -m stableboy proof --chain chain.jsonl --seq 1 --output proof.json
python -m stableboy verify-proof --proof proof.json --root <root>

# Human-readable evidence
python -m stableboy audit --chain chain.jsonl --output audit.html
python -m stableboy tamper-demo --chain chain.jsonl
```

`demo` writes a four-receipt procurement chain (quote → purchase order →
change order → invoice), a Merkle root, a tracegate trace export, an HTML audit
report, and demonstrates that editing a historical amount is caught by both
the hash links and the signature.

## Verification checks

| Check | What it catches |
|---|---|
| `non_empty` | empty ledger |
| `sequence_continuity` | gaps, duplicates, reordered receipts |
| `hash_links` | any edit to any historical field |
| `signatures` | forged or re-signed receipts |
| `key_commitments` | substituting a different signing key |
| `head_anchor` *(optional)* | truncation of the chain tail |
| `replay_guard` | reused `actor+nonce` |
| `double_spend_guard` | the same economic commitment recorded twice |
| `timestamps` | future-dated or backwards receipts |
| `policy:*` | cap/allowlist/evidence violations |

`verify` exits `0` on pass and `1` on failure, so it drops into CI.

## The important caveat: truncation

A hash chain alone **cannot** detect that someone deleted the last N receipts —
the shorter chain is still internally valid. This is a property of the
construction, not a bug. The fix is an out-of-band commitment: publish the head
hash or the Merkle root somewhere the counterparty already trusts (a signed
email, a contract, a transparency log, a public notice), then pass it via
`--head` or `verify-proof --root`. The tests cover both the honest failure and
the fix.

## Limitations

Read these before trusting a green report:

- **Not non-repudiable against a malicious issuer.** The issuer holds the
  keystore and can build an entirely new, equally valid chain from genesis.
  The chain proves *internal consistency*, not that it is the *only* chain.
  Anchoring the head out of band is what addresses this.
- **Lamport keys are one-time and bulky** (~16 KB public, ~8 KB signature per
  receipt). This is a research-grade implementation of a textbook scheme, not
  a production KMS. No encryption at rest, no HSM, no rotation policy.
- **No identity layer.** `actor` and `counterparty` are unauthenticated
  strings. Binding them to real-world legal entities is out of scope.
- **No timestamps you can trust.** `issued_at` is self-reported; it is checked
  for ordering and non-future values, not against a trusted clock.
- **No consensus, no blockchain, no coin.** One issuer, one chain, offline.
- **No payment settlement, no legal standing.** A receipt is evidence, not a
  contract or a transfer of value.
- **Policy gates are deterministic checks, not judgment.** They cannot tell
  whether a price was *wise*.

## Prior art

This is **not a novel construction**, and the README does not claim it is.
The primitives are textbook: Lamport one-time signatures (1979), Merkle trees
(1979), hash chains, and RFC 6962 / 9162 Certificate-Transparency-style logs.
The *application* to AI agent receipts is an active area with substantial
existing work:

- [verifiable-receipts](https://github.com/christiaan839-beep/verifiable-receipts)
  — signed receipts for agent actions with Ed25519 and ML-DSA-65, an RFC 9162
  transparency log, and verifiers in TypeScript, Python and Go.
- [agent-receipts](https://github.com/DanceNitra/agora/tree/main/agent-receipts)
  — tamper-evident, third-party-verifiable receipts for agent / MCP actions.
- [agentauth-receipts](https://pypi.org/project/agentauth-receipts/) —
  execution receipts bound into a hash-chained Merkle audit log with witness
  co-signing for anti-equivocation.
- *Agent Flight Recorder* (arXiv:2609.01931) and *Notarized Agents / Sello*
  (arXiv:2606.04193) — tamper-evident agent audit trails, on-chain anchoring,
  and receiver-attested receipts published to transparency logs.

**Where this project sits:** it is a deliberately minimal, dependency-free,
offline reference implementation. It makes no claim to the completeness of the
systems above — no transparency log, no witness co-signing, no identity layer,
no receiver-side attestation. Those are exactly the mechanisms that solve the
equivocation and truncation limitations documented above. What it offers is a
small, fully readable, heavily tested implementation of the core, with the
limitations stated plainly, and one specific choice — hash-based one-time
signatures instead of elliptic curves — that is easy to inspect and reason
about. It is a learning and integration artifact, not a competing protocol.

Citing prior art is intentional: an engineer who can situate their work in an
existing landscape is more useful on a deployment than one who claims to have
invented the landscape.

## Why this is a portfolio piece

It is deliberately the unglamorous half of agentic AI: the part that makes a
deployment auditable. It exercises canonical serialization, hash chains,
hash-based signatures, replay protection, Merkle proofs, deterministic
governance, offline verification, and cross-platform CI — while staying
stdlib-only and honestly documenting what it does *not* solve.

It also composes with the rest of the stack:
[mcp-rail](https://github.com/TRUE-BLUE-INDUSTRIES/mcp-rail) runs the agent,
[specground](https://github.com/TRUE-BLUE-INDUSTRIES/specground) grounds its
answers, [tracegate](https://github.com/TRUE-BLUE-INDUSTRIES/tracegate) gates
the run, stableboy notarizes the economic commitment, and
[traceviz](https://github.com/TRUE-BLUE-INDUSTRIES/traceviz) renders it.

## Roadmap

- A signed head-anchor manifest format for multi-party exchange.
- Key rotation and threshold attestations from multiple signers.
- A JSON Schema published with the package.
- Optional Ed25519 adapter for compact signatures (with clear quantum caveats).

These are directions, not commitments or delivery dates.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). `src/` stays stdlib-only, every
behavior change ships with tests, and any change to canonical serialization
requires a compatibility note.

## The stack

These repos are one body of work joined by a shared JSONL trace format. An
agent runs against tools, retrieves from documents, gets evaluated and gated,
has its commitments notarized, and produces a reviewable artifact.

- [mcp-rail](https://github.com/TRUE-BLUE-INDUSTRIES/mcp-rail) — MCP client + tool-calling agent loop
- [specground](https://github.com/TRUE-BLUE-INDUSTRIES/specground) — grounded retrieval with enforced citations
- [hungry-hippa](https://github.com/TRUE-BLUE-INDUSTRIES/hungry-hippa) — local-first MCP memory runtime
- [tracegate](https://github.com/TRUE-BLUE-INDUSTRIES/tracegate) — eval + governance gates
- [traceviz](https://github.com/TRUE-BLUE-INDUSTRIES/traceviz) — self-contained HTML trace reports
- [specclerk](https://github.com/TRUE-BLUE-INDUSTRIES/specclerk) — as-of-date authority resolution for versioned construction documents
- [changewake](https://github.com/TRUE-BLUE-INDUSTRIES/changewake) — deterministic revision-impact and decision-revalidation engine

## License

MIT. See [LICENSE](LICENSE). Copyright (c) 2026 Dennis Rotherham / True Blue Industries.
