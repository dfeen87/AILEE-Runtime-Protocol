# AILEE Verify 2.3.0 · Interconnected evidence continuity

**Release candidate for review.** This is a standalone verifier update.
Runtime 51.0.0, the separate interop SDK and Wire Spec v1 remain unchanged.

## New command

`ailee-verify service verify-continuity --evidence FILE --policy FILE --at UNIX_SECONDS`
checks one finite comparison offline on Unix. It accepts a recorded Calintio
homepage observation with a pinned content digest, full feed and status
snapshots for one signed Web provider, a linked pair of Ignite beacons, two
Bitcoin tip snapshots and a pinned historical OP_RETURN proof. It reuses
the existing native verifiers. Only the new comparison, policy and report
formats have their own version identifiers.

Use the [offline example](CONTINUITY_V1.md) from the checkout or extracted
crate. Select Rust 1.93.1 explicitly with `RUSTUP_TOOLCHAIN=1.93.1` when
using rustup. The repository default Rust 1.85.0 is too old for the shared
locked dependencies. The CLI requires no operator home, node or wallet for
this comparison.

| Exit | Recipient interpretation |
|---|---|
| 0 | Comparison passed under the supplied pins and evaluation time. |
| 3 | Historical checks passed with one or more time, depth or tip holds. |
| 1 | Verification refused incomplete, inconsistent or untrusted evidence. |
| 2 | Command-line usage error. |

## Compatibility

The 2.2.0 CLI can still replay the individual evidence types. It lacks the
new comparison command. The five verification drivers, unpaid service
exchange, collective proof verification, onboarding and existing top-level
commands retain their contracts. The 328 existing Rust tests are joined by
19 continuity tests. The 43 frozen vectors, signed encodings and dependency
versions are unchanged. No state migration is required.

## Interpretation and limits

* Recipient approvals and evaluation time are explicit. The example uses
  archived observations and synthetic Ignite runs. Matching recorded
  digests cannot prove capture history, publisher identity, current
  availability, independently administered pins or physical execution.
* The signed predecessor establishes logical order. Separate observations
  can have different recorded times. A local heartbeat gives no proof of
  elapsed physical time.
* Only the original transaction commitment is checked. The comparison,
  website and directory have no new Bitcoin anchor. A changed selection
  holds current proof qualification while preserving earlier evidence.
  The profile assumes external checkpoints and one difficulty interval.
  It does not establish best-chain selection, finality or settlement.
* Observatory review remains a separate local exercise. The command
  grants no work authority, verifies no funding and earns nothing.
  No live service, publication workflow or payment mechanism changes.
