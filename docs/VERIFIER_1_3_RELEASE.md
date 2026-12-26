# ailee-verify 1.3.0 — offline custody receipt-chain verification

## Scope

This minor release adds a standalone Rust command for validating existing
v48 signed continuity receipts. It is additive: Runtime Protocol 48.0.0
and its operator requirement for ailee-verify 1.2.0, the wire specification,
frozen conformance corpus, v47 interchange fixture corpus, SDK 1.1.0 and all
dependency versions are unchanged. The new verifier is a relying-party
evidence tool, not an automatic operational verifier upgrade.

### New command: `verify-custody-chain`

Supply a JSON array with the independently retained receipt and up to 64
contiguous extension receipts, plus an independent custodian ID/key, run,
peer, enrollment and retained sequence/digest. Optionally require a separately
known terminal sequence/digest. Closed typed schemas reject repeated, unknown,
missing or incorrectly typed fields before signature verification. The
domain-separated v48 SHA-256 record digest and strict Ed25519 receipt signature
are checked, and the chain is bound to the exact retained digest. Each adjacent
record preserves scope, predecessor, prior state, witness and accepted heads;
generation, round, attempts and head counters cannot regress. Duplicate request
IDs within the supplied window fail closed. The input is bounded (65 receipts,
1,363,968 bytes); no network or persistent writes occur.

A valid offline prefix cannot prove latest head, freshness, the scheduler's
transition semantics, independence, completeness, global non-equivocation,
physical execution, exact time or Bitcoin finality. A compromised signing
authority may sign different valid extensions; the optional independent tip
pin disambiguates the expected terminal receipt but is not a live freshness
proof. No trust is adopted from the evidence and no local execution is
authorized.

## Local qualification (2026-12-26)

| Gate | Result |
| --- | --- |
| Native Rust debug tests | 58 passed |
| Native Rust optimized release tests | 58 passed |
| Frozen spec/v1 conformance, empty PATH | 43 / 43 |
| Deterministic Python-generated v48 receipt fixture | 3 receipts; 2 extensions verified |
| Real disposable v48 signed journal, history A | 13 signed receipts, 2 accepted events |
| Real disposable v48 signed journal, history B | 2 signed receipts, 0 accepted events |
| Existing v47 fixture inventory | unchanged |
| README custody and interchange copy-ready demos | both executed successfully |
| RustSec advisory audit (100 locked dependencies) | passed |
| Locked crate packaging and package build verification | passed (90 files) |

Six new Rust CLI test groups exercise strict JSON, valid signatures, wrong
pins/scope, corrupted/reordered/dropped/duplicated receipts, signed alternative
extensions with and without an expected terminal pin, continuity regressions,
maximum window length and file-size/path rejection. Real journal qualification
uses the original v48 custodian and separately installed pinned 1.2.0
verifier, then invokes the 1.3.0 candidate with an empty PATH and compares the
verdict to the Python /2 ancestry check. It does not qualify independent hosts.

The network qualification workflow continues to install the exact 1.2.0
source from immutable commit `5bb81fa997e53ce11ec969912b7a082b14fec6de` for
the runtime gates; it builds the new candidate separately for the offline
receipt-chain compatibility check.

## Reproduce

```sh
cargo +1.93.1 test --offline --locked --manifest-path sdk/ailee-verify/Cargo.toml
cargo +1.93.1 test --offline --locked --release --manifest-path sdk/ailee-verify/Cargo.toml
cargo +1.93.1 run --offline --locked --manifest-path sdk/ailee-verify/Cargo.toml -- \
  conformance --conformance-dir conformance/v1
# From a provisioned v48 SDK lab with AILEE_VERIFY_BIN pointing to the pinned
# 1.2.0 executable and a separate 1.3.0 binary already built:
PYTHONPATH=. python -B sdk/ailee-verify/tests/custody_runtime_qualification.py \
  --candidate /absolute/path/to/ailee-verify-1.3.0
```

See the [crate README](../sdk/ailee-verify/README.md) for all 13 CLI commands,
copy-ready examples and independent pinning instructions.

## Publication gate

Qualification is local until hosted jobs complete on the exact review
candidate. Tag `ailee-verify-v1.3.0` only after the separate PR has been
approved and merged and the locked qualification/packaging gates pass.
The existing OIDC publication workflow independently runs the Rust tests,
frozen conformance, security audit, and package check before crates.io publish.
