# ailee-verify 1.6.0 — native compact evidence pair membership

## Scope

Additive standalone Rust CLI release on the merged Runtime Protocol V51
baseline. Preserves previous commands, dependency versions, frozen Wire
Spec v1 and deployed verifier pins. It does not perform the full V50J/V51
runtime replay, and it grants no transaction, signing, broadcast, or execution
authority.

`verify-compact-evidence-pair` accepts exactly three bounded files
(manifest and members at ordered indices 0 and 1) and a verifier-controlled
domain-separated batch commitment. The commitment is not read from the files
as a source of trust.

## Checks

* Each file is at most 16,384 bytes, a regular file with no final symlink,
  strict canonical compact ASCII JSON and a closed schema. Duplicate,
  unknown or omitted fields, alternate JSON byte encodings, invalid roles,
  malformed digests and inconsistent declared counters are rejected.
* Manifest commitment: SHA-256 of the exact bytes prefixed by
  `ailee-compact-evidence-batch-1/manifest\\0` (terminal NUL).
* Leaf: SHA-256 of the canonical member prefixed by
  `ailee-compact-evidence-batch-1/leaf\\0`. Ordered root:
  SHA-256 of `ailee-compact-evidence-batch-1/node\\0` followed by the two
  raw 32-byte leaf digests. Verify both reciprocal sibling paths, exact root,
  index, commitment, upstream and capsule context, distinct history identity
  and relevant evidence digests, shared enrollment and declared record sum.
* Scope is the existing synthetic two-history qualification manifest profile,
  not arbitrary Merkle formats or arbitrary history counts.
* Emit a single JSON affirmative membership verdict only after both members
  qualify. No partial successful verdict. Refusal is nonzero with no
  affirmative JSON.

The output field `declared_execution_record_count` describes a committed
declaration, not independently replayed execution. The command establishes
membership in a batch identified by a caller-selected commitment. It does
not establish the correctness of the underlying state transitions, history
signatures, custody receipts, peer reconciliation, native continuity,
Bitcoin inclusion, settlement/finality or physical execution, and does not
grant local authority. The external pin must be independently obtained.

## Cross-language fixture

The fixture directory
`sdk/ailee-verify/tests/fixtures/compact-evidence-pair-v1/` contains the exact
three canonical files exported through the V51 runtime benchmark's pinned
workload. The Python V51 paired replay was independently run against its
original input and output digests and matched both before export. Fixture
keys are synthetic public test information, not production trust.

| File | SHA-256 |
|---|---|
| manifest.json | `93d7be62a070d4290c2b441e94c39681d40c94cff7efbbba2ad1f9cea1a74fd2` |
| member-0.json | `0c7f68fc2f3f35dcd37a78eade65a35ec2d681d405d751893e37f835ceb292f2` |
| member-1.json | `628c3fd89811a58cc90fc069fdcf86c4b417ec64ba32ac4e92ad753da60d2b1b` |

Original input digest: `24c2bf819c2b08267c1631031f84b16e867d3eb747db7c0a79afe637dfa76ca7`.
Original paired output digest: `9a7ed0c7cdbddbe11fbebd4af36b56bed481defc8e0f87266aac3c6f3d3f730b`.

Independent expected manifest commitment:
`bed7877f6523a93174e47ebc5088b5c7f31ae1d8caff16dcea9a56758df24979`.

From the repository root:

```sh
V=sdk/ailee-verify/tests/fixtures/compact-evidence-pair-v1
ailee-verify verify-compact-evidence-pair \\
  --manifest "$V/manifest.json" \\
  --member-0 "$V/member-0.json" --member-1 "$V/member-1.json" \\
  --commitment bed7877f6523a93174e47ebc5088b5c7f31ae1d8caff16dcea9a56758df24979
```

## Test-first verification

The positive CLI integration test failed before implementation because the
new subcommand did not exist. Seven test groups cover the real positive
fixture, malformed/duplicate/noncanonical JSON, bounded file errors and
symlinks, swapped/duplicated proofs, incorrect commitment and sibling paths,
and malformed profiles, counters, roles and duplicate summaries even when
the attacker recomputes all dependent digests.

Run with the pinned Rust toolchain and existing lockfile:

```sh
cd sdk/ailee-verify
cargo +1.93.1 test --locked
cargo +1.93.1 test --release --locked
cargo +1.93.1 run --release --locked -- conformance --conformance-dir ../../conformance/v1
cargo +1.93.1 package --locked
```

Review files: `src/compact_evidence.rs`, `src/main.rs`,
`tests/compact_evidence_pair.rs`, and the public fixture directory.
No V51 Python runtime code, prior wire contracts, conformance vectors,
or deployed runtime/SDK versions have changed.

## Local qualification results

* Rust 1.93.1: **70/70** debug tests and **70/70** release tests.
* Frozen conformance: **43/43**.
* Locked offline crate packaging and clean packaged-source compilation:
  **PASS** (107 files).
* Isolated installed executable, empty PATH: version 1.6.0 and the exact
  compact-pair fixture both passed, with all non-membership verdicts false.
