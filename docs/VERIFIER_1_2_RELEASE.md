# ailee-verify 1.2.0 — native portable history verification

Additive standalone Rust verifier release candidate based on merged ARP v47
(`8078e9c0f6b24f661d1c7bba4d4c9f72ed35eac6`). No new runtime dependencies.

## Scope

- `verify-history-interchange` checks a complete bounded
  `ailee-history-interchange/1` package directly in Rust. Canonical CBOR,
  domain-separated manifest digest, exact manifest shape, artifact references,
  role IDs, profile/epoch, attachment sizes and hashes, and checkpoint bytes
  must agree before native authentication and deterministic replay can succeed.
- Independently selected history ID, trust file and SHA-256 pin are mandatory.
  The package never supplies trust. Optional previous checkpoint/event pins
  and witness or mainnet-tip pins remain independent caller policy.
- Embedded witness and Bitcoin evidence without an independent pin are
  explicitly untrusted; malformed attachments are rejected. A pinned proof
  cannot rescue a signed false result. No writes or network access occur.
- Existing `verify-operator-history` and other stable Wire Spec v1 commands
  retain their original contract. The runtime remains 47.0.0; Python SDK
  versioning and publication remain separate.

## Local qualification

- Locked offline Rust debug and release: **52/52 tests each** (9 unit, 27
  adversarial, 10 legacy execution-history, 4 interchange CLI, 2 legacy matrix).
- Exact 31-case v47 corpus structural parity; manifest SHA-256
  `d501e90e05f913e91b8cf6fb8d3d523d1ac51b5cbbdc24130d609c1ee7e38da6`.
  Native CLI rejects all 23 structurally negative fixtures, signed false
  outputs (including witnessed), wrong independent trust/history, fork,
  rollback, invalid inclusion, missing required witness/anchor. A syntactically
  valid but unpinned anchor does not establish Bitcoin evidence.
- Existing v47 Python interchange path against 1.2.0: **103/103 passed**.
- Frozen Wire Spec v1 conformance: **43/43** using the separately installed
  packaged binary with empty PATH. Native witnessed-package verification
  also passed from a disposable directory with empty PATH.
- Cargo package verified (84 packaged files) and locked offline installation
  from extracted crate passed. Metadata consistency: PASS; regression: 13/13.
- Original v47 pilots, frozen protocol and conformance, and Python SDK files
  unchanged. No dependency or lockfile package changes other than crate version.

## Release gates

Review/merge only after hosted CI on the exact candidate head. The separate
`ailee-verify-v1.2.0` tag must point to the merged crate version, then the
existing crates.io trusted publishing workflow can be authorized. No tag,
publication, deployment or mainnet action has occurred.

This bounded verifier assesses only supplied evidence and deterministic
add/multiply replay. It does not persist recipient state, authorize local
execution, prove physical activity, exact time, global non-equivocation,
independent administration, arbitrary Wasm or live Bitcoin finality.
