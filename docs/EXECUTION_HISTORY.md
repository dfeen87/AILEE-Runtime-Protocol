# Execution history pilot

Phase 0 checkpoint at `65cc4a98af737a5bd1d0c0cc3e92c32fbb268552` (#274).
This additive, offline qualification path has its own version. Wire Spec v1,
historical evidence, v45 services, transactions, proof backends and releases
keep their existing contracts. No network, money, settlement or deployment. The
[Pilot guide](../pilots/execution_history/README.md) includes the local commands.

## Baseline and reproduction

| Surface | Evidence and boundary |
| --- | --- |
| Authority | [ApprovalGate](../src/ailee/approval/ApprovalGate.cpp) checks the envelope, policy, epoch, tick, replay, registry, quorum and posture. [RuntimeProtocol](../src/ailee/protocol/RuntimeProtocol.cpp) records an ALCOA entry, with an envelope digest in the operator signature field. The general nonce registry and [research API](../api/routers/v39_governance.py) use process-local sets. [EpochLifecycleManager](../src/ailee/protocol/EpochLifecycleManager.cpp) separately persists consumed nonces and merges them on recovery. |
| Transactions | [Mempool](../src/l2/Mempool.cpp) verifies a signed envelope, then tracks expiring hashes and a clock floor in memory. The [API](../api/routers/transactions.py) writes transaction metadata after C++ acceptance. This leaves a crash gap between the two stores. |
| Execution | [WasmEdgeEngine](../src/runtime/WasmEdgeEngine.cpp) disables loading and execution. [Orchestrator dispatch](../include/Orchestrator.h) simulates completion on assignment. The [41D worker](../live-observer/research/phase41d/README.md) depends on a separate pinned native VCP build. No hardware quote verification path was identified for these receipts. A TEE, SDK name or signature alone cannot establish the host or run. |
| Receipts and history | [42B](../live-observer/research/phase42b/IDEMPOTENCY_SPEC.md) describes persisted dispatch, one slot per nonce, verbatim retries and indeterminate holds. [42C](../live-observer/research/phase42c/TRANSPARENCY_CONTRACT.md) separates inclusion, consistency, witnessed heads and completeness. [Interop](../sdk/ailee-interop/ailee_interop/) supplies bounded CBOR, role key IDs, slot and idempotency digests and Merkle primitives. |
| Independent checks | [Rust](../sdk/ailee-verify/src/) already checks wire, graph, RFC 9162, checkpoint, dual-clock, FL and Bitcoin evidence. Header linkage, PoW, transaction commitment and inclusion remain conditional on an independently pinned tip for mainnet interpretation. No independent consensus, freshness or exact time follows. FL arithmetic replay does not replay arbitrary Wasm. [Proof limits](L2_PROTOCOL_SPECIFICATION.md) remain in force. |

Local C++17 probe linked the three implementation files for the nonce
registry, WasmEdge and mempool. Record the same `(lab, 1, fixture, 123)`
twice, then on a fresh registry. Observed true, false, true. Submit one valid
synthetic low-S transaction twice, then to a fresh mempool within its five
minute window. Observed Accepted, Replay, Accepted. Calling `execute({})`
returned `success=false` and `NOT_IMPLEMENTED_WASM`. These are fresh-object
tests. They say nothing about recovery of the separate epoch journal.

## Threat model and decisions

An untrusted publisher may change bytes, reorder, truncate, duplicate, splice
or re-sign assertions, supply its own keys or downgrade a profile. Clients
may retry concurrently. Processes can die before or after durable commits.
Assume local SQLite locking and sync semantics, one protected store per
history, trusted local code, engine and directory, and a verifier-selected
profile and history ID. Whole-store rollback, copying or deleting the store,
malicious hosts, collusion and private workloads are outside that guarantee.
All three test keys are **public fixtures**. Anyone can sign a lie. They
exercise verification logic and convey zero operational authority.

* Use `ailee-execution-history/1`, strict deterministic CBOR (RFC 8949),
  SHA-256 and role-separated Ed25519 (RFC 8032) for this synthetic profile
  only. Pin the policy and root locally. Keep the v1 hybrid profiles intact.
  Require explicit qualification and reject unsupported or extra fields.
* Scope the root-signed policy to the offline network, key roles, epoch,
  operation, exact artifact, ABI, engine and limits. The issuer signs each
  request with its history ID, nonce, policy digest and input. The executor
  signs result, version, request binding, sequence and predecessor. Derive key
  IDs using the SDK's COSE thumbprints. Derive slot and retry keys with 42B.
* Reuse the 41D import-free integer `add` bytes and the 42B little-endian
  two-i32 input. Run only this pinned artifact in local Node WebAssembly.
  No WASI, guest memory, host imports, floating point, loops or arbitrary
  modules. Bound the child deadline and cap each history at 16 receipts.
* Commit a signed pending reservation **before** dispatch. Publish only
  after atomic receipt and head commit. On uncertainty hold the store closed
  to new work. Serve exact completed prefixes, reject conflicting requests,
  and never silently create or repair missing state. This trades availability
  for at-most-one dispatch per slot in a retained store.
* Verify the contiguous signed prefix from genesis. A valid old prefix
  cannot reveal a withheld suffix. Keep execution replay, completeness,
  external witnessing, Bitcoin inclusion and time evidence separate. There
  is no authenticated wall clock in this phase.

## Acceptance gates

1. Phase 1 must survive restart, contention, process death and corrupt state,
   reject changed policy, key, request, result and chain bindings, and pass
   a Python producer to a separate, offline Rust assertion verifier. Even a
   correctly re-signed false output must leave execution unverified. Treat
   absent evidence separately from invalid evidence. No operational mode.
2. Phase 2 must independently replay the supported Wasm in bounded Rust,
   reject changed or unsupported artifacts and compare exact output bytes.
   Matching replay cannot establish past physical execution or provide ZK.
3. Phase 3 must compare inclusion and consistency to separately retained
   count and head, account for omissions and unresolved work, and qualify
   external witness or Bitcoin bounds only under explicit independent pins.
4. Phases 4–5 require versioned adversarial vectors, resource measurements,
   clean offline operator reproduction, review of adoption risks, and a
   separate release decision. No existing evidence is promoted by this work.

## Phase 2 checkpoint

From Phase 1 commit `fdf382fb007a750481100c8c7aa9a8fe01a278f7`, the
standalone Rust command `verify-execution-replay` adds bounded evaluation
after full prefix authentication. The assertion-only command and positive
vector retain their Phase 1 behavior and bytes. No package version, lockfile
or external Wasm runtime change is required.

Local qualification used Rust 1.93.1 and Node 24.3.0 on macOS. The installed
verifier ran outside the checkout with an empty PATH. The guide includes
[commands and expected verdicts](../pilots/execution_history/README.md).
The two supplied receipts replayed exactly. The signed false output passed
authentication and failed replay at event 2. Changing the module to multiply
failed the catalog check. A 16-event Node history matched Rust through i32
overflow. Private interpreter tests cover every truncation and all 10,455
single-byte module substitutions. Two local-index substitutions change the
arithmetic while remaining interpretable. The catalog excludes both.

The result applies only to reproducibility under this fixed profile.
Public signing keys, store rollback, omitted suffixes and absent witnesses
remain open trust boundaries. Operator-controlled key pins, retained heads,
consistency and external time bounds belong to subsequent review phases.

Local runs passed all 40 Rust tests in each of debug and release, 68 pilot
cases against both debug and installed binaries, and 16 Python SDK tests.
Both SDKs passed 43 frozen vectors and the independent audit rejected all
17 mutations. The regenerated positive CBOR matched SHA-256
`af520b9aa768f28903c127604699a9db3e028508c6cf5dd62bc6bd26f01c94dd`.
The Phase 1 assertion report was byte-identical for that vector.
