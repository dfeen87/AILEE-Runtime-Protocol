# Phase 42B Distributed Dispatch & Durable Idempotency Specification (`ailee-vcp-wire/42b-v1`)

> **Central V42 Invariant:** A lost connection may delay knowledge of an outcome,
> but it must never create new authority or permit the same grant to execute again.

## 1. Domain-Separated Digests & Canonical Request Schema

### Canonical Request Payload (`canonical_request_bytes`)

Encoded using Phase 42A's strict RFC 8949 §4.2 deterministic CBOR encoder
(`MAX_FRAME_BYTES = 65536`, `MAX_CBOR_DEPTH = 16`, definite lengths only,
canonical integer widths, bytewise sorted unique map keys):

```text
{
  "execution_timeout_ms": int in [1, 30000],
  "fuel_limit":           int in [1, 1000000000],
  "input_digest":         SHA-256 hex of raw input_bytes (<= 8 bytes),
  "max_output_bytes":     int in [1, 4096],
  "memory_limit_bytes":   int in [4096, 16777216],
  "profile_id":           "ailee-hybrid-ed25519-mldsa65-v1",
  "protocol_version":     "ailee-vcp-wire/42b-v1",
  "wasm_module_sha256":   pinned WasmEdge module digest from allowlisted catalog
}
```

### Digest Formulas

All domain separators include explicit NUL (`0x00`) termination and operate
strictly over canonical deterministic CBOR or length-prefixed wire bytes:

1. **Canonical request digest:**
   ```text
   canonical_request_digest = SHA-256("ailee-42b-req-v1\0" || canonical_request_bytes)
   ```
2. **Dispatch slot key:**
   ```text
   slot_key = SHA-256("ailee-42b-slot-v1\0" || cbor([issuer_node_id, executor_node_id, epoch, nonce]))
   ```
3. **Full 5-tuple idempotency key:**
   ```text
   idempotency_key = SHA-256("ailee-42b-idem-v1\0" || cbor([issuer_node_id, executor_node_id, canonical_request_digest, epoch, nonce]))
   ```
4. **AILEE hybrid grant pair digest:**
   ```text
   ailee_grant_pair_digest = SHA-256("ailee-vcp-cose-pair-v1\0" || u32be(|ed_cose|) || ed_cose || u32be(|pq_cose|) || pq_cose)
   ```

## 2. Wire Messages (`ailee-vcp-wire/42b-v1`)

Built on Phase 42A's mTLS 1.3 (`TLSv1_3` only, `CERT_REQUIRED`, `max_early_data_size = 0`,
`OP_NO_TICKET`, `num_tickets = 0`) and length-prefixed deterministic CBOR framing:

- `NodeHello` / `NodeHelloAck`: Mutual identity, raw Ed25519 (32 B) + ML-DSA-65
  (1,952 B) key binding, mTLS SPKI SHA-256 binding, and active `min_epoch` / quarantine announcement.
- `DispatchGrant`: Issuer-signed (`cose_pair_v1`, FIPS-204 `ctx = ""`) carrying
  pinned sender/receiver metadata, `epoch`, `nonce`, `slot_key`, `idempotency_key`,
  `canonical_request_digest`, `canonical_request_bytes`, and `input_bytes`.
- `StatusQuery`: Issuer-signed (`cose_pair_v1`, `ctx = ""`) query binding
  `slot_key`, `idempotency_key`, `ailee_grant_pair_digest`, `grant_epoch`, and `grant_nonce`.
- `DispatchStatus`: Executor-signed (`vcp_hybrid_v1`, `ctx = "ambient-vcp-v4-hybrid-auth"`)
  reporting `state = "IN_PROGRESS"` and current durable `executor_state` (`ADMITTED_PRE_SPAWN`,
  `WORKER_ARMED`, `EXECUTING`).
- `ExecutionReceipt`: Executor-signed (`vcp_hybrid_v1`, `ctx = "ambient-vcp-v4-hybrid-auth"`)
  binding `slot_key`, `idempotency_key`, `canonical_request_digest`, `ailee_grant_pair_digest`,
  `epoch`, `nonce`, `outcome`, `reason`, `output_hex`, `output_digest`, `gas_used`,
  `spawn_count`, and `promotion_allowed`.
- `WireReject`: Machine-readable fail-closed error (`authority_granted: false`);
  signed with `vcp_hybrid_v1` whenever `pre_auth == false` (e.g. `IDEMPOTENCY_CONFLICT`,
  `UNAUTHORIZED_REQUESTER`, `EXECUTOR_QUARANTINED`).

## 3. State Machines & Durability

### Issuer State Machine (`issuer.db`, SQLite WAL + `PRAGMA synchronous=FULL`)

1. **`DISPATCH_PERSISTED`:** Written and `fsync`ed *before* transmitting a single byte.
2. **`DISPATCH_PENDING_OUTCOME`:** Committed upon transmission / transport drop; retries
   MUST retransmit the **exact durably persisted `grant_frame_bytes`** (or signed
   `StatusQuery`) — never generating a fresh nonce for an unresolved slot.
3. **Terminal States (strictly monotonic, never overwritten):**
   - `VERIFIED_SUCCESS` (admitted ONLY when all 4 axes pass: `[True, True, True, True]`) -> `PROMOTION_GRANTED`.
   - `VERIFIED_EXECUTION_FAILURE` -> `PROMOTION_BLOCKED` permanently.
   - `TERMINAL_HOLD` (from verified signed `indeterminate_termination` receipt OR
     expired local monotonic deadline `DISPATCH_UNKNOWN_HOLD`) -> `PROMOTION_BLOCKED` permanently.

### Executor State Machine (`executor.db`, SQLite WAL `UNIQUE(slot_key)` + `executor_journal.jsonl`)

1. **`ADMITTED_PRE_SPAWN` (`spawn_count = 0`):** Atomically committed before spawning `ailee_phase41d_worker`.
2. **`WORKER_ARMED` (`spawn_count = 1`):** Child process spawned in `process_group(0)` with
   `stdin` liveness pipe open; OS identity `(pid, pgid, start_sec/ticks)` logged in both
   `executor.db` and `worker_invocations.jsonl` with `fsync` *before* writing `0x01` `GO`.
3. **`EXECUTING` (`spawn_count = 1`):** Decoupled worker supervision thread continues
   independently of any client mTLS socket drop until exit/timeout and durable receipt persistence.
4. **Terminal States (`VERIFIED_SUCCESS` | `VERIFIED_EXECUTION_FAILURE` | `TERMINAL_HOLD`):**
   Exact serialized `receipt_frame_bytes` is stored durably and re-served verbatim on retries.

## 4. Retry & Conflict Decision Matrix

| Condition at Executor | Action Taken | `spawn_count` Change | Wire Response |
| --- | --- | --- | --- |
| New `slot_key`, valid auth, non-quarantined, `epoch >= min_epoch` | Admit atomically, spawn worker once | `0 -> 1` | `ExecutionReceipt` |
| Same `slot_key` + same `idempotency_key` + active non-terminal state | No spawn | `0` | Signed `DispatchStatus(IN_PROGRESS)` |
| Same `slot_key` + same `idempotency_key` + terminal state | Return cached frame verbatim | `0` | Exact stored `ExecutionReceipt` |
| Same `slot_key` + different `idempotency_key` (mutated request) | Log `IDEMPOTENCY_CONFLICT` anomaly, reject | `0` | Signed `WireReject(IDEMPOTENCY_CONFLICT)` |
| Existing slot queried/retried by different peer (`issuer_node_id != peer`) | Log `UNAUTHORIZED_REQUESTER`, reject | `0` | Signed `WireReject(UNAUTHORIZED_REQUESTER)` |
| `epoch < min_epoch` / retired key / incomplete PQ pair | Reject prior to store mutation | `0` | `WireReject` (`ERR_STALE_EPOCH` / `ERR_SIGNATURE_INVALID` / `ERR_HYBRID_PAIR_INCOMPLETE`) |
| Executor in `QUARANTINED` mode | Block new dispatches; preserve historical slots | `0` | Signed `WireReject(EXECUTOR_QUARANTINED)` |

## 5. Crash-Seam Behavior

- **Issuer `SIGKILL` (`-9`) after persist + transmit:** Restart via `resume` finds
  `DISPATCH_PENDING_OUTCOME`, retries using exact persisted grant bytes (`nonce` preserved),
  ingests canonical receipt via 4-axis verification, and never spawns a second execution.
- **Executor `SIGKILL` (`-9`) during execution:** Kernel closes worker `stdin` pipe ->
  41D `supervisor-liveness` watchdog triggers `_exit(137)`. Restarted executor probes
  stored OS identity (`CONFIRMED_GONE`), seals durable signed `TERMINAL_HOLD` (`spawn_count = 1`),
  and preserves downstream promotion block while new fresh-nonce grants execute normally.
- **Live matching orphan or corrupt journal on restart:** Executor refuses to signal the
  orphan PID, transitions immediately to durable `QUARANTINED`, rejects new dispatches, and
  preserves every prior `slot_key` / `TERMINAL_HOLD` record immutable.

## 6. Explicit Non-Claims

- **No universal exactly-once guarantee:** Phase 42B does **NOT** promise universal
  exactly-once execution across independent/uncoordinated coordinators or arbitrary external
  side-effecting workloads. It qualifies **single-executor-scoped durable at-most-once
  execution with authenticated idempotent state/receipt retrieval** under a bounded,
  deterministic WasmEdge execution profile over local loopback mTLS 1.3.
- **Out of scope:** No Phase 42C separated external witness/transparency processes, no
  Phase 42D multi-host WAN partition injection, no Phase 42E public evidence graph, no
  Phase 42F pilot / Phase 43 SDK, and no live Phase 40A Cloudflare Worker or D1 modifications.
