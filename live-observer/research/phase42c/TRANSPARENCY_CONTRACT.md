# Phase 42C Transparency & Witnessing Wire Contract

> **Central V42 Invariant:** A lost connection may delay knowledge of an outcome,
> but it must never create new authority or permit the same grant to execute again.
>
> **Epistemic Boundary:** A verified RFC 9942 inclusion receipt proves inclusion
> of a statement under the specified log root — never authorization, never
> execution validity, and never complete execution history.

## 1. Strict Process, Storage & Key-Role Isolation

All four logical domains execute as separate OS processes with separate filesystem
directories and scoped cryptographic key bundles:

| Domain | Processes | Persistent Storage | Cryptographic Keys Accessible | Keys Denied |
| --- | --- | --- | --- | --- |
| Issuer | `node-issuer` (`issuer_42c.py` + `IssuerClient`) | SQLite WAL `issuer.db`, `continuity_bare.jsonl`, `retained_head.json`, `receipt_sidecar.json`, `retained_checkpoints.json`, `frozen_admissions.jsonl`, `late_arrivals.json` | Issuer Ed25519 + ML-DSA-65 + Issuer mTLS EC keypair | Executor, TS/log, all witness keys |
| Executor | `node-executor` (`phase42b/executor_node.py`) + child `ailee_phase41d_worker` | SQLite WAL `executor.db`, `executor_journal.jsonl`, `worker_invocations.jsonl` | Executor `vcp-executor` Ed25519 + ML-DSA-65 + Executor mTLS EC keypair | Issuer COSE, TS/log, all witness keys |
| Receipt Service | `receipt-service` (`ts_service.mjs`) | Atomic `ts_state.json` | `log_key` Ed25519, `ts_role` Ed25519 + ML-DSA-65 | Executor, Issuer private, all witness private keys |
| Witnesses (`w0..w6`) | 7 separate `witness_node.mjs` daemons | `w0/state.json` .. `w6/state.json` (`latest`, `rejected`) | Witness's own Ed25519 cosignature + ML-DSA-65 hybrid vote keypair | Other witnesses', TS/log private, Issuer, Executor keys |

Across the active roles plus the retired-key negative-control issuer, Phase 42C
verifies pairwise distinctness of all **12 Ed25519** (32 B) and **11 ML-DSA-65**
(1,952 B) raw public keys.

## 2. Five-Axis Verdict Schema & Epistemic Rules

Every candidate event in Phase 42C evaluates five explicit independent axes:

1. `ailee_native_cose_valid`: Ed25519 + pure ML-DSA-65 (`ctx = ""`) valid over
   `DispatchGrant` and bare continuity pair (`uh == {}`).
2. `vcp_native_bundle_valid`: Ed25519 + pure ML-DSA-65 (`ctx = "ambient-vcp-v4-hybrid-auth"`)
   valid over VCP `ExecutionReceipt`.
3. `raw_key_roles_distinct`: Global decoded raw key disjointness across all roles.
4. `shared_context_binding_valid`: `slot_key`, `idempotency_key`, `canonical_request_digest`,
   `ailee_grant_pair_digest`, and `outcome` match across issuer journal, executor receipt,
   and bare continuity chain.
5. `transparency_and_witness_valid`: Detached RFC 9942 inclusion receipt (`header 396`) +
   companion ML-DSA-65 receipt + header `394` sidecar preserving bare COSE bytes verbatim +
   RFC 9162 consistency proof vs. independently retained checkpoints + timely structurally
   diverse witness quorum + full bare-COSE `prev_event` chain walk from independently
   retained `(head_digest, expected_count)`.

Mandatory fail-closed gates:
- **Inclusion != Authorization:** Passing Axis 5 (`true`) with failing Axis 1–4 yields `REJECT`.
- **Consistency != Completeness:** Valid RFC 9162 consistency + valid receipts over a
  subset omitting any locally persisted failure/`TERMINAL_HOLD` in `(head_digest, expected_count)`
  yields `INCOMPLETE_HISTORY_HOLD / REJECT`.
- **Outage != Re-execution:** `receipt-service` `503` / connection refusal leaves `spawn_count == 1`,
  preserves bare COSE records invariant, holds transparent promotion (`PENDING_BACKFILL`),
  and backfills cleanly once `receipt-service` recovers.

## 3. Wire Formats

### Federated Control Plane (mTLS 1.3 + Deterministic CBOR)
Identical to Phase 42A/42B (`TLSv1_3` only, `CERT_REQUIRED`, `max_early_data_size = 0`,
`OP_NO_TICKET`, `num_tickets = 0`, 4-byte `u32be` RFC 8949 §4.2 CBOR framing).

### Restricted SCRAPI (`draft-ietf-scitt-scrapi-11 §§2.3–2.4`)
- `POST /entries` (`Content-Type: application/cose`, empty unprotected header required):
  returns `202`, `Location: http://127.0.0.1:<port>/entries/<sha256>`, `Retry-After: 0`.
  Duplicate statements return identical locator without adding leaves. Unparseable or
  unauthorized entries return `400` (`application/concise-problem-details+cbor`); offline
  mode returns `503`.
- `GET /entries/<sha256>`: returns `204` (`Retry-After: 0`) on first poll or when `tree_size < 2`,
  and `200` (`Content-Type: application/cose`) containing a detached RFC 9942 `COSE_Sign1`
  inclusion receipt (`395: 1`, `ailee-tree-size`, `ailee-leaf-index`, `396: {-1: [cbor([n, i, path])]}`).
  Issuer wraps the receipt into sidecar unprotected header `394` on a copy only; `continuity_bare.jsonl`
  keeps raw bare COSE bytes untouched (`prev_event` hashes bare bytes only).
- Companion endpoints: `GET /ailee/pq-receipt/<sha256>`, `GET /ailee/checkpoint`,
  `GET /ailee/consistency/<old_size>`.

### Restricted C2SP `tlog-witness v1.1.0` & `Ed25519 cosignature v1.0.1`
- `POST /add-checkpoint`: expects `old <size>\n(<base64_32B_hash>\n)*\n<signed_note>`.
- Restricted note parser rejects CRLF (`\r\n`), trailing spaces, noncanonical base64,
  control characters, unknown origins (`404`), bad/missing log signatures (`403`), and
  **cryptographically validly signed 4-line checkpoints carrying extension lines (`400`)**.
- Stale `old_size` returns `409 Conflict` (`Content-Type: text/x.tlog.size`, `<persisted_size>\n`)
  with zero cosignature (enforced under single-writer commit CAS even across async races and restarts).
- Invalid consistency proof or same-size root fork returns `422` and forensically persists
  both conflicting signed notes in `state.rejected` without issuing a cosignature.
- Witness durably commits `write -> fsync -> rename -> dir fsync` **before** returning `200` cosignature line.

### AILEE Witness Hybrid Vote Extension & Monotonic Deadlines
- `POST /ailee/round-vote`: binds `(schema, operation, config_sha256, checkpoint_sha256, origin, tree_size, root_hash, witness_id, epoch, round_id, round_budget_ms, scenario, expires_ms, boundary)` signed via Ed25519 + ML-DSA-65 (`ctx = ""`). Rejected `409` if checkpoint mismatches witness's retained checkpoint.
- Admission sets one common monotonic cutoff `round_deadline_ns`. Votes arriving `> round_deadline_ns`
  are archived separately in `late_arrivals.json` without mutating the frozen admission record,
  enabling offline counterfactual verification (`timely ∪ late` vs. frozen `HOLD`).
- CORC `D02` + `D14` checks both uniform structural eligibility (`q` vs `[q_min, q_max]`)
  and exact `eligible_blast_mis >= min_independent_votes`.
