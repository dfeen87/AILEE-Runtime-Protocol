# Phase 42B — Distributed Dispatch and Durable Idempotency

Laboratory qualification under `live-observer/research/phase42b/` implementing
authenticated two-node mTLS 1.3 dispatch, single-slot atomic admission,
decoupled Phase 41D WasmEdge supervision, `SIGKILL` (`-9`) crash recovery, and
offline archive mutation verification.

> **Explicit Scope & Non-Claims:**
> - Phase 42B does **NOT** promise universal exactly-once execution (especially
>   across independent/uncoordinated coordinators or external side-effecting
>   workloads). It qualifies **single-executor-scoped durable at-most-once
>   execution with authenticated idempotent state/receipt retrieval** under a
>   restricted deterministic WasmEdge profile over local loopback mTLS 1.3
>   (`0-RTT` / early data disabled).
> - **Explicitly out of scope:** No Phase 42C separated external transparency or
>   witness processes, no Phase 42D multi-host WAN partition lab, no Phase 42E
>   public evidence graph, no Phase 42F pilot or Phase 43 SDK, no production SLA
>   or hosting spend, and **zero** changes to live Phase 40A Worker/D1, release
>   tags (`v40.0.0`, `v41.0.0`), prior phase code (`phase40*`–`phase42a`), or
>   upstream `Ambient-AI-VCP-System` (`3a194bb34ab5f3aa2e2a36e6d30b1ff919594047`).

## Components

- `protocol42b.py` — Domain-separated `canonical_request_digest`, `slot_key`,
  `idempotency_key`, `ailee_grant_pair_digest`, pinned WasmEdge catalog (`add`,
  `slow_add`, `trap`, `spin`), source-pin check, and 4-axis verification helpers
  reusing Phase 42A framing (`cbor42a.py`, `transport.py`, `roles.mjs`) and Phase 41D
  native crypto/supervisor primitives.
- `executor_node.py` — Separate mTLS 1.3 executor daemon with SQLite WAL
  (`PRAGMA synchronous=FULL`, `UNIQUE(slot_key)`), hash-chained `executor_journal.jsonl`,
  tamper-evident `worker_invocations.jsonl` ledger, decoupled worker supervision,
  exact verbatim receipt replay, `IDEMPOTENCY_CONFLICT` / `UNAUTHORIZED_REQUESTER`
  rejection, crash recovery (`CONFIRMED_GONE` -> `TERMINAL_HOLD`), and orphan/corrupt
  journal quarantine without signaling live PIDs.
- `issuer_node.py` — Separate mTLS 1.3 issuer client/CLI (`dispatch` & `resume`) with
  SQLite WAL durable dispatch journal (`DISPATCH_PERSISTED -> DISPATCH_PENDING_OUTCOME
  -> terminal`), strict persisted-byte retry discipline (zero fresh nonces on retry),
  4-axis receipt gating, and hash-chained `issuer_continuity.jsonl`.
- `campaign.py` — Executes all 13 fault-injection and adversarial scenarios
  (`s01`–`s13`), captures wire frames, SQLite journals, invocation ledger, and
  continuity logs, and runs `verify_phase42b_archive.py --mutations`.
- `verify_phase42b_archive.py` — Zero-import standalone Python/`cryptography`
  archive auditor re-checking RFC 8949 §4.2 determinism, all 4 domain-separated
  digests, Ed25519 + ML-DSA-65 dual-profile signatures (`ctx = ""` and
  `ctx = "ambient-vcp-v4-hybrid-auth"`), raw key distinctness, `spawn_count <= 1`,
  `HOLD`/failure finality, and **14 archived mutations**.
- `IDEMPOTENCY_SPEC.md` — Byte-level digest formulas, schemas, and state machines.

## One-Command Reproduction (macOS & Linux)

Requires the pinned toolchain:
- Node.js `24.x` (`roles.mjs` / `roles42b.mjs`)
- Python 3.10+ venv with `cryptography==48.0.0` (`live-observer/research/phase40j/requirements.txt`)
- Rust `1.93.1` built binaries:
  - `AILEE_MLDSA_BIN` -> `ailee-phase40j-pq-lab` (`phase40j/rust`)
  - `AILEE_41D_WORKER` -> `ailee_phase41d_worker` (`phase41d/build_native.sh` over `Ambient-AI-VCP-System@3a194bb34ab5f3aa2e2a36e6d30b1ff919594047`)
  - `AILEE_41D_AUTH` -> `ailee_phase41d_auth`
  - `AILEE_41D_WASMEDGE_LIB` -> WasmEdge `0.13.5` `lib/` directory (set `AILEE_VCP_UPSTREAM_DIR` optionally to verify clean upstream commit & `Cargo.lock` SHA-256)

Run offline archive verification + fixed deterministic replay + fresh-key campaign:

```bash
cd live-observer/research/phase42b
bash reproduce.sh
```

To regenerate checked-in deterministic archives from scratch:

```bash
"$PYTHON_BIN" campaign.py
```
