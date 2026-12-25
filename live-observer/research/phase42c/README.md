# Phase 42C — Independent Transparency and Witnessing

Laboratory qualification under `live-observer/research/phase42c/` integrating
independent transparency logging (restricted SCRAPI `draft-ietf-scitt-scrapi-11`,
RFC 9942 COSE inclusion receipts, RFC 9162 inclusion & consistency proofs),
seven separate C2SP `tlog-witness v1.1.0` / `v1.0.1` + CORC structural hybrid
witness processes, and Phase 42A/42B authenticated two-node mTLS 1.3 + WasmEdge
idempotent execution.

> **Epistemic Boundary & Explicit Non-Claims:**
> - **A verified RFC 9942 inclusion receipt proves inclusion under the specified log root only — not authorization, not execution correctness, and not complete execution history.**
> - Local loopback multi-process qualification (`127.0.0.1` ephemeral ports) with
>   public fixture / ephemeral test keys on one host only: **no** multi-host WAN
>   partition lab (42D), **no** public evidence graph (42E), **no** Phase 42F
>   pilot / Phase 43 SDK, **no** independent administrative operators or
>   production SLA, **no** TLS qualification claimed on the local SCRAPI/C2SP HTTP
>   loopback endpoints, and **no** modifications to live Phase 40A Worker/D1,
>   release tags (`v40.0.0`, `v41.0.0`), prior phase code (`phase40*`–`phase42b`),
>   or tracked `Ambient-AI-VCP-System` (`3a194bb34ab5f3aa2e2a36e6d30b1ff919594047`) files.

## Components (`10` Separate OS Process Domains)

- [tp_wire.mjs](file:///Users/donfeeney/.gemini/antigravity/scratch/AILEE-Runtime-Protocol/live-observer/research/phase42c/tp_wire.mjs) — Keygen/role separation, C2SP `signed-note` / restricted 3-line checkpoint parser (rejecting extension lines and CRLF/whitespace), RFC 9942 SCRAPI receipt minting, header-`394` sidecar wrapper, and CORC `D02`/`D14` round evaluation reusing `phase40h`, `phase40j`, `phase40k`.
- [ts_service.mjs](file:///Users/donfeeney/.gemini/antigravity/scratch/AILEE-Runtime-Protocol/live-observer/research/phase42c/ts_service.mjs) — Isolated `receipt-service` HTTP daemon (`POST /entries`, `GET /entries/<id>`, `GET /ailee/pq-receipt/<id>`, `GET /ailee/checkpoint`, `GET /ailee/consistency/<m>`, `--offline` `503` mode, atomic restart persistence).
- [witness_node.mjs](file:///Users/donfeeney/.gemini/antigravity/scratch/AILEE-Runtime-Protocol/live-observer/research/phase42c/witness_node.mjs) — Seven isolated witness OS daemons (`w0..w6`), atomic CAS commit before cosignature, `409`/`422`/`403`/`404` handling, forensic equivocation retention, and `/ailee/round-vote`.
- [issuer_42c.py](file:///Users/donfeeney/.gemini/antigravity/scratch/AILEE-Runtime-Protocol/live-observer/research/phase42c/issuer_42c.py) — Isolated `node-issuer` pipeline integrating Phase 42B mTLS dispatch, bare COSE `prev_event` continuity chain (`continuity_bare.jsonl`), independent `(head_digest, expected_count)` and checkpoint retention, SCRAPI client, monotonic deadline freeze + `late_arrivals` store, and 5-axis gating.
- **Executor Process Domain:** Unmodified [executor_node.py](file:///Users/donfeeney/.gemini/antigravity/scratch/AILEE-Runtime-Protocol/live-observer/research/phase42b/executor_node.py) + native [ailee_phase41d_worker](file:///Users/donfeeney/.gemini/antigravity/scratch/AILEE-Runtime-Protocol/live-observer/research/phase41d/vcp_worker_exec.rs) children (zero access to TS or witness keys).
- [campaign.py](file:///Users/donfeeney/.gemini/antigravity/scratch/AILEE-Runtime-Protocol/live-observer/research/phase42c/campaign.py) — 14-scenario live multi-process campaign (`--check` deterministic replay and `--fresh` freshly generated keypairs across all domains).
- [verify_phase42c_archive.py](file:///Users/donfeeney/.gemini/antigravity/scratch/AILEE-Runtime-Protocol/live-observer/research/phase42c/verify_phase42c_archive.py) — Zero-import standalone Python/`cryptography` archive auditor verifying all 5 axes, C2SP, SCRAPI, RFC 9162, CORC `D02`/`D14`, counterfactual deadlines, bare COSE completeness, `spawn_count <= 1`, and 14 archived mutations (`--mutations`).
- [TRANSPARENCY_CONTRACT.md](file:///Users/donfeeney/.gemini/antigravity/scratch/AILEE-Runtime-Protocol/live-observer/research/phase42c/TRANSPARENCY_CONTRACT.md) — Exact process/key boundaries, wire formats, and 5-axis schema.

## One-Command Reproduction (macOS & Linux)

Requires the pinned toolchain (same as Phase 42B):
- Node.js `24.x`
- Python 3.10+ venv with `cryptography==48.0.0` (`live-observer/research/phase40j/requirements.txt`)
- Rust `1.93.1` binaries:
  - `AILEE_MLDSA_BIN` -> `ailee-phase40j-pq-lab`
  - `AILEE_41D_WORKER` -> `ailee_phase41d_worker` (`phase41d/build_native.sh` over `Ambient-AI-VCP-System@3a194bb34ab5f3aa2e2a36e6d30b1ff919594047`)
  - `AILEE_41D_AUTH` -> `ailee_phase41d_auth`
  - `AILEE_41D_WASMEDGE_LIB` -> WasmEdge `0.13.5` `lib/` directory (optionally set `AILEE_VCP_UPSTREAM_DIR` to verify commit and `Cargo.lock` integrity)

```bash
cd live-observer/research/phase42c
bash reproduce.sh
```
