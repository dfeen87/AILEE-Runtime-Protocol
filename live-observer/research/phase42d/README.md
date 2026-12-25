# Phase 42D — Multi-Host Failure Laboratory (Two Authorized Hosts)

Phase 42D qualifies the integrated AILEE + VCP protocol stack across **two authorized, statically allowlisted hosts** over routed non-loopback networking under asymmetric packet drops (`DROP`, never `RST`), in-flight socket cuts, coordinator & executor `SIGKILL (-9)` crashes, standby failover attempts, stale-epoch partitions, cross-host witness latency/root collapse, and adversarial `+-600s` peer clock skew.

## Quick Reproduction

Prerequisites:
- Built `ailee-phase40j-pq-lab` (`AILEE_MLDSA_BIN`)
- Built `ailee_phase41d_worker` & `ailee_phase41d_auth` (`AILEE_41D_WORKER`, `AILEE_41D_AUTH`) from pinned `Ambient-AI-VCP-System` commit `3a194bb34ab5f3aa2e2a36e6d30b1ff919594047`
- Verified WasmEdge `0.13.5` runtime library directory (`AILEE_41D_WASMEDGE_LIB`)
- Python `cryptography==48.0.0` (`PYTHON_BIN`) and Node.js `>=20`

### 1. Isolated Kernel Network Namespaces (`ci_isolated_netns`, Linux w/ sudo)
```bash
cd live-observer/research/phase42d
PHASE42D_TOPOLOGY=ci_isolated_netns bash reproduce.sh
```

### 2. Unprivileged Local Development Proxy (`local_unprivileged_wire_proxy`)
```bash
cd live-observer/research/phase42d
PHASE42D_TOPOLOGY=local_unprivileged_wire_proxy bash reproduce.sh
```

### 3. Two Physical / VM Hosts (`two_actual_hosts`)
See [MULTI_HOST_LAB.md](file:///Users/donfeeney/.gemini/antigravity/scratch/AILEE-Runtime-Protocol/live-observer/research/phase42d/MULTI_HOST_LAB.md) for configuring `HOST_A_IP` / `HOST_B_IP`, native `nftables`/`tc` or `pf`/`dnctl`, and launching `ts_service_42d.mjs`, `witness_42d.mjs`, `node_exec_42d.py`, and `node_issuer_42d.py` directly across hosts.

## Verified Matrix (12 Scenarios & 13 Archive Mutations)

1. **s01 Clean cross-host baseline**: mTLS 1.3 (`0-RTT` disabled) -> native WasmEdge (`spawn_count == 1`) -> TS + 7 witnesses -> `QUALIFIED_TRANSPARENT_EVIDENCE`.
2. **s02 Silent lost ACK (`host-b -> host-a` drop after commit)**: Retry exact persisted frame retrieves byte-identical original signed receipt (`spawn_count == 1`).
3. **s03 Forward blackhole (`host-a -> host-b` drop before admission)**: Hit monotonic deadline -> heal -> retry exact grant executes once (`spawn_count == 1`).
4. **s04 In-flight `slow_add_900` partition + retries**: Overlapping retry while executing receives signed `DispatchStatus(IN_PROGRESS, spawn_count=1)` -> zero duplicate execution.
5. **s05 Unhealed partition stays `HOLD`**: Sealed `DISPATCH_UNKNOWN_HOLD`, `promoted == false`, zero automatic failover.
6. **s06 Standby failover negative control**: Standby targets unresolved slot & fresh grant -> both rejected fail-closed (`AUTHORITY_FENCED`).
7. **s07 Governed epoch advance (`1 -> 2`) & `STALE_EPOCH`**: Durable `min_accepted_epoch = 2`; epoch-1 replay rejected (`STALE_EPOCH`); fresh epoch-2 succeeds and witnesses.
8. **s08 Coordinator `SIGKILL (-9)` mid-execution**: Fresh coordinator resumes from SQLite WAL using exact persisted grant/nonce (never mints new nonce) -> `spawn_count == 1`.
9. **s09 Executor `SIGKILL (-9)` mid-`spin`**: Watchdog terminates worker; restart confirms gone & seals signed `TERMINAL_HOLD` (`indeterminate_termination`); subsequent fresh grant succeeds.
10. **s10 Slow cross-host witnesses**: Latency on `host-b` witnesses (`w3..w6`) freezes admission at `HOLD_INSUFFICIENT_DISTINCT_VOTES`; late votes archived separately; counterfactual union qualifies.
11. **s11 Targeted trust-root partition**: `5` timely votes across `4` independent roots emits `HOLD_INSUFFICIENT_DIVERSE_VOTES`.
12. **s12 Adversarial peer clock skew (`+600s` / `-600s`)**: Authority order `(epoch, sequence_no, prev_event)`, monotonic deadlines, and `STALE_EPOCH` immunity hold across a `-1200s` peer wall-clock jump.

Standalone offline verifier `verify_phase42d_archive.py` imports **zero** runtime modules and rejects **13 archive mutations** (`--mutations`).

## Explicit Scope & Non-Claims

- **Two statically allowlisted authorized hosts only.** No dynamic peer discovery, internet-scale routing, or open multi-host fleet claims.
- **No Byzantine consensus across untrusted nodes** and **no automatic HA failover**.
- **Not production SLA or hosted service.** No changes to the live Cloudflare 40A Worker/D1 deployment.
- **Epistemic limits preserved from 42C:** Verified RFC 9942 inclusion receipts prove inclusion under the stated log root only — **never authorization, execution validity, or complete execution history** (`complete_history_proven_by_receipt_alone: false`, `external_authorization_from_inclusion: false`).
- **Honest topology labeling:** `local_unprivileged_wire_proxy` runs over a local non-loopback NIC + external L4 fault proxy and never claims kernel netns or separate-host hardware; `ci_isolated_netns` runs over routed kernel network namespaces in CI and never claims separate physical machines.
