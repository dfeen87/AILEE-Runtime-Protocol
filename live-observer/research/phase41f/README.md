# Phase 41F — Combined 41A/41D Concrete Continuity & Backfill Completeness Qualification

**Scope: `OFFLINE_COMBINED_41A_41D_CONTINUITY_QUALIFICATION_ONLY`.**
A targeted local laboratory prerequisite qualifying the concrete composition of
[Phase 41A](../phase41a/) governed quarantine-exit/rotation,
[Phase 41D](../phase41d/) supervised native WasmEdge execution and quarantine
triggers (compiled from immutable upstream `Ambient-AI-VCP-System` commit
`3a194bb34ab5f3aa2e2a36e6d30b1ff919594047` with unchanged upstream sources and
lockfile), and the invariants mechanized in [Phase 41E](../../../formal/41e/).
Prior phase sources, tests, evidence, release tags (`v40.0.0`, `v41.0.0`), and
live 40A Worker/D1 deployments are unchanged.

## Concrete Lifecycle Qualified

1. **Epoch-1 Execution, Supervisor Crash, & Quarantine Escalation:**
   - Grant `g1` (`add`, epoch 1) executes through the real supervised 41D
     WasmEdge worker (`AILEE_41D_WORKER`) to `verified_success` (4-byte little-endian
     `42`, gas `4`).
   - Grant `g2` (`spin`, epoch 1) enters real active native execution; the VCP
     daemon is killed with real OS `SIGKILL` (`-9`), causing `SOCKET_LOST`, clean
     child exit (`CONFIRMED_GONE` without recovery signaling), and permanent
     `indeterminate_termination` -> `TERMINAL_HOLD`.
   - Grant `g3` (`spin`, epoch 1) exercises the real 41D matching-process probe:
     recovery observes `MATCHING_PROCESS`, never signals it, seals `g3` as
     permanent `TERMINAL_HOLD`, writes `quarantine.json`, and freezes live
     dispatch (`HTTP 423 GOVERNED_QUARANTINE`). A separate control store verifies
     that corrupt journal bytes (`{truncated`) also escalate to `quarantine.json`
     and `HTTP 423`.
2. **Governed 41A Recovery (`quarantined -> quarantine_exit_auth -> exit_pending_pop -> active (epoch 2)`):**
   - `recovery-authority` signs `quarantine_exit_auth` binding exact quarantine
     event digest (`Seq 4`), `quarantine.json` digest, independently retained
     `(head, count=4)`, old/new epochs (`1 -> 2`), and monotonic snapshots of
     all prior spent and `terminal_hold` grants.
   - `replacement-producer` commits a proof of possession (`exit_pending_pop -> handoff_ready`)
     binding the exit authorization, epochs, and decoded raw Ed25519 (32B) and
     ML-DSA-65 (1952B) key distinctness across all 6 active/historical roles.
   - Activation switches `epoch_state.json` to epoch 2 (`active`), retires
     `epoch1-producer`, writes bare COSE `0005` (`quarantine_exit`), and
     clears `quarantine.json` before clearing `exit_pending_pop.json`.
3. **Epoch-2 Execution & Post-Recovery Authority Finality:**
   - Grant `g4` (`add`, epoch 2) executes on the recovered runtime via the real
     supervised 41D WasmEdge worker to `verified_success` under a distinct OS PID.
   - Nine post-recovery finality controls all fail closed against the live
     Epoch-2 runtime and client ledger: replaying pre-quarantine spent `g1`
     (`409 SPENT_GRANT`), reusing `g1`'s `grant_id` (`409 SPENT_GRANT_ID`),
     reviving `terminal_hold` grants `g2`/`g3` (`409`), re-dispatching `g2`'s
     `grant_id` (`409`), promoting `g2` in the ledger, signing an epoch-2 grant
     with retired `epoch1-producer` (`403`), signing an epoch-2 continuity
     checkpoint with retired `epoch1-producer` (`403`), and submitting a
     competing replacement PoP without superseding `quarantine_exit_auth`.
4. **4-Seam OS `SIGKILL` (`-9`) Crash Matrix (5 Actual `-9` Terminations):**
   - **Seam 1 (`AFTER_EXIT_AUTH`):** `-9` immediately after durable
     `quarantine_exit_auth`; `HTTP 423` blocks dispatch; fresh process resumes
     `AWAITING_POP` and activates Epoch 2 idempotently (`NO_PENDING`).
   - **Seam 2 (Successive Recovery Attempt):** `-9` after `exit_auth`, competing
     PoP rejected while `exit_pending_pop` is open, second recovery attempt
     deterministically resumes the single persisted authorization (`attempt_count=2`),
     followed by a **second `-9`** before active switch, then fresh recovery
     to Epoch 2 + idempotent `NO_PENDING`. A separate control verifies explicit
     `recovery-authority`-signed supersession invalidates the prior candidate
     without ever allowing dual active candidates.
   - **Seam 3 (`AFTER_POP_BEFORE_ACTIVE_SWITCH`):** `-9` immediately after durable
     PoP commit (`handoff_ready`); `HTTP 423` holds; fresh recovery activates Epoch 2.
   - **Seam 4 (`AFTER_QUARANTINE_CLEAR_BEFORE_PENDING_CLEAR`):** `-9` after
     `quarantine.json` unlink and `0005` commit, before `exit_pending_pop.json`
     clear; `HTTP 423` still blocks dispatch; fresh recovery clears pending
     without re-signing `0005` (byte-identical SHA-256) and executes an Epoch-2
     grant cleanly.
5. **Backfill Completeness & Merkle-Omission Negative Controls:**
   - Bare COSE_Sign1 entries (`continuity/0001..0007-{ed,pq}.cbor`, `uh == {}`)
     remain immutable while async RFC 9942 receipts and RFC 9162 consistency
     proofs (`2 -> 14` bare leaves) are written to `receipts/`.
   - The independent auditor (`audit.py`, zero imports from `campaign.py`/`store.py`/`contract.py`)
     walks `prev_event` strictly backward from independently retained
     `(head_digest, expected_count=7)` to genesis, checks every Ed25519 and
     ML-DSA-65 signature, raw key distinctness, native VCP bindings, and 1-to-1
     RFC 9942 receipt coverage for all 14 bare leaves.
   - Two mandatory Merkle-omission controls (`omitted_quarantined` Seq 4 and
     `omitted_terminal_hold` Seq 2) prove that a valid append-only RFC 9162
     consistency proof (`2 -> 12`) **passes in isolation** while the 41F
     completeness auditor **rejects fail-closed** due to 2 missing bare leaves.

## Executed Qualification Summary

| Check / Gate | Fixed-Fixture | Fresh-Key |
| --- | ---: | ---: |
| Continuity events walked backward from retained head | 7 (14 bare COSE) | 7 (14 bare COSE) |
| Epoch-1 `verified_success` / `terminal_hold` grants | 1 / 2 | 1 / 2 |
| Epoch-2 `verified_success` grants (real WasmEdge) | 1 | 1 |
| Recovery transitions (`quarantined -> auth -> pop -> active`) | 3 | 3 |
| Crash seams / actual recovery `SIGKILL` (`-9`) injections | 4 / 5 | 4 / 5 |
| Post-recovery authority finality controls rejected | 9 | 9 |
| Merkle-omission controls (consistency pass / completeness reject) | 2 | 2 |
| Archived report mutation controls rejected (`audit.py --mutations`) | 14 | 14 |
| Live disk mutation controls rejected (`audit.py --root`) | 6 | 6 |
| Independent replay verdict matches `independent-replay.json` | Byte-identical | Byte-identical |

`fixture-trust.json` SHA-256: `38ee1a94114f7a7f3323325b9863ebfe2f9875f6982ad6e0589436ddeaef049`
`independent-replay.json` SHA-256: `128e7d95d3f1856e6017dd3db97e8959a105e97f11e4bf9147bcf0dd4e59631b`

## One-Command Reproduction

Requires Node 24+, verified WasmEdge 0.13.5, pinned `Ambient-AI-VCP-System`
(`3a194bb34ab5f3aa2e2a36e6d30b1ff919594047`) built via `../phase41d/build_native.sh`,
locked `../phase40j/rust` FIPS-204 binary, and `../phase40j/requirements.txt`
Python environment (`cryptography==48.0.0`):

```sh
AILEE_MLDSA_BIN=/path/to/ailee-phase40j-pq-lab \
AILEE_41D_WORKER=/path/to/native-target/debug/examples/ailee_phase41d_worker \
AILEE_41D_AUTH=/path/to/native-target/debug/examples/ailee_phase41d_auth \
AILEE_41D_WASMEDGE_LIB=/path/to/wasmedge-0.13.5/lib \
PYTHON_BIN=/path/to/40j-venv/bin/python \
bash reproduce.sh
```

To run only the standalone offline archive verifier (requires only Python 3 +
`cryptography==48.0.0`, no Node/Rust/WasmEdge):

```sh
/path/to/40j-venv/bin/python audit.py --mutations > /tmp/41f-independent.json
cmp /tmp/41f-independent.json independent-replay.json
```

## Explicit Non-Claims and Scope Boundaries

- **Local laboratory only:** single host, local filesystem advisory locks
  (`fcntl.flock`), ephemeral loopback HTTP sockets, and mock local transparency
  receipt issuance.
- **No live external transparency service or witnesses:** no public SCITT
  log, no remote C2SP witness network, no TLS, and no independent operator
  administrative domains.
- **No multi-host federation or physical power-loss guarantee:** selected `-9`
  seams qualify process termination recovery under POSIX `fsync`/`os.replace`
  assumptions, not arbitrary storage rollback or multi-host consensus.
- **No production credentials or Bitcoin/live-40A changes:** fixed-fixture keys
  are public lab material; fresh-key runs generate disposable keys for AILEE/TS
  roles while VCP native roles reuse `phase41d` fixture keys; live 40A Worker,
  D1, and all prior phase files/tags remain untouched; all external execution,
  public service, settlement, and production-identity flags remain `false`.
