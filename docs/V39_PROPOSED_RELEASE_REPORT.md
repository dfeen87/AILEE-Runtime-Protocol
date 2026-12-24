# AILEE Runtime Protocol v39.0.0 — Proposed Qualification & Release Readiness Report

**Status:** Proposed for Author Review (Draft PR on branch `feat/v39-dual-clock-governance`; **v38.0.0 metadata and historical `v12` artifacts preserved untouched pending release reconciliation**).  
**Baseline:** `v38.0.0` BEDROCK (`16b7098` on `main`).

## 1. Executive Summary

AILEE v39.0.0 upgrades the runtime across six gated engineering phases (39A–39F) and final qualification (39G):

1. **Phase 39A — Verified Heartbeat Activation:** Declared `-DENABLE_HEARTBEAT` cleanly in `CMakeLists.txt` (default `OFF`, enabled in CI/Docker/dev verification builds), wired bounded CLI dispatch (`--heartbeat --simulate-wnn --ticks N`) in `src/main.cpp`, hardened domain bounds (`WaveDomainBounds`) and monotonic $2\pi$ / wrapped $[0, 2\pi)$ phase rollover, separated executed ticks (`500`) from completed epochs (`10`), enforced strict `set -euo pipefail` CI verification via `scripts/verify_heartbeat_log.py`, and emitted deterministic `AILEE_HB_TICK_V1` SHA-256 chain records with local anchor commitments.
2. **Phase 39B — Bitcoin-Anchored Dual-Clock Runtime:** Separated the deterministic fast logical clock from external Bitcoin Core observation across `SIMULATED`, `REGTEST_OBSERVATION`, and opt-in `MAINNET_READ_ONLY` modes (`BitcoinRpcObserver`, ZMQ listener sequence parsing, `ObservationJournal`, `CheckpointStateMachine`). Isolated `bitcoind v30.2.0 -regtest` tests verified unavailable-node handling, `CONFIRMATION_QUALIFIED` progression, and 3-block `invalidateblock` reorganization orphan rollbacks without wallet custody or spend capability.
3. **Phase 39C — Context-Bound Cryptographic Authorization:** Replaced caller-asserted booleans as state-transition authority with canonical `AuthorizationEnvelope` verification over vetted `libsecp256k1` (`SECP256K1_ECDSA_SHA256`), OpenSSL `EVP` (`ED25519` and runtime-probed `ML-DSA-65`), Python `cryptography`, and Node `node:crypto`, dynamic epoch binding in `RuntimeProtocol` & `AlcoaLedger`, distinct `signer_id` quorum counting, replay nonces, and explicit `UNSUPPORTED_CAPABILITY` non-downgrade. Legacy `/v36` & `/v37` endpoints preserve backward compatibility while explicitly tagging decisions `advisory_only=true, qualified_authorization=false`.
4. **Phase 39D — Structural Independence & Dual Oracles:** Replaced naive equivalence-class clustering with a 7-stratum bipartite hypergraph (`TrustDependencyHypergraph`) supporting non-transitive shared dependencies and `CRYPTO_MATH` reductions. Two independent exact solvers (Forward ID & Dual Minimal Hitting Set) agreed across all 120 bounded random topologies (`0` mismatches), audited Theorem T3 honest quorum intersection ($3c_{\text{struct}} + 2f_{\text{unavail}} < n$, $q^* = n - c_{\text{struct}} - f$) across 128 exhaustive grid cases (`0` mismatches), exposed algorithmic diversity illusions (5 algorithms on shared cloud $\implies \kappa = 1$), modeled recovery cut collapse ($K_{\text{eff}} = \min(K_{\text{norm}}, K_{\text{rec}})$), and enforced `UNKNOWN_OR_NOT_ESTABLISHED` when dependencies are unverified.
5. **Phase 39E — Governed Epoch Renewal & Durable Recovery:** Implemented `EpochLifecycleManager` enforcing single-epoch approval confinement (zero cross-epoch pooling), monotonic key/epoch revocations and rejected-approval tombstones preserved across external chain reorgs, governed recovery gated exclusively by non-revoked `RECOVERY_AUTHORITY` signatures, physical separation of `rejection_evidence.jsonl` from `accepted_journal.jsonl` + `AlcoaLedger`, atomic snapshot writes, and deterministic recovery from crash-truncated journal tails, duplicate events, stale snapshots, and corrupt snapshot roots.
6. **Phase 39F & 39G — Resilience Laboratory & Qualification:** Executed side-by-side comparative campaigns distinguishing independent reset-snapshot episodes (`N=12` adversarial, `N=10` benign per regime) from seeded multi-epoch trajectories (`seed=20261224`, `24` trajectories $\times 12$ steps):
   - Context-bound structural governance achieved **`0/12`** and **`0/108`** unauthorized acceptances (vs. `12/12` and `108/108` for Legacy Boolean and `3/12` and `36/108` for Nominal Diverse Shared Dep), **`24/24`** deterministic replay consistency, and **`24/24`** checkpoint reorg reconciliation, while preserving adverse findings (mandatory PQ requirement under `ASSUMED_CLASSICAL_BREAK`; `6/24` recovery halts when `RECOVERY_AUTHORITY` quorum is disrupted).

## 2. Five Required Scientific Distinctions

| Distinction | How AILEE v39 Enforces & Documents It |
|---|---|
| **Simulated vs. Observed** | `OperatingMode::SIMULATED` and Track A/B adversarial runs use synthetic inputs; Track D `REGTEST_OBSERVATION` uses real isolated `bitcoind v30.2.0` JSON-RPC blocks and `invalidateblock` events (`mainnet_inference_permitted = false`). |
| **Local Commitment vs. On-Chain Settlement** | `HeartbeatOrchestrator` emits `local_anchor_commitment`; `CheckpointStateMachine` enforces `on_chain_settled = false` in `PROVISIONAL`, `LOCALLY_COMMITTED`, and `EXTERNALLY_OBSERVED`, flipping `true` only upon canonical `CONFIRMATION_QUALIFIED` depth and rolling back immediately if orphaned. |
| **Cryptographic Diversity vs. Structural Independence** | Track A & C prove 5 distinct signature algorithms sharing 1 cloud/admin/custody root retain `effective_min_cut = 1`; independence is evaluated conditionally via dual-oracle hypergraph cuts (`UNKNOWN_OR_NOT_ESTABLISHED` when open-world). |
| **Authorized Modeled Transition vs. Production Assurance** | Passing context-bound `ApprovalGate` & `EpochLifecycleManager` establishes authorization soundness within AILEE's modeled state machine and declared root inventory—not audited physical HSM security, mainnet L1 finality, or production certification. |
| **Continuous Computation vs. External Consensus Timing** | WNN fast ticks run continuously off-chain driven deterministic phase advance without relying on Bitcoin block timestamps or mempool arrival times as a clock; external blocks supply asynchronous settlement checkpoints only. |

## 3. Observed Qualification Gate Summary

- **Normal C++ Build (`-DENABLE_HEARTBEAT=OFF`):** `18/18` CTest suites passed (`100%`); `--heartbeat --simulate-wnn --ticks 500` failed closed (exit code `2`).
- **Heartbeat C++ Build (`-DENABLE_HEARTBEAT=ON`):** `18/18` CTest suites passed (`100%`); consecutive 500-tick runs produced identical SHA-256 outputs (`0x886f...da58`, `10` epochs, `final_state_root = 0x7c4da4df23b9a104628ba32aa3c33d006d2453119e4b6717d835b6add5337e64`).
- **Dual-Clock Deterministic Replay:** `ailee_dual_clock --mode SIMULATED --replay` reproduced identical state roots and journal hashes across repeated runs (`0x5ce5...6af1`).
- **Python / FastAPI / Regtest / Mutation Pytest Suite:** `64 passed, 1 deselected` (`-m 'not integration'`, exit code `0`).
- **TypeScript Suite:** `tsc --noEmit` exited `0`; Jest `8 passed, 8 total` suites (`17 passed, 17 total` tests).
- **Evidence Artifacts & Documentation:**
  - `artifacts/v39/v39_evidence_manifest.json` (complete SHA-256 source + artifact inventory)
  - `docs/v39/THREAT_MODEL_V39.md`
  - `docs/v39/CLAIM_TO_EVIDENCE_MATRIX.md`
  - `docs/v39/MATHEMATICAL_ANALYSIS_V39.md`
  - `docs/v39/PERFORMANCE_REPORT_V39.md`
  - `docs/v39/RESIDUAL_RISK_REGISTER.md`

## 4. Author Reconciliation Note

In accordance with project constraints, **no version strings have been bumped from `38.0.0`**, **historical `artifacts/v12/` files are unchanged**, and **this branch has not been merged, tagged, or released**. Version reconciliation and release tagging await explicit author approval after reviewing the draft PR.
