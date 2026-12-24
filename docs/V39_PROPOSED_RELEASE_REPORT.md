# AILEE Runtime Protocol v39.0.0 — Proposed Qualification & Release Readiness Report

**Status:** v39.0.0 release candidate, author-authorized metadata reconciliation in draft PR #265. Prior hosted H.6 checkpoint green; fresh release-head CI pending. No merge, tag, release or public deployment performed.
**Baseline:** `v38.0.0` BEDROCK (`16b7098` on `main`).

## 1. Executive Summary

AILEE v39.0.0 upgrades the runtime across six gated engineering phases (39A–39F), initial qualification (39G), and corrective qualification (**Phase 39I**):

1. **Phase 39A — Verified Heartbeat Activation:** Declared `-DENABLE_HEARTBEAT` cleanly in `CMakeLists.txt` (default `OFF`, enabled in CI/Docker/dev verification builds), wired bounded CLI dispatch (`--heartbeat --simulate-wnn --ticks N`) in `src/main.cpp`, hardened domain bounds (`WaveDomainBounds`) and monotonic $2\pi$ / wrapped $[0, 2\pi)$ phase rollover, separated executed ticks (`500`) from completed epochs (`10`), enforced strict `set -euo pipefail` CI verification via `scripts/verify_heartbeat_log.py`, and emitted deterministic `AILEE_HB_TICK_V1` SHA-256 chain records with local anchor commitments.
2. **Phase 39B — Bitcoin-Anchored Dual-Clock Runtime:** Separated the deterministic fast logical clock from external Bitcoin Core observation across `SIMULATED`, `REGTEST_OBSERVATION`, and opt-in `MAINNET_READ_ONLY` modes (`BitcoinRpcObserver`, ZMQ listener sequence parsing, `ObservationJournal`, `CheckpointStateMachine`). Isolated `bitcoind v30.2.0 -regtest` tests exercised unavailable-node handling, empty-block non-settlement, and controlled `invalidateblock` reorganization orphan rollbacks without wallet custody or spend capability.
3. **Phase 39C — Context-Bound Cryptographic Authorization:** Replaced caller-asserted booleans as state-transition authority with canonical `AuthorizationEnvelope` verification over vetted `libsecp256k1` (`SECP256K1_ECDSA_SHA256`), OpenSSL `EVP` (`ED25519` and runtime-probed `ML-DSA-65`), Python `cryptography`, and Node `node:crypto`, dynamic epoch binding in `RuntimeProtocol` & `AlcoaLedger`, distinct `signer_id` quorum counting, replay nonces, and explicit `UNSUPPORTED_CAPABILITY` non-downgrade. Legacy `/v36` & `/v37` endpoints preserve backward compatibility while explicitly tagging decisions `advisory_only=true, qualified_authorization=false`.
4. **Phase 39D — Structural Independence & Dual Oracles:** Replaced naive equivalence-class clustering with a 7-stratum bipartite hypergraph (`TrustDependencyHypergraph`) supporting non-transitive shared dependencies and `CRYPTO_MATH` reductions. Two independent exact solvers (Forward ID & Dual Minimal Hitting Set) agreed across all 120 bounded random topologies (`0` mismatches), audited Theorem T3 honest quorum intersection ($3c_{\text{struct}} + 2f_{\text{unavail}} < n$, $q^* = n - c_{\text{struct}} - f$) across 128 exhaustive grid cases (`0` mismatches), exposed algorithmic diversity illusions (5 algorithms on shared cloud $\implies \kappa = 1$), modeled recovery cut collapse ($K_{\text{eff}} = \min(K_{\text{norm}}, K_{\text{rec}})$), and enforced `UNKNOWN_OR_NOT_ESTABLISHED` when dependencies are unverified.
5. **Phase 39E — Governed Epoch Renewal & Durable Recovery:** Implemented `EpochLifecycleManager` enforcing single-epoch approval confinement (zero cross-epoch pooling), monotonic key/epoch revocations and authenticated rejected-approval tombstones preserved across external chain reorgs, governed recovery gated exclusively by non-revoked `RECOVERY_AUTHORITY` signatures, physical separation of `rejection_evidence.jsonl` from `accepted_journal.jsonl` + `AlcoaLedger`, Prepare $\to$ WAL Fsync $\to$ Commit atomic writes, and deterministic recovery from crash-truncated journal tails, duplicate events, stale snapshots, and corrupt snapshot roots.
6. **Phase 39F & 39G — Resilience Laboratory & Qualification:** Executed side-by-side comparative campaigns distinguishing independent reset-snapshot episodes (`N=12` adversarial, `N=10` benign per regime) from seeded multi-epoch trajectories (`seed=20261224`, `24` trajectories $\times 12$ steps):
   - Under real executed subsystems (`src/tools/ailee_resilience_lab.cpp`), Context-Bound Structural Governance achieved **`0/12`** and **`0/108`** unauthorized acceptances (vs. `12/12` and `108/108` for Legacy Boolean, and `3/12` and `36/108` for Nominal Diverse Shared Dep with explicit `model_premise_breaches`), **`24/24`** deterministic replay consistency, and **`24/24`** checkpoint reorg reconciliation, while preserving adverse findings (`6/24` fail-closed recovery halts when `RECOVERY_AUTHORITY` quorum is disrupted, yield `138/156` valid acceptances = `88.46%` availability).
7. **Phase 39I — Corrective Qualification:** Eliminated 7 cross-cutting authority/scientific gaps before Observatory expansion:
   - **Settlement inclusion proof:** Empty-block header confirmation depth alone never marks `on_chain_settled = true` or `CONFIRMATION_QUALIFIED`; native observer verification is mandatory; Python and TypeScript are advisory-only mirrors after the follow-up.
   - **Bootstrap sealing & registry governance:** Unauthenticated registration locks upon sealing (`403` in FastAPI / fail in C++/TS); public key encodings are validated on registration; `RECOVERY_AUTHORITY` is isolated from operational votes; runtime additions require `ENROLL_TRUSTED_KEY` quorum approval.
   - **Policy constitution parity & parameter binding:** Synchronized `AILEE_POLICY_V2` across C++/Python/TS; removed caller `min_recovery_quorum` overrides; bound transition context, durations, target epochs, and revocation targets into `envelope.payload_digest`.
   - **Caller proof non-reliance:** Ignored caller `zk_state_consistent` booleans (`caller_proof_assertion_ignored=true`, `proof_verified=false`), fail-closed `UNSUPPORTED_CAPABILITY` if `require_verified_zk_proof=true`, and added TS deterministic `evaluatePostureFromTelemetry`.
   - **Atomic WAL + non-poisoning + cross-process recovery:** WAL append/`fsync` executes before in-memory state/nonce mutation (aborting atomically on write failure with nonce preserved); unauthenticated rejections no longer poison tombstones; verified across 4 separate OS processes via `ailee_recovery_probe`.
   - **Heartbeat $2\pi$ oracle & all-executed lab metrics:** `scripts/verify_heartbeat_log.py` independently audits `raw_theta`, wrapped phase $[0,2\pi)$, and $\lfloor \text{raw\_theta}/2\pi \rfloor$ rollover correspondence; `ailee_resilience_lab` executes actual subsystems with exogenous breaches flagged via `model_premise_breaches`.

## 2. Five Required Scientific Distinctions

| Distinction | How AILEE v39 Enforces & Documents It |
|---|---|
| **Simulated vs. Observed** | `OperatingMode::SIMULATED` and Track A/B adversarial runs use synthetic inputs; Track D `REGTEST_OBSERVATION` uses real isolated `bitcoind v30.2.0` JSON-RPC blocks, `getblock` transaction scans, and `invalidateblock` events (`mainnet_inference_permitted = false`). |
| **Local Commitment vs. On-Chain Settlement** | `HeartbeatOrchestrator` emits `local_anchor_commitment`; `CheckpointStateMachine` enforces `on_chain_settled = false` in `PROVISIONAL`, `LOCALLY_COMMITTED`, and empty-block `EXTERNALLY_OBSERVED`, flipping `true` only upon canonical `CONFIRMATION_QUALIFIED` depth **and** verified `OP_RETURN` anchor inclusion, rolling back immediately if orphaned. |
| **Cryptographic Diversity vs. Independence** | Track A & C prove 5 distinct signature algorithms sharing 1 cloud/admin/custody root retain `effective_min_cut = 1`; independence is evaluated conditionally via dual-oracle hypergraph cuts (`UNKNOWN_OR_NOT_ESTABLISHED` when open-world). |
| **Authorized Modeled Transition vs. Production Assurance** | Passing context-bound `ApprovalGate` & `EpochLifecycleManager` establishes authorization soundness within AILEE's modeled state machine and declared root inventory—not audited physical HSM security, verified SNARKs (`proof_verified=false`), mainnet L1 finality, or production certification. |
| **Continuous Computation vs. External Consensus Timing** | WNN fast ticks run continuously off-chain driving deterministic phase advance without relying on Bitcoin block timestamps or mempool arrival times as a clock; external blocks supply asynchronous settlement checkpoints only. |

## 3. Observed Qualification Gate Summary (historical Phase 39I checkpoint)

- **Normal C++ Build (`-DENABLE_HEARTBEAT=OFF`):** `18/18` CTest suites passed (`100%`); `--heartbeat --simulate-wnn --ticks 500` failed closed (exit code `2`).
- **Heartbeat C++ Build (`-DENABLE_HEARTBEAT=ON`):** `18/18` CTest suites passed (`100%`); consecutive 500-tick runs produced identical SHA-256 outputs (`0x886f...da58`, `10` epochs, `final_state_root = 0x7c4da4df23b9a104628ba32aa3c33d006d2453119e4b6717d835b6add5337e64`).
- **Dual-Clock Deterministic Replay:** `ailee_dual_clock --mode SIMULATED --replay` reproduced identical state roots and journal hashes across repeated runs (`0x5ce5...6af1`).
- **Python / FastAPI / Regtest / Mutation / Fresh-Process Probe Pytest Suite:** `67 passed, 1 deselected` (`-m 'not integration'`, exit code `0`), including 4-process `ailee_recovery_probe` crash/WAL-failure recovery verification.
- **TypeScript Suite:** `tsc --noEmit` exited `0`; Jest `8 passed, 8 total` suites (`18 passed, 18 total` tests).
- **Evidence Artifacts & Documentation:**
  - `artifacts/v39/v39_evidence_manifest.json` (complete SHA-256 source + artifact inventory)
  - `docs/v39/THREAT_MODEL_V39.md`
  - `docs/v39/CLAIM_TO_EVIDENCE_MATRIX.md`
  - `docs/v39/MATHEMATICAL_ANALYSIS_V39.md`
  - `docs/v39/PERFORMANCE_REPORT_V39.md`
  - `docs/v39/RESIDUAL_RISK_REGISTER.md`

## 4. Author Reconciliation Note

Through 39H.6, version strings remained at the historical 38.0.0 baseline. On author instruction, the subsequent release-reconciliation commit synchronizes active metadata at 39.0.0; all nine frozen v12 artifacts remain byte-identical. Historical artifacts and historical source hashes remain unchanged. The new candidate must pass its own fresh hosted CI, and the author retains merge, tag and release authority.

## 5. Phase 39I boundary follow-up (post-01ddc1b)

- Native settlement requires a fresh configured-observer lookup of the active block and exact `OP_RETURN PUSH32` output; explicit hints cannot attest inclusion. Direct replay observations are confined to simulated mode. Restored snapshot inclusion must be reverified. The simulation observer is a synthetic fixture, not Bitcoin evidence.
- The stateless Python evaluator and TypeScript checkpoint mirror cannot qualify settlement; matching caller fields are advisory observations only.
- FastAPI governance and epoch mutation endpoints default to disabled. Access to isolated research runs requires an operator-configured `AILEE_V39_RESEARCH_TOKEN` (minimum 32 characters) via `X-AILEE-Research-Token` over a private, controlled connection. Do not expose these experimental routes on the public internet; the token is not a production identity or custody system. Key bootstrap, sealing, clock injection and all other mutations share this gate.
- Python signature/recovery checks share envelope and key eligibility. HTTP authorization always reports `advisory_only=true`, `qualified_authorization=false`, `durable_authority=false`; modeled outcomes remain separately inspectable. The default store is volatile; optional WAL tests are experiments, not cold-start recovery certification.
- Prior numerical reports are historical, not reruns of this follow-up. See the follow-up evidence record for completed local checks and pending native/hosted gates.

## 6. Hosted portability correction (post-e1f92ee)

Hosted CI run 51529065170 compiled successfully, but CTest reported 16/18 suites passing. Heartbeat and dual-clock suites failed with `vector::_M_range_insert` and inconsistent assertion diagnostics. The epoch serializer's source-local header defined the roots as vectors while the public header defined fixed 32-byte arrays. These incompatible definitions violated the C++ one-definition rule; the source-local header now forwards to the single canonical public definition. The previous failure was reproduced with the old header on GCC. MiniGTest binary assertions also evaluated mutating expressions twice; operands now evaluate once via a comparison helper, with a regression test.

Targeted GCC builds using the production heartbeat and dual-clock source files passed all 8 heartbeat and 6 dual-clock tests. Independent SHA-256 fixtures cover three canonical empty-model epoch roots, and the default 500-tick test requires exactly 10 epochs. This is focused local qualification, not a replacement for full hosted CI. The prior failed run and other historical results remain recorded. No gates were relaxed.

## 7. Phase 39H — read-only observatory (proposed)

See [Network Observatory and Governed Execution Graph](v39/NETWORK_OBSERVATORY.md) for reproducible usage and scope. CI packages verified simulated model evidence and an offline viewer; no public deployment or authentic external settlement/authorization assertion is made. The native epoch-root oracle checks all ten modeled roots rather than trusting caller-supplied hashes. See the follow-up artifact for local qualification; hosted results are pending.

Prior hosted CI run 51532127088 passed the normal build/test job, heartbeat-enabled build, all 18 CTest suites and the 500-tick ignition verifier (10 rollovers). Its last Python step could not initialize the shared FastAPI fixture because the heartbeat job installed only pytest, omitting the project's declared dependencies. The updated job installs the same `.[dev]` dependencies as the existing normal CI job and preserves the test gates. The raw heartbeat records from the hosted ignition are byte-identical to the independent local driver output used for the observatory sample.

## 8. Phase 39H.2 — governed execution graph extension (proposed)

The read-only graph composes the independently verified heartbeat, synthetic native WAL probe, and a separate 60-tick simulated observer run. It reconstructs four fixed-profile envelope hashes, WAL ancestry, declared epoch renewal and recorded key transitions, two synthetic observation hashes and a cross-run local commitment content match. It labels recorded authorization claims as unverified as to signatures, does not equate the two runtimes' identities, and does not make real settlement or governed recovery-completion claims. The graph verifier, fixture tests and CI artifact are described in [NETWORK_OBSERVATORY.md](v39/NETWORK_OBSERVATORY.md).

Local native probe and simulated observer outputs were executed and independently graph-reconstructed: 541 vertices, 544 relationships, four WAL/expected envelope digests, two ledger IDs and two observation records. Sixteen local regression cases passed. Hosted H.2 CI is pending; prior H.1 CI run 51533827297 passed both jobs.

## 9. Phase 39H.3 — graph explorer and required regtest qualification (proposed)

H.2 hosted workflow 51537094652 passed at c982002. H.3 implements the offline
graph explorer, including the explicit governance and synthetic observer domains,
recorded lifecycle, evidence-class inventory and selectable graph adjacency.
The browser checks presentation boundaries and digests, not producer authenticity,
signature authority or complete model semantics. The hosted normal job now pins
Bitcoin Core 30.2 by upstream SHA-256 and makes the separate RPC-only isolated
regtest test file mandatory. The local native CLI test also detaches the actual
previously confirmation-qualified commitment block and checks that qualification,
inclusion and the settlement references are cleared. These outcomes are local
regtest only; no mainnet use, public deployment or actual financial settlement.
See the H.3 manifest section for test scope and pending hosted result.

## 10. Phase 39H.4 — dated research snapshot packaging (proposed)

The last qualified heartbeat step now creates and reconstructs a static
publication directory from exact original H.1/H.2 evidence bytes, declared
checkout/run/attempt coordinates and timestamps; it binds six content files
in a canonical manifest, refuses an existing output, and uploads a unique
dated artifact only after successful independent verification. The default
branch schedule is daily at 06:23 UTC after merge; the workflow also supports
manual dispatch. No public hosting, DNS change, deployment or live availability
is established. Eleven local packaging regression tests passed. Actual H.2
hosted input artifacts from 51537094652 were downloaded unchanged and successfully
packaged/verified with the H.4 local implementation. H.3 normal CI successfully
ran both required Bitcoin Core regtest tests, without skips or failures; its
heartbeat and the full H.4 hosted gate remained pending at the checkpoint.

## 11. Phase 39H.5 — scientific qualification (proposed)

A separately written reference audits all six content-file digests, three
canonical envelope digests and snapshot address; replays 500 tick roots,
10 empty-epoch roots, 10 local commitments, four WAL record digests and two
synthetic block/journal pairs; checks the 541-vertex/544-edge inventory and
typed evidence boundaries. A measured 25-case package campaign against the H.4
verifier produced 2/2 valid controls accepted and 23/23 negative cases rejected,
zero observed discrepancies in the retrospective package assembled from actual
H.2 CI output. The rehashed false epoch witness reached and was rejected by the
empty-model execution-root oracle. The actual H.3 regtest XML from a different
CI run reports two passes, no skipped/failed/error cases; no same-workflow
context is asserted for this local retrospective report. H.5 CI separately
requires a matching current-attempt regtest context plus report digest before
publishing either qualified report or snapshot. All six new regression cases
passed locally. Full hosted H.5 qualification and public hosting are outstanding;
there is no claim of producer authentication, live network liveness,
independent signature authority, production safety, or exhaustive adversarial
coverage.

## 12. Phase 39H.6 — public observatory candidate preparation (proposed)

The public wrapper automatically loads a bounded same-origin graph and displays
recorded time, qualification and stale/historical status. The strict
host-neutral candidate reconstructs and reconciles the H.5 report and matching
regtest context, then verifies all eleven content files plus its manifest.
The actual H.4 CI run 51540545455 passed; its published research snapshot and
regtest report were independently replayed and exercised locally through H.5
(25 cases, zero discrepancies) and H.6 preview (four packaging tests and
five loader tests passed). The historic H.4 artifacts lack the new H.5 context,
so the local demo is not a strict deployment candidate. Real desktop/mobile
Chrome smoke is a required pending hosted gate. No deployment or domain
changes are made; the separate Calintio subdomain is a proposal subject to
account, DNS, plan and author confirmation.

## 13. Frozen hosted qualification and authorized release reconciliation

On 2026-12-24, exact PR head `556d7c7377770793c3411c24196691e0d8537e82`
(checkout `b77e185a7acfb56b7fe837510f834b12bbb046a3`) passed
[workflow 51543685319](https://github.com/dfeen87/AILEE-Runtime-Protocol/actions/runs/51543685319)
attempt 1. Both jobs concluded success; H.5 and H.6 now supersede the pending
historical statuses above. Original evidence files and the exact qualified
site ZIP are archived in `artifacts/v39/hosted_run_51543685319/`.

- CTest: 18/18 in each normal/heartbeat build.
- Python: 125 passed, 1 deselected in the normal suite; separate required
  Bitcoin Core 30.2 regtest 2 passed, 0 skips/errors/failures; separate mempool
  integration 1 passed. Heartbeat gate 49 passed.
- TypeScript typecheck, Jest 8 suites / 18 tests, offline viewer 6 groups,
  public-loader 5 groups all succeeded.
- Reference audit: 500 tick roots, 10 empty-model epoch roots, 10 local
  commitments, 4 native WAL record digests, 2 synthetic block/journal hash pairs;
  541 graph vertices and 544 relationships, six file digests, three canonical
  envelopes and one content-derived address.
- Actual snapshot campaign: 2/2 positive controls accepted and 23/23 negative
  cases rejected; zero discrepancies. JUnit SHA-256 and matching declared
  workflow context were checked.
- Actual Chrome 159.0.8154.58: desktop render, mobile overflow, graph selection
  and tamper rejection passed, zero external/mutating requests and zero uncaught
  browser exceptions.
- Site artifact 17751291994, browser artifact 17751522352, scientific report
  17750794787, isolated regtest 17750878028. Local reconstruction of the
  downloaded exact candidate reproduced site manifest digest
  `98aafb3fa68093aa0f481d8346f25e10922e6d72ba91759768009976ea8dad76`.
  The archive itself has SHA-256
  `f25eb83cc6918a407eb94765e50611e0f01edf2ac26d3a777012c710bad080dc`.

The author subsequently authorized metadata reconciliation to 39.0.0. CMake,
Python, npm and lock, citation, API/runtime/header/demo/web surfaces now
agree, with legacy endpoints remaining advisory and the original V12 archive
verified unchanged. The historical mock genesis record and deliberate
old-policy mutation fixtures remain unchanged. Eight local metadata regression cases and three frozen hosted archive tests
passed; the archived site independently reverified using the reconciled checkout.
The exact reconciliation head is pending fresh hosted qualification; no release, merge, deployment,
or DNS modifications are implied. The earlier green result is explicitly
pre-reconciliation evidence, never an asserted result for new bytes.
