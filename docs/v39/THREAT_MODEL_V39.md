# AILEE Runtime Protocol v39.0.0 (Proposed) — Threat Model Specification

**Baseline Preserved:** v38.0.0 BEDROCK (`16b7098` / `main`)  
**Development Branch:** `feat/v39-dual-clock-governance`  
**Classification:** Proposed Research Architecture Specification (Pending Author Review)

## 1. Security Objectives and Architectural Separation

AILEE v39 separates three concerns that must not be conflated:
1. **Continuous Off-Chain Execution (`WavePhaseController`, `WaveNativeNetwork`, `HeartbeatOrchestrator`)**: Drives deterministic logical ticks, Epoch scheduling, and Kahan-compensated wave-state progression without treating external timestamps as a high-resolution local clock.
2. **External Settlement Observation (`BitcoinRpcObserver`, `BitcoinZMQListener`, `ObservationJournal`, `CheckpointStateMachine`)**: Observes external Bitcoin Core block connectivity, height, hash, previous hash, chainwork, and confirmation depth in strictly separated modes (`SIMULATED`, `REGTEST_OBSERVATION`, `MAINNET_READ_ONLY`), with no private-key wallet custody, transaction signing, or spend broadcast authority.
3. **Governed State-Transition Authority (`AuthorizationEnvelope`, `CryptographicVerifier`, `ApprovalGate`, `TrustDependencyHypergraph`, `EpochLifecycleManager`, `AlcoaLedger`)**: Requires canonical context-bound cryptographic signatures from distinct eligible signers under structural independence assumptions and durable write-ahead persistence.

## 2. Adversary Capabilities Modeled

1. **Forged / Stale Caller Claims (`A_claims`)**: Adversarial callers supplying manipulated `operator_signature_valid`, `system_signature_valid`, raw `quorum_count`, `posture_score`, or `temporal_coherence_index` flags (bypassing legacy `/v36`/`/v37` advisory paths if treated as authoritative).
2. **Cross-Context / Cross-Epoch / Replay Attacks (`A_context`)**:
   - Replaying previously authorized envelopes (`ReplayNonceRegistry`).
   - Reusing legitimate approvals signed for one action (`operation`), policy (`policy_digest`), network (`runtime_network_id`), or key epoch (`key_epoch`) in another context.
   - Pooling sub-quorum shares across consecutive epochs (`s_1 < q`, `s_2 < q`).
   - Duplicating approvals across multiple keys belonging to the same `signer_id`.
3. **Correlated Trust-Domain Compromise (`A_struct`)**: Compromising shared underlying trust roots (cloud host/infra controller, shared KMS/HSM master wrap key, single policy administrator, or solo recovery authority) within a bounded root budget `B`.
4. **Simulated Classical Signature Failure (`A_classical_break`)**: An explicit adversary assumption granting forgery capability over secp256k1 ECDSA and Ed25519 **without claiming to break cryptography**. Used strictly to evaluate fail-closed post-quantum capability behavior (`UNSUPPORTED_CAPABILITY` vs OpenSSL `ML-DSA-65`) and highlight unmodified Bitcoin L1 classical fallback boundaries.
5. **External Feed & Chain Disruption (`A_chain`)**: Missing, delayed, duplicated, or reordered ZMQ hints; unresponsive or partitioned Bitcoin Core RPC nodes; blockchain reorganizations (`invalidateblock`); contradictory or corrupted observation inputs.
6. **Crash & Persistence Faults (`A_storage`)**: Process crash during WAL journal append (truncated trailing record), stale snapshot rollback substitution, duplicate event delivery, and snapshot/root tampering.

## 3. Explicit Trust Assumptions and Out-of-Scope Boundaries

- **Verified Signature Primitives**: Vetted libraries (`libsecp256k1`, OpenSSL `EVP` `ED25519` and runtime-probed `ML-DSA-65`, Python `cryptography`, Node `node:crypto`) are assumed sound when enabled. When PQ bindings are unavailable (Python/TS gateways or older OpenSSL), the runtime reports `UNSUPPORTED_CAPABILITY` and refuses to downgrade.
- **Unmodified Bitcoin Core Consensus**: Bitcoin Core provides external settlement history; AILEE local commits, governed recoveries, or regtest observations NEVER grant on-chain settlement finality or restore Bitcoin consensus guarantees.
- **Out of Scope**: Physical hardware side-channels, OS kernel compromise on host signing machines, mempool griefing/fee-pinning economics above Bitcoin fee-rate telemetry, and unproven runtime refinement from C++/Python to formal proof kernels.
