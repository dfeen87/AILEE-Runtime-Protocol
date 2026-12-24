# AILEE Runtime Protocol v39.0.0 (Proposed) — Mathematical Analysis and Scientific Boundaries

## 1. Deterministic Fast-Clock Domain & Numerical Stability (Phase 39A)

Let raw monotonic oscillator phase satisfy $\theta_k \in [\theta_{\min}, \theta_{\max}]$ with finite Kahan-compensated state vector $(A, \theta, \omega, \dot{x}, t_s)$.
- **Wrapped Phase Projection:** $\phi_k = \theta_k \bmod 2\pi \in [0, 2\pi)$.
- **Cycle Rollover Trigger:** Epoch transition fires strictly when $\theta_{k-1} \to \theta_k$ crosses an integer multiple of $2\pi$ under valid domain bounds (`WaveDomainBounds::is_valid_wave_state`), rejecting non-finite (`NaN`, `Inf`), duplicate, regressive ($\theta_k < \theta_{k-1}$ without valid rollover), or overflow (`UINT64_MAX`) boundaries.
- **Ledger vs. Tick Separation:** Executed logical ticks $N_{\text{ticks}}$ and completed epochs $N_{\text{epochs}}$ are strictly distinct counters; each tick $t$ computes
  $$R_t = \mathrm{SHA256}(\texttt{AILEE\_HB\_TICK\_V1} \parallel R_{t-1} \parallel t \parallel \phi_t \parallel e_t \parallel \text{outcome}_t \parallel \text{exec\_root}_t)$$
  and rollover commits $\mathrm{SHA256}(\mathrm{be64}(e_t) \parallel R_t)$ as a **local anchor commitment** (not an external Bitcoin transaction).

## 2. Dual-Clock Ordering & Confirmation State Machine (Phase 39B)

- **No Wall-Clock / Block-Timestamp Authority:** Block header `time` fields are retained purely as informational metadata (`informational_block_time`) and never drive local epoch scheduling or ordering.
- **Causal Settlement State Machine:** Valid transitions obey:
  - `PROVISIONAL` $\to$ `LOCALLY_COMMITTED` (`on_chain_settled = false`)
  - `LOCALLY_COMMITTED` $\to$ `EXTERNALLY_OBSERVED` (`confirmations >= 1`, still `on_chain_settled = false`, regardless of confirmation depth on empty blocks)
  - `EXTERNALLY_OBSERVED` $\to$ `CONFIRMATION_QUALIFIED` iff connected canonical chain depth $d \ge d_{\text{req}}$ **and** verified on-chain anchor commitment inclusion (`anchor_inclusion_verified = true`, non-empty `settlement_txid`, `settlement_block_hash == observed_block_hash`; sets `on_chain_settled = true`)
  - Any observed/qualified checkpoint whose `observed_block_hash` leaves `active_chain[h]` transitions deterministically to `ORPHANED` (`on_chain_settled = false`, `anchor_inclusion_verified = false`), preserving explicit rollback to `LOCALLY_COMMITTED` (`CheckpointRollbackRecord`). Contradictory/corrupt observations transition to `QUARANTINED`.

## 3. Context-Bound Authorization & Signer Distinctness (Phase 39C / 39I)

Every cryptographic signature binds to the canonical tuple digest:
$$D_{\text{env}} = \mathrm{SHA256}(\texttt{AILEE\_AUTH\_ENVELOPE\_V1} \parallel \text{principal} \parallel \text{operation} \parallel d_{\text{payload}} \parallel v_{\text{policy}} \parallel d_{\text{policy}} \parallel \text{network} \parallel e_{\text{key}} \parallel t_{\text{expiry}} \parallel \nu)$$
under canonical constitution `AILEE_POLICY_V2` (`min_recovery_quorum`, `min_epoch_duration_ticks`, `max_epoch_duration_ticks`, `require_verified_zk_proof`).
- **Parameter Binding:** Operations, renewals, governed recovery, key enrollments, and revocations bind all mutable transition parameters (`transition_context`, `duration_ticks`, `target_epoch`, key record, or revocation target) inside $d_{\text{payload}}$ via canonical domain-separated digests.
- **Distinct Signer & Role Rule:** Two keys $k_1, k_2$ sharing the same `signer_id` contribute at most $1$ toward distinct signer quorum $|S_{\text{verified}}|$; `RECOVERY_AUTHORITY` keys are excluded from non-recovery operational quorums, and post-bootstrap key additions require `ENROLL_TRUSTED_KEY` signatures.
- **No Caller Proof Bypass / No Silent Downgrade:** Caller `zk_state_consistent` booleans are ignored (`caller_proof_assertion_ignored = true`, `proof_verified = false`); if `require_verified_zk_proof = true` or `require_post_quantum_approval = true` without a verified backend, verification fails closed with `UNSUPPORTED_CAPABILITY`.

## 4. Structural Independence & Research Alignment (Phase 39D)

We relate AILEE directly to *Cryptographic Resilience Validation (CSTRAT)* (DOI `10.5281/zenodo.25134613`) and *Two-Strand Ledger–Wallet Pairing V4.2* under AILEE's own runtime assumptions:

1. **Hypergraph Non-Equivalence (CRV-DEF-001, CSTRAT THM-001):**
   Components $C$ depend on roots $R$ across seven strata (`ADMINISTRATOR`, `SIGNING_SYSTEM`, `KEY_STORE`, `INFRASTRUCTURE`, `RECOVERY_AUTHORITY`, `POLICY_CONTROL`, `CRYPTO_MATH`) via incidence $I: C \to \mathcal{P}(R) \setminus \{\varnothing\}$ and reduction edges $D \subseteq R_{\text{math}} \times R_{\text{math}}$. Because sharing a root ($I(a) \cap I(b) \ne \varnothing$ and $I(b) \cap I(c) \ne \varnothing$ does not imply $I(a) \cap I(c) \ne \varnothing$) is **non-transitive**, union-find equivalence partitioning is rejected.
   Under OR-incidence reachability $\mathrm{cl}_D(F \cup X) = \mathrm{cl}_D(F) \cup \mathrm{cl}_D(X)$, Forward Iterative-Deepening search and Dual Minimal Hitting Set search over $\{ H_F(c; A) : c \in T \setminus B(F) \}$ are mathematically equivalent (`0` mismatches across 120 bounded instances in Track C).

2. **Algorithmic Diversity Illusion (Two-Strand T2):**
   Even when $|\{\text{alg}(s) : s \in S\}| \ge q$, if $\bigcap_{s \in Q} I(s)$ contains a shared root $r^*$ (e.g., `infra_shared_cloud`), $\kappa_{\mathcal{T}}(\varnothing; R) = 1 < q$.

3. **Byzantine Honest Quorum Intersection Under Dependencies (Two-Strand T3 Re-Derivation):**
   For nominal signer count $n$, threshold $q$, honest offline validators $f_{\text{honest\_unavail}}$, and graph-amplified worst-case compromised count $c_{\text{struct}}(B)$ under root budget $B$:
   $$(\exists q \in \mathbb{Z}:\; c_{\text{struct}} < q \;\land\; q + c_{\text{struct}} + f_{\text{honest\_unavail}} \le n \;\land\; n + c_{\text{struct}} < 2q) \iff 3 c_{\text{struct}} + 2 f_{\text{honest\_unavail}} < n,$$
   with constructive optimal quorum $q^* = n - c_{\text{struct}} - f_{\text{honest\_unavail}}$.
   - **Verified across 128 exhaustive `(n, c, f)` tuples (`0` mismatches).**
   - **Counterexample (`n=5, c=1, f=1`):** $3(1)+2(1) = 5 \not< 5$. Choosing $q=4$ fails withholding liveness ($4+1+1 > 5$); choosing $q=3$ permits two size-3 quorums whose sole intersection is the compromised node ($5+1 \not< 6$).

4. **Effective Route Cut & Final-Verifier Caveat (Two-Strand T1 & T7):**
   For normal route $\mathcal{T}_{\text{norm}}$ and recovery route $\mathcal{T}_{\text{rec}}$, $\kappa_{\text{eff}} = \min(\kappa_{\text{norm}}, \kappa_{\text{rec}})$. If an unmodified classical bypass/fallback remains reachable (`classical_route_open = true`) under `ASSUMED_CLASSICAL_BREAK`, $\kappa_{\text{eff}}$ collapses to $1$.

5. **Open-World Uncertainty (CSTRAT Eq. C.10a):**
   Whenever any component declares `has_unknown_dependencies = true`, the oracle evaluates augmented lower bound $\kappa_{\text{under}}$ with hidden shared root `d_unknown_shared` and returns `UNKNOWN_OR_NOT_ESTABLISHED`.

## 5. Epoch Separation & Monotonic Revocation (Phase 39E / Two-Strand T4)

- **Cross-Epoch Non-Accumulation:** Accepting shares only when $\forall a, e(a) = e_{\text{active}}$ and $|S_{\text{verified}}(e_{\text{active}})| \ge q$ renders pooled shares $s_1, \dots, s_k < q$ unsatisfiable across epochs.
- **Monotonic Revocation & Reorg Separation:** External reorgs reconcile Bitcoin checkpoints (`EXTERNALLY_OBSERVED`/`CONFIRMATION_QUALIFIED` $\to$ `LOCALLY_COMMITTED`) while leaving `revoked_key_ids`, `revoked_epoch_ids`, and `rejected_envelope_digests` strictly monotonic.
- **Local Recovery Scope:** Valid local governed recovery sets `local_recovery_valid = true, bitcoin_consensus_restored = false`.
