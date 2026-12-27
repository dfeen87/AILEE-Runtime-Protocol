# V50 local qualification and independent-review handoff

V50 extends the dual-clock architecture without changing Bitcoin consensus.
It is a **review candidate**, with release metadata reconciled to 50.0.0 after the A–M local phase gates.
Do not infer production deployment or qualification from local green gates.

| Phase | Capability and boundary |
|---|---|
| 50A | Independently retained public mainnet header window pins, PoW, linkage and bounded contextual checks; not full consensus validation. |
| 50B | Two live public HTTPS source observations with tip fences and bounded isolated worker; no claim of two independent validating-node administrators. |
| 50C | Distinct synthetic node/admin/registrar roles, endorsement and fresh proof of possession; no physical administration proof. |
| 50D | Full replay of pinned V49 signed histories, local heartbeat and custody; canonical 32-byte intent, no transaction authority. |
| 50E | Append-only one-commitment/multiple-txid proof journal, RBF and selective regtest reorg qualification. |
| 50F | Two local processes exchange complete proof bundles, signed sequence reconciliation, fork/equivocation distinction. |
| 50G | Actual native cumulative heartbeat root, outage catch-up, snapshot pin and owner CAS, immutable selection. |
| 50H | Native continuity capsule and separately replayed anchor journal, local Network Observatory for lag/stall/reorg; no live production status. |
| 50I | Live public fee estimate, exact fee/risk curve, bounded advisory and explicit local root selection; no automatic wallet/transaction control. |
| 50J | Single compact manifest binding replayed signed histories, custody, continuity and peer reconciliation. Actual 234-vByte isolated regtest anchor, 2 histories, 4 replayed records, 14 selected checkpoints (13 local-only); inclusion 1→0→1. |
| 50K | Independently pinned synthetic federated cohort, signed bounded updates, deterministic admission replay and conflict evidence; three separate local workers. |
| 50L | Equal operator-weight robust median, coverage and joint-support gates, bounded model proposals; five local processes and synthetic extreme update abstention controls. |
| 50M | Actual historical training on four provider streams over eight windows, fixed post-close heldout shadow benchmark, current 50I advice unchanged. Model not promoted: equal cost/coverage and single learner slightly better. |

## Release gates still open

- Independent adversarial review of the entire V50 candidate; no claim of
  production-grade operational security. Focus on native snapshot ownership,
  pin selection, replay bounds, data provenance, cross-platform behavior,
  timing/freshness, source diversity, and coupling between evidence profiles.
- Hosted Linux/macOS CI on the exact candidate, including explicit V50 gates
  and protected earlier regression/conformance checks. Preserve existing
  frozen vectors and released version compatibility.
- Actual separate-host, independently administered validating nodes; public
  explorer observations and synthetic credentials cannot demonstrate this.
- Positive authorized AILEE mainnet inclusion is unqualified. No real
  transactions have been submitted; any future operational anchor requires
  separate owner-approved authorization and spending controls.
- Recurring settlement lifecycle and safe retirement of a selected native
  root are not implemented as an autonomous process. Fee advice is not
  automatic broadcasting or a guarantee of inclusion, fee revenue or
  Bitcoin block-time changes.
- No federated model activation, honest data, privacy or incremental prediction superiority is proven; 50M remains a shadow feature. Durable federation CAS and independent operator administration remain open.
- No arbitrary operator-scale claim: the compact batch qualifies two
  distinct synthetic signed histories. The protocol still needs actual
  independent administration, broader-scale qualification and measurement.

See the individual phase documentation, retained exact source fixtures,
phase-specific executable gates and tests for local evidence.
