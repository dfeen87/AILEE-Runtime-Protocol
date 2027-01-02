# AILEE Runtime Protocol — Bitcoin-Anchored Dual-Clock Governance & Network Observatory

*Building Intelligent, Verifiable, and Sustainable Bitcoin Infrastructure*

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![C++ Standard](https://img.shields.io/badge/C%2B%2B-17-blue.svg)](https://isocpp.org/)
[![CMake](https://img.shields.io/badge/CMake-3.10+-blue.svg)](https://cmake.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-Python-green.svg)](https://fastapi.tiangolo.com/)
[![CI](https://github.com/dfeen87/AILEE-Runtime-Protocol/actions/workflows/ci.yml/badge.svg)](https://github.com/dfeen87/AILEE-Runtime-Protocol/actions/workflows/ci.yml)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25637669.svg)](https://doi.org/10.5281/zenodo.25637669)
[![Verifier Paper IV DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25701210.svg)](https://doi.org/10.5281/zenodo.25701210)


**[Documentation](docs/)** | **[Quick Start](#quick-start)** | **[API Reference](docs/API_QUICKSTART.md)** | **[Architecture](docs/ARCHITECTURE_CONCEPTUAL.md)** | **[Contributing](docs/CONTRIBUTING.md)**

---

Current Version number: 51.0.0

**Standalone verifier research:** [Paper IV: Explicit Trust Boundaries in Offline Verifiable Computing](https://doi.org/10.5281/zenodo.25701210) documents the published ailee-verify 1.8.0 evaluation and a 130-file supplementary archive with 57 matched CLI outcomes, 179 crate tests, and 43 frozen conformance verdicts. See the [verifier README and citation](sdk/ailee-verify/README.md) for reproduction instructions and explicit trust boundaries. The verifier is released independently of the runtime.


## AILEE Verify 2.9.2 · Clearer operator onboarding

Standalone CLI guidance distinguishes the verified Ready 2.9.0 companion, private paired work and local practice. Existing choices, verification behavior and consent boundaries remain unchanged. See [2.9.2 release notes](sdk/ailee-verify/RELEASE_NOTES_2.9.2.md).

## AILEE Verify 2.9.1 · Reproducible source packaging

A maintenance release for the standalone verifier: pinned Rust 1.93.1, MIT package metadata and installation documentation, including a navigable README. Native verification behavior and the existing paired Ready 2.9.0 kits are unchanged. See [2.9.1 release notes](sdk/ailee-verify/RELEASE_NOTES_2.9.1.md). Runtime remains 51.0.0; no new binary or public dispatch is qualified.

## AILEE Verify 2.9.0 · Connected free verification and cross-platform readiness

The independent Rust verifier now supports guided first-run operator readiness, free signed listings, and private paired verification on Apple Silicon macOS and Ubuntu 24.04 ARM64. Start with `ailee-verify operator-status --human` or `ailee-verify serve`. The paired engine remains pinned to 2.6.0 per qualified platform. The evaluation covers one Mac and its local Linux VM; independent machines, public dispatch and real payments remain unqualified. See [the 2.9 operator walkthrough](sdk/ailee-verify/README.md#290--connected-free-verification-and-cross-platform-operator-readiness) and [2.9.0 release notes](sdk/ailee-verify/RELEASE_NOTES_2.9.0.md).

## AILEE Verify 2.8.0 · Guided Operator Terminal

Start with `ailee-verify dashboard` or `ailee-verify serve`. Guided identity recovery, numbered menus, contextual help, readable results, and explicit request, acceptance and execution decisions connect the existing private free-check flows to the terminal. All twelve dashboard actions and previous shortcuts remain available. The optional graphical companion remains separately distributed. One-Mac private rehearsal only; independent administration, public dispatch and real payments remain unqualified. See [the operator walkthrough](sdk/ailee-verify/README.md#280--guided-operator-terminal) and [2.8.0 release notes](sdk/ailee-verify/RELEASE_NOTES_2.8.0.md).

## AILEE Verify 2.7.0 — Private operator connectivity beta

The separate Apple Silicon macOS [private connectivity companion](private/calintio/PRIVATE_CONNECTIVITY.md)
adds guided pairing, consent-driven encrypted sample requests, adaptive polling and
automatic delivery with independent recipient replay. Qualification covers five
drivers on one Mac using separate processes, identities, and case stores; independent
administration, WAN operation and public dispatch remain unqualified. The standalone
Rust crate retains its native 2.6 verification behavior; the beta pins its previously
reviewed 2.6.0 executable. See [2.7.0 release notes](sdk/ailee-verify/RELEASE_NOTES_2.7.0.md).
Runtime 51.0.0, Wire Spec v1, Bitcoin semantics and separate payment research are unchanged.

## AILEE Verify 2.6.0 — Evidence interpretation and reproducible reporting

The standalone verifier adds deterministic, human-readable evidence reports
across Web, History, Custody, Reuse and Collective. The report explains what
was checked, what the outcome establishes, limitations and offline replay.
The original verifier result and signed receipt remain authoritative.
Calintio's public gateway and the optional Control Center beta provide
readable report previews and exports. See the [2.6.0 release notes](sdk/ailee-verify/RELEASE_NOTES_2.6.0.md).
Runtime 51.0.0, Wire Spec v1 and existing payment research remain unchanged.

## AILEE Verify 2.5.0 — Free-first verification and Operator Control Center beta

The [standalone verifier](sdk/ailee-verify/README.md) introduces a discoverable
optional local graphical Control Center alongside the existing terminal dashboard.
Five free verification drivers, explicit customer disclosure, signed delivery and
independent recipient replay are available in the separately distributed local
beta. The beta is not a live public dispatch or mainnet payment service.
The Rust crate is distributed independently from the Control Center package.
Read the [2.5.0 release notes](sdk/ailee-verify/RELEASE_NOTES_2.5.0.md) for exact
scope and installation. Runtime 51.0.0 and Wire Spec v1 are unchanged.

## AILEE Verify 2.4.0 — Native single-order settlement evidence

The [standalone verifier](sdk/ailee-verify/README.md) adds a bounded native
`service single-receipt` workflow for independently replayable evidence of a
customer-controlled, single-order Bitcoin regtest payment. It preserves the
five verification drivers, signed service exchange, collective batch rules,
and dual-clock continuity. Invoice, acceptance, delivery, observed
confirmations and verified settlement evidence remain distinct; mainnet
submission and production paid operation remain unqualified. See the
[release notes](sdk/ailee-verify/RELEASE_NOTES_2.4.0.md) and
[offline receipt sample](sdk/ailee-verify/SINGLE_RECEIPT_V1.md).
Runtime 51.0.0, the interop SDK and Wire Spec v1 retain their independent tracks.

## AILEE Verify 2.3.0 — Interconnected evidence continuity

The [standalone verifier](sdk/ailee-verify/README.md) adds an offline
`service verify-continuity` check on Unix. A recipient can compare a retained
Calintio observation, a signed directory offer, linked Ignite records and
an archived Bitcoin proof under separate trust and freshness rules.
The proof applies only to the original transaction commitment. No work,
payment or publication is authorized. See the [candidate notes](sdk/ailee-verify/RELEASE_NOTES_2.3.0.md)
and [offline replay instructions](sdk/ailee-verify/CONTINUITY_V1.md).
Runtime 51.0.0 and the interop SDK keep their independent version tracks.

## AILEE Verify 2.2 — Verifiable service exchange and guided onboarding

[![AILEE Verify white paper DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25725727.svg)](https://doi.org/10.5281/zenodo.25725727)

**New white paper:** [AILEE Verify: A Distributed Economy for Independently Verifiable Computing on Bitcoin](https://doi.org/10.5281/zenodo.25725727) documents the v2.0.0 design and research evidence: five verification drivers, dual-clock ordering, collective anchoring, signed discovery, deposit-free participation, and customer-funded settlement qualified on regtest. This is a technical note, not evidence of production financial operation or guaranteed earnings.

[**Open the AILEE Service Directory**](https://dfeen87.github.io/AILEE-Service-Directory/) · [Signed JSON feed](https://dfeen87.github.io/AILEE-Service-Directory/feed.json) · [Participate](https://github.com/dfeen87/AILEE-Service-Directory) · [Install ailee-verify](https://crates.io/crates/ailee-verify)

An opt-in, externally hosted directory for signed verification-service capability listings and requests. The verifier checks selected records against recipient-controlled trust keys. A listing or match is not a funded order, payment, operational authority, or evidence of income. No Bitcoin deposit or on-chain advertisement is needed. The separate directory and standalone crate evolve independently of Runtime 51.0.0. Version 2.1.0 adds a guided terminal dashboard, offline verification tutorial, local operator setup, signed listing export and explicit directory discovery. Existing identities are preserved; no automatic publication, job acceptance, or spending occurs. Version 2.2.0 adds signed portable work orders, durable local service decisions, independently replayable delivery receipts, customer Web comparison and an operator inbox. The exchange is qualified for unpaid offline rehearsals, not live paid mainnet work. See the [operator setup and discovery guide](sdk/ailee-verify/README.md) and [service exchange guide](sdk/ailee-verify/SERVICE_EXCHANGE.md).

## v51.0.0 — Governed Node Operations & Verification Efficiency

ARP 51 extends the dual-clock research runtime with bounded operational
authority, efficient request-local proof reconstruction and an opt-in
resource-scheduling pilot. Bitcoin validation and consensus are unchanged.

- **51A — Governed anchoring:** exact, one-shot operator permits, fee ceilings,
  durable attempt tracking, restart recovery, replacement and selective
  reorganization evidence. Real transactions were exercised only on
  disposable regtest; the mainnet submit path remains disabled.
- **51B — Verification efficiency:** an explicit paired-proof path replays
  one exact independently pinned context once per request while preserving
  both complete member verdicts. In 24 matched requests per arm, elapsed
  time fell 50.5%, measured foreground CPU time fell 52.5%, and native
  subprocess launches halved. These are local workload measurements, not
  measured energy savings or Bitcoin node throughput improvements.
- **51C — Node feedback:** an experimental local scheduler uses bounded
  read-only node and host observations to pace optional AILEE work;
  explicit deadlines, bounded queues, fallback and heartbeat independence
  remain intact. Eighteen isolated regtest trials (5,220 measured RPC
  requests) established correctness and contention shifting, but did not
  demonstrate better node responsiveness. The paired 51B comparison
  baseline remains the default within the pilot; learned advice stays
  shadow-only.

**Qualification boundary:** 81 new local tests plus prior regression gates.
No mainnet spend, production-node control, physical energy measurement,
mainnet-wide efficiency, consensus change or model activation is claimed.
The verifier and SDK retain their independent versions and frozen contracts.

[Local qualification and benchmarks](docs/LOCAL_QUALIFICATION_V51.md) ·
[Operator authority](docs/OPERATOR_AUTHORITY_V51A.md) ·
[Node feedback](docs/LOCAL_FEEDBACK_V51C.md) ·
[v51 release notes](CHANGELOG.md#v5100--governed-node-operations--verification-efficiency)

## v50.0.0 — Bitcoin-Anchored Continuity, Evidence Network & Federated Intelligence

ARP 50 advances the dual-clock research architecture in three independently
verifiable parts. The off-chain native heartbeat keeps producing a scoped
cumulative continuity root during simulated external outages; Bitcoin
observations and external anchoring evidence remain separate.

- **Verification and anchoring (50A–F):** bounded live read-only mainnet
  header observation through two public sources, separately endorsed
  synthetic administrative roles, exact signed execution/custody replay,
  one commitment with multiple candidate transaction IDs, and signed peer
  reconciliation distinguishing historical Bitcoin view divergence from
  peer equivocation.
- **Continuity and fee efficiency (50G–J):** native cumulative checkpoints,
  snapshot pins and local owner fencing, read-only Network Observatory lag
  signals, bounded fee/risk advice, and a compact evidence capsule.
  One actual isolated regtest transaction measured 234 vBytes, committing
  two separately replayed signed histories, four replayed execution records
  and 14 selected native checkpoints (13 local-only).
- **Federated anchor intelligence (50K–M):** pinned cohort enrollment,
  signed round admission and deterministic replay, equal-operator robust
  aggregation and causal fixed-point shadow forecasting. A historical test
  drive used four local provider streams over eight training rounds; the
  held-out federated model did not outperform the single learner and was not
  promoted. Deterministic 50I remains unchanged and authoritative as advice.

**Qualification boundary:** local synthetic credentials and isolated regtest
transactions, not independently administered hosts, positive live AILEE
mainnet inclusion, production liveness, global non-equivocation or model
activation. Public explorer observations are not full Bitcoin consensus
verification. No wallet or signing authority is granted; recurring native
selection retirement remains future work. Bitcoin consensus is unchanged.
The released verifier/SDK versions and frozen v1 evidence are unchanged.

[Qualification and remaining gates](docs/V50_LOCAL_QUALIFICATION.md) ·
[Native continuity](docs/NATIVE_CUMULATIVE_CONTINUITY_V50G.md) ·
[Local Observatory](web/observatory_v50/index.html) ·
[Fee-aware advice](docs/FEE_ADVISORY_V50I.md) ·
[Compact evidence](docs/COMPACT_EVIDENCE_V50J.md) ·
[Federation admission](docs/FEDERATED_ANCHOR_INTELLIGENCE_V50K.md) ·
[Robust aggregation](docs/FEDERATED_AGGREGATION_V50L.md) ·
[Historical shadow benchmark](docs/FEDERATED_SHADOW_V50M.md) ·
[v50 release notes](CHANGELOG.md#v5000--bitcoin-anchored-continuity-evidence-network--federated-intelligence)


## v49.0.0 — Bitcoin-Anchored Dual-Clock Execution Continuity

ARP 49 connects verifiable execution-history commitments to the native
off-chain heartbeat and isolated Bitcoin Core regtest settlement evidence.
A bounded bridge prospectively binds the logical epoch closure to the
authenticated execution prefix, pinned witness and accepted custody chain.
Each operator's immutable commitment can be independently verified offline;
a separate, bounded settlement journal verifies inclusion beneath a
verifier-selected regtest tip and revokes qualification on reorganization.

The integrated two-operator pilot uses the existing mutually authenticated
transport, distinct operator/witness keys and custody scopes. It anchors
both bridge commitments on isolated regtest and conditionally compares
their anchor inclusion order under the same independently selected tip.
When the second anchor is orphaned, the first retains its own verified
inclusion, cross-operator qualification is revoked, and the same second
commitment can be re-mined and requalified. Local execution and custody
evidence do not change. The native heartbeat can advance during node outage.

**Qualification boundary:** bounded, single-host disposable regtest evidence,
not live Bitcoin mainnet settlement, independently administered hosts,
historical physical execution, cross-operator execution chronology, global
non-equivocation or production availability. Phase 48E.2 remains outstanding.
The live operator verifier remains 1.2.0; the standalone offline verifier is
1.3.0 and the SDK is 1.1.0. The reader grants no execution or signing authority.

[Bridge contract](docs/DUAL_CLOCK_BRIDGE_V49.md) ·
[Bitcoin settlement and reorg recovery](docs/BRIDGE_SETTLEMENT_V49.md) ·
[Two-operator pair qualification](docs/BRIDGE_PAIR_V49.md) ·
[v49 release notes](CHANGELOG.md#v4900--bitcoin-anchored-dual-clock-execution-continuity)

## v48.0.0 — Verifiable History Network Pilot

ARP 48 extends the v47 history-interchange foundation into a bounded,
default-off two-producer pull network. Separately scoped producer, witness,
outbox, relying-party and continuity-custodian components exchange signed
histories through authenticated TLS, independently replay them with the pinned
native verifier, and retain recipient-owned checkpoints. Durable attempt
reservations, exact-head CAS, idempotent recovery and signed continuity proofs
protect accepted history under the stated surviving-reference assumptions.
The versioned private custodian RPC/2 requires a short-lived, one-use,
request-bound admission permit before admitting either mutation.

Local qualification combines 158 network regression cases with an integrated
two-history smoke demonstration of real TLS delivery, native replay, extension,
duplicate delivery, peer outage isolation and custodian/relying restart.
The independent SDK 1.1.0, Rust verifier 1.2.0 and frozen v1 specifications
retain their separate versions.

**Qualification boundary:** this is a single-host synthetic operator-network
pilot, not evidence of independent administration, distinct restore domains,
hardware power-loss durability, historical physical execution, global
non-equivocation, exact time or live Bitcoin settlement. Phase 48E.2 remains
blocked pending actual separate-host qualification. The transport stays
default-off, and remote evidence confers no local execution authority.

[Network contract](docs/NETWORK_CONTRACT_V48.md) ·
[Custody and recovery](docs/CUSTODIAN_48D.md) ·
[RPC/2 transport](docs/CUSTODIAN_TRANSPORT_48E1.md) ·
[Integrated smoke demonstration](docs/QUALIFICATION_48F_LOCAL_SMOKE.md) ·
[v48 release notes](CHANGELOG.md#v4800--verifiable-history-network-pilot)

## v47.0.0 — Cross-Operator Verifiable History Interoperability

ARP 47 introduces the bounded `ailee-history-interchange/1` format, deterministic
offline export and independently verified import, recipient-owned sealed peer
stores and retained checkpoint advancement. Default-off, pull-only local-file
and TLS 1.3 mutual-authentication transport exchange content-addressed histories
without granting authority over the recipient's runtime or modifying its trust
policy. The existing independently installed Rust verifier 1.1.0 replays the
two supported deterministic Wasm workloads offline.

Phases 47A–47G include 31 interchange vectors, isolated two-operator
qualification, 52 targeted hardening regression cases and 103 interchange
tests. These results describe a single-host local qualification, not proof of
independent administration, arbitrary Wasm execution, global non-equivocation,
historical physical execution or live Bitcoin finality. Separate-host network
qualification remains a future milestone.

[Interchange contract](docs/INTEROPERABILITY_V47.md) ·
[Operator guide](docs/OPERATOR_INTEROP_GUIDE.md) ·
[47G qualification](docs/QUALIFICATION_47G.md) ·
[v47 release notes](CHANGELOG.md#v4700--cross-operator-verifiable-history-interoperability)

## v46.0.0 — Verifiable Execution Histories

AILEE Runtime Protocol 46 introduces an opt-in, default-off ARP execution-history
pilot. Separately pinned operator roles authorize two exact bounded Wasm
workloads; a durable reservation precedes dispatch and a signed receipt binds
the exact workload, input and output to the history. The standalone Rust
verifier authenticates the whole prefix and independently replays the bytes.
Retained checkpoints and a separate persistent witness detect forks and rollback
relative to their protected prior state. The scope remains a bounded local
qualification, not proof of historical physical execution, exact time, global
non-equivocation, arbitrary Wasm execution or live Bitcoin finality.

[Runtime pilot and operator guide](pilots/runtime_execution/README.md) ·
[Qualification evidence](pilots/runtime_execution/QUALIFICATION_PHASE6.md) ·
[v46 release notes](CHANGELOG.md#v4600--verifiable-execution-histories)

## v45.0.0 — Runtime and Evidence Hardening

AILEE-Core 45 hardens signed L2 transaction admission, runtime authorization,
audit continuity, and offline evidence verification. Python and C++ now share
one signed transaction envelope. Clients using the legacy submission format
must migrate. [Signed transaction format](docs/MEMPOOL_INTEGRATION.md)

The standalone verifier distinguishes disclosed commitments, signed consent,
and private evidence. Bitcoin inclusion is conditional on an independently
trusted tip, and FL round replay is separate from real training-proof
verification. The frozen Wire Spec v1 adoption kit has its own versioning and
qualification scope. The verifiable-execution-history demonstration was a
separate milestone for v46. [v45 release notes](CHANGELOG.md#v4500--runtime-and-evidence-hardening)

## v44.0.0 — Zero-Cost Public Protocol Distribution, Verifiable Portal, Operator Registry, Rust Verifier & IETF Draft

Phase 44 opens the frozen `spec/v1/` adoption kit into a **$0-cost publicly distributable, dual-verified internet protocol ecosystem** while keeping both `ailee-interop==1.0.0` and `ailee-verify==1.0.0` intentionally pinned to frozen `spec/v1/` independently of repository release `44.0.0`:

- **OIDC Trusted Publishing & Container:** [`.github/workflows/publish-ailee-interop.yml`](.github/workflows/publish-ailee-interop.yml) (PyPI / TestPyPI OIDC), [`.github/workflows/publish-ailee-verify-crate.yml`](.github/workflows/publish-ailee-verify-crate.yml) (`crates.io` OIDC), [`sdk/ailee-interop/Dockerfile`](sdk/ailee-interop/Dockerfile), and [`.github/workflows/publish-container.yml`](.github/workflows/publish-container.yml) (`ghcr.io` non-root container + build provenance attestation).
- **Protocol Portal & Fail-Closed Heartbeat:** [`portal/`](portal/build_portal.py) & [`.github/workflows/protocol-portal-heartbeat.yml`](.github/workflows/protocol-portal-heartbeat.yml) — static GitHub Pages portal serving byte-exact `/spec/v1/` and `/conformance/v1/`, `/.well-known/ailee-node.json`, and 6-hour CSPRNG-salted `single_operator_public_heartbeat` bundles gated fail-closed on BOTH `ailee-interop` (Python) and `ailee-verify` (Rust) verification (`private_workload_verified = false`, `independence_proven = false`, `canary_leaks = 0`).
- **Open External Operator Registry:** [`operators/`](operators/README.md) — $0 PR-driven onboarding (`REGISTRY_SCHEMA.json`, `operators/verify_registry.py`, starter `reference-ailee-node/`) enforcing raw decoded Ed25519/ML-DSA-65 key distinctness and warning-only overlap analysis.
- **Independent Rust Verifier (`ailee-verify==1.0.0`):** [`sdk/ailee-verify/`](sdk/ailee-verify/Cargo.toml) — standalone zero-Python Rust verifier passing all 43 frozen `conformance/v1` fixtures (`0` skips, `0` failures) plus offline public-bundle and manifest verification.
- **IETF Individual Internet-Draft & Hardening Audit:** [`docs/ietf-draft/draft-feeney-ailee-federated-idempotency-00.xml`](docs/ietf-draft/draft-feeney-ailee-federated-idempotency-00.xml) (RFCXML v3 rendered via `xml2rfc --v3`) and 12-point audit [`docs/HARDENING_AUDIT_44.md`](docs/HARDENING_AUDIT_44.md).

## v43.0.0 — External Adoption & Interoperability Kit

Phase 43 publishes the frozen external adoption kit enabling independent
operators and third-party implementers to integrate with the v1 wire protocol,
run cross-implementation conformance checks, and audit public evidence bundles
offline without importing internal research code:

- **Frozen Wire Specification:** [`spec/v1/`](spec/v1/WIRE_SPEC_V1.md) — normative RFC-2119 specification, RFC 8610 CDDL ([`schema.cddl`](spec/v1/schema.cddl), 62 definitions), structured [`ERROR_CODES.md`](spec/v1/ERROR_CODES.md), and [`EPISTEMIC_BOUNDARIES.md`](spec/v1/EPISTEMIC_BOUNDARIES.md).
- **Standalone Interoperability SDK & CLI:** [`sdk/ailee-interop/`](sdk/ailee-interop/pyproject.toml) — dependency-minimal `ailee-interop==1.0.0` Python package (`cryptography>=48.0.0` only, intentionally pinned to `spec/v1` independently of repo release `43.0.0`) and 6-command operator CLI (`keygen`, `verify-wire`, `verify-public-bundle`, `verify-opening`, `analyze-manifests`, `conformance`).
- **Frozen Conformance Suite & Hardening Audit:** [`conformance/v1/`](conformance/v1/FIXTURES_MANIFEST.json) — 43 deterministic content-addressed vectors across all 6 protocol layers, zero-SDK independent fixture & 17-mutation auditor, bidirectional Python/Rust mTLS 1.3 interop test, two-operator public graph simulation (`local_two_operator_conformance_sim`), Phase 42F public-bundle verification, and [`HARDENING_AUDIT_43.md`](conformance/v1/HARDENING_AUDIT_43.md).
- **Opt-In External Operator Guide:** [`docs/operator-guide/`](docs/operator-guide/README.md) — role overview, node setup & resource ceilings, dependency manifest guide, and conformance audit checklist.

## v42.0.0 — Federated Runtime and Evidence Hardening

Phase 42 extends the prior continuity work with a federated identity and wire
contract, durable distributed dispatch, independently witnessed transparency,
multi-host failure experiments, a public evidence graph, and a bounded
three-window operational pilot. Phase 41F qualifies combined recovery and
backfill continuity.

- **41F:** combined 41A/41D recovery, complete predecessor-linked backfill,
  real process-kill seams, and post-quarantine epoch finality.
- **42A–42B:** TLS 1.3 hybrid identity, strict pre-authentication CBOR checks,
  signed payload binding, durable slot admission, and exact stored retry bytes.
- **42C–42D:** separate issuer, executor, receipt-service, and witness process
  domains; witnessed transparency; silent-drop partitions; and isolated
  non-loopback network qualification where the host supports it.
- **42E–42F:** CSPRNG-salted public commitments, selective openings, bounded
  pilot budgets, an offline public-only verifier, and reproducible evidence.

**Qualification boundary:** the campaigns are restricted research fixtures.
Local process separation, loopback tests, and isolated CI networking do not
establish a public multi-host deployment or production authority. The exact
release candidate remains subject to hosted CI; no release or deployment is
implied.

## v41.0.0 — Governed Interoperability and Mechanized Continuity

Phase 41 extends the isolated layered evidence laboratory into governed
recovery, exact cross-layer admission, actual loopback transparency and
witness transport, and a restricted native Ambient AI VCP execution seam.
The formal model is mechanized separately from implementation evidence.

- **41A:** recovery-authority exit, replacement proof-of-possession,
  stable subject, and asynchronous transparency backfill without rewriting
  predecessor digests. [Qualification](live-observer/research/phase41a/)
- **41B.1:** frozen twelve-observation composition across 40F/J/K/L;
  one local evidence publication qualifies, while structural and upstream
  holds cannot promote. Final 40A data replay is a separate obligation.
  [Qualification](live-observer/research/phase41b/)
- **41C/41C.1:** actual loopback SCRAPI-style and C2SP witness processes,
  durable compare-and-swap and restart checks, round-bound hybrid votes,
  absolute cutoff and numeric-pass/diversity-HOLD controls.
  [Qualification](live-observer/research/phase41c/)
- **41D:** real pinned native Rust/WasmEdge Ambient AI VCP worker, separate
  loopback adapter, distinct native signature profiles, durable single-use
  grants, supervised process termination and independently audited return
  receipts. Verified local success, verified failure, and indeterminate
  terminal HOLD remain distinct. [Qualification](live-observer/research/phase41d/)
- **41E:** dependency-light Lean 4 mechanization, independent Z3
  arithmetic/model checks and an optional historical, genesis-anchored
  Bitcoin header/Merkle verification laboratory.
  [Formal qualification](formal/41e/)

**Boundaries:** All wire and VCP execution experiments are isolated,
restricted fixtures, not public multi-host deployments or production
authority. Lean proves declared abstract transition systems under explicit
persistence and semantic hypotheses; implementation refinement remains a
separate obligation. Historical header continuity and inclusion do not
establish UTXO validity, Bitcoin settlement, eclipse resistance or a live
canonical chain. No 40A live configuration, policy identifiers or historical
evidence pins are changed by the software version bump. The 24-hour final
export and full combined 41A/41D recovery integration remain separate.

## v40.0.0 — Layered Execution Evidence

This research milestone builds on the dual-clock runtime and governed
snapshot publication. It deliberately keeps public provider reports,
local execution evidence, transparency registration, witness admission,
and recovery authorization separate. The heartbeat and existing governance
policy identifiers remain unchanged.

- **Live observation (40A–40F):** the [standalone observation laboratory](live-observer/)
  records read-only Bitcoin chain-tip reports, explicitly represents missing
  or uncertain evidence, and qualifies offline composition, local publication
  recovery, and event-driven hash-only receipts. The preregistered 24-hour
  campaign has 288 expected five-minute slots; completion and final extraction
  are a separate evidence obligation, not a continuous-availability claim.
- **Interoperability and transparency (40G–40J):** offline Ambient AI VCP
  contract checks, isolated RFC 9942/9943 receipt qualification, independently
  audited producer/witness continuity, and paired Ed25519 + ML-DSA-65 COSE
  envelopes. Valid signatures or receipts alone confer no execution authority.
- **Structural admission (40K):** seven-strata declared dependency analysis
  with fixed-threshold family feasibility iff C + 2L < n (under the stated
  fault model), bounded root-set enumeration and fail-closed admission.
- **Local continuity (40L and 40L.1):** actual process SIGKILL tests, independent
  disk/log verification, signed degraded recovery, final quarantine, and
  same-inode advisory-lock release with stale diagnostics preserved.

The [Phase 40 research record](live-observer/research/) retains the exact
isolated reports and their reproduction commands. The pre-version checkpoint
[9987455](https://github.com/dfeen87/AILEE-Runtime-Protocol/commit/9987455f603b10621bf0c3b752ed2ca6cd646cae)
has its own hosted qualification; the release-metadata commit requires
fresh CI and post-merge verification. No live collector configuration,
scheduled capture, historical record, deployed Worker version, or policy
identifier is changed by the release reconciliation.

**Research boundaries:** third-party tip reports are not full-node validation;
fixture identities are not production identities; local crash tests are not
physical power-loss, cloud rollback, or distributed-lock guarantees. The VCP
bridge is offline, not a live dispatch service. Quarantine exit, rotation in
the signed filesystem continuity layer, live witness transport, and end-to-end
composition remain follow-up research.

## v39.1.0 — Governed Observatory Publication

AILEE adds an opt-in, independently verified publication pipeline for completed
Network Observatory snapshots. A read-only CI job reconstructs the exact
same-run evidence bundle and checks its browser report before any hosting job can
run. Publication is restricted to the authorized main-branch workflow through
short-lived GitHub OIDC credentials in a dedicated Firebase Spark project.

- [Network Observatory](https://observatory.calintio.com/) (existing snapshot; separate from the new automatic publishing target).
- [Isolated publication target](https://calintio-ailee-observatory.web.app/) (seeded with verified main workflow evidence).
- [Governed publication and activation guide](docs/v39/GOVERNED_OBSERVATORY_PROMOTION.md).

Promotion requires an explicit author-controlled activation gate, a current
main commit, a newer qualified snapshot, verification of hosted bytes, and a
rollback backup. Automatic deployment is not qualified until the first
credential-bearing main workflow succeeds. This is periodic publication of
bounded synthetic research evidence, not a continuous live Bitcoin feed,
consensus authority, or custody service.

The v39.0.0 governance policy and constitution identifiers, legacy advisory
ledger source identifier, scientific evidence and historical checkpoints
remain unchanged. The software release number is separate from the policy
version.

## v39.0.0 — Dual-Clock Governance & Authority Continuity

**Research goal:** what can distributed computation verify and preserve when the external blockchain, cryptographic authority, and local execution advance on different clocks?

AILEE separates the deterministic local heartbeat from asynchronous Bitcoin Core observation. Context-bound governance, dependency-aware trust analysis, epoch-specific authorization and governed recovery determine how local state may advance. The Network Observatory makes the resulting evidence inspectable through a reproducible, read-only static snapshot.

| Capability | Implemented research scope |
|---|---|
| Dual-clock runtime | Bounded logical ticks, canonical state roots and local commitments; simulated observation, isolated regtest, and explicitly opted-in read-only mainnet observation. |
| Governed authority | Context-bound signature verification, distinct signer counting, epoch confinement, revocation and C++ recovery journal; legacy and HTTP research paths remain advisory. |
| Structural resilience | Non-transitive trust-dependency hypergraphs, exact cut/quorum reference comparisons, and seeded resilience experiments with availability tradeoffs. |
| Network Observatory | 500-tick heartbeat, typed execution graph, independently reconstructed evidence, dated content-addressed snapshot and static public-interface candidate. |

### Historical v39.0.0 pre-reconciliation qualification checkpoint

[Hosted CI run 51543685319](https://github.com/dfeen87/AILEE-Runtime-Protocol/actions/runs/51543685319), PR head `556d7c7` (before release-version reconciliation), passed both jobs:

- 18/18 CTest suites in each heartbeat-disabled and heartbeat-enabled build.
- Normal Python suite: 125 passed, 1 deselected; separately executed mempool integration: 1 passed. Heartbeat-specific Python suite: 49 passed.
- Required Bitcoin Core 30.2 regtest: 2 passed, 0 skipped, with matching declared workflow context.
- 8 Jest suites / 18 tests; 6 offline viewer and 5 public-loader Node VM test groups.
- 500 tick roots, 10 empty-model epoch roots, 10 local commitments, four native WAL record digests and two synthetic block/journal hash pairs independently checked. The bounded graph contains 541 vertices and 544 typed relationships.
- 25 measured package qualification cases: 2/2 valid controls accepted and 23/23 negative mutations rejected; 0 observed discrepancies.
- Actual headless Chrome: desktop rendering, mobile overflow, graph filtering and relationship inspection, and tampered-graph rejection passed; zero external or mutating page requests and uncaught exceptions.

The exact qualified candidate and its reports are preserved under [the hosted evidence archive](artifacts/v39/hosted_run_51543685319/). This is a qualified **pre-reconciliation checkpoint**, not a claim that subsequent version changes have already passed CI. See the [release report](docs/V39_PROPOSED_RELEASE_REPORT.md), [Network Observatory](docs/v39/NETWORK_OBSERVATORY.md), [claim-to-evidence matrix](docs/v39/CLAIM_TO_EVIDENCE_MATRIX.md), [residual risk register](docs/v39/RESIDUAL_RISK_REGISTER.md), and [public hosting handoff](docs/v39/PUBLIC_OBSERVATORY_DEPLOYMENT.md).

**Historical checkpoint boundary:** no public deployment or DNS change was included in that checkpoint. See the v39.1.0 publication section above for the subsequent deployment architecture. Research snapshots are bounded simulations, not continuous live network telemetry. The regtest evidence is separate; it neither establishes Bitcoin mainnet finality nor production custody or post-quantum Bitcoin consensus security. The former v12/v33/v38 sections and artifacts below are historical design records, subject to these current scientific limits.

## Quick Start

Build from the repository root with the dependencies described in [BUILD.md](docs/BUILD.md):

```bash
cmake -S . -B build -DENABLE_HEARTBEAT=ON -DBUILD_TESTS=ON
cmake --build build --parallel
ctest --test-dir build --output-on-failure
./build/ailee_node --heartbeat --simulate-wnn --ticks 500 > heartbeat_log.txt
python3 scripts/verify_heartbeat_log.py --log heartbeat_log.txt --expected-ticks 500 --min-epochs 10
```

To inspect the archived site, unzip the verified candidate into an empty directory and serve that directory on localhost with `python3 -m http.server 8088 --bind 127.0.0.1`. Open `http://127.0.0.1:8088/`. The site loads its fixed evidence automatically; follow the documentation for full CLI qualification, not merely browser digest checks.


## 📑 Table of Contents
- [🎯 Overview](#-overview)
- [⚠️ Protocol Status & Safety Notice](#-protocol-status-safety-notice)
- [Building the AILEE-Runtime-Protocol (Full Terminal Guide + External Module Requirements)](#building-the-ailee-runtime-protocol-full-terminal-guide--external-module-requirements)
  - [Step 1 — Clone the repository](#step-1-clone-the-repository)
  - [Step 2 — Create a build directory](#step-2-create-a-build-directory)
  - [Step 3 — Configure the project](#step-3-configure-the-project)
  - [Step 4 — Build the runtime](#step-4-build-the-runtime)
  - [Step 5 — Run the runtime](#step-5-run-the-runtime)
- [Executable Name & System Entrypoint](#executable-name-system-entrypoint)
  - [`./protocol-node`](#protocol-node)
- [Understanding Placeholder Modules](#understanding-placeholder-modules)
- [Required External Modules (You Must Build These)](#required-external-modules-you-must-build-these)
  - [Required External Files / Modules](#required-external-files-modules)
- [Designing Your Broadcast Subsystem](#designing-your-broadcast-subsystem)
- [Designing Your WebServer Subsystem](#designing-your-webserver-subsystem)
- [Unified Clock Synchronization Through Bitcoin](#unified-clock-synchronization-through-bitcoin)
- [Order‑of‑Operations in the Runtime](#orderofoperations-in-the-runtime)
- [Why External Modules Are Not Included](#why-external-modules-are-not-included)
- [Summary](#summary)
- [Capabilities for Cloners and Integrators](#capabilities-for-cloners-and-integrators)
- [Files Required for Real‑Time External Communication](#files-required-for-realtime-external-communication)
- [Deterministic Release & Wave Native Network Integration](#deterministic-release-wave-native-network-integration)
  - [Wave Native Network (WNN) Integration](#wave-native-network-wnn-integration)
  - [V12 Reproducibility Package](#v12-reproducibility-package)
  - [Canonical Artifacts & Epoch Roots](#canonical-artifacts-epoch-roots)
  - [V12 Verification Script (`verifyv12.sh`)](#v12-verification-script-verifyv12sh)
  - [Why This Matters](#why-this-matters)
- [✨ Some other Key Features](#-some-other-key-features)
  - [🛡️ Reorg Detection](#-reorg-detection)
  - [🧠 Ambient AI Orchestration](#-ambient-ai-orchestration)
  - [⛓️ Bitcoin Layer-2 Infrastructure](#-bitcoin-layer-2-infrastructure)
  - [🌐 Web & API Integration](#-web-api-integration)
- [🧪 Testing & Validation](#-testing-validation)
- [🏗️ Architecture](#-architecture)
  - [The Three-Pillar Architecture](#the-three-pillar-architecture)
  - [Formalized Temporal Pipeline (V32 Protocol Specification)](#formalized-temporal-pipeline-v32-protocol-specification)
  - [Orchestration Pipeline Overview](#orchestration-pipeline-overview)
  - [Design Principles & Protocol Guarantees](#design-principles-protocol-guarantees)
- [🔐 Security Model](#-security-model)
  - [✅ Explicit Federated Model](#-explicit-federated-model)
- [⚠️ What This Is NOT](#-what-this-is-not)
- [🛠️ Technology Stack](#-technology-stack)
  - [Core Infrastructure (C++)](#core-infrastructure-c)
  - [REST API (Python)](#rest-api-python)
- [🌍 Community & Support](#-community-support)
  - [Get Help](#get-help)
  - [Citation](#citation)
- [Acknowledgments](#acknowledgments)
- [AILEE Core Heartbeat System (Protocol Runtime)](#ailee-core-heartbeat-system-protocol-runtime)
  - [Deterministic Execution & Bitcoin-Anchored Recovery](#deterministic-execution-bitcoin-anchored-recovery)
- [Deterministic Guarantees Introduced in V13 (Heartbeat Release)](#deterministic-guarantees-introduced-in-v13-heartbeat-release)
  - [1. Deterministic Wave‑Phase Boundaries (Eliminating Local Timing Drift)](#1-deterministic-wavephase-boundaries-eliminating-local-timing-drift)
  - [2. Canonical Deterministic Execution Replays](#2-canonical-deterministic-execution-replays)
  - [3. Bitcoin‑Anchored Recovery & Deterministic Rebuild Pathways](#3-bitcoinanchored-recovery-deterministic-rebuild-pathways)
- [1. Recursive Zero‑Knowledge State Compression (V33 Recursion Layer)](#1-recursive-zeroknowledge-state-compression-v33-recursion-layer)
- [2. Deterministic Taproot Anchoring Engine (V33 Anchor Layer)](#2-deterministic-taproot-anchoring-engine-v33-anchor-layer)
- [3. Isla Mode Autonomous Heuristic Engine (V33 Isla Layer)](#3-isla-mode-autonomous-heuristic-engine-v33-isla-layer)
- [AILEE-CommClockBridge (ACB) Module (v36.0.0 Upgrade)](#ailee-commclockbridge-acb--communication-grade-clock-synchronizer-v3600-upgrade)
- [📄 License](#-license)
- [🙏 Closing Reflection](#-closing-reflection)

---


## 🎯 Overview

**AILEE. Sometimes referred to as AILEE Core** is a Bitcoin Layer‑2 orchestration and verification framework that provides deterministic off‑chain computation, state‑integrity validation, and federated learning coordination. It extends Bitcoin’s capabilities through a recovery‑first design and **ambient intelligence** that remains strictly advisory, ensuring temporal insight without altering Bitcoin’s consensus rules.

> AILEE‑Core operates as a governed execution environment: the **Governor** establishes deterministic heartbeat, the **Auditor** enforces temporal coherence, the **Energy Resilience Layer** stabilizes runtime behavior, and **IAO** provides forward‑looking orchestration while preserving strict determinism.

> *With the core components established, it is essential to understand the current maturity and safe deployment boundaries of the AILEE protocol.* 🛡️

## ⚠️ Protocol Status & Safety Notice

The AILEE Runtime Protocol (formerly AILEE-Core) is a research-grade deterministic execution and verification framework. Its bounded heartbeat, graph reconstruction, native configured-observer regtest and static evidence publication have been exercised under the explicitly stated profiles. Bitcoin observation is asynchronous and does not alter Bitcoin consensus.

Use the default simulation and isolated regtest modes to reproduce the evidence. Legacy endpoints and the Python/TypeScript research mirrors do not establish independently governed transaction authority. Research HTTP mutations default to disabled. Some integrations remain mocks or unavailable verification backends; capability gates fail closed where required. Do not expose the experimental API or dashboard as a production authority service.

Mainnet operation, actual custody, physical trust independence, and audited signature implementation require separate external qualification. Runtime ZK proving and proof verification are unavailable with either FFI build. L2 transition verification and application are also unavailable. The offline L2 tool checks snapshot and local anchor payload consistency. The observatory is static, read-only and non-custodial. See [L2 verification scope](docs/L2_PROTOCOL_SPECIFICATION.md#22-third-party-verification-tool).

---

> *Having established the protocol's guarantees and safety guidelines, the next step is getting the system running in your own environment.* 🛠️

---

# **Building the AILEE‑Runtime‑Protocol (Full Terminal Guide + External Module Requirements)**

The **AILEE‑Runtime‑Protocol** is designed as a **deterministic execution substrate** that can be integrated into corporate systems, independent research environments, or distributed infrastructures requiring reproducible runtime behavior. This repository provides the **core deterministic runtime**, but intentionally **does not** ship production‑grade broadcast modules or webserver implementations. These components must be designed by the entity adopting the protocol.

This section explains:

- how to build the runtime from a terminal  
- how to integrate your own broadcast + webserver modules  
- which files act as placeholders  
- which files must be created for real‑time external communication  
- how unified clock synchronization works  
- how Bitcoin’s internal timing influences order‑of‑operations  
- how to extend the protocol for mainnet‑touching systems  

---

## **1. Building the Runtime From Terminal**

The AILEE‑Runtime‑Protocol uses a standard CMake‑based build pipeline.  
To build the runtime:

### **Step 1 — Clone the repository**
```
git clone https://github.com/dfeen87/AILEE-Runtime-Protocol.git
cd AILEE-Runtime-Protocol
```

### **Step 2 — Create a build directory**
```
mkdir build
cd build
```

### **Step 3 — Configure the project**
```
cmake ..
```

This step resolves:

- deterministic runtime includes  
- internal protocol modules  
- placeholder broadcast + webserver references  
- unified clock sync subsystem  
- reproducible build flags  

### **Step 4 — Build the runtime**
```
cmake --build .
```

This produces the core executable for the deterministic runtime.

### **Step 5 — Run the runtime**

Tip: Make sure your in the build folder, then proceed to prompt.

```
./ailee_node
```

This launches the deterministic execution engine.  

**Note:** Without custom broadcast + webserver modules, the runtime will operate in placeholder mode.

---

> *Once compiled, the protocol's system bootloader takes over. How you invoke this executable defines the role of your node.* 🚀

---

## **Executable Name & System Entrypoint**

The AILEE‑Runtime‑Protocol ships with a single system entrypoint — the executable that launches the entire deterministic protocol environment. While many runtimes use a generic name like `./runtime`, this protocol is **multi‑module**, **deterministic**, and **system‑level**, meaning the executable represents more than a simple runtime loop.

Cloners may rename the executable to match their infrastructure, but the recommended name is:

### **`./protocol-node`**

This name reflects the true role of the entrypoint:

- it initializes the deterministic runtime  
- it activates unified clock synchronization  
- it loads reproducible state transitions  
- it prepares Wave Native Network hooks  
- it connects to user‑implemented broadcast modules  
- it connects to user‑implemented webserver modules  
- it anchors temporal ordering to Bitcoin  
- it executes the protocol as a full node in a deterministic system  

In other words, the executable is **not** just a runtime — it is the **system launcher** for the entire protocol.

Entities may rename the executable to suit their environment:

- **`./node`** — minimal, distributed‑systems style  
- **`./engine`** — emphasizes deterministic execution  
- **`./protocol`** — emphasizes the system identity  
- **`./daemon`** — for long‑running background processes  
- **`./deterministic-node`** — highlights reproducibility  
- **`./multi-runtime`** — highlights multi‑use architecture  

Regardless of the chosen name, the executable represents the **full protocol boot sequence**, not a single subsystem. Cloners should select a name that matches their operational model, infrastructure, and deployment environment.

---

> *While the core deterministic engine is fully functional, AILEE is designed for enterprise integration. Certain components are intentionally left open for customization.* 🧩

---

## **Understanding Placeholder Modules**

The repository intentionally includes **placeholder references** for:

- broadcast subsystem  
- webserver routing  
- external RPC communication  
- mainnet‑touching operations  
- unified clock sync endpoints  

These placeholders exist so that:

- corporations  
- independent developers  
- research institutions  
- protocol engineers  

can design their own modules tailored to their infrastructure.

The runtime is **multi‑use**, meaning it can be embedded into:

- financial systems  
- distributed compute environments  
- temporal synchronization frameworks  
- deterministic replay engines  
- blockchain‑anchored applications  

But **your organization must implement the external communication layer**.

---

> *To bridge the gap between the deterministic L2 substrate and the outside world, you will need to implement specific external handlers tailored to your architecture.* 🏗️

---

## **Required External Modules (You Must Build These)**

Below is the list of modules **not provided** by the repo, because they must be customized by each entity.

### **Required External Files / Modules**
- **BroadcastHandler.cpp** — your logic for sending raw transactions  
- **BroadcastRouter.cpp** — your routing rules for broadcast endpoints  
- **BroadcastRPC.cpp** — your RPC interface to Bitcoin Core  
- **WebServer.cpp** — your HTTP server implementation  
- **WebRoutes.cpp** — your custom API endpoints  
- **ExternalConfig.json** — your environment‑specific configuration  
- **TemporalSyncAdapter.cpp** — your integration with Bitcoin timestamps  
- **MainnetAdapter.cpp** — your mainnet‑touching logic  
- **UnifiedClockClient.cpp** — your clock sync client for distributed nodes  

These files are **not** included because:

- every corporate environment has different RPC credentials  
- every independent developer uses different infrastructure  
- every institution has different security requirements  
- every mainnet‑touching system must be audited internally  

The runtime provides the **deterministic substrate**, not the external communication layer.

---

> *One of the most critical external modules is the broadcast subsystem, responsible for anchoring state directly to the Bitcoin network.* 📡

---

## **Designing Your Broadcast Subsystem**

Your broadcast subsystem must:

- accept raw transaction hex  
- validate payload structure  
- communicate with Bitcoin Core  
- return txid or error  
- log deterministic results  
- integrate with your webserver  

Example responsibilities:

- `sendrawtransaction` RPC  
- mempool inspection  
- error propagation  
- deterministic logging  
- temporal alignment with Bitcoin blocks  

The repo provides **placeholder references**, but **you must implement the logic**.

---

> *Alongside Bitcoin network integration, your node will likely need to expose APIs to users and internal services.* 🌐

---

## **Designing Your WebServer Subsystem**

Your webserver must:

- expose your custom API endpoints  
- route broadcast requests  
- expose health checks  
- expose temporal sync endpoints  
- integrate with your internal systems  

The runtime will call into your webserver, but does not ship one.

This ensures:

- corporate systems can use their own HTTP stack  
- independent developers can use lightweight servers  
- institutions can use hardened infrastructure  

---

> *To maintain strict determinism across all these interacting subsystems, AILEE utilizes Bitcoin itself as a universal timing anchor.* ⏱️

---

## **Unified Clock Synchronization Through Bitcoin**

The runtime includes a subsystem that aligns execution with **Bitcoin’s internal timing**, using:

- block timestamps  
- mempool propagation timing  
- ZMQ notifications  
- RPC block headers  
- consensus‑verified temporal signals  

This creates a **global unified clock** that:

- eliminates OS timer drift  
- synchronizes distributed nodes  
- anchors execution to Bitcoin’s order‑of‑operations  
- ensures deterministic replay across machines  

Your external modules must integrate with this subsystem.

---

> *With time synchronized and external modules attached, the protocol boot sequence follows a highly structured flow to ensure absolute reproducibility.* 🔄

---

## **Order‑of‑Operations in the Runtime**

The deterministic runtime follows a strict sequence:

1. Load configuration  
2. Initialize unified clock sync  
3. Initialize deterministic executor  
4. Load placeholder broadcast + webserver references  
5. Wait for external module integration  
6. Execute deterministic tasks  
7. Anchor temporal events to Bitcoin  
8. Replay or broadcast based on your custom modules  

This order ensures reproducibility across:

- machines  
- architectures  
- environments  
- distributed systems  

---

> *You might wonder why these critical modules aren't shipped out-of-the-box. The answer lies in the protocol's multi-use, flexible design philosophy.* 💡

---

## **Why External Modules Are Not Included**

The protocol is designed for **multi‑use environments**, meaning:

- corporations  
- independent developers  
- research labs  
- distributed compute networks  

all have different requirements for:

- security  
- RPC credentials  
- infrastructure  
- mainnet access  
- temporal sync  
- API design  

Therefore, the repo ships **only the deterministic runtime**, not the external communication layer.

This is intentional.

---

> *To distill the architecture: AILEE provides the deterministic core, while you provide the interfaces.* 📝

---

## **Summary**

The **AILEE‑Runtime‑Protocol** provides:

- deterministic execution  
- unified clock sync  
- reproducible builds  
- multi‑use architecture  

You must provide:

- broadcast subsystem  
- webserver subsystem  
- external RPC logic  
- mainnet‑touching modules  
- temporal sync adapters  
- unified clock clients

When both your files and this repos MIT License files, cloners can communicate freely with hardware and internet technologies, your entities will be able to do a variety of things.

---

> *By combining the AILEE deterministic core with your custom external modules, a vast array of powerful use cases becomes possible.* 🚀

---

## **Capabilities for Cloners and Integrators**

The **AILEE‑Runtime‑Protocol** provides a deterministic execution substrate that organizations, independent developers, and research teams can extend with their own broadcast, webserver, and external communication modules. While this repository does not ship production‑ready external interfaces, the runtime enables a wide range of advanced capabilities once those modules are implemented.

Below is a comprehensive list of what cloners can achieve by integrating their own systems with the runtime:

- **Convert Gold to Bitcoin** —  
  Entities can design custom financial modules that anchor commodity conversion logic to Bitcoin’s deterministic timing. The runtime ensures reproducible execution for conversion algorithms, audit trails, and temporal verification.

- **Save energy and output more TPS** —  
  By using deterministic execution and unified clock synchronization, systems can reduce wasted cycles, eliminate drift, and optimize throughput. This results in lower energy consumption and higher transaction processing speeds when integrated with custom broadcast layers.

- **Participate in Wave Native Network** —  
  The runtime can be extended to join temporal‑synchronization networks such as Wave Native Network. This allows nodes to align phase‑identity, resonance timing, and deterministic epochs across distributed systems.

- **Run curl commands for latency testing** —  
  Developers can integrate custom webserver modules that expose endpoints for latency measurement, clock verification, and deterministic logging. Using curl, entities can test:
  - request/response timing  
  - unified clock drift  
  - broadcast latency  
  - temporal alignment with Bitcoin  

- **Unified Clock Synchronization** —  
  Systems can anchor their internal clocks to Bitcoin’s consensus‑verified timestamps. This eliminates OS drift and ensures reproducible execution across machines, architectures, and environments.

- **Deterministic Replay** —  
  The runtime guarantees identical results across nodes, enabling deterministic replay for:
  - audits  
  - simulations  
  - distributed compute  
  - financial operations  

- **Custom Broadcast Subsystems** —  
  Entities can design their own broadcast logic to:
  - send raw transactions  
  - integrate with Bitcoin Core  
  - propagate mempool events  
  - log deterministic broadcast outcomes  

- **Custom WebServer Implementations** —  
  Organizations can build their own HTTP servers to:
  - expose API endpoints  
  - route broadcast requests  
  - expose temporal sync endpoints  
  - integrate with internal systems  

- **Mainnet‑Touching Operations** —  
  Once external modules are implemented, the runtime can:
  - anchor events to Bitcoin  
  - read block headers  
  - verify timestamps  
  - propagate transactions  
  - synchronize distributed nodes  

- **Distributed System Coordination** —  
  The deterministic runtime can serve as a coordination layer for:
  - multi‑node compute  
  - temporal alignment  
  - reproducible workflows  
  - cross‑infrastructure synchronization  

- **Corporate, Institutional, or Independent Customization** —  
  Because the repo ships placeholder modules, each entity can design:
  - their own RPC credentials  
  - their own broadcast logic  
  - their own webserver stack  
  - their own security model  
  - their own temporal sync adapters  

This ensures the protocol can be adopted across industries without forcing a single architecture.

---

> *For quick reference, here is the exact checklist of interface files you will need to construct for a production deployment.* 📋

---

## **Files Required for Real‑Time External Communication**

Cloners must implement the following files to enable real‑time communication, mainnet interaction, and unified clock synchronization:

- **BroadcastHandler.cpp** — raw transaction handling  
- **BroadcastRouter.cpp** — routing logic  
- **BroadcastRPC.cpp** — Bitcoin Core RPC integration  
- **WebServer.cpp** — HTTP server implementation  
- **WebRoutes.cpp** — API endpoint definitions  
- **TemporalSyncAdapter.cpp** — Bitcoin timestamp integration  
- **UnifiedClockClient.cpp** — distributed clock sync  
- **MainnetAdapter.cpp** — mainnet‑touching logic  
- **ExternalConfig.json** — environment‑specific configuration  

These files are intentionally **not** included in the repository.  
They must be designed by the entity adopting the protocol.

---

> *Underpinning all of these capabilities is our most significant advancement: true bit-for-bit determinism and Wave Native synchronization.* 🌊

---

## Deterministic Release & Wave Native Network Integration

V12 marks a pivotal evolution in the AILEE Protocol Core, introducing strict determinism across the entire system. By decoupling the protocol from local machine dependencies, wall-clock timing, and non-deterministic execution environments, V12 ensures that every state transition is 100% reproducible. This release seamlessly integrates the **Wave Native Network (WNN)**, a foundational architecture for phase-coherent distributed coordination.

### Wave Native Network (WNN) Integration

The **Wave Native Network (WNN)** is a paradigm shift in how decentralized nodes coordinate. Instead of relying on fragile, localized wall-clock timestamps (`std::chrono`) or non-deterministic peer-to-peer gossiping, WNN anchors node communication to a universal, phase-coherent clock signal.

**What it is and why it matters:**
WNN introduces a globally synchronized, deterministic oscillator network. It provides a foundational heartbeat for the AILEE L2, allowing distributed nodes to achieve **timing stability** and **identity coherence** without centralized coordination. WNN ensures that all nodes operate within mathematically precise, collision-resistant phase boundaries.

**Integration into AILEE Core Bitcoin L2:**
Within the bounded WNN model, observed phase progress and epoch rollovers define a reproducible logical execution sequence. The verification campaign does not establish the elimination of race conditions, physical clock drift, or arbitrary distributed consensus timing.

### V12 Reproducibility Package

To guarantee verifiable execution, V12 introduces a comprehensive Reproducibility Package. This suite of canonical artifacts allows any engineer or automated system to rebuild the binary, run the protocol, and replay state transitions with bit-for-bit accuracy.

*   **Frozen Genesis (`artifacts/v12/v12_frozen_genesis.json`):** Defines the immutable, deterministic starting state for the protocol, anchoring all subsequent epoch roots.
*   **Build Hash (`artifacts/v12/v12_build_hash.txt`):** Cryptographically fingerprints the deterministic V12 build environment and compilation manifest.
*   **Receipt Hash (`artifacts/v12/v12_receipt_hash.txt`):** Fingerprints the deterministic execution outputs and finalized epoch roots.
*   **Re-Execution Path (`artifacts/v12/v12_reexecution_manifest.json`):** Provides step-by-step, deterministic replay instructions to re-execute the protocol from genesis through epoch 4.
*   **Epoch State Roots:** The verified Merkle roots of the AILEE L2 state after each epoch of execution.
*   **Verification Script (`verify_v12.sh`):** An automated utility to cryptographically validate the integrity of the reproducibility artifacts.

### Canonical Artifacts & Epoch Roots

*   **Build Hash:** `e9576ab0527e7e3fb27230936be817f3cf52fd73f4955a91eae5c282c04bd75a`
*   **Receipt Hash:** `b02a21d807ce351b641bcacadc2f32243e0135996cd8fd34d96a9f71fe8dfdfd`
*   **Re-Execution Hash:** `e62961a5ab1d18eabc01708703eb64b74d6ab0aff569cf7cbafab40e7655b8ca`

**Epoch State Roots:**
*   **Genesis (Epoch 0):** `425e70c240a19594bac19c354a12fa7edbe6e6c6d3c5790e32b5af52de6ff8ee`
*   **Epoch 1:** `9de36bff8690db9a9eb10ee4e1c1277354123b5619f3c74ac6252d67e187011d`
*   **Epoch 2:** `dafeb78382ef48f814a39ea91fad52232ffbfc1fa5976d64a9edafac0f970745`
*   **Epoch 3:** `9e9696973d695c691a4a8c3355ee3246ee92938df6368076d4a6bc8cebc31f47`
*   **Epoch 4:** `f4ffb4ab1eb4e31906c42f16367af8b10664f91876d1c932e1c44f96c0821c0f`

### V12 Verification Script (`verify_v12.sh`)

The `verify_v12.sh` verification script is an automated utility designed to validate the reproducibility package. It programmatically checks the integrity of the V12 build, receipt, and re-execution artifacts by calculating their SHA-256 hashes and comparing them against the canonical hashes listed above. By running this script, auditors and node operators can instantly verify that their local artifacts match the exact, unmodified deterministic state of the V12 release before running the execution replay.

### Why This Matters

The frozen V12 artifact and WNN model illustrate reproducible execution for their declared fixtures. Cross-platform identity, physical synchronization and the absence of arbitrary state divergence require additional qualification; the v39 dual-clock design deliberately separates local execution from observed external blocks.

---

> *Beyond reproducibility and temporal stability, the AILEE Core ecosystem offers several advanced built-in functionalities out of the box.* ✨

---

## ✨ Some other Key Features

### 🛡️ Reorg Detection
- **RocksDB-Backed Persistence**: Tracks Bitcoin block history and reorg events with high performance.
- **Deep Reorg Detection**: Detects deep blockchain reorganizations (>6 blocks) and logs warnings.
- **State Safety**: Logs reorg events to allow operators to verify L2 state against the new L1 chain.
- **Integration**: Wired to the Bitcoin ZMQ listener for real-time block tracking.

### 🧠 Ambient AI Orchestration
- **Intelligent Task Scheduling**: Weighted, round-robin, least-loaded, and latency-aware strategies.
- **Reputation-Based Assignment**: Node scoring with capacity, cost, and energy considerations.
- **Byzantine Detection**: Outlier-based heuristics for anomaly detection.
- **Deterministic Verification**: Hash-based commitments with integrity checks.

### ⛓️ Bitcoin Layer-2 Infrastructure
- **SPV Verification**: Trust-minimized Bitcoin event verification.
- **Deterministic Anchoring**: OP_RETURN and Taproot commitment construction.
- **Federated Bridge**: Multisig quorum-based peg-in/peg-out lifecycle.
- **Offline Snapshot Checker**: `ailee_l2_verify` checks snapshot roots and local anchor payloads.

### 🌐 Web & API Integration
- **REST API**: FastAPI research interface with OpenAPI docs.
- **Web Dashboard**: Real-time monitoring interface.
- **Health Checks**: Built-in monitoring and observability.

---

> *A deterministic system is only as strong as its tests. We place immense emphasis on rigorous verification.* 🧪

---

## 🧪 Testing & Validation

**Confidence requires verification.**  
The AILEE‑Runtime‑Protocol is engineered for deterministic, reproducible execution, but any system that *touches Bitcoin Mainnet* or participates in temporal synchronization networks must undergo rigorous, continuous validation. Determinism is only meaningful when it is **proven under stress**, **proven under adversarial conditions**, and **proven across machines**.

Before any real‑world deployment—especially in environments involving financial operations, commodity conversion, or temporal coordination—we strongly recommend the following validation steps:

1. **Unit & Integration Testing** —  
   Execute the full CMake/CTest suite (`ctest`) to validate deterministic behavior across all internal modules. This includes the Deterministic Executor, Unified Clock Sync subsystem, Reorg Detector, Adapter Registry, and reproducible state‑transition logic.

2. **Adversarial Simulation** —  
   Use the `PerformanceSimulator` to stress‑test the protocol under extreme load, malformed inputs, rapid temporal shifts, and simulated adversarial conditions. This ensures the runtime maintains deterministic guarantees even when external modules behave unpredictably.

3. **Reorg Simulation** —  
   Connect the protocol to a Bitcoin regtest environment and intentionally invalidate blocks to trigger the Reorg Detector. This validates:
   - temporal rollback handling  
   - deterministic replay  
   - state‑root consistency  
   - unified clock realignment  

4. **Latency & Clock Drift Testing** —  
   Once a cloner implements their own WebServer module, use curl to measure:
   - request/response latency  
   - unified clock drift  
   - temporal propagation delays  
   - deterministic logging accuracy  

5. **Broadcast Path Validation** —  
   After implementing custom broadcast modules, test raw transaction propagation, RPC timing, mempool behavior, and deterministic broadcast logging. This ensures your external modules behave consistently with the runtime’s deterministic expectations.

6. **Third‑Party Audit** —  
   While the deterministic architecture is sound, any system interacting with Bitcoin Mainnet or handling financial operations should undergo independent review. This includes:
   - cryptographic audits  
   - RPC security audits  
   - networking audits  
   - temporal‑sync verification  
   - broadcast‑path hardening  

> **“Trust, but verify.”**  
> The core philosophy of Bitcoin—and the core philosophy of the AILEE‑Runtime‑Protocol.

---



> *To conceptualize how all these moving parts fit together, let's look at the high-level system architecture and temporal pipeline.* 🏗️

---

## 🏗️ Architecture

AILEE is designed as a deterministic Layer-2 protocol that enhances Bitcoin's capabilities without altering its base layer consensus.

### Formalized Temporal Pipeline (V32 Protocol Specification)

The strict deterministic operations of AILEE-Core run on a highly formalized sequential pipeline, enforcing how time, execution, and state coherence are handled across the network.

<div align="center">

```

┌────────────────────────────────────────────────────────────────────┐
│                     AILEE-RUNTIME-PROTOCOL NODE                    │
├────────────────────────────────────────────────────────────────────┤
│  ┌──────────────────────────┐  ┌───────────────────────────────┐  │
│  │ Deterministic Runtime    │  │ Unified Clock Synchronization │  │
│  │ Engine                   │  │ • Bitcoin Timestamp Anchoring │  │
│  └──────────────────────────┘  │ • Drift Elimination            │  │
│                                └───────────────────────────────┘  │
│                                                                    │
│  ┌──────────────────────────────────────────────────────────────┐  │
│  │ Deterministic Replay & Epoch Verification                    │  │
│  │ • Frozen Genesis                                             │  │
│  │ • Canonical Build Hashes                                     │  │
│  │ • Receipt Hash Verification                                  │  │
│  └──────────────────────────────────────────────────────────────┘  │
│                                                                    │
│  ┌──────────────────────────────────────────────────────────────┐  │
│  │ Wave Native Network Integration                              │  │
│  │ • Temporal Resonance                                         │  │
│  │ • Phase Alignment                                            │  │
│  └──────────────────────────────────────────────────────────────┘  │
│                                                                    │
│  ┌──────────────────────────────────────────────────────────────┐  │
│  │ External Modules (Implemented by Cloner)                     │  │
│  │ • Broadcast Subsystem                                        │  │
│  │ • WebServer / API Layer                                      │  │
│  │ • RPC Adapters                                               │  │
│  └──────────────────────────────────────────────────────────────┘  │
└────────────────────────────────────────────────────────────────────┘
                                ↕
           ┌───────────────────────────────────────────────┐
           │              BITCOIN MAINNET (L1)             │
           │        • Block Headers / Timestamps           │
           │        • ZMQ Notifications (Optional)         │
           │        • Mempool Timing (Optional)            │
           └───────────────────────────────────────────────┘

```

</div>

#### Temporal Architecture Components

As formalized in the V32 Protocol standard, the execution flow is strictly segmented:

- **V28 Governor (Ingress & Boundaries):** Establishes the absolute bounds of the protocol from fixed baselines. It provides deterministic parameter adjustment and protocol governance, preventing multi-epoch drift. Heartbeats are triggered purely by mathematical wave-phase rollovers.
- **V29 Auditor (Verification & Coherence):** Ensures multi-epoch temporal coherence through strict, reproducible metric validations. It mathematically scores state transitions over rolling windows to enforce stability.
- **V30 Energy Resilience Layer [ERL] (Stabilization):** Manages Byzantine node resilience and resource allocation deterministically. It penalizes unstable actors while ensuring protocol progression under adverse conditions.
- **V31 Intelligence‑Assisted Orchestration [IAO] (Projection & Execution):** Drives the high-level scheduling and execution of epochs. It integrates state transitions with deterministic ZK proofs and anchored commitments.

### Orchestration Pipeline Overview

The complete temporal architecture of AILEE‑Core functions as a cohesive pipeline (Governor → Auditor → ERL → IAO):
1. **Governor:** Sets deterministic thresholds and bounds for the protocol based strictly on wave-phase boundary triggers.
2. **Auditor:** Scrutinizes ongoing epochs against these bounds for temporal coherence and stability.
3. **ERL:** Evaluates node participation and enforces energy-efficient, resilient execution constraints based on Auditor feedback.
4. **IAO:** Orchestrates the final epoch execution, ensuring the transition yields a canonical state root ready for anchoring.

Within this sequence operates **Isla Mode** — a deterministic heuristic engine bridging the ERL and IAO. Isla Mode provides forward-looking, advisory temporal insight to optimize proof schedules, acting as a pure mathematical function of historical states without relying on non-reproducible external variables.

### Design Principles & Protocol Guarantees

- **Determinism:** Bit-for-bit reproducible execution across all architectures, stripping away local timing and scheduler ambiguity. Identical initial states and inputs yield identical outputs.
- **Temporal Coherence:** Anchoring network actions to globally synchronized, phase-coherent boundaries rather than local wall-clock timers.
- **Auditable Trust Assumptions:** Explicit, verifiable dependencies mapped to deterministic zero-knowledge proofs and cryptographic commitments.
- **Forward‑Looking Orchestration:** Autonomous, deterministic parameter tuning (Isla Mode) that adapts to changing network states without losing historical lineage.
- **Canonical Roots:** Every completed epoch produces a universally agreed-upon SHA-256 hash representing the complete L2 state.
- **Developer Tooling Suite:** V32 introduces strict verification tools (`build_verifier.py`, `epoch_inspector.py`, `state_root_comparator.py`) ensuring build hashes, receipt hashes, and replay paths are perfectly reproducible.


> *Of course, none of this infrastructure matters without a rigorous, federated security model protecting state transitions and L1 anchoring.* 🔐

---

## 🔐 Security Model

### ✅ Explicit Federated Model

**Peg-Ins (Bitcoin → L2)**
- SPV proofs with Bitcoin headers + Merkle paths
- Trust-minimized verification of L1 events

**Peg-Outs (L2 → Bitcoin)**
- Federated multisig quorum (sidechain-style custody)
- Explicit signer thresholds and fee logic

**Reorg Safety**
- **Automated Detection**: The `ReorgDetector` monitors L1 block headers.
- **Safety Halt**: Block production pauses if a deep reorg is detected.
- **State Recovery**: L2 state can be rolled back to the last finalized anchor.

The repository provides cloneable, inspectable research software, but determinism alone is not a security or deployment certification. The bounded runtime defaults to local simulation for this qualification, and the public observatory has no custody, signer, RPC or mutation capability. Optional adapters, the legacy dashboard and the research API require separate deployment review and must not be exposed as authoritative services.

---

> *To avoid misconceptions, it is equally important to define what AILEE-Core explicitly does not attempt to be.* 🚫

---

## ⚠️ What This Is NOT

AILEE-Core is **NOT**:
- ❌ A replacement for Bitcoin
- ❌ A consensus-changing protocol
- ❌ A trustless rollup (it is a federated sidechain)

---

> *Powering this entire ecosystem is a robust, high-performance technology stack centered around modern C++ and Python.* 🛠️

---

## 🛠️ Technology Stack

### Core Infrastructure (C++)
- **Language**: C++17
- **Build System**: CMake 3.10+
- **Persistence**: RocksDB (State & Reorg History)
- **Bitcoin Integration**: JSON-RPC client + ZMQ listener
- **Cryptography**: OpenSSL (SHA256, signature verification)
- **Networking**: libcurl, ZeroMQ, cppzmq
- **JSON Parsing**: nlohmann/json, JsonCpp
- **Configuration**: yaml-cpp, TOML++

### REST API (Python)
- **Framework**: FastAPI (async research interface)
- **Server**: Uvicorn (ASGI server)

---

> *Building this future is a collaborative effort. We welcome your contributions, feedback, and academic engagement.* 🤝

---

## 🌍 Community & Support

### Get Help
- **GitHub Issues**: Bug reports and feature requests
- **Discussions**: Questions and community support
- **Documentation**: Comprehensive guides in `docs/`

### Citation

If you use or build upon this work in academic research, please cite the Phases 40A–43 technical report & reproducibility supplement (and optionally the baseline Paper 1):

```bibtex
@techreport{feeney2026evidence,
  author      = {Feeney, Don Michael, Jr.},
  title       = {Evidence Without Authority on Untrusted Networks: Layered Transparency, Continuity, and Federated Idempotency in the AILEE Runtime Protocol},
  year        = {2026},
  month       = dec,
  note        = {Technical Report (Phases 40A--43, evidence cutoff v40.0.0--v43.0.0) and Reproducibility Supplement},
  doi         = {10.5281/zenodo.25637669},
  url         = {https://doi.org/10.5281/zenodo.25637669}
}

@techreport{feeney2026beyond,
  author      = {Feeney, Don Michael, Jr.},
  title       = {Beyond the Blockchain Clock: Dual-Clock Governance and Verifiable Execution Evidence in Distributed Systems (The AILEE Runtime Protocol and Network Observatory)},
  year        = {2026},
  month       = dec,
  note        = {Research brief, v39.0.0 / v39.1.0},
  doi         = {10.5281/zenodo.25607861},
  url         = {https://doi.org/10.5281/zenodo.25607861}
}
```
---

## Acknowledgments

This project was developed with a combination of original ideas, hands‑on coding, and support from advanced AI systems. I would like to acknowledge **Microsoft Copilot** (Trustworthy Assistant, strengthened focus and motivation), **Google Jules** (Code Scaffolding and Code Synthesis Assistance), **Anthropic Claude** (Markdown File formatting assistance), and **OpenAI ChatGPT** (Input on the Original AILEE AI Design Framework) for their meaningful assistance in refining concepts, improving clarity, and strengthening the overall quality of this work. Thank you to Yuji Hirose for the httplib.h source code.

I want to extend sincere appreciation to Marcel Krüger, Independent Theoretical Physics Researcher, for his friendship, his H.L.V. (Helix Light Vortex) theoretical insight, and his role in in shaping the Wave Native Network alongside me, his work in WNN was crucial for a refrence and innovation to include in this Repository. The conceptual clarity and physics‑driven intuition Marcel brought to our discussions helped refine the final form of WNN with better math and strengthen the direction of this project. His willingness to offer support, review ideas, and stand with me throughout this journey means more than a simple credit line can express. Thank you, Marcel, for being part of the path that led here.

---

## AILEE Core Heartbeat System (Protocol Runtime)

The AILEE Core Heartbeat System integrates the Wave Native Network (WNN) with the deterministic L2 execution engine. This forms a deterministic heartbeat loop that orchestrates state transitions without reliance on local wall-clock timers.

The deterministic heartbeat loop operates as follows:
- **Wave‑phase rollover → heartbeat:** The system listens for a mathematically deterministic wave‑phase boundary from the WNN. When crossed, it triggers a protocol heartbeat.
- **Heartbeat → epoch execution:** The heartbeat triggers the epoch scheduler to deterministically advance the current epoch and schedule its execution.
- **Epoch execution → new state root:** The deterministic runtime processes the epoch, computing a mathematically reproducible L2 state root.
- **State root → Bitcoin anchoring:** The finalized state root is formatted as a verifiable anchor commitment, ready to be submitted to the Bitcoin L1.

### Deterministic Execution & Bitcoin-Anchored Recovery

The governed heartbeat supplies a deterministic logical execution sequence within the declared model. Given the fixed initial state and recorded transition sequence, the bounded replay verifier reconstructs the roots. Local anchor commitments are not automatically settled on Bitcoin. Native configured-observer checks require canonical inclusion and confirmation evidence, which can be invalidated by a reorganization.

## Deterministic Guarantees Introduced in V13 (Heartbeat Release)

### 1. Deterministic Wave‑Phase Boundaries (Eliminating Local Timing Drift)

Traditional distributed systems rely on local machine clocks (std::chrono, OS timers, NTP), which drift, jitter, and create nondeterministic execution windows. This leads to inconsistent ordering, ambiguous event boundaries, replay instability, and timing‑driven state divergence.

**V13 Heartbeat Shift:**  
AILEE Core replaces internal wall‑clock timing with deterministic **WaveState phase‑coherence boundaries**, providing:

- stable phase rollover triggers  
- deterministic epoch boundaries  
- reproducible timing transitions  
- architecture‑independent execution triggers  

Epochs advance **only** on wave‑phase rollover, ensuring stable, collision‑resistant coordination.  
This is a protocol‑internal timing upgrade, not an internet‑wide change.

---

### 2. Canonical Deterministic Execution Replays

Distributed systems often diverge due to floating‑point drift, scheduler nondeterminism, and inconsistent ordering. Even identical event sequences can yield different results.

**V13 Heartbeat Shift:**  
The Heartbeat loop enforces **bit‑for‑bit reproducible execution**:

- deterministic wave‑phase trigger  
- deterministic epoch scheduler  
- deterministic `run_epoch()` execution  
- canonical L2 merkleized state root  
- deterministic Bitcoin‑ready anchor payload  

This produces a **globally reproducible execution lineage**, independent of CPU architecture, OS scheduling, or hardware timing.

---

### 3. Bitcoin‑Anchored Recovery & Deterministic Rebuild Pathways

Systems suffering hardware failure, regional outage, corruption, or catastrophic loss rarely achieve trust‑minimized recovery.

**V13 Heartbeat Shift:**  
Each heartbeat emits:

- a canonical state root  
- a deterministic anchor payload  
- a verifiable OP_RETURN/Taproot‑ready commitment  

This provides:

- immutable recovery checkpoints  
- trust‑minimized replay paths  
- deterministic re‑execution from genesis  
- automatic reorg detection  

Recorded model inputs support deterministic replay within the qualified fixture. External inclusion is conditional on active-chain membership; an earlier confirmed block may become orphaned.

---

# **Historical AILEE Core — V33 Protocol Upgrade**

AILEE Core V33 introduces a trilogy of deterministic protocol advancements that elevate the system from a high‑performance L2 into a continuous, Bitcoin‑anchored, self‑optimizing execution environment. These three features operate together as a unified architectural layer.

---

## **1. Recursive Zero‑Knowledge State Compression (V33 Recursion Layer)**  
V33 introduced recursive linkage scaffolding and deterministic mock hashing; audited recursive proof verification has not been established.
This recursion layer introduces:

- A canonical **ZKRecursionBundle** for prior‑epoch proof artifacts  
- A dedicated **ZKRecursionManager** for continuity enforcement  
- Deterministic mock recursion hashing for reproducible testing  
- Full epoch‑to‑epoch linkage: state roots, epoch IDs, and public inputs  

**Outcome:**  
Recursive history compression is the intended architectural direction. Mock proof hashes are not evidence of a verified recursive SNARK or measured instant synchronization.

---

## **2. Deterministic Taproot Anchoring Engine (V33 Anchor Layer)**  
V33 introduces a concrete, deterministic C++ engine for writing the canonical L2 state root directly into Bitcoin Taproot (P2TR).  
This anchor layer provides:

- Deterministic Schnorr multi‑signature aggregation  
- Canonical P2TR output construction  
- Script‑tree commitments for fallback paths  
- A formalized **AnchorCommit** object for anchor metadata  
- Zero randomness in transaction assembly, fee selection, or key aggregation  

**Outcome:**  
AILEE becomes Bitcoin‑native in practice, producing reproducible Taproot anchors that reflect the canonical L2 state with mathematical precision.

---

## **3. Isla Mode Autonomous Heuristic Engine (V33 Isla Layer)**  
Isla Mode is a deterministic feedback system that tunes orchestrator behavior based on multi‑epoch coherence, performance, and economic metrics.  
This heuristic layer includes:

- The **IslaModeEngine** for computing deterministic tuning decisions  
- Multi‑epoch metric windows for coherence, performance, and fee conditions  
- A canonical **IslaTuningDecision** struct (batch size, proof interval, worker allocation, anchor cadence)  
- A categorical **AnchorCadence** enum (`NORMAL`, `TIGHT`, `RELAXED`)  
- Integration with `IslaRuntimeOrchestrator` via `applyTuning()`  

**Outcome:**  
AILEE becomes self‑optimizing — adjusting batch size, proof timing, resource allocation, and anchor cadence through pure mathematical rules, without randomness or machine learning.

---

# **Unified Impact of V33**

Together, these three layers transform AILEE Core into a deterministic, continuous, Bitcoin‑anchored protocol:

- **Recursive history** → proof-linkage research scaffolding (production proof verification not established)
- **Taproot anchoring** → canonical state roots committed directly to Bitcoin  
- **Autonomous tuning** → stable, adaptive behavior under changing network conditions  

V33 is the first release where AILEE behaves like a single, coherent organism — compressing its past, anchoring its present, and optimizing its future through pure reproducible mathematics.

---

# **AILEE-Trust-Layer — Version 38.0.0 Protocol Upgrade**

AILEE-Trust-Layer v38.0.0 establishes the BEDROCK engineering baseline. It preserves the existing layered architecture and the `/v37` compatibility route while deliberately tightening malformed-evidence, telemetry, governance, and ledger-integrity behavior. See [the v38 release report](docs/V38_BEDROCK_RELEASE.md) for compatibility and validation boundaries.

---

## Key Features & Enhancements in v38.0.0

- **Multi-Factor Governance Approval Gate (`ailee::approval`):**
  Enforces a 5-factor evaluation process:
  1. Threshold quorum (`quorum_count >= 3`)
  2. Cryptographic signature verification (operator and system keys)
  3. ZK proof state consistency
  4. Posture risk score thresholds (`posture_score <= 2.5`)
  5. Temporal coherence index validation (`coherence_index >= 0.70`)

- **Expanded ALCOA Immutable Ledger (`ailee::ledger`):**
  Implements full Attributable, Legible, Contemporaneous, Original, and Accurate metadata tracking:
  - `operator_id`, `system_id`, `operator_signature`
  - `human_readable_summary`, `regime_label`, `compartment_label`
  - `timestamp_utc`, `epoch_id`, `epoch_hash`
  - `entry_id`, `parent_entry_id`, `source_system`
  - `posture_regime_id`, `posture_score`, `zk_recursion_root`, `temporal_coherence_index`, `signal_energy`, `coherence_score`

- **Compartment State Machine (`ailee::compartments`):**
  Enforces strict compartmentalization across `core-execution`, `governance-gate`, `alcoa-ledger`, and `network-relay` with discrete states (`ISOLATED`, `MONITORED`, `ACTIVE`, `SUSPENDED`, `QUARANTINED`).

- **Interpretation Engine (`ailee::interpretation`):**
  Provides deterministic regime classification (`NOMINAL`, `ELEVATED_VOLATILITY`, `MEMPOOL_CONGESTION`, `TEMPORAL_DRIFT`, `CRITICAL_ISOLATION`) with automated operational recommendations.

- **Cross-Layer Bindings & REST Visualization Pipeline:**
  - Python FastAPI endpoints under `/v37/` (`/v37/posture/evaluate`, `/v37/governance/gate/evaluate`, `/v37/ledger/entries`, `/v37/compartments`, `/v37/status`).
  - TypeScript governance, ledger, and compartment mirrors (`GovernanceMirror`, `AlcoaLedgerMirror`, `CompartmentStateMachineMirror`).
  - Web dashboard updates for real-time visualization of multi-factor gate status, posture regimes, and ALCOA ledger trails.

---

# **AILEE-CommClockBridge (ACB) — Communication-Grade Clock Synchronizer (v36.0.0 Upgrade)**

**AILEE-CommClockBridge (ACB)** is an add-on software module that extends AILEE's Bitcoin-aligned internal Kernel Clock to synchronize with high-speed, communication-grade hardware clock domains without modifying AILEE core code.

### Key Features & Architectural Components

- **7 High-Speed Telecom Hardware Clock Domains:**
  1. **RF / Radio Frequency (`RFClockDomain`):** Transceivers, phase-coherent synthesizers, and beam-forming timing pipelines.
  2. **Analog / Mixed-Signal (`MixedSignalClockDomain`):** High-speed ADC/DAC sampling pipelines and conversion latency tracking.
  3. **DSP Baseband (`DSPClockDomain`):** Baseband signal processing including 5G NR, LTE frame/subframe timing, and OFDM alignment.
  4. **Security Engine (`SecurityClockDomain`):** Cryptographic hardware accelerators and hardware secure enclaves.
  5. **Data Compression (`CompressionClockDomain`):** Hardware compression blocks for optical transport and telecom backhaul.
  6. **Network Transport (`NetworkClockDomain`):** Switches, Wi-Fi 6E/7, DOCSIS modems, PON, DSL, and PTP IEEE 1588 timestamps.
  7. **Power Management (`PowerClockDomain`):** PMICs, DVFS frequency/voltage scaling states, and clock gating dynamics.

- **Abstract Hardware Adapters:** Pure abstract adapter framework (`RFClockAdapter`, `DSPClockAdapter`, etc.) enabling seamless third-party telecom hardware integration while preserving strict AILEE core immutability.
- **MaxLinear Vendor Integration Stubs:** Built-in reference integration stubs (`MaxLinearRFClockAdapter`, `MaxLinearDSPClockAdapter`, `MaxLinearNetworkClockAdapter`) providing out-of-the-box support for MaxLinear 5G NR and baseband hardware architectures.
- **Multi-Domain Clock Aggregator (`CommClockAggregator`):** Collects, indexes, and normalizes high-resolution hardware clock timestamps into a windowed timeline (`UnifiedCommTimeline`) correlated against Bitcoin Kernel snapshots.
- **Clock Coherence Engine (`ClockCoherenceEngine`):** Computes real-time frequency drift rate (`driftNsPerSecond`), timing jitter (`jitterNs`), and alignment confidence metrics (`alignmentConfidence`, 0.0 to 1.0) relative to Bitcoin kernel ticks.
- **Kernel Clock Bridge (`KernelClockBridge`):** Subscribes to AILEE `KernelClockAPI`, correlates telecom hardware events with incoming Bitcoin block/mempool events, and emits unified `KernelCommBridgeEvent` streams.
- **Replay & Introspection API (`CommReplayAPI`):** Enables engineers to deterministically replay historical telecom hardware events aligned against Bitcoin mainnet block windows with domain filters and confidence thresholding.
- **Vendor Configuration Profiles:** Hot-swappable JSON profiles (`configs/maxlinear_rf_dsp_network.json`, `configs/generic_optical_transceiver.json`, `configs/home_wifi_router.json`) supporting multi-vendor hardware deployments without code modifications.
- **Unit Tests & Documentation:** Fully covered TypeScript unit tests (`npm test`) validating configuration parsing, multi-domain aggregation, coherence calculations, event bridging, and historical replay, fully documented in `README_COMM_CLOCK_BRIDGE.md`.

---

For questions please ask. Your input or curiosity to ask for clarity, will keep this repo running at full capacity. Issues or Discussions will be greatly be appreciated.

Welcome to email me at Dfeen87@Outlook.com

---

## AILEE Runtime Protocol Research Project

The AILEE Runtime Protocol Research Project is a scientific infrastructure organization dedicated to advancing deterministic execution, operator‑level reproducibility, and audit‑anchored computational science. Its core artifact — the AILEE Runtime Protocol (ARP) — provides a mathematically constrained execution substrate designed to eliminate nondeterminism across distributed, scientific, and computational workflows. AILEE‑Runtime Protocol is a system that uses Bitcoin Main Net for orchestration delivering deterministic off‑chain computation, verifiable state transitions, federated learning coordination, and Bitcoin‑anchored recovery guarantees, all operating under explicit and auditable trust assumptions, to help sync architectures with Governance.

The AILEE Runtime Protocol Research Project is built on a deterministic runtime architecture defined by three core pillars:

- **A Deterministic Execution Model** that enforces strict operator constraints to guarantee identical results across machines, environments, and time;
- **An Audit‑Anchored Runtime** that provides cryptographically verifiable, fully traceable execution paths; and
- **Operator‑Level Formalism**, which expresses computation as invariant‑bound operator sequences, enabling reproducibility at the mathematical rather than environmental level.

This clean‑slate substrate supports reproducible biomedical pipelines—including CRISPR simulations, computational biology workflows, biomanufacturing models, and GxP‑compliant diagnostics—directly aligning with NIH reproducibility initiatives. It also eliminates nondeterminism in distributed consensus simulations, multi‑node scientific workflows, HPC pipelines, and deterministic cloud execution, matching NSF reproducibility cyberinfrastructure priorities. Finally, AILEE enables exact replication of computational experiments, deterministic physics simulations, reproducible AI inference, and audit‑anchored scientific workflows, positioning it squarely within NSF’s Expeditions in Computing focus on next‑generation deterministic and clean‑slate runtime paradigms.

Looking for Partners and fellow researchers. Principle Architects, looking for kind good people to join me. If you are interested in this AILEE Protocol and want to help shape it and create new innovations and offerings, we build revisions. Every facet of the Protocol has a paper trail and every revision matters. I have strong work ethics, and I am looking for leads in Grant Opportunities. I want to also welcome leaders in software and internet technologies, on to the Board of this Project. In time we can make sure and reassure others of our important work to create documentation for Business entities and Founders that are focused on synchronicity in AI to Legacy computer systems.

I am honored that some of you reading this post is intrigued and considering outreach, it feels good. Thank you to everyone already engaging in this announcement of the AILEE-Runtime-Protocol Project.

---

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

Copyright (c) 2026 Don Michael Feeney Jr.

---

## 🙏 Closing Reflection

This project has been a long, disciplined journey — thousand of commits, countless late‑night breakthroughs, and a steady push toward clarity and determinism. Through every sprint, every setback, and every moment of insight, I’m grateful to the Lord for strength, endurance, and guidance.

> *“But those who hope in the Lord will renew their strength;  
> they will soar on wings like eagles;  
> they will run and not grow weary,  
> they will walk and not be faint.”* — Isaiah 40:31

Building AILEE‑Core has been more than engineering — it has been a reminder that perseverance, faith, and purpose can carry a person through complexity into understanding. Soli Deo gloria.

In God We Trust.

Thank you for your time in this repository. I hope my work will help others.

Best and kind regards,
Don Michael Feeney Jr.
