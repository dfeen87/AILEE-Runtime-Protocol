# Changelog

All notable changes to this project are documented here.

Note: v1.1.0 was intentionally skipped to align versioning with capability boundaries introduced in v1.2.0.

## [Unreleased]

## v51.0.0 — Governed Node Operations & Verification Efficiency

### Added

- Separately authorized, bounded regtest anchor handoff with exact signed
  transaction/commitment context, fee ceilings, durable attempt reservations,
  one-shot permits, duplicate refusal, crash recovery and reorg reconciliation.
  No mainnet submission is enabled.
- Request-local paired compact evidence verification: share an independently
  pinned replay context within one request and verify both exact member
  proofs before emitting either verdict. No cross-request verdict cache.
- Host telemetry with explicit provenance and unavailable-energy handling;
  bounded opt-in scheduling based on locally selected read-only node
  observations, hysteresis, queue/deadline bounds and safe baseline fallback.
- Local causal shadow forecasting with no dispatch or spending authority.
- Hosted Linux qualification of the operations tests (82 including the
  portable pinned-input mutation regression), including
  isolated Core regtest gates, alongside the existing V50 matrix and earlier
  protected regression workflows.

### Measured results and boundaries

- 24 matched requests per arm, identical proof outputs: 50.5% less elapsed
  time and 52.5% less measured foreground CPU time (22.029 to 10.469 CPU
  seconds); subprocess launches reduced from 1,344 to 672.
- 18 isolated regtest comparison trials and 5,220 measured RPC requests:
  no demonstrated Bitcoin node-side responsiveness gain. Optional work
  shifted away from busy periods; the paired 51B pilot baseline remains
  the default, the original individual proof path remains available, and
  the learned model is not activated.
- All 81 v51, 296 v50, 140 v49 and 161 v48 local regression cases,
  11 native dual-clock tests, six Observatory tests and 43 frozen
  conformance vectors passed on the pre-version candidate with zero skips.

Reliable workload energy was unavailable, so no joule, whole-node energy,
mainnet performance or Bitcoin mining improvement is claimed. Public Bitcoin
observation remains read-only; no live funds, production authorization or
deployment qualified. Existing consensus, frozen wire contracts, standalone
verifier and SDK releases remain unchanged. Exact versioned-head hosted gates
are required before merge.

## v50.0.0 — Bitcoin-Anchored Continuity, Evidence Network & Federated Intelligence

### Added

- Bounded, read-only public mainnet observation with independently retained
  header/observation pins, contextual proof-of-work and linkage checks,
  subprocess isolation and failure-closed tip coherence.
- Separately endorsed synthetic administration, exact native history/custody
  replay, and domain-separated qualification commitments. One commitment
  supports multiple candidate transaction IDs with append-only reorg evidence.
- Signed peer-journal exchange, preserved fork evidence and explicit same-peer
  equivocation detection, without selecting global truth from peer labels.
- Actual native cumulative continuity root, outage coalescing, retained
  snapshot and generation fencing; local Observatory panel separating
  heartbeat/continuity health, pending age, and current versus historical
  verified inclusion.
- Deterministic integer fee/risk advisory using a bounded read-only public fee
  quote, one retained selection and independent fee/risk limits.
- Compact two-history evidence batch measured in an actual isolated Bitcoin
  Core regtest: one 234-vByte transaction carrying a 32-byte commitment;
  two independently replayed signed histories, four replay records,
  and 14 native checkpoints (13 local-only). Inclusion 1→0→1.
- Signed federated cohort and round admission, bounded transport, replay and
  equivocation controls; deterministic equal-operator robust median with
  coverage, whole-vector support, movement and model bounds.
- Causal fixed-point shadow learning and actual historical benchmark: four
  provider streams, eight local training rounds, 31 untouched decision
  windows and 30 labels. All three strategies had equal modeled cost and
  coverage; the federation did not beat the single learner, so activation
  stays blocked and deterministic 50I remains unchanged.
- Dedicated hosted V50 qualification workflow, including offline fixtures,
  Linux isolated Core regtest and local process gates. Public-data probes
  remain an explicitly optional manual workflow input.

### Qualification boundary

The local A–M gate passed 248 pilot tests, five Observatory tests, the
native dual-clock and 43 frozen conformance vectors; the pre-version V50
native candidate separately passed the complete 140-case V49 bridge suite
without skips. Hosted exact-head qualification and independent hardening
review remain required. No positive AILEE mainnet inclusion, real funds,
production uptime, independent host administration, arbitrary operator
scale, autonomous settlement/retirement, predictive superiority or active
model is claimed. No change to Bitcoin consensus, released Rust verifier,
SDK or frozen wire profile; tag, package publication, deployment and merge
remain separate author-controlled actions.

## v49.0.0 — Bitcoin-Anchored Dual-Clock Execution Continuity

### Added

- Versioned, deterministic Bridge/1 evidence tying an independently selected
  heartbeat epoch closure to an authenticated execution prefix, witnessed
  checkpoint and retained/accepted custody chain.
- Native offline verification of each bridge's exact underlying history,
  authority, replay, witness and custody evidence using pinned verifier 1.3.0.
- Separate, bounded regtest Bitcoin inclusion attachments, with actual
  transaction Merkle proofs and contiguous headers under an independently
  selected regtest tip and confirmation policy.
- Append-only settlement observation journal with independent cursor fencing,
  failure-closed recovery, differentiated absence/unavailability/orphaning,
  requalification, and no mutation of the historical bridge or execution.
- Separately versioned B single-add closure and immutable paired commitment,
  independently verified under one regtest chain view. Comparison orders
  anchor inclusion, never historical execution or exact time.
- Real disposable two-operator qualification, including guarded mTLS routes
  and custody, actual anchor, selective B reorganization, A's retained valid
  inclusion, B re-mining, and unchanged execution/receipt evidence.
- Dedicated read-only hosted v49 gate covering all 49A–F tests with
  pinned Bitcoin Core 30.2 regtest and independent public evidence fixtures.

### Qualification boundary

This is a bounded single-host qualification pilot. No real funds or mainnet
transaction submission, independently administered hosts, production
availability, physical execution, execution chronology, global
non-equivocation or Bitcoin finality is established. 48E.2 separate-host
qualification is outstanding. SDK 1.1.0, the v48 live operator 1.2.0 pin,
standalone verifier 1.3.0, dependency versions and frozen v1 artifacts
are unchanged. Hosted release qualification precedes author-controlled
merge, tag, publication and deployment.

## v48.0.0 — Verifiable History Network Pilot

### Added

- A bounded two-producer topology and independently installable, default-off
  producer, witness, outbox and relying-party components with strictly pinned
  identities, executable artifacts and immutable offline handoff.
- Two-peer pull synchronization, durable attempt reservations, generation
  fencing, sealed recipient-owned retained checkpoints and restart reconciliation.
- Separately versioned continuity custodian records and receipts, authenticated
  challenge reads and contiguous ancestry proofs, durable retained client pins
  and exact idempotent recovery of ambiguous writes.
- A private TLS 1.3 mTLS custodian RPC/2 with role/run/peer-bound and
  one-use, expiring, exact-request admission permits; no unpermitted RPC/1 write
  path, remote execution capability or automatic fallback.
- Reproducible integrated single-host smoke test exercising actual operator
  execution, guarded witness signing, export/staging, TLS pull, native replay,
  duplicate import, extension, peer partition and restart.
- Read-only Linux/macOS network qualification workflow covering the complete
  v48 network suite, alongside the existing v47 and frozen conformance gates.

### Qualification boundary

Local synthetic loopback qualification only. Phase 48E.2 remains blocked on
genuinely independent hosts, administrators, credential and restore domains,
countersigned evidence and hardware power-loss tests. No claim of physical
execution, exact time, global non-equivocation or Bitcoin finality. Software
version 48.0.0 is distinct from the unchanged SDK 1.1.0, verifier 1.2.0 and
frozen v1 contract. Hosted CI and independent review precede release.

## v47.0.0 — Cross-Operator Verifiable History Interoperability

### Added

- Versioned, canonical, bounded CBOR `ailee-history-interchange/1` envelope
  carrying existing signed histories, checkpoints and optional witness or
  conditional Bitcoin evidence; 31 deterministic interchange vectors.
- Offline export and independent import using the installed Rust verifier
  1.1.0 and recipient-pinned trust. Sealed peer stores retain checkpoints
  with atomic compare-and-swap advancement, duplicate verdicts and fork,
  rollback and trust/profile mismatch refusal.
- Default-off, pull-only, content-addressed local-file and TLS 1.3 mTLS
  transport, optional SPKI pins and bearer credentials, separate operator
  CLI, onboarding and manual key-rotation guidance.
- Reproducible two-direction demonstration, evidence pack and read-only
  Linux/macOS qualification workflow.

### Hardening

- Absolute transport deadlines, bounded raw HTTP parsing and verifier output,
  rate and concurrency limits, lock-aware recovery and fail-closed diagnostics.
- SQLite-safe transaction ownership, monotonic checkpoint and sealed-row
  validation, subprocess lifecycle cleanup, durable publication and operator
  output preflight. Separate evidence verification from local operational
  authority; imported histories never authorize recipient execution.
- Independent Phase 47G review regressions: 39 failed and 13 passed against
  the prior implementation; all 52 passed after targeted corrections.

### Qualification and release boundaries

At the corrected local checkpoint `161a379`, the qualification record reports
103 interchange tests, 192 v46 pilot/API tests, 46 Rust tests in each build mode,
43/43 frozen conformance vectors in each independent implementation run,
16 SDK checks, 19 CTest targets, 171 repository tests plus 13 subtests, and two
nine-PASS interchange demonstration runs. Hosted checks remain required on the
exact versioned release head. See [47G qualification](docs/QUALIFICATION_47G.md).

Qualification is bounded to the two existing fixed add/multiply Wasm workloads
and two isolated operators on one host. It does not establish independent
administration, arbitrary Wasm execution, global non-equivocation, physical
execution proof or live Bitcoin finality. The frozen Wire Spec v1 and
conformance suite, separately released Python SDK 1.0.0 and Rust verifier
1.1.0 remain unchanged. No package publication, deployment or mainnet use
is implied by this release candidate.

## v46.0.0 — Verifiable Execution Histories

### Added

- Bounded, opt-in ARP execution-history path (`POST /runtime/execution`),
  default-off. A server-pinned root-signed policy, issuer-signed grant and
  executor-signed receipt bind the exact module, input, output, nonce and
  history. The catalog recognizes two exact import-free i32 Wasm modules
  (add and multiply), not arbitrary Wasm.
- Durable pre-dispatch SQLite reservations, authenticated snapshots,
  deterministic duplicate receipts, conflict rejection and persistent holds
  after ambiguous execution or restart. Mixed histories are bounded to 16
  events; receipts are returned only after durable commit.
- Independently installed Rust verifier authenticates the entire supplied
  prefix and evaluates the authenticated module bytes independently, refusing
  even correctly signed false output. Per-event reports identify the verified
  module SHA-256 and operation. Legacy verifier output and frozen Wire Spec v1
  remain compatible.
- Retained checkpoints and persistent, separately keyed witnesses for the
  catalog profile, including deterministic same-head retries and fork/rollback
  refusal across process restarts. Optional Bitcoin evidence remains conditional
  on independent pins; synthetic rejection tests do not establish live finality.
- Reproducible local demo and adversarial tests, with read-only, non-publishing
  PR CI covering the full runtime API and verifier path.

### Hardening

- Server-selected trust and profile; strict canonical grant and body-size
  checks, shared bearer-key comparison and removal of credential fragments from
  logs. Worker input uses stdin rather than process arguments. Invalid grants,
  conflicts/holds and unavailable/corrupt state have distinct fail-closed results.
- Two-process tests exercise competing requests, restart/hold behavior, trust
  substitution, signed false output, full history capacity and corrupted state.

### Qualification and release boundaries

At the local qualified execution-history checkpoint `9ff6458`, the final
regression report recorded 192 pilot/API tests, 46 Rust tests in each of debug
and release, 43/43 frozen conformance vectors in both Rust and Python, 16 SDK
checks, 19 CTest targets and 171 repository tests plus 13 subtests. An independent
rerun confirmed all 192 pilot/API tests, 9 targeted witness/race tests and 43
Rust conformance vectors from that checkpoint. Hosted checks must pass on the
versioned PR head before release. See [qualification details](pilots/runtime_execution/STATUS.md).

This is a bounded research qualification. Replay establishes that the signed
result matches the specified deterministic computation, not that a particular
host ran it at a particular time. Separate witness keys and retained state do
not establish independent administration or global non-equivocation. Native
WasmEdge and real ZK capabilities remain fail-closed where unsupported. Runtime
46.0.0, frozen Python interoperability SDK 1.0.0 and standalone Rust verifier
source 1.0.1 have separate versioning; publishing new verifier features requires
its own release. No package publication, network deployment or mainnet use is
implied by this release candidate.

## v45.0.0 — Runtime and Evidence Hardening

### Breaking transaction change

- Python and C++ require the same signed L2 transaction envelope. Clients must
  migrate alias addresses to compressed secp256k1 keys and send an explicit
  millisecond timestamp, nonce, and compact low-S ECDSA signature over the
  canonical digest. Detached keys, legacy signatures, and caller-supplied
  transaction IDs are rejected. The C++ mempool verifies the sender and computes
  the ID. Replay protection spans pending entries and local block processing
  within one node process and ends on restart.
  [Transaction format and migration](docs/MEMPOOL_INTEGRATION.md)

### Hardening

- Runtime and API authorization fail closed for unsupported signature
  capabilities, duplicate raw keys, unsafe replay or recovery inputs, and
  missing C++ runtime evidence. Operational checkpoint restores require a
  state digest. The audit log verifies its complete checksum chain on startup
  and serializes durable appends across writers. The chain provides tamper
  evidence under the stated filesystem trust assumptions.
- The standalone Rust verifier enforces deterministic CBOR types and
  canonical-request, manifest, and signed grant-to-receipt binding. It reports
  disclosure commitments, signed issuer consent, and private record and sidecar
  evidence separately. Five-axis private qualification additionally requires
  retained history and witness evidence. Verifier CLI and conformance checks
  have wider coverage. CORC search, bundle reads, portal tar extraction, and
  operator manifests have stricter bounds and path or payload validation.
  The Rust lockfile also receives dependency hardening with RustSec auditing.
- Bitcoin evidence checks bind an anchor to the transaction ID and Merkle
  inclusion. The Rust verifier supports canonical OP_RETURN and recomputed
  Taproot outputs, with conditional mainnet inclusion under an independently
  trusted tip and a verifier-controlled confirmation minimum. The C++ RPC
  observer accepts canonical OP_RETURN commitments and rejects witness-only
  claims. The legacy peg-in entry point rejects untrusted proofs. Checkpoint
  consistency and proof-backed inclusion are distinct from an assertion of
  settlement.
- Federated execution evidence requires a bound grant and receipt with the
  expected roles and transport pins. Operational C++ federated learning
  requires configured Ed25519 worker keys and enforces round, quorum, and
  reported epsilon limits. C++ and Rust agree on the deterministic
  single-winner Krum vector. Mock commitments are restricted to qualification
  and real FL ZK verification remains unavailable. Tasks requiring real
  training proofs fail closed.

### Qualification and scope

The hardening head `d761d61` passed 19 CTest targets, 164 standard Python tests,
45 SDK/registry/portal/RFCXML and metadata checks, an isolated signed
FastAPI-to-C++ transaction test, two isolated Bitcoin regtest cases, 27 Rust
tests and all 43 frozen conformance vectors. Locked Rust packaging and
`cargo audit` passed there. The v45 release head requires its own hosted CI.
Bitcoin qualification used synthetic or isolated regtest evidence. The
standalone verifier's conditional mainnet result depends on the supplied
trusted tip. Live mainnet consensus and end-to-end settlement were outside
the test scope.

Runtime `45.0.0` has a separate release cadence from the frozen Wire Spec v1
SDKs. `ailee-interop` remains at `1.0.0` with its frozen compatibility and
security scope. The standalone Rust source remains at `1.0.1`, with `1.0.0`
still the published crate. The broader verifiable-execution-history
demonstration is a separate future milestone.

---

## v44.0.0 — Zero-Cost Public Protocol Distribution, Verifiable Portal, Operator Registry, Rust Verifier & IETF Draft

### Added
- **OIDC Trusted Publishing & Container:** Added job-scoped OIDC publishing
  workflows with tag-to-version verification for PyPI/TestPyPI
  (`.github/workflows/publish-ailee-interop.yml`), `crates.io`
  (`.github/workflows/publish-ailee-verify-crate.yml`), and signed non-root
  `ghcr.io` images (`sdk/ailee-interop/Dockerfile`,
  `.github/workflows/publish-container.yml`), with zero long-lived tokens.
- **Static GitHub Pages Protocol Portal & Fail-Closed Heartbeat:** Added
  `portal/build_portal.py`, `portal/test_portal.py`, and
  `.github/workflows/protocol-portal-heartbeat.yml` serving byte-exact
  `/spec/v1/` and `/conformance/v1/`, `/.well-known/ailee-node.json`,
  `/operators/index.json`, and 6-hour `single_operator_public_heartbeat`
  bundles deployed via OIDC ONLY after BOTH `ailee-interop` (Python) and
  `ailee-verify` (Rust) verify zero canary leaks and strict epistemic bounds
  (`private_workload_verified = false`, `independence_proven = false`).
- **Open External Operator & Witness Registry (`operators/`):** Added
  `REGISTRY_SCHEMA.json`, `operators/reference-ailee-node/`,
  `operators/verify_registry.py`, `operators/test_registry.py`, and
  `.github/workflows/operator-registry-verify.yml` enforcing global raw key
  distinctness and Python/Rust cross-operator overlap warning parity.
- **Independent Rust Verifier (`sdk/ailee-verify/`):** Added standalone
  `ailee-verify==1.0.0` Rust crate passing 43/43 frozen `conformance/v1/`
  fixtures, 15 adversarial unit/negative tests, and `cargo package --locked`.
- **IETF Individual Internet-Draft (`docs/ietf-draft/`):** Added RFCXML v3
  `draft-feeney-ailee-federated-idempotency-00.xml` validated via
  `validate_rfcxml.py` and `xml2rfc --v3 --text --html`, plus 12-point audit
  `docs/HARDENING_AUDIT_44.md`.

### Changed
- Reconciled authoritative repository current-version metadata and regression
  checks to `44.0.0` while keeping both `spec/v1` packages (`ailee-interop==1.0.0`
  and `ailee-verify==1.0.0`) intentionally locked to `1.0.0` and preserving all
  historical release records (`v40.0.0`, `v41.0.0`, `v42.0.0`, `v43.0.0`),
  archived evidence, pinned upstream VCP sources, and live 40A Worker/D1
  deployment configuration unchanged.

### Qualification and scope
Hosted CI clearance on the exact final PR head is pending. No merge, git tag,
live PyPI/`crates.io`/`ghcr.io` publish, or live Pages deployment is included.

---

## v43.0.0 — External Adoption & Interoperability Kit

### Added
- Frozen normative Wire Specification v1 (`spec/v1/WIRE_SPEC_V1.md`), RFC 8610
  schema (`spec/v1/schema.cddl`, 62 definitions), complete error matrix
  (`spec/v1/ERROR_CODES.md`), and epistemic boundaries (`spec/v1/EPISTEMIC_BOUNDARIES.md`).
- Standalone external interoperability SDK and operator CLI
  (`sdk/ailee-interop/`, intentionally pinned to `ailee-interop==1.0.0` tracking
  `spec/v1` independently of repo release `43.0.0`) with zero imports from
  `live-observer/research/`.
- Frozen 43-vector conformance fixture suite across 6 layers (`conformance/v1/`),
  zero-SDK independent fixture & 17-mutation auditor, bidirectional Python/Rust
  ML-DSA-65 + live mTLS 1.3 Phase 42A/42B interop tests, two-operator public
  graph simulation (`local_two_operator_conformance_sim`), Phase 42F public-bundle
  backward-compatibility verification, and `conformance/v1/HARDENING_AUDIT_43.md`.
- Opt-in External Operator Guide (`docs/operator-guide/`) and isolated CI
  qualification workflow (`.github/workflows/phase43-external-adoption.yml`).

### Changed
- Reconciled authoritative repository current-version metadata and regression
  checks to `43.0.0` while locking `ailee-interop==1.0.0` (`spec/v1`) and
  preserving all historical release records (`v40.0.0`, `v41.0.0`, `v42.0.0`),
  archived phase evidence, protocol identifiers, pinned upstream VCP sources,
  and live 40A Worker/D1 deployment configuration.

### Qualification and scope
The exact versioned head still requires hosted CI. Conformance qualifies
bounded single-executor-scoped durable at-most-once execution and offline
public graph checks (`private_workload_verified = false`,
`independence_proven = false` always). No merge, git tag, GitHub release, or
live deployment is included in this candidate.

---

## v42.0.0 — Federated Runtime and Evidence Hardening

### Added
- Phase 41F combined continuity and recovery qualification, plus Phase 42A–42F
  federated wire identity, durable dispatch, witnessed transparency, partition
  testing, public evidence graph, and bounded operational pilot.
- Adversarial hardening checks for real process boundaries, durable admission,
  recovery finality, pre-authentication limits, topology honesty, public-only
  verification, and fail-closed pilot budgets.

### Changed
- Reconciled authoritative current-version metadata and regression checks to
  42.0.0 while preserving prior release records, phase evidence, protocol
  identifiers, pinned upstream sources, and live 40A deployment configuration.

### Qualification and scope
The exact versioned head still requires hosted CI. These bounded research
campaigns do not establish public multi-host operation, production identity,
deployment readiness, or release approval. No merge, tag, release, or live
deployment is included in this candidate.

---

## v41.0.0 — Governed Interoperability and Mechanized Continuity

### Added
- Governed quarantine exit and replacement-key proof-of-possession with
  asynchronous receipt backfill preserving predecessor digest continuity.
- Independently replayed frozen cross-layer evidence composition, retaining
  upstream and structural HOLD without external authority leakage.
- Actual seven-witness loopback transparency transport, commit-time
  compare-and-swap, strict signed-note framing, durable restart and common
  monotonic round deadline with late-valid-vote exclusion and diversity HOLD.
- Real pinned Ambient VCP native execution harness with dual native signing
  profiles, single-use grants, actual process-group kill/reap and supervisor
  SIGKILL recovery, signed terminal HOLDs and idempotent receipt retrieval.
- Lean 4 unbounded arithmetic and conditional abstract continuity proofs,
  independent Z3 bounded-state/mutation qualification, and archived
  historical mainnet header and Merkle-inclusion verification.

### Changed
- Reconcile release metadata and regression checks to 41.0.0, preserving
  historical records, schema identifiers, policies, constitution and live
  40A Worker configuration.
- Reuse the bounded Chrome readiness gate in the static heartbeat smoke.

### Qualification and scope
Fresh hosted qualification and post-merge verification are required for the
exact versioned head. The formal model does not prove implementation
correspondence; fixture signing keys, local processes, and historical
header evidence do not establish production identity, arbitrary native
sandbox containment, full-node validity, settlement or public deployment.
Final 40A operational observation results and combined recovery-authority
integration across 41A/41D remain separately qualified work.

---

## v40.0.0 — Layered Execution Evidence

### Added
- Isolated public Bitcoin tip-report collector with independent read-only
  evidence export, explicit provider failure/gap classification and a
  preregistered 24-hour campaign (288 expected slots; final results pending).
- Compound provider-failure matrix, typed evidence-domain composition,
  local publication/recovery laboratory, loopback preview and governed
  event-driven graph extension; unknown ancestry holds receipt admission.
- Offline Ambient AI VCP interoperability contract, SCITT/COSE inclusion
  and consistency receipts, independent producer/witness continuity and
  equivocation audit, and conjunctive Ed25519/ML-DSA-65 paired envelopes.
- Seven-strata declared dependency and uniform threshold-family feasibility
  qualification, including the eight-witness counterexample.
- Signed failure/continuity harness with 13 local attempts, 14 signed entries,
  nine genuine SIGKILLs, 11 rejected disk/log mutations and independent
  archive/disk verification; supplemental same-inode lock-release test.

### Changed
- Reconciled active release identifiers and checks to 40.0.0. Preserve all
  frozen phase artifacts, v39.0.0 governance policy and constitution,
  legacy advisory ledger source identifier, Worker configuration and
  fixed live campaign.

### Qualification and scope
The exact release-metadata commit requires fresh hosted CI and main-branch
qualification. See [Phase 40 research records](live-observer/research/)
for bounded, individually qualified laboratories. Registration, signatures,
witness votes and provider agreement do not prove execution authority or
Bitcoin mainnet settlement. Actual live external witness deployment, end-to-end
composition, production security, and physical power-loss durability remain
unqualified. The final 40A export is a separate evidence milestone.

---

## v39.1.0 — Governed Observatory Publication

### Added
- Credential-free promotion verification reconstructs and validates exact same-run
  evidence, snapshot, regtest context and browser qualification.
- Opt-in, main-only publication to the isolated Firebase Spark project via
  short-lived GitHub OIDC identity; no persistent publisher key.
- Serialized promotion, current-main and freshness checks, exact hosted file
  verification, identical-snapshot no-op, and verified rollback.

### Changed
- Reconciled active release metadata, status displays and regression expectations
  at 39.1.0. The v39.0.0 governance policy, constitution, legacy advisory ledger
  source identifier and frozen evidence remain unchanged.

### Qualification and scope
The prior main workflow [51555083000](https://github.com/dfeen87/AILEE-Runtime-Protocol/actions/runs/51555083000)
qualified the snapshot used to seed the isolated hosting target. The exact
v39.1.0 head requires fresh hosted CI. Credential-bearing automatic publication
is separately gated and requires a successful main-run deployment before it can
be reported as qualified. No continuous network feed or production authorization
is implied. See [governed publication](docs/v39/GOVERNED_OBSERVATORY_PROMOTION.md).

---

## v39.0.0 — Bitcoin-Anchored Dual-Clock Governance & Authority Continuity

### Added
- Opt-in bounded heartbeat with deterministic tick roots, epoch rollover, local anchor commitments and independent fixed-profile replay.
- Separate fast execution and external observation clocks, configured-observer exact commitment inclusion checks, and reorganization handling.
- Context-bound native authorization, epoch-bound approval and recovery, canonical ALCOA/WAL evidence, and conservative treatment of unavailable cryptographic or proof capabilities.
- Structural trust-dependency hypergraphs, bounded exact cut and quorum comparisons, and seed-reproducible resilience laboratory with explicit availability/containment distinctions.
- Read-only governed graph, dated canonical snapshot packaging, 25-case scientific qualification, and a static public observatory candidate. The wrapper uses fixed same-origin evidence files, never a wallet, node RPC, or command endpoint.
- Pinned Bitcoin Core 30.2 isolated regtest CI, matched workflow qualification context, and actual desktop/mobile Chrome gate.

### Changed
- Legacy `/v36` and `/v37` decisions remain advisory; HTTP governance mutations are disabled by default and isolated research responses are non-durable/non-authoritative.
- Reconciled release metadata at 39.0.0; preserved historical v12 artifacts and old evidence verbatim. Strengthened metadata checks to include CMake fallback, package lock, runtime header and legacy status.
- Reconciled release documentation to separate synthetic execution from regtest, modeled context from signature authority, and static snapshot integrity from public availability.

### Qualification
The pre-reconciliation PR head `556d7c7` passed both hosted jobs in run
[51543685319](https://github.com/dfeen87/AILEE-Runtime-Protocol/actions/runs/51543685319):
18/18 CTest suites in each build, 125 normal pytest passes plus isolated regtest
and mempool gates, 49 heartbeat-specific pytest passes, 8 Jest suites/18 tests,
25 package cases with zero discrepancies, and an actual Chrome desktop/mobile
smoke gate. The frozen qualified site and reports are in
`artifacts/v39/hosted_run_51543685319/`. The release-metadata head requires its
own fresh successful CI; no tag, release, public deployment or DNS change is
implied by this entry.

See [qualification and release readiness](docs/V39_PROPOSED_RELEASE_REPORT.md)
and [residual risks](docs/v39/RESIDUAL_RISK_REGISTER.md).

---

## v38.0.0 — BEDROCK Engineering Baseline

- Bound governance approval to posture and coherence values produced by the runtime's authoritative telemetry evaluation.
- Made governance evidence fail closed for non-finite/out-of-domain numbers, malformed recursion roots, and invalid constitutions.
- Made ALCOA entry identifiers content-derived and added content-hash and genesis-link verification.
- Made non-finite posture telemetry deterministically produce maximum risk and zero coherence.
- Added regression coverage for malformed evidence, telemetry, ledger tampering, invalid governance configuration, and cross-component posture binding.
- Expanded CI from one directly invoked C++ binary to CTest, Python, TypeScript, and release-metadata checks.
- Preserved the layered architecture and `/v37` REST compatibility route. The major milestone reflects stricter behavioral contracts, not a wholesale API redesign.

See `docs/V38_BEDROCK_RELEASE.md` for the complete report and validation boundaries.

---

## v37.1.0 — Repository Organization

### Changed
- Synchronized package, runtime, API, web, and citation metadata at version 37.1.0.
- Collected the V12 reproducibility bundle under `artifacts/v12/`.
- Moved supplemental documentation and retired build-repair material out of the repository root.

---

## v5.2.0 — Security Hardening & Architectural Uplift

### Security
- Fixed timing-attack vulnerability in API key comparison (use `hmac.compare_digest`)
- API key no longer logged in full to console (prefix-only logging)
- Added hexTx input validation in Bitcoin RPC client (non-empty, hex chars only, ≤ 400KB)
- SSL configuration now fails-closed instead of silently downgrading to HTTP
- CORS wildcard produces a warning in production mode
- Mempool deduplication prevents duplicate transaction flooding
- EnergyProof signature verification defaults to fail-closed (TODO: implement ECDSA)
- Added null-pointer guard to expression evaluator EvalContext

### Robustness
- Config YAML parser validates required fields before accessing (prevents uncaught exceptions)
- NetFlow bandwidth allocation clamped to `max(0, value)` to prevent negative values
- Config hot-reload circuit breaker now has a programmatic `reset()` API

### Architecture
- Extracted shared SHA-256 utility to `include/crypto_utils.h` to eliminate duplicate implementations
- Removed duplicate `relayBandwidth()` inline definition from header (kept cpp implementation with tunnel-mode penalty logic)
- Cleaned up dead `running_` member from `AILEEWebServer` header (was shadowed by `Impl::running_`)
- Database layer variable renamed from `_db_pool` to `_db_connection` to accurately reflect single-connection model

### Maintainability
- Standardized all third-party JSON include paths to `nlohmann/json.hpp`
- All version numbers synchronized to 5.2.0 across CMakeLists.txt, pyproject.toml, CITATION.cff, api/config.py, examples/WebServerDemo.cpp
- Added `__all__` to `api/routers/__init__.py` for explicit module listing
- CHANGELOG updated with all previously undocumented releases
- `scripts/check-metadata.sh` updated to verify version in `examples/WebServerDemo.cpp`

---

## v2.0.0 — AmbientAI Core & Energy Proof

- Added `AmbientAI-Core.cpp` with Byzantine Fault Tolerant consensus mechanism
- Added verifiable energy telemetry with IoT oracle integration (`EnergyProof`)
- Advanced token economics with smart contract simulation
- Multi-signature validation for distributed decisions
- Real-time system health diagnostics

---

## v3.0.0 — NetFlow & DAO Governance

- Added `AILEE_NetFlow.cpp`: Hybrid Layer-2 decentralized internet relay engine
- ZK Proof-of-Bandwidth tokenized incentives
- Onion and WireGuard tunnel modes with bandwidth accounting
- Added `ailee_dao_governance.h`: DAO governance model for protocol upgrades
- Config hot-reload with circuit-breaker and exponential backoff

---

## v4.0.0 — Mempool, BlockProducer & Reorg Detection

- Added `Mempool.h`/`Mempool.cpp`: Thread-safe L2 transaction queue
- Added `BlockProducer.cpp`: L2 block production from mempool
- Added `ReorgDetector.h`: Bitcoin chain reorganization detection
- Added `AILEEWebServer.cpp`: Embedded REST API (httplib) with CORS and API key auth
- Added `WebServerDemo.cpp` example

---

## v1.2.1 — Build & Test Hardening
- Fixed unit test source paths for CMake discovery
- Added FetchContent fallback for GoogleTest when not installed
- Added CI workflow to build and run tests on Ubuntu

---

## v1.2.0 — AILEE Observational Adapter Layer
- Added optional, read-only AILEE adapters:
  - Mempool state
  - Network topology
  - Energy efficiency (AILEE η)
- No changes to consensus behavior
- No transaction routing or submission changes
- Bitcoin adapter remains authoritative
- Telemetry enrichment only

---

## v1.1.0 — Verification & Systems Integrity
- Added formal verification and falsifiability boundaries
- Clarified system assumptions and non-goals
- No code changes

## v1.0.0 — Initial Public Release
- Core AILEE framework
- Multi-chain adapter architecture
- Orchestration and telemetry foundations
