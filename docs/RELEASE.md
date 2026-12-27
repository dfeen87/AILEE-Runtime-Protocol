# Release Process (Draft)

## Release candidate: 51.0.0

The V51 candidate adds three bounded operational pilot increments:
[operator authority](OPERATOR_AUTHORITY_V51A.md),
[request-local verification efficiency](LOCAL_QUALIFICATION_V51.md), and
[opt-in node feedback](LOCAL_FEEDBACK_V51C.md). All 81 new operations tests
passed locally alongside the 296 V50, 140 V49 and 161 V48 regressions.
Require those gates, frozen conformance, native clock, Observatory UI,
metadata consistency and protected contract integrity on the versioned head.
The existing dual-clock workflow executes the operations suite (82 cases including the portable-input mutation test) with pinned
disposable Linux regtest Core; its macOS job retains the V50 native and
offline regression gates. The Mac V51 experiments are recorded separately.

Mainnet submission is disabled, the observed node performance gain is
unestablished, energy attribution unavailable, and learning remains in
shadow mode. No production node control or model deployment is authorized.
The released verifier and SDK remain independently versioned. Merge, tag,
registry publication and deployment remain separate author-controlled steps.

## Historical release candidate: 50.0.0

The V50 candidate contains bounded public mainnet observation, exact
independent evidence replay, native cumulative continuity, fee-aware
read-only advice and governed federated shadow learning. Review the
[qualification handoff](V50_LOCAL_QUALIFICATION.md) and
[historical test-drive limits](FEDERATED_SHADOW_V50M.md).

Require the entire 248-case V50 offline suite without skips, native clock,
five Observatory UI checks, the pinned isolated Core regtest gates,
50F/K/L local process gates, legacy V49 bridge and V48 network regressions,
frozen conformance, metadata and protected-tree checks, and independent
adversarial review of the exact head. Optional live public data probes
are not required for routine offline PR CI. Do not promote the shadow
model based on the current narrow holdout. No positive real mainnet
settlement or separate physical operator administration has qualified.

The released standalone verifier and SDK keep their own versions. Draft
PR, merge, tag, registry publication and deployment are separate actions.

## Historical release candidate: 49.0.0

The v49 candidate composes a versioned heartbeat/history/custody bridge
with independent offline Bitcoin regtest inclusion and reorganization
recovery, then combines two separately scoped verified histories under a
single independent chain-tip pin. See the [49A/B contract](DUAL_CLOCK_BRIDGE_V49.md),
[49C/D settlement qualification](BRIDGE_SETTLEMENT_V49.md), and
[49E/F pair experiment](BRIDGE_PAIR_V49.md).

Require the complete 49A–F bridge suite (140 cases with no skips, including
the real isolated Bitcoin Core two-operator selective reorganization),
v48 network regression on Linux/macOS, both native regressions, ordinary
C++/Python/TypeScript CI, independent Rust and frozen conformance gates,
and exact-head review before merge. Qualification remains single-host
regtest, not live mainnet finality or independent administration. The live
operator remains pinned to 1.2.0, offline verifier 1.3.0 and SDK 1.1.0.
Tag, publishing and deployment remain author-controlled and separate.

## Historical release candidate: 48.0.0

The v48 candidate adds a default-off, bounded two-history network pilot,
operator handoff and TLS pull, persisted synchronization and continuity custody,
authenticated ancestry, remote one-shot RPC/2 admission and recovery.
See [release notes](../CHANGELOG.md#v4800--verifiable-history-network-pilot),
[RPC/2 runbook](CUSTODIAN_TRANSPORT_48E1.md) and the
[integrated local smoke evidence](QUALIFICATION_48F_LOCAL_SMOKE.md).

Require the full local network suite, current C++/Python builds, metadata,
locked Rust debug/release, frozen dual-verifier conformance, prior v46/v47
and SDK regression gates, independent adversarial review, and hosted
Linux/macOS network checks on the exact versioned PR head. Runtime 48.0.0,
SDK 1.1.0 and verifier 1.2.0 remain separately versioned. The scope is a
single-host-qualified pilot; 48E.2 independent-host/admin/restore-domain and
real power-loss qualification remains blocked. Merge, tag, publishing and
deployment are separate author-controlled steps, not authorized by a green PR.

## Historical release candidate: 47.0.0

The v47 candidate adds bounded cross-operator execution-history interchange,
offline verified import, sealed recipient-owned peer stores and default-off
authenticated transport. See [release notes](../CHANGELOG.md#v4700--cross-operator-verifiable-history-interoperability),
[operator guide](OPERATOR_INTEROP_GUIDE.md), and [47G qualification](QUALIFICATION_47G.md).

Require the full interchange suite including 47G regressions, both demos,
current C++/Python builds, metadata consistency, locked Rust tests, frozen
dual-verifier conformance, existing SDK and pilot/API regression suites, and
hosted checks on the exact versioned PR head. The Linux/macOS interchange
workflow covers the v46 pilot gates; dispatch the frozen execution-history
workflow separately if its filters do not trigger it. Runtime 47.0.0,
Python SDK 1.0.0 and Rust verifier 1.1.0 are versioned separately. Merge,
tag, package publication and deployment remain distinct author-controlled
actions. Scope remains bounded local qualification; independently administered
separate-host network qualification is a later milestone.

## Historical release candidate: 46.0.0

The v46 candidate introduces the bounded, default-off ARP execution-history
pilot: authenticated add/multiply workloads, durable sealed receipts, independent
Rust replay, retained checkpoints and persistent catalog witnesses. See the
[release notes](../CHANGELOG.md#v4600--verifiable-execution-histories),
[runtime guide](../pilots/runtime_execution/README.md), and
[qualification record](../pilots/runtime_execution/STATUS.md).

Require current C++/Python builds, metadata checks, locked Rust debug/release
tests, full pilot/API and witness tests, frozen conformance, registry and portal
checks, RFCXML checks and prior isolated regression gates. Hosted checks must
pass on the exact release head. Runtime 46.0.0, frozen Python interop 1.0.0 and
Rust verifier source 1.0.1 are versioned separately. The new verifier features
require a separately versioned publication. Merge, tag, package publication and
deployment remain distinct author-controlled actions. Scope is bounded local
qualification, not arbitrary Wasm, physical execution proof or live finality.

## Historical release candidate: 45.0.0

The v45 candidate hardens the runtime and offline verifier and makes the
signed L2 transaction envelope mandatory. See the
[release notes](../CHANGELOG.md#v4500--runtime-and-evidence-hardening) and
[transaction migration](MEMPOOL_INTEGRATION.md). Runtime 45.0.0, frozen
Python interop 1.0.0, and Rust verifier source 1.0.1 are versioned separately.

Require the current C++ and Python builds, metadata checks, locked Rust tests,
frozen conformance, registry and portal checks, RFCXML checks, and isolated
regtest and signed-submission checks on the candidate. Hosted checks must pass
on the exact release head. Merge, tag, package publication, and deployment
are separate author-controlled steps. The verifiable-execution-history
demonstration is a separate future milestone.

## Historical release candidate: 44.0.0

The v44 candidate opens the frozen `spec/v1` ecosystem via OIDC Trusted
Publishing (`ailee-interop==1.0.0` and `ailee-verify==1.0.0`, both pinned to
`1.0.0`), static GitHub Pages portal and fail-closed dual-verified heartbeat
(`portal/`), open external operator registry (`operators/`), independent Rust
verifier (`sdk/ailee-verify/`), RFCXML v3 IETF Individual Internet-Draft
(`docs/ietf-draft/`), and 12-point hardening audit (`docs/HARDENING_AUDIT_44.md`).
Require C++/Python builds, all prior Phase 41F/42A–42F/43 gates, Phase 44 dual
Python/Rust conformance + Docker + `xml2rfc` CI checks, and authoritative
`44.0.0` metadata regression checks on the exact versioned head. Merge, tag,
package publish, and live deployment remain separate author-controlled actions.

## Historical release candidate: 43.0.0

The v43 candidate publishes the Phase 43 External Adoption Kit (`spec/v1/`,
`sdk/ailee-interop/` pinned at `1.0.0`, `conformance/v1/`, `docs/operator-guide/`),
hardened via the 16-point adversarial audit (`conformance/v1/HARDENING_AUDIT_43.md`).
Require the normal C++/Python builds, all prior Phase 41F/42A–42F qualification
gates, Phase 43 out-of-repo SDK & independent 17-mutation conformance gates, and
authoritative `43.0.0` metadata regression checks on the exact versioned head.
Merge, tag, release, and live deployment remain separate author-controlled
actions. Preserve all historical phase evidence and the live 40A Worker/D1
deployment unchanged.

## Historical release candidate: 42.0.0

The v42 candidate contains Phase 41F continuity recovery and the Phase 42A–42F
federated runtime and evidence stack. Require the normal builds, the full 41F
and 42A–42F qualification workflows, hardening checks, and authoritative
metadata regression checks on the exact versioned head. Merge, tag, release,
and live deployment remain separate author-controlled actions. Preserve all
historical phase evidence and the live 40A Worker/D1 deployment unchanged.

## Historical release candidate: 41.0.0

The v41 candidate contains governed quarantine exit and continuity, frozen
cross-layer composition, actual local wire transparency and witnessing,
supervised pinned native VCP qualification, and dependency-light formal and
historical header laboratories. See [formal evidence](../formal/41e/README.md).
Require the normal builds, heartbeat, read-only promotion, isolated
observatory, native VCP, and formal qualification gates on the exact versioned
head, followed by main-branch verification. The author retains merge and tag
authority. Keep the live 40A collection, historical records, policies and
deployment configuration unchanged; its final operational export is separate.

## Historical release candidate: 40.0.0

Phase 40 adds the optional live Bitcoin tip-report observation surface and
isolated layered evidence laboratories through 40L.1. All required hosted
workflows must pass on the exact versioned head before an author-approved
merge, and main-branch qualification must pass before tagging. Keep the
preregistered 40A 24-hour collection untouched and archive the actual export
after its eligibility cutoff. Software release qualification is separate
from final operational campaign results. See [Phase 40](../live-observer/README.md).
Existing governance identifiers, historical manifests, and deployed Worker
configuration are not version-bumped with the software release.

## Historical release candidate: 39.1.0

The v39.1.0 candidate adds opt-in, governed publication of verified research
snapshots using short-lived main-workflow identity, exact hosted file checks
and rollback protection. It preserves the v39.0.0 policy and historical
qualification evidence. All three read-only hosted jobs must pass on the
exact release head. The author retains merge, tag and release authority;
automatic publishing remains separately gated until authorized, and the first
actual keyless promotion must be verified before claiming that capability is
operational. See [governed publication](v39/GOVERNED_OBSERVATORY_PROMOTION.md).

## Historical release candidate: 39.0.0

The v39.0.0 candidate adds dual-clock governed execution, structural trust
analysis, epoch recovery, isolated regtest and the static Network Observatory.
The previous v38.0.0 BEDROCK release remains the historical baseline. The
pre-reconciliation hosted H.6 checkpoint passed both jobs; after the authorized
metadata reconciliation, the exact merge candidate must pass fresh CI. No
release tag or public deployment has been created at this checkpoint.

See [v39 qualification and readiness](V39_PROPOSED_RELEASE_REPORT.md),
[historical BEDROCK](V38_BEDROCK_RELEASE.md), and
[public deployment handoff](v39/PUBLIC_OBSERVATORY_DEPLOYMENT.md).

## Versioning

We follow **Semantic Versioning** (`MAJOR.MINOR.PATCH`):
- **MAJOR**: incompatible API or behavior changes
- **MINOR**: backward-compatible functionality
- **PATCH**: backward-compatible bug fixes

Version 39.0.0 represents a major research architecture and stricter authority contract. Preserve explicit legacy advisory interfaces; do not infer production compatibility or security from the version number.

## Release Checklist

1. Update `CHANGELOG.md` with a summary of changes.
2. Ensure `docs/BUILD.md` steps pass on supported platforms.
3. Pass the normal, heartbeat and read-only promotion hosted jobs on the exact release head, including mandatory regtest, scientific qualification, dated snapshot and actual browser gate. Obtain author approval before merging/tagging. Verify the separately authorized main-only publication job before claiming automated deployment works.
4. Tag the release:
   ```bash
   git tag -a vX.Y.Z -m "Release vX.Y.Z"
   git push origin vX.Y.Z
   ```
5. Create a GitHub release with notes and any artifacts.

## Supported Platforms

Document the currently supported compilers and operating systems in `docs/BUILD.md`.
