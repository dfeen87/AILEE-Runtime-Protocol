# AILEE Runtime Protocol v47 — Local Release-Readiness Checklist (Draft Only)

**The local candidate is versioned 47.0.0. No push, PR, merge, tag, package publication, deployment, external outreach, or mainnet use has been executed.**

This document prepares the exact gates and draft PR framing for Don and DOT once they review local commits on `feature/v47-interoperability` (from baseline `d7f0330`).

---

## 1. Historical local results through 47E

See the [47G qualification record](QUALIFICATION_47G.md) for the review findings and current limits.

- [x] Isolated worktree & branch from exact merged `d7f0330` (PR #276 `ailee-verify 1.1.0`, containing ARP `v46.0.0` `a359fde`).
- [x] Frozen `spec/v1`, `conformance/v1`, `vcp`, `**/*v45*`, `sdk/ailee-verify` (`1.1.0`), `sdk/ailee-interop` (`1.0.0`), `pilots/execution_history`, `pilots/runtime_execution`, `api`, runtime metadata (`46.0.0`), and `.github/workflows/execution-history.yml` were byte-identical to `d7f0330` at 47E.
- [x] Phase 47A spec (`docs/INTEROPERABILITY_V47.md`) & 31 deterministic vectors (`pilots/interchange/fixtures/interchange-v1/`).
- [x] Phase 47B offline export, sealed recipient peer store, CAS checkpoint retention, and independently verified import reusing `ailee-verify 1.1.0`.
- [x] Phase 47C default-off bounded local-file & TLS 1.3 mTLS/SPKI/bearer HTTPS transport, unified operator CLI, onboarding guide, and manual key-rotation/revocation policy.
- [x] Phase 47D two-environment isolated runs, equivocation/truncation/recovery adversarial suite, bounded loopback measurements, wheelhouse offline SDK install, two separate offline verifier installs, read-only CI workflow YAML, and full regression (`45/45` interchange, `192/192` v46 pilot/API, `46/46` Rust debug & release, `43/43` Rust & Python conformance, `19/19` CTest, `171/171 + 13` root pytest, `16/16` SDK).
- [x] Phase 47E reproducible two-direction demo (`sh pilots/interchange/demo_47e.sh`), captured transcript (`docs/DEMO_TRANSCRIPT_47E.md`), and complete evidence pack & 45-code error matrix (`docs/INTEROP_EVIDENCE_PACK_47E.md`).

## 2. Gates Still Required Before Release

- [ ] **Don's personal repeat run**: Don executes `sh pilots/interchange/demo_47e.sh` on the target Mac with DOT reviewing the output and commits.
- [x] **Independent code & security review and corrections**: Phase 47G records the reproduced defects, the targeted before/after cases, and local qualification of the corrected code. See [47G qualification](QUALIFICATION_47G.md).
- [ ] **Push & PR (only when authorized)**: push `feature/v47-interoperability` and open a PR against `main`.
- [ ] Verify hosted CI on the exact head after authorization. The v47 matrix includes v46 tests and its demo. For a separate execution-history result on an interchange-only change, use the frozen workflow’s manual dispatch on that head.
- [x] **Version metadata**: runtime candidate reconciled to `47.0.0`, including changelog, release documentation and metadata assertions. Released `ailee-verify 1.1.0` and `ailee-interop 1.0.0` remain unchanged. Hosted CI must pass on the exact versioned head before release.
- [ ] **Optional separate-host / external operator milestone**: only after Don authorizes outreach; treat results as a separately attributable evidence milestone before claiming independently administered deployment.

---

## 3. Draft PR Summary (Local Only — Not Opened)

**Title**: `v47.0.0-rc — Bounded Cross-Operator Execution-History Interoperability (47A–47G)`

**Scope**:
- Adds `ailee-history-interchange/1` (deterministic RFC 8949 §4.2 CBOR envelope, 31 canonical vectors, strict limits, 45 normative error codes).
- Adds offline export, sealed recipient-owned `peer_store.db` with atomic CAS checkpoint retention, and independently verified import reusing `ailee-verify 1.1.0`.
- Adds default-off pull-only local-file and TLS 1.3 mTLS/SPKI/bearer HTTPS transports, unified operator CLI, onboarding guide, and manual key-rotation/revocation policy.
- Adds isolated two-environment adversarial qualification (including equivocating-peer limits), bounded loopback measurements, read-only CI workflow `.github/workflows/interchange-v47.yml`, reproducible two-direction demo `demo_47e.sh`, evidence pack, and error matrix.
- Closes independent Phase 47G review defects with 52 new regression cases (103 interchange tests total).
- Preserves frozen `spec/v1`, `conformance/v1`, v45/v46 historical artifacts, `ailee-verify 1.1.0`, and `ailee-interop 1.0.0` unchanged.

**Explicit Non-Claims**:
- Bounded interoperable execution histories for the two fixed 41-byte `add`/`mul` Wasm modules—**not** a decentralized production network, arbitrary Wasm runtime, physical/historical execution proof, ZK proof, exact wall-clock time, global non-equivocation, automated key rotation, live Bitcoin finality, or proof of independently administered organizations.
