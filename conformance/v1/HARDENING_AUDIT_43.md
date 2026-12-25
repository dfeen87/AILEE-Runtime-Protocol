# Phase 43 Adversarial Hardening Audit (`conformance/v1/HARDENING_AUDIT_43.md`)

Strict 16-point adversarial audit of the **Phase 43 External Adoption Kit** (`spec/v1/`, `sdk/ailee-interop/`, `conformance/v1/`, `docs/operator-guide/`, `.github/workflows/phase43-external-adoption.yml`) and selective **`43.0.0`** release reconciliation (`ailee-interop==1.0.0` boundary locked to frozen `spec/v1`).

---

## Summary Table

| # | Audit Seam | Primary Evidence (`file:line`) | Verdict |
| --- | --- | --- | --- |
| 1 | Cold-Runner CI & Zero `/tmp` Cache Dependency | `.github/workflows/phase43-external-adoption.yml:47-63,95-145` | `DEFECT_FIXED` |
| 2 | Zero Silent `pytest.skip` (Fail-Closed Prerequisites) | `conformance/v1/test_live_v42_interop.py:72-88`, `conformance/v1/test_two_operator_graph_sim.py:640-668` | `DEFECT_FIXED` |
| 3 | RFC 8610 CDDL & Live Payload Exactness | `spec/v1/schema.cddl:241-601`, `tests/test_metadata_check.py:85-107` | `DEFECT_FIXED` |
| 4 | Domain-Separation Strings & Digest Parity | `spec/v1/WIRE_SPEC_V1.md`, `sdk/ailee-interop/ailee_interop/crypto.py`, `sdk/ailee-interop/ailee_interop/idempotency.py` | `VERIFIED_HARDENED` |
| 5 | Error Code & Epistemic Boundary Completeness | `spec/v1/ERROR_CODES.md:1-79`, `spec/v1/EPISTEMIC_BOUNDARIES.md:1-17`, `tests/test_metadata_check.py:85-93` | `DEFECT_FIXED` |
| 6 | True FIPS 204 ML-DSA-65 Context Separation & Rust/Python Interop | `conformance/v1/test_live_v42_interop.py:106-213`, `sdk/ailee-interop/tests/test_crypto.py:45-64` | `DEFECT_FIXED` |
| 7 | Decoded Raw Public-Key Pairwise Distinctness (32B / 1952B) | `sdk/ailee-interop/ailee_interop/crypto.py:588-612`, `conformance/v1/independent_fixture_audit.py:249-280` | `VERIFIED_HARDENED` |
| 8 | Standalone Out-of-Repo Wheel/Package Install (`0` Research Imports) | `sdk/ailee-interop/ailee_interop/__init__.py:3,43`, `sdk/ailee-interop/tests/test_conformance_and_cli_e2e.py:39-380` | `DEFECT_FIXED` |
| 9 | Live mTLS 1.3 (`TLS 1.2` Rejected, `0-RTT` Off), SPKI Pin & Monotonic Deadlines | `sdk/ailee-interop/ailee_interop/transport.py:55-82,301-334`, `sdk/ailee-interop/tests/test_transport.py:94-290` | `DEFECT_FIXED` |
| 10 | Pre-Auth CBOR Bounds Strictly Precede Crypto (`crypto_verifications == 0`) | `conformance/v1/test_live_v42_interop.py:276-307`, `sdk/ailee-interop/tests/test_transport.py:209-239` | `DEFECT_FIXED` |
| 11 | Deep Verification in Zero-SDK `independent_fixture_audit.py` | `conformance/v1/independent_fixture_audit.py:249-1291` | `DEFECT_FIXED` |
| 12 | Mutation Suite Strength & Manifest/Directory Integrity | `conformance/v1/independent_fixture_audit.py:1260-1402` | `DEFECT_FIXED` |
| 13 | Per-Field 32B CSPRNG Salts & Lexicographic Coarse Windowing | `sdk/ailee-interop/ailee_interop/graph.py:48-68,686,708`, `sdk/ailee-interop/tests/test_graph_and_cli.py:62-92` | `DEFECT_FIXED` |
| 14 | Hard `independence_proven = false` & Isolated Zero-Private CLI Audit | `conformance/v1/test_two_operator_graph_sim.py:640-668`, `sdk/ailee-interop/ailee_interop/graph.py:594-641` | `DEFECT_FIXED` |
| 15 | Honest Multi-Operator Simulation Labeling (`local_two_operator_conformance_sim`) | `conformance/v1/test_two_operator_graph_sim.py:535-638`, `spec/v1/schema.cddl:580-600` | `VERIFIED_HARDENED` |
| 16 | Zero Leaked Local Paths & Documented CLI Flag/Doc Parity | `docs/operator-guide/README.md:5`, `docs/operator-guide/CONFORMANCE_CHECKLIST.md:51-62` | `DEFECT_FIXED` |

---

## Detailed Defect Log & Hardening Evidence

1. **Cold-Runner CI & Out-of-Repo SDK Provisioning (`phase43-external-adoption.yml:47-63,95-145`):**
   - *Verified / Fixed:* Cold runner compiles WasmEdge 0.13.5 (`sha256sum` verified), builds locked `ailee-phase40j-pq-lab` / `ailee_phase41d_auth` / `ailee_phase41d_worker`, exports a fresh Phase 42F public-only bundle in `$RUNNER_TEMP`, and copies ONLY `sdk/ailee-interop` to `$RUNNER_TEMP/out-of-repo-sdk` for isolated installation and CLI/pytest verification.
2. **Eliminated Silent `pytest.skip` (`test_live_v42_interop.py:72-88`, `test_two_operator_graph_sim.py:640-668`):**
   - *Defect Caught:* Initial helper guards `_require_42a_env()`, `_require_42b_env()`, and `test_backward_compat_phase42f_public_bundle_cli()` used `pytest.skip(...)`, allowing missing binaries or bundle directories to skip silently (`1 passed, 3 skipped`).
   - *Fix:* Replaced all `pytest.skip` paths with fail-closed `pytest.fail(...)` checking both non-empty environment variables and actual file/directory existence on disk (`0` skipped).
3. **CDDL & Live Payload Alignment (`schema.cddl:241-601`, `tests/test_metadata_check.py:85-107`):**
   - *Defect Caught:* `execution-receipt` and `wire-reject` omitted optional Phase 42D receipt/reject fields (`advisory_utc_ns`, `exec_deadline_mono_ms`, `exec_elapsed_mono_ms`, `sender_mldsa65_pub_hex`, `sequence_no`, `code`), `public-context.executor_pub` lacked optional `signer_key_id`, and JSON wrapper schemas for `dependency-manifest-envelope`, `vcp-hybrid-bundle-json`, `dependency-analysis-case`, and `multi-operator-public-bundle` were missing (`57 -> 62` definitions).
   - *Fix:* Updated `schema.cddl` while keeping `idempotency-conflict-reject` (`schema.cddl:307-322`) pinned strictly to the exact 14 keys; added regex & delimiter regression checks in `tests/test_metadata_check.py`.
4. **Domain Separation & Digest Parity (`WIRE_SPEC_V1.md`, `crypto.py`, `idempotency.py`):**
   - *Verified:* Byte-for-byte parity confirmed against read-only Phase 42A/42B/42E/VCP reference constants (`ailee-42b-req-v1\0`, `ailee-42b-slot-v1\0`, `ailee-42b-idem-v1\0`, `ailee-vcp-cose-pair-v1\0`, `ailee-42e-commit-v1\0`, `ailee-42e-vertex-v1\0`, `AMBIENT-VCP-V4-SIG-ENVELOPE-V1`, `hybrid_ed25519_mldsa65`, `ambient-vcp-v4-hybrid-auth`).
5. **Error Code Completeness (`ERROR_CODES.md:1-79`, `tests/test_metadata_check.py:85-93`):**
   - *Defect Caught:* `88` machine error codes emitted by `ailee-interop` and `independent_fixture_audit.py` were missing or summarized by wildcard in `ERROR_CODES.md`.
   - *Fix:* Enumerated all `144` normative codes explicitly and added an automated regression assertion in `tests/test_metadata_check.py`.
6. **True Bidirectional Python/Rust ML-DSA-65 Context Separation (`test_live_v42_interop.py:106-213`, `test_crypto.py:45-64`):**
   - *Defect Caught:* Context separation was tested via unit checks and daemons rather than direct bidirectional Rust `fips204`/VCP <-> Python `cryptography` verification + HashML-DSA signing.
   - *Fix:* Added `_assert_bidirectional_rust_python_mldsa65` in `test_live_v42_interop.py` verifying Python-signed COSE (`ctx=""`) in Rust `ailee-phase40j-pq-lab`, Rust-signed COSE (`ctx=""`) in Python, cross-context failure in both directions, Rust `hash-sign-test-only` HashML-DSA rejection in Python, and bidirectional `ailee_phase41d_auth` (`ctx="ambient-vcp-v4-hybrid-auth"`) verification, plus DigestInfo pre-hash control in `test_crypto.py`.
7. **Decoded Raw Public-Key Pairwise Distinctness (`crypto.py:588-612`, `transport.py:259-274`, `independent_fixture_audit.py:249-280`):**
   - *Verified:* Both SDK and independent auditor decode exact 32-byte Ed25519 and 1,952-byte ML-DSA-65 keys and reject any raw key or TLS SPKI SHA-256 reuse across roles.
8. **Out-of-Repo Standalone Install (`__init__.py:3,43`, `test_conformance_and_cli_e2e.py:39-380`, `phase43-external-adoption.yml:47-63`):**
   - *Defect Caught:* `test_conformance_and_cli_e2e.py` relied on repo-relative `parents[3] / "conformance" / "v1"` (crashing when `sdk/ailee-interop` was copied alone outside the repo) and `ailee_interop.__init__` lacked `__version__ = "1.0.0"`. Also removed stale ignored `sdk/ailee-interop/build` cache contamination risk.
   - *Fix:* Added `__version__ = "1.0.0"`, updated AST zero-import test to inspect installed `ailee_interop.__file__`, built self-contained out-of-repo fixtures when `conformance/v1` is absent, and added out-of-repo isolated copy/install/test step to CI.
9. **mTLS 1.3 (`0-RTT` Disabled), SPKI Pinning & Monotonic Deadlines (`transport.py:55-82,301-334`, `test_transport.py:94-290`):**
   - *Defect Caught:* `test_transport.py` did not assert server `allowlist_rejections`, client-side unallowlisted server SPKI refusal, rogue-CA rejection, sequential `session_hits == 0` / `session_reused == False`, or `MonotonicDeadline` pre-auth read timeouts, and `MonotonicDeadline` was not wired into `recv_exact`/`read_wire_frame`.
   - *Fix:* Wired `MonotonicDeadline` into `recv_exact`/`read_wire_frame`, added `session_hits` to `transport_policy_snapshot`, supported enveloped `pre_auth` `WireReject` in `verify_wire_frame_message`, and tested all controls live on loopback mTLS 1.3 sockets.
10. **Pre-Auth Bounds Strictly Precede Crypto (`test_live_v42_interop.py:276-307`, `test_transport.py:209-239`):**
    - *Defect Caught:* Live reference interop previously checked 1 pre-auth malformed case per daemon instead of all 7 pre-auth CBOR categories on a live mTLS socket.
    - *Fix:* Exercised all 7 categories (`oversized`, `over_deep`, `indefinite`, `noncanonical_int`, `unsorted_keys`, `duplicate_keys`, `trailing_bytes`) against the live spawned reference executor and SDK server asserting `crypto_verifications` stays strictly invariant (`+0` / `0`).
11. **Deep Independent Verification (`independent_fixture_audit.py:249-1291`):**
    - *Defect Caught:* Initial `independent_fixture_audit.py` skipped full signature/consistency checks in `chain_walk_completeness`, skipped CORC vote COSE verification & blast-radius MIS in `corc_round`, ignored `pq_context_hex` on VCP, skipped private opening crypto verification, and skipped batch/sidecar/C2SP/CORC/dependency checks inside `_verify_pub_bundle_ind`.
    - *Fix:* Implemented full independent verification across every layer (deterministic CBOR re-parse/round-trip, raw Ed25519 & ML-DSA-65 verification with exact contexts, RFC 9162 inclusion/consistency reconstruction, RFC 9942 sidecars & header `394`, restricted C2SP 3-line checkpoint/cosig parsing, bare continuity COSE + TS subset walk, CORC D02+D14 vote sigs + MIS, full 5-axis opening verification, and 10-class manifest analysis) with `"ailee_interop" not in sys.modules`.
12. **Mutation Depth & Vector Drift Checks (`independent_fixture_audit.py:1260-1402`):**
    - *Defect Caught:* Initial `verify_conformance_manifest` did not detect unindexed phantom vector files on disk, and mutations ended at 14.
    - *Fix:* Added strict `disk_vector_paths == indexed_paths` enforcement (`ERR_UNINDEXED_VECTOR_DRIFT`) plus 3 deep adversarial mutations (`m15_tamper_public_sidecar_receipt`, `m16_tamper_corc_vote_sig`, `m17_unindexed_vector_drift`) bringing total rejections to `17/17`.
13. **Per-Field 32B CSPRNG Salts & Lexicographic Coarse Windowing (`graph.py:48-68,686,708`, `test_graph_and_cli.py:62-92`):**
    - *Defect Caught:* `FORBIDDEN_PUBLIC_VERTEX_KEYS` omitted `advisory_utc_s` and was checked on vertices only (not window batches or edges); salt non-determinism test checked `public_event_id` without asserting all 4 field commitments differ across calls.
    - *Fix:* Added `advisory_utc_s` to forbidden keys and checked vertices, batches, and edges; asserted distinctness of all 4 commitments + `public_event_id` and stripped private keys in `test_graph_and_cli.py`.
14. **Hard `independence_proven = false` & Isolated 42F Public Bundle Audit (`test_two_operator_graph_sim.py:640-668`, `graph.py:594-641`):**
    - *Defect Caught:* `test_backward_compat_phase42f_public_bundle_cli()` previously invoked CLI directly on caller path rather than copying ONLY public files into a fresh isolated temp dir.
    - *Fix:* Updated test to copy strictly `PILOT_MANIFEST.json`, `public_evidence_bundle/public_graph.json`, and `public_evidence_bundle/public_context.json` into a clean temp dir asserting zero `private_audit_bundle` before running `ailee-interop verify-public-bundle`.
15. **Honest Multi-Operator Simulation Labeling (`test_two_operator_graph_sim.py:535-638`, `schema.cddl:580-600`):**
    - *Verified:* Bundle & test report enforce `"topology_mode": "local_two_operator_conformance_sim"`, verify cross-operator links, exercise shared vs disjoint manifests, and confirm `canary_leaks == 0`, `private_workload_verified == false`, and `independence_proven == false`.
16. **Documentation & Path Hygiene (`docs/operator-guide/README.md:5`, `docs/operator-guide/CONFORMANCE_CHECKLIST.md:51-62`):**
    - *Defect Caught:* Docs lacked explicit `ailee-interop==1.0.0` vs repo `43.0.0` boundary note and listed `14` mutations instead of the expanded `17`.
    - *Fix:* Updated both docs, verified `0` occurrences of `/Users/`, `/tmp/`, `/home/`, `0` broken markdown relative links, and exact CLI flag parity.

---

## Authoritative `43.0.0` Version Boundary & Historical Preservation
- Repository authoritative selectors (`CMakeLists.txt`, `pyproject.toml`, `CITATION.cff`, `api/config.py`, `api/routers/v37.py`, `examples/WebServerDemo.cpp`, `package.json`, `package-lock.json`, `include/ailee/protocol/RuntimeProtocol.hpp`, `src/ailee/protocol/RuntimeProtocol.cpp`, `README.md`, plus `scripts/check-metadata.sh`, `src/*.ts`, `web/index.html`, `CHANGELOG.md`, `docs/RELEASE.md`) reconciled selectively to **`43.0.0`**.
- `sdk/ailee-interop/pyproject.toml` and `ailee_interop.__version__` remain intentionally pinned to **`1.0.0`** (frozen `spec/v1` Wire Spec).
- Protected historical phase files (`live-observer/research/phase40*`, `phase41*`, `phase42*`), live 40A Worker/D1 deployment files/workflows, pinned upstream `Ambient-AI-VCP-System` (`3a194bb34ab5f3aa2e2a36e6d30b1ff919594047`), and historical version pins (`v40.0.0`/`a48d1cb`, `v41.0.0`, `v42.0.0`) remain untouched (`git diff --name-status origin/main` verified).
