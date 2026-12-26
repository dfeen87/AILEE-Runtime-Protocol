# AILEE Runtime Protocol v47E — Interoperability Evidence Pack & Error Matrix

This document indexes the complete v47A–47G artifact set on branch `feature/v47-interoperability` (from baseline `d7f0330`, PR #276 `ailee-verify 1.1.0`, containing ARP `v46.0.0` commit `a359fde`), maps every acceptance criterion to its supporting tests and trust assumptions, and enumerates all normative interchange and transport error codes.

---

## 1. Evidence Pack Index

| Artifact | Purpose |
| --- | --- |
| [INTEROPERABILITY_V47.md](INTEROPERABILITY_V47.md) | Phase 47A exact wire format (`ailee-history-interchange/1`), finite bounds, identity model, CAS store semantics, verdict contract, and threat model |
| [interchange-v1](../pilots/interchange/fixtures/interchange-v1) & [vectors.py](../pilots/interchange/vectors.py) | 31 deterministic positive and negative test vectors (`manifest_sha256: d501e90e05f913e91b8cf6fb8d3d523d1ac51b5cbbdc24130d609c1ee7e38da6`) |
| [INTERCHANGE_TRANSPORT_47C.md](INTERCHANGE_TRANSPORT_47C.md) | Phase 47C default-off local-file & TLS 1.3 mTLS HTTPS transport contract, rate/retry/framing bounds, and manual key-rotation/revocation policy |
| [OPERATOR_INTEROP_GUIDE.md](OPERATOR_INTEROP_GUIDE.md) | Reproducible end-to-end A ↔ B operator CLI onboarding guide |
| [QUALIFICATION_47D.md](QUALIFICATION_47D.md) | Phase 47D isolated-environment qualification record, bounded local measurements, custody disclosure, and full regression table |
| [QUALIFICATION_47F.md](QUALIFICATION_47F.md) | Historical 47F findings, tests, results and corrected range check |
| [QUALIFICATION_47G.md](QUALIFICATION_47G.md) | Findings, permanent regression cases, local results and remaining qualification limits |
| [DEMO_TRANSCRIPT_47E.md](DEMO_TRANSCRIPT_47E.md) & [demo_47e.sh](../pilots/interchange/demo_47e.sh) | One-command reproducible two-direction demo and captured verbatim output |
| [interchange-v47.yml](../.github/workflows/interchange-v47.yml) | Additive read-only (`permissions: contents: read`), non-publishing Linux/macOS PR/manual CI workflow (YAML validated locally; hosted run pending) |
| [RELEASE_READINESS_47E.md](RELEASE_READINESS_47E.md) | Local-only release checklist, deferred version bump rules, and draft PR summary |
| [STATUS.md](../pilots/interchange/STATUS.md) | Rolling local checkpoint status |

---

## 2. Acceptance Matrix (Property → Test Evidence → Trust Assumptions & Limits)

| Property | Supporting Tests / Evidence | Trust Assumptions & Residual Limits |
| --- | --- | --- |
| **Identity and authority** | `test_vectors.py`, `test_interchange_offline.py::test_adversarial_authority_profile_epoch_witness_anchor_and_conflicts`, `test_qualification_47d.py::test_truncation_with_corrected_head_and_cross_profile_over_https`, `demo_47e.sh` | Peer `trust.cbor` + `trust_sha256` obtained independently out-of-band; replacing *both* pin and evidence is outside defense. Key IDs are COSE thumbprints, not human/org identity. |
| **Portability** | `test_interchange_offline.py::test_bidirectional_catalog_and_single_add_with_restart_and_determinism`, `test_export_during_unresolved_hold_never_leaks_pending_grant`, `test_transport.py::test_bidirectional_separate_process_mtls_https_and_offline_import`, `demo_47e.sh` | Single deterministic CBOR file with zero secrets, pending reservations, runtime credentials, or local paths. Demo inputs are public synthetic data; confidential workloads are out of scope. |
| **Correct computation** | `test_vectors.py::test_semantic_and_positive_vectors_through_real_verifier`, `test_interchange_offline.py`, `test_transport.py`, `test_qualification_47d.py`, `demo_47e.sh` | Independently installed `ailee-verify 1.1.0` replays only the two fixed 41-byte `i32` Wasm modules (`add`, `mul`). Does not prove arbitrary Wasm or physical/historical execution. |
| **Continuity** | `test_interchange_offline.py` (rollback, fork at count 1 & 2, restart, multi-process fork/extension/conflict races, pre-/post-commit crashes, store tampering/row swap/deletion), `test_qualification_47d.py::test_equivocating_peer_retained_vs_fresh_vs_shared_witness`, `test_truncation_with_corrected_head_and_cross_profile_over_https` | Relies on recipient-owned `peer_store.db` + `store.key` and honest OS/SQLite locking & `fsync`. Fresh unwitnessed recipients cannot detect unseen forks or withheld suffixes; whole-host rollback of both DB and `store.key` is out of scope. |
| **Witness** | `test_interchange_offline.py`, `test_transport.py`, `test_qualification_47d.py` (absent witness under `--require-witness`, stale count=1 witness on count=2, wrong-key witness, role/fixture key overlap, corrupt `witness.db`, persistent `WITNESS_FORK`), `demo_47e.sh` | Witnesses validate continuity, not computation or physical execution. Separate local witness dirs/keys do not prove independent human/organizational administration or global non-equivocation. |
| **Transport** | `test_transport.py` (default-off, local-file staging, TLS 1.3 mTLS + SPKI + bearer, TLS 1.2 refusal, SPKI non-leak of bearer, `302`/chunked/oversized/bad-`Content-Type`/tampered/truncated, `401` non-retry vs `503` retry, `429` rate limit, `405`/`400`/`404`, `0644` credential refusal, secret-free logs), `test_hardening_47f.py` (slow-drip server/client absolute monotonic deadlines, worker saturation/recovery, `Thread.start` failure slot release, bounded raw HTTP/1.1 parser & framing/header-count/`obs-fold`/bare-LF/`Host`/control-char rejection, auth-failure `429` isolation, strict index JSON, `fcntl.flock` outbox locking/cap race/same-digest concurrency, redacted outbox errors), `test_qualification_47d.py::test_network_offline_recovery_restart_and_corrupt_witness_and_store` | Transport auth is separated from evidence auth; packages remain verifiable offline after server shutdown. OpenSSL path-based TLS loading leaves a narrow local TOCTOU window; application limits do not replace external network/DoS controls. |
| **No authority escalation** | `test_interchange_offline.py::test_bidirectional_live_arp_api_exchange_and_no_authority_escalation` (cross-operator `403` before and after import; local `state.db` byte-identical across import), `test_hardening_47f.py` (bounded verifier stdout kill/overflow, strict verifier JSON & report cross-checks, world-writable binary refusal, timeout, sealed-row defense-in-depth, redacted exporter/CLI errors), `test_registration_symmetry` local-key-overlap refusal, `local_execution_authorized: false` & `trust_policy_modified: false` in every verdict | Assumes recipient does not manually reconfigure its own local runtime trust to accept a remote operator's keys. |
| **Compatibility** | Empty `git diff --exit-code d7f0330` across `spec/v1`, `conformance/v1`, `vcp`, `**/*v45*`, `sdk/ailee-verify`, `sdk/ailee-interop`, `pilots/execution_history`, `pilots/runtime_execution`, `api`, `CMakeLists.txt`, `pyproject.toml`, `package.json`, `package-lock.json`, `.github/workflows/execution-history.yml`; `43/43` Rust & Python conformance; `192/192` v46 pilot/API; `171/171 + 13` root pytest; `19/19` CTest; `16/16` SDK; `46/46` Rust debug & release | Runtime metadata remains `46.0.0`, `ailee-verify` remains `1.1.0`, `ailee-interop` remains `1.0.0`. CTest build uses compatibility FFI, libp2p stub, and unavailable real ZK. |
| **Reproducibility** | Fresh isolated Python 3.11 venv, wheelhouse `--no-index` `ailee-interop` install (`43/43`), two separate offline-locked `ailee-verify 1.1.0` installs (`43/43` each), [OPERATOR_INTEROP_GUIDE.md](OPERATOR_INTEROP_GUIDE.md), [demo_47e.sh](../pilots/interchange/demo_47e.sh), [QUALIFICATION_47D.md](QUALIFICATION_47D.md) | Single macOS `26.7.4 arm64` host under UID `501`. Wheelhouse dependencies were fetched from PyPI once into a temp dir before offline install. Don's personal repeat run and any external operator run remain open. |
| **Honest claims** | Verdict schema asserts `execution_verified: false`, `historical_execution_verified: false`, `operational_authority: false`, `independence_proven: false`, `history_complete: false`, `global_non_equivocation: false`, `omitted_suffix: "unknown"`, `unresolved_reservations: "unknown"`, `time_evidence: "missing"`, no generic `verified` key; `operator-provision` sets `local_convenience_only: true` | Explicitly excludes claims of physical execution proof, arbitrary Wasm, exact wall-clock time, global non-equivocation, automated key rotation, live Bitcoin finality, decentralized production network, or independently administered infrastructure. |

---

## 3. Complete Error Matrix (`33` `ERR_INTERCHANGE_*` + `12` `ERR_TRANSPORT_*` + verifier passthrough)

### 3.1 Interchange Errors (`pilots/interchange/`)

| Code | Layer | Trigger Condition | State Mutated? |
| --- | --- | --- | --- |
| `ERR_INTERCHANGE_FILE` | File I/O | Missing file, symlink, non-regular file, unsafe key mode, existing output path, or write/fsync failure | Preflight leaves execution unchanged. An error after publication can leave a complete output or initialized store with uncertain durability. After dispatch, inspect `execution_committed`. |
| `ERR_INTERCHANGE_SIZE` | Bounds | Package, inner bundle, trust, or file exceeds hard limit (incl. `> 36,864 B` without anchor or `> 256` peers) | No |
| `ERR_INTERCHANGE_CBOR` | CBOR | Empty, truncated, trailing bytes, tag 18, unsorted keys, indefinite length, noncanonical int, or invalid UTF-8 | No |
| `ERR_INTERCHANGE_DUPLICATE_KEY` | CBOR | Duplicate map key in envelope, manifest, inner bundle, checkpoint, or witness | No |
| `ERR_INTERCHANGE_FIELDS` | Schema | Missing/extra fields, invalid `peer_label`, invalid nonce/input hex, bad CLI pairing, or bad `minimum_confirmations` | No |
| `ERR_INTERCHANGE_EMPTY_HISTORY` | Policy | Attempt to export or import an execution history with 0 events | No |
| `ERR_INTERCHANGE_UNKNOWN_VERSION` | Format | Envelope `version` or manifest `format` != `"ailee-history-interchange/1"` | No |
| `ERR_INTERCHANGE_UNKNOWN_PROFILE` | Format | Unsupported `history_profile`, `trust_version`, or `--profile` | No |
| `ERR_INTERCHANGE_PROFILE_MISMATCH` | Binding | `trust_version` disagrees with `history_profile`, or bundle/package profile disagrees with pinned peer | No |
| `ERR_INTERCHANGE_EPOCH_MISMATCH` | Binding | Non-integer/bool `epoch`, `epoch != 1`, or mismatch against bundle or pinned peer | No |
| `ERR_INTERCHANGE_MANIFEST_DIGEST` | Integrity | `envelope.manifest_digest != SHA-256("ailee-interchange-1/manifest\0" \|\| encode_cbor(manifest))` | No |
| `ERR_INTERCHANGE_MANIFEST_MISMATCH` | Integrity | Bundle bytes/hash/count/head/network/key-IDs disagree with manifest, or `complete_history != true` | No |
| `ERR_INTERCHANGE_ARTIFACT_MISMATCH` | Catalog | `artifact_refs`, bundle artifacts, module name, or assertion module outside fixed `add`/`mul` catalog | No |
| `ERR_INTERCHANGE_CHECKPOINT_MISMATCH` | Integrity | Checkpoint bytes/hash/digest disagree with manifest and bundle | No |
| `ERR_INTERCHANGE_WITNESS_INVALID` | Witness | Malformed/oversized/noncanonical witness, stale/mismatched checkpoint, or bad signature at export/verify | No |
| `ERR_INTERCHANGE_ANCHOR_INVALID` | Bitcoin | Invalid UTF-8, non-object JSON, duplicate JSON key, float/NaN/Inf, bad fields/bounds/hex, or commitment mismatch | No |
| `ERR_INTERCHANGE_UNKNOWN_PEER` | Trust | Caller-supplied `(peer_trust_sha256, history_id)` is not enrolled in `peer_store.db` | No |
| `ERR_INTERCHANGE_TRUST_MISMATCH` | Trust | Bad trust pin hex/size/hash/fields/signature, or `declared_trust_sha256` differs from pinned peer | No |
| `ERR_INTERCHANGE_HISTORY_MISMATCH` | Binding | Invalid `history_id` format or mismatch across manifest, bundle, and pinned peer | No |
| `ERR_INTERCHANGE_POLICY_MISMATCH` | Binding | Bundle or manifest `policy_digest` differs from pinned peer | No |
| `ERR_INTERCHANGE_PIN_EXISTS` | Rotation | Attempt to overwrite/replace an existing `(trust_sha256, history_id)` pin | No |
| `ERR_INTERCHANGE_ROLE_OVERLAP` | Custody | Overlapping `root`/`issuer`/`executor`/`witness`/`store.key` or reuse of public qualification fixture key | No |
| `ERR_INTERCHANGE_LOCAL_KEY_OVERLAP` | Custody | Peer pin shares `trust_sha256` or role/witness key with recipient's registered local runtime trust | No |
| `ERR_INTERCHANGE_WITNESS_REQUIRED` | Policy | Local policy has `require_witness=true` and package omits witness evidence | No |
| `ERR_INTERCHANGE_WITNESS_PIN_MISSING` | Policy | `require_witness=true` enrolled without `--witness-key` | No |
| `ERR_INTERCHANGE_BITCOIN_REQUIRED` | Policy | Local policy has `require_bitcoin=true` and package omits Bitcoin anchor | No |
| `ERR_INTERCHANGE_BITCOIN_TIP_MISSING` | Policy | `require_bitcoin=true` or `minimum_confirmations` supplied without `--trusted-mainnet-tip` | No |
| `ERR_INTERCHANGE_VERIFIER_BIN` | Verifier | Missing, relative, symlinked, non-regular, non-executable, package-aliased, failed `ailee-verify` binary, reader startup failure, or failed pipe read | No |
| `ERR_INTERCHANGE_VERIFIER_MISMATCH` | Verifier | Verifier stdout/stderr invalid/oversized, stdout on nonzero exit, or report fails strict cross-checks | No |
| `ERR_INTERCHANGE_STATE_MISSING` | Store | Missing recipient store directory, `store.key`, or `peer_store.db` (never auto-initialized) | No |
| `ERR_INTERCHANGE_STATE_CORRUPT` | Store | Bad schema, `quick_check`, permissions, symlink, bad seal signature, deleted/extra/swapped row, or corrupt local state | No |
| `ERR_INTERCHANGE_CONFLICT` | Continuity | Different package bytes (e.g., stripped witness) or changed local policy at the same retained `(count, head)` | No |
| `ERR_INTERCHANGE_CONCURRENT_CONFLICT` | Concurrency | CAS contention persisted past retry budget (max 1 retry) | No |

### 3.2 Transport Errors (`pilots/interchange/transport.py`)

| Code | Trigger Condition | Retried by Client? |
| --- | --- | --- |
| `ERR_TRANSPORT_DISABLED` | `transport-serve` started without `--enable-transport` / `AILEE_INTERCHANGE_TRANSPORT_ENABLED=1`, or invalid env value | N/A |
| `ERR_TRANSPORT_CONFIG` | Non-HTTPS endpoint, userinfo/query/fragment/base path, bad port/timeout/retry/rate/concurrency/digest/SPKI/bearer/file permissions | Never |
| `ERR_TRANSPORT_TLS` | TLS 1.2 downgrade, invalid cert/CA/client cert, handshake failure, or server SPKI pin mismatch (before sending bearer) | Never |
| `ERR_TRANSPORT_AUTH` | Missing/invalid/duplicate/non-ASCII bearer (`401`), missing client cert, or disallowed client SPKI (`403`) | Never |
| `ERR_TRANSPORT_NOT_FOUND` | Digest not staged in outbox (`404`) or invalid route/traversal | Never |
| `ERR_TRANSPORT_EXISTS` | Fetch output already exists, including concurrent creation. Other output I/O failures retain `ERR_INTERCHANGE_FILE`. | Never |
| `ERR_TRANSPORT_RATE_LIMITED` | Per-client sliding-window rate limit exceeded (`429`) | Bounded (`0..=3`) |
| `ERR_TRANSPORT_UNAVAILABLE` | Server saturated/offline, socket/connect error, timeout including lock acquisition, or `5xx` | Bounded (`0..=3`) |
| `ERR_TRANSPORT_REDIRECT` | Server responded with `3xx` redirect (never followed) | Never |
| `ERR_TRANSPORT_RESPONSE` | Non-GET (`405`), GET body (`400`), oversized headers (`431`), bad `Content-Type`, `Transfer-Encoding`, bad/truncated `Content-Length`, missing format header, or bad index JSON | Never |
| `ERR_TRANSPORT_DIGEST_MISMATCH` | `X-AILEE-Package-SHA256` header or body SHA-256 differs from requested 64-hex digest | Never |
| `ERR_TRANSPORT_OUTBOX` | Unsafe outbox dir/file, symlink, non-regular/0644 file, unexpected file, temp leftover, cap exceeded, or tampered staged file | Never |

### 3.3 Verbatim `ailee-verify 1.1.0` & v46 Passthrough Codes

Preserved unchanged on rejection: `ERR_REPLAY_OUTPUT_MISMATCH`, `ERR_HISTORY_ROLLBACK`, `ERR_HISTORY_FORK`, `ERR_HISTORY_INCLUSION`, `ERR_OPERATOR_TRUST`, `ERR_SIGNATURE_INVALID`, `ERR_CHECKPOINT_WITNESS`, `ERR_CHECKPOINT_INVALID`, `ERR_CHECKPOINT_BITCOIN`, `ERR_BTC_TRUST`, `ERR_BTC_CONFIRMATIONS`, `ERR_HISTORY_INVALID`, `ERR_HISTORY_MISSING`, plus witness/producer codes (`WITNESS_FORK`, `WITNESS_ROLLBACK`, `UNRESOLVED_HOLD`, `ENGINE_UNAVAILABLE`, `INVALID_SIGNATURE`).
