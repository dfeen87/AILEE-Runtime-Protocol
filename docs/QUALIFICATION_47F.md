# AILEE Runtime Protocol v47F — Adversarial Hardening & Release Qualification

Worktree: `/Users/donfeeney/.gemini/antigravity/scratch/ailee-v47-interop`
Branch: `feature/v47-interoperability`
Baseline: `d7f0330` (PR #276, `ailee-verify 1.1.0`, containing ARP `v46.0.0` merge commit `a359fde`)
Prior checkpoint: `8a918f4` (Phases 47A–47E)

Historical record for `49eb2eb`. The independent review reproduced SQLite lock loss, deadline and verifier cleanup defects, publication failures and CLI side effects. The results below record the original local suite. See [47G](QUALIFICATION_47G.md) for corrective tests and the current qualification status.

---

## 1. Phase 47F Commits

| Commit | Scope | Summary |
| --- | --- | --- |
| `abfdadf` | `pilots/interchange/transport.py` | Absolute monotonic deadlines, custom bounded raw HTTP/1.1 request/response parsers, `fcntl.flock` outbox locking, thread-start slot recovery, `auth_fail_limiter`, non-finite float rejection, strict index JSON validation, explicit TLS 1.3 check, and redacted HTTP error responses |
| `9e7242e` | `store.py`, `importer.py`, `exporter.py`, `cli.py`, `contract.py` | `O_NOFOLLOW` + inode identity check before SQLite open, sealed `peer_pins`/`peer_states`/checkpoint/verdict defense-in-depth validation, local/peer disjointness re-check, CAS `u64::MAX`/monotonic guards, world-writable verifier refusal, bounded `Popen` verifier reader with immediate kill on overflow, strict verifier JSON and assertion cross-checks (`_HEX_LOWER_RE` extended for `8` and `16`), exporter/CLI/atomic-write error redaction |
| `5695ef7` | `transport.py`, `tests/test_transport.py`, `tests/test_hardening_47f.py`, `.github/workflows/interchange-v47.yml` | Removed unused `error_cls`, rejected control chars in request target, applied `auth_fail_limiter` to missing/duplicate `Authorization`, checked framing before `rate_limiter`, classified `ssl.SSLEOFError` before handshake completion as `ERR_TRANSPORT_UNAVAILABLE`, set `protocol_version = "HTTP/1.1"` on `MockHandler`, added 6 adversarial regression tests, expanded CI workflow to `ubuntu-22.04` + `macos-14` including `demo_47e.sh` |

*(The docs commit recording this file follows immediately on top of `5695ef7`.)*

---

## 2. File-Level Security Findings & Targeted Fixes

### 2.1 Transport Resource Exhaustion & HTTP Framing (`pilots/interchange/transport.py`)
- **Finding (per-operation idle timeouts)**: socket timeouts reset on every `recv()`/`send()`, allowing slow-drip peers to hold worker slots or client connections open indefinitely.
  - **Fix**: `_DeadlineSocketReader` and `_send_all_deadline` enforce an absolute monotonic deadline (`_remaining_timeout`) across TLS handshake, request/status line ingestion, headers, body reads, and server writes.
- **Finding (unbounded HTTP parser allocation & lenient syntax)**: `BaseHTTPRequestHandler.parse_request()` and `http.client.HTTPConnection.getresponse()` buffered far beyond protocol caps and accepted `obs-fold` continuations.
  - **Fix**: custom bounded raw HTTP/1.1 request and response parsers enforce `MAX_REQUEST_LINE_BYTES=2048`, `MAX_STATUS_LINE_BYTES=1024`, `MAX_HEADER_BYTES=8192`, and `MAX_HEADERS=32` during ingestion, passing the remaining byte budget per line; reject bare LF, embedded CR/NUL/control chars (including in request targets), `obs-fold`, invalid `tchar` header names, `HTTP/1.0`, non-`200` client responses (including `1xx`), missing/duplicate `Host`, duplicate framing/auth/interchange headers, `Transfer-Encoding`, non-zero `Content-Length` on `GET`, and non-`GET` methods (`405` with `Allow: GET`).
- **Finding (worker slot leak & saturation error normalization)**: `thread.start()` failure could permanently leak a worker semaphore slot; when saturated, immediate server socket close caused `ssl.SSLEOFError` during client handshake, previously misclassified as `ERR_TRANSPORT_TLS`.
  - **Fix**: guarded `thread.start()` with `try/except BaseException` to close the socket and release `_slots`; classified `ssl.SSLEOFError` before handshake completion (before any credentials or request bytes are sent) as `ERR_TRANSPORT_UNAVAILABLE`.
- **Finding (auth brute-force & malformed-framing quota interaction)**: repeated invalid/missing/duplicate `Authorization` headers or disallowed SPKIs could either escape throttling or drain a valid client's quota; authenticated malformed `GET` framing checks ran after `rate_limiter.allow()`.
  - **Fix**: added separate `auth_fail_limiter` (`max(rate_limit_requests, 10)`) covering disallowed SPKI, invalid bearer, and missing/duplicate `Authorization`; moved `Transfer-Encoding`/`Content-Length` checks ahead of `rate_limiter.allow()`.
- **Finding (float config & untrusted index JSON)**: non-finite floats (`NaN`/`Inf`) and lenient index JSON (floats, duplicate keys, extra fields, bad hex/bounds) were not rejected upfront.
  - **Fix**: added `math.isfinite()` checks across float config inputs and strict `parse_float`/`parse_constant`/duplicate-key/exact-key/bounds validation in `fetch_https_index`.
- **Finding (outbox error path leakage & explicit TLS 1.3)**: server error responses previously passed exception text that could include local paths; client did not assert `tls_sock.version() == "TLSv1.3"` explicitly before sending bearer tokens.
  - **Fix**: redacted HTTP outbox/TLS/file error details to static messages; explicitly checked `tls_sock.version() == "TLSv1.3"` before SPKI check and request transmission.

### 2.2 Persistence, Concurrency & Store Integrity (`pilots/interchange/store.py`, `contract.py`)
- **Finding (outbox staging races & leftover temp visibility)**: unlocked `os.listdir` + write in `stage_package` allowed concurrent races against `MAX_OUTBOX_PACKAGES`, non-idempotent same-digest races, and spurious `503` responses if a reader observed an in-flight `.tmp-*` file; non-exists write failures could map to `ERR_TRANSPORT_EXISTS`.
  - **Fix** (`transport.py`): advisory `fcntl.flock` directory locking (`LOCK_EX` for `stage_package`, `LOCK_SH` for reads/listings), upfront rejection of stray `.tmp-*` and unexpected files, upfront cap check, idempotent concurrent same-digest staging, and accurate `ERR_TRANSPORT_OUTBOX` error mapping.
- **Finding (SQLite open TOCTOU & sealed-row defense-in-depth)**: `peer_store.db` was opened by path without an `O_NOFOLLOW` + `(st_dev, st_ino)` pre-check; sealed `peer_pins`, `checkpoint_cbor`, and `recorded_verdict_json` fields were not fully re-validated on load; `cas_advance_peer_state` lacked explicit `row_version < _U64_MAX` and monotonic `count > prior.state["count"]` checks.
  - **Fix** (`store.py`): added `O_RDONLY | O_NONBLOCK | O_NOFOLLOW` + inode identity check prior to `sqlite3.connect`; re-validated sealed pin policy fields, local/peer key disjointness (`seal_pub` excluded from local roles), canonical checkpoint CBOR, and duplicate-key-rejecting verdict JSON (no `"verified"`, `local_execution_authorized is False`, matching digests/decision SHA-256); wrapped `init_recipient` SQLite/OS errors and added directory `fsync`; added CAS overflow and monotonic count guards.
- **Finding (atomic write error leakage)**: `atomic_write_new` returned raw OS exception text (`f"write failed: {exc}"`).
  - **Fix** (`contract.py`): redacted to static `"write failed"`; also added `8` and `16` lowercase hex patterns to `_HEX_LOWER_RE` used by strict verifier assertion validation.

### 2.3 Trust, Evidence & Verifier Subprocess Boundaries (`pilots/interchange/importer.py`, `exporter.py`, `cli.py`)
- **Finding (unbounded verifier output capture & binary permissions)**: `subprocess.run(..., capture_output=True)` buffered arbitrary stdout/stderr in memory before checking size caps, and world-writable executable verifier binaries (`0777`) were accepted.
  - **Fix** (`importer.py`): rejected `stat.S_IWOTH` verifier binaries; replaced `subprocess.run` with `_run_verifier_bounded` (`subprocess.Popen` + two daemon reader threads capping reads at `limit + 1` bytes, absolute monotonic deadline, and immediate `proc.kill()` on overflow so a stalled child ignoring `SIGPIPE` fails promptly with `ERR_INTERCHANGE_VERIFIER_MISMATCH`).
- **Finding (strict verifier JSON & report invariants)**: verifier stdout JSON lacked duplicate-key/float/`NaN` rejection, and assertion entries lacked contiguous sequence, hex format, reported-vs-replayed equality, final head digest, and Bitcoin commitment cross-checks.
  - **Fix** (`importer.py`): added strict JSON parsing hooks and hardened `_check_verifier_report` (caught and fixed `KeyError: 8` in `contract._HEX_LOWER_RE` during testing).
- **Finding (raw CLI/exporter tracebacks & path leakage)**: missing `state.db` mapped to `ERR_INTERCHANGE_STATE_CORRUPT` with exception text; unexpected `FileNotFoundError`/`OSError`/`ValueError`/`sqlite3.Error` escaped `cli.main()` as Python tracebacks.
  - **Fix** (`exporter.py`, `cli.py`): mapped missing `state.db` to `ERR_INTERCHANGE_STATE_MISSING`, redacted corrupt-state detail, and caught unexpected CLI errors to emit structured redacted JSON (`ERR_INTERCHANGE_FILE`, `local_execution_authorized: false`, exit 1).

---

## 3. Regression Tests Added (`pilots/interchange/tests/test_hardening_47f.py`)

Six new tests (all passing in `9.59s` standalone and within the `51/51` suite):
1. `test_server_slow_drip_saturation_recovery_and_thread_start_failure`
2. `test_server_bounded_http_parsing_auth_fail_limiter_and_redaction`
3. `test_client_slow_drip_malformed_headers_strict_index_and_float_config`
4. `test_outbox_locking_cap_race_same_digest_and_cleanup`
5. `test_store_sealed_row_defense_in_depth_cas_guards_and_symlink_db`
6. `test_verifier_subprocess_bounds_schema_timeout_world_writable_and_cli_errors`

---

## 4. Full Phase 47F Qualification Results

Environment: macOS `26.7.4` (`arm64`, UID `501`), isolated Python `3.11.14` venv, Node `v24.3.0`, Rust/Cargo `1.93.1`, CMake `4.2.3`. All temporary venvs, wheelhouse, verifier roots, CMake builds, `build/` symlink, and demo scratch directory were removed cleanly.

| Check | Result | Notes |
| --- | --- | --- |
| Dual separate `ailee-verify 1.1.0` offline-locked installs (`env -i PATH=''`) | **43/43 each** | Both `verify-a` and `verify-b` passed `conformance/v1` |
| Wheelhouse non-editable out-of-checkout `ailee-interop` (`PYTHONPATH` unset) | **43/43** | Verified imported from venv `site-packages` (`pip wheel --no-build-isolation --no-deps`, `--no-index --no-deps --force-reinstall`; `cryptography>=48.0.0` pre-installed in venv) |
| Interchange deterministic vectors (`pilots.interchange.vectors`) | **31 verified** | `manifest_sha256: d501e90e05f913e91b8cf6fb8d3d523d1ac51b5cbbdc24130d609c1ee7e38da6` |
| Expanded interchange pytest (`pilots/interchange/tests`, 47A–47F) | **51 passed, 0 skipped** (`51.53s`) | Includes live loopback ARP API test and all 6 new 47F regression tests |
| Optimized mode (`python -B -O`) | **PASS** | `operator-provision` succeeded; `measure_47d` refused under `-O` as designed |
| v46 pilot & API pytest (`execution_history` + `runtime_execution`) | **192 passed, 0 skipped** (`86.67s`) | Unchanged v46 baseline |
| Rust `ailee-verify 1.1.0` debug (`--offline --locked`) | **46 passed, 0 failed** | 7 lib, 0 bin, 27 adversarial, 10 `execution_history`, 2 `history_matrix`, 0 doc |
| Rust `ailee-verify 1.1.0` release (`--offline --locked --release`) | **46 passed, 0 failed** | Same breakdown |
| `sh pilots/execution_history/demo.sh` | **4 PASS**, exit 0 | Unchanged v46 demo |
| `sh pilots/interchange/demo_47e.sh` | **9 PASS**, exit 0 | Disposable scratch dir deleted immediately after run |
| `bash scripts/check-metadata.sh` | **PASS** | All version numbers match `46.0.0` |
| `sdk/ailee-interop/tests` | **16 passed** (`1.42s`) | Unchanged SDK |
| Offline CMake + CTest (`CARGO_NET_OFFLINE=true`, `-DBUILD_TESTS=ON`) | **19/19 passed** (`4.95s`) | Note: first run omitted `-DBUILD_TESTS=ON`; re-run cleanly with `-DBUILD_TESTS=ON` (compatibility FFI, libp2p stub, real ZK unavailable) |
| Full repository pytest (with temp `build/` symlink, removed on exit) | **171 passed, 13 subtests passed, 1 warning** (`24.68s`) | Existing Pydantic class-based `config` deprecation warning; 0 failures, 0 skips |
| Error-matrix parity (`pilots/interchange/*.py` vs `INTEROP_EVIDENCE_PACK_47E.md`) | **45/45 exact match** | `missing_from_doc=[]`, `extra_in_doc=[]` |
| Workflow YAML and permissions | Syntax and permissions only | The 43-character setup-python reference did not resolve. The macOS 14 image had retired. No hosted job ran. |
| `git diff --check d7f0330 49eb2eb` and frozen paths | **Exit 2** for a new blank line at EOF in `pilots/interchange/tests/test_transport.py:940`. Frozen diff empty. | `spec/v1`, `conformance/v1`, `vcp`, `**/*v45*`, `sdk/ailee-verify`, `sdk/ailee-interop`, `pilots/execution_history`, `pilots/runtime_execution`, `api`, `CMakeLists.txt`, `pyproject.toml`, `package.json`, `package-lock.json`, `.github/workflows/execution-history.yml` untouched |

---

## 5. Unresolved Risks & Explicit Limitations

1. **OpenSSL path-based TLS loading TOCTOU**: Python's `ssl.SSLContext.load_verify_locations` and `load_cert_chain` accept filesystem paths rather than open file descriptors, leaving a narrow local TOCTOU window between `read_regular_file` permission checks and OpenSSL opening the files.
2. **Whole-host rollback**: restoring an older consistent snapshot of *both* `peer_store.db` and `store.key` remains outside local cryptographic defense. Local signatures alone do not prove freshness or global non-equivocation.
3. **Fresh unwitnessed recipients**: a recipient with no prior retained checkpoint cannot detect an older valid prefix, withheld suffix, or unseen fork without pinned witness/anchor policy.
4. **Same-host UID `501` custody overlap**: all local tests and demos execute on one macOS host under one UID; separate directories, keys, and copied verifier binaries are qualification evidence only, not proof of independent human/organizational administration.
5. The 47F workflow received only local YAML checks. [47G](QUALIFICATION_47G.md) corrects the action reference, runner and path coverage. Hosted CI remains unverified.
6. **External dependencies & scope**: application-level rate/deadline/header bounds do not replace production reverse-proxy/network DoS controls; independent replay remains limited to the two fixed 41-byte `i32` Wasm modules (`add`, `mul`); no discovery, gossip, consensus, arbitrary Wasm, automated key rotation, live Bitcoin finality, or peer-authorized execution is implemented or claimed.
7. **Non-blocking note on `test_transport.py`**: `MockHandler` was updated to emit `HTTP/1.1` (`protocol_version = "HTTP/1.1"`) because the transport contract strictly mandates HTTP/1.1. No expected security failure codes were weakened.

---

## 6. Handoff for Independent DOT / Astra Review

1. Inspect commits `b887166`, `20ed271`, `fb38175`, `1fe8d12`, `8a918f4`, `abfdadf`, `9e7242e`, `5695ef7`, and the Phase 47F docs commit on `feature/v47-interoperability` relative to `d7f0330`.
2. Independently review `pilots/interchange/transport.py` (absolute deadline math, raw HTTP/1.1 state machine, `auth_fail_limiter`, `SSLEOFError` classification, `fcntl.flock` locking), `store.py` (`O_NOFOLLOW` + inode check, sealed-row re-validation), `importer.py` (bounded `Popen` reader + immediate kill + report cross-checks), and `cli.py`/`exporter.py` (redaction).
3. Repeat `sh pilots/interchange/demo_47e.sh` (9 `PASS` lines) and review [INTEROP_EVIDENCE_PACK_47E.md](INTEROP_EVIDENCE_PACK_47E.md) and [RELEASE_READINESS_47E.md](RELEASE_READINESS_47E.md).
4. After separate authorization, verify both workflows on the same head. The frozen execution-history workflow does not automatically run on interchange-only changes. Follow the [47G workflow notes](QUALIFICATION_47G.md).
