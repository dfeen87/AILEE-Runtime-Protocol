# AILEE Runtime Protocol v47D — Adversarial Qualification Record

Status: **Phase 47D local qualification complete on `feature/v47-interoperability` for Don and DOT review. Phase 47E (release version bump to `47.0.0`, release packaging, PR/merge) has not been started. No push, PR, merge, tag, release, package publication, deployment, external outreach, or mainnet use has occurred.**

Baseline: `d7f0330` (PR #276, `ailee-verify 1.1.0`, containing ARP `v46.0.0` merge commit `a359fde`).
Prior v47 checkpoints: `b887166` (47A), `20ed271` (47B), `fb38175` (47C).

---

## 1. Environment & Administration/Custody Disclosure

- **Host**: macOS `26.7.4` (build `25G429`), `arm64`, single user `uid=501(donfeeney)`, `docker=not-running`.
- **Toolchain**: Python `3.11.14` (isolated temp venv from `pyproject.toml` + `sdk/ailee-interop` + `pyyaml`), Node `v24.3.0`, Rust `1.93.1`, CMake `4.2.3`, OpenSSL `3.6.2`.
- **Isolation exercised**: two separate OS process setups with distinct `HOME`, `TMPDIR`, role keys, `local_state.db`, persistent `witness/` subprocesses, `peer_store.db` + `store.key`, `outbox/`, TLS 1.3 mTLS CA/server/client certs + SPKI pins + bearer files, and **two separate offline-locked `ailee-verify 1.1.0` installations** (`$REG/install-a/bin/ailee-verify` and `$REG/install-b/bin/ailee-verify`).
- **Explicit custody overlap**: both operators ran on the **same physical machine under the same UID (`501`)**. Administrative and custody overlap is **not** eliminated. Even separate hosts alone would not prove independent human/organizational administration; inviting a willing external third-party operator to execute the published guide remains a separate milestone awaiting Don's authorization.

---

## 2. Adversarial Matrix Verified (47A–47D, `45/45` passed)

| Scenario | Verified Outcome |
| --- | --- |
| Bidirectional A ↔ B exchange over TLS 1.3 mTLS + SPKI + bearer with separate `HOME`/`TMPDIR`/verifiers | Passed (`add` + `mul` both directions, offline import after peer server shutdown, `local_execution_authorized: false`, `independence_proven: false`) |
| Equivocating peer presenting `H_alpha` and valid fork `H_beta` | Retained Recipient **B** rejects `H_beta` (`ERR_HISTORY_FORK`). Fresh unwitnessed Recipient **C** accepts `H_beta` (`retained_relation: "unpinned"`, `complete_through_retained_head: false`, `history_complete: false`, `global_non_equivocation: false`). Persistent witness **W** refuses `H_beta` (`WITNESS_FORK`); witness-requiring Recipient **D** refuses unwitnessed `H_beta` (`ERR_INTERCHANGE_WITNESS_REQUIRED`) and `H_alpha`-witnessed `H_beta` (`ERR_INTERCHANGE_WITNESS_INVALID`). |
| Truncation with corrected head | Event 1 dropped with recomputed `head` -> `ERR_HISTORY_INVALID`. Re-sequenced valid 1-event history with event 2's call -> `ERR_HISTORY_ROLLBACK` against retained count 2. |
| Cross-profile substitution over valid mTLS HTTPS | `single-add` package claiming `catalog-v1` pin -> `ERR_INTERCHANGE_PROFILE_MISMATCH`. |
| Signed false outputs (witnessed & unwitnessed) | Fetched over valid mTLS HTTPS -> `ERR_REPLAY_OUTPUT_MISMATCH` at offline import. |
| Absent / stale / wrong-key / overlapping witness | `ERR_INTERCHANGE_WITNESS_REQUIRED`, `ERR_INTERCHANGE_WITNESS_INVALID`, `ERR_SIGNATURE_INVALID`, `ERR_INTERCHANGE_ROLE_OVERLAP`. |
| Unknown trust & trust substitution | `ERR_INTERCHANGE_UNKNOWN_PEER`, `ERR_INTERCHANGE_TRUST_MISMATCH`. |
| Peer goes offline then recovers | Bounded retry fails closed (`ERR_TRANSPORT_UNAVAILABLE`, no partial output); succeeds once peer restarts; offline import succeeds after shutdown. |
| Producer hold & corrupt witness/peer store | Unavailable Node preserves `UNRESOLVED_HOLD` without leaking held grant; corrupt `witness.db` fails `INVALID_SIGNATURE`; corrupt/missing `peer_store.db` fails closed without resetting. |
| Restart & concurrency & interrupted persistence | Multi-process fork/extension/same-head-conflict races, concurrent duplicates, pre-/post-commit crashes, interrupted export cleanup, and live loopback ARP A↔B cross-execution `403` refusal all passed. |
| Transport framing, TLS 1.2 downgrade, SPKI bearer guard, rate limit, rotation | TLS 1.2 rejected; SPKI mismatch prevents sending bearer token; `401` not retried; transient `503` retried within bound; `302`/chunked/oversized/bad-`Content-Type`/tampered/truncated rejected; `429` rate limit enforced; manual rotation keeps old trust history isolated. |

---

## 3. Bounded Local Measurements (`python3 -B -m pilots.interchange.measure_47d`)

Single-host macOS `26.7.4` `arm64`, Python `3.11.14`, Node `24.3.0`, Rust `1.93.1`. These are **bounded local loopback samples, not production throughput, percentiles, or SLA guarantees**.

Package sizes (witnessed `catalog-v1`):
- 1 event: `3,273` bytes
- 2 events: `4,103` bytes
- 16 events (max bounded history): `15,723` bytes

| Operation (16-event witnessed catalog, `n=5` except initial import `n=1`) | Run 1 min / median / max (ms) | Run 2 min / median / max (ms) |
| --- | --- | --- |
| `export` CLI (from durable `local_state.db`) | `115.391 / 120.023 / 124.951` | `113.318 / 114.365 / 120.206` |
| TLS 1.3 mTLS + SPKI + bearer HTTPS fetch (`15,723 B`) | `4.540 / 4.850 / 8.555` | `4.842 / 5.019 / 8.321` |
| Offline `import` CLI (initial) | `157.638` | `148.936` |
| Offline `import` CLI (duplicate re-auth + replay) | `111.480 / 116.800 / 119.971` | `109.106 / 110.703 / 114.257` |
| Standalone `ailee-verify` replay (`env -i PATH=''`) | `5.014 / 5.204 / 6.087` | `4.625 / 4.872 / 5.560` |

`python3 -B -O -m pilots.interchange.measure_47d` exited non-zero as expected (`RuntimeError: run without Python -O`).

---

## 4. Full Qualification Gate Results (`exit 0`, zero failures, zero skips)

| Gate | Command / Scope | Result |
| --- | --- | --- |
| Wheelhouse offline SDK install | `pip wheel` into temp dir, then fresh venv `pip install --no-index --find-links "$REG/wheelhouse" ailee-interop`; out-of-checkout `env -u PYTHONPATH ailee-interop conformance --conformance-dir conformance/v1` | **43 passed, 0 failed** *(note: dependencies were initially wheeled from PyPI into the temp wheelhouse, then installed strictly offline with `--no-index`)* |
| Two separate offline `ailee-verify 1.1.0` installs | `cargo +1.93.1 install --offline --locked --path sdk/ailee-verify --root "$REG/install-{a,b}"`; each ran `env -i PATH='' .../ailee-verify conformance --conformance-dir conformance/v1` | **43 passed, 0 failed** on both `install-a` and `install-b` |
| Read-only CI workflow | `.github/workflows/interchange-v47.yml` (`yaml.safe_load`, `permissions == {"contents": "read"}`, pinned action SHAs) | Validated locally; **hosted CI has not run** (no push/PR performed) |
| Phase 47A–47D suite | `pytest -o addopts='' -q -rs -p no:cacheprovider pilots/interchange/tests` | **45 passed, 0 skipped** (`87.48s`) |
| Phase 47A vector determinism | `python -B -m pilots.interchange.vectors` | **31 vectors verified** (`manifest_sha256: d501e90e05f913e91b8cf6fb8d3d523d1ac51b5cbbdc24130d609c1ee7e38da6`) |
| Full v46 pilot/API suite | `pytest -o addopts='' -q -rs -p no:cacheprovider pilots/execution_history/tests pilots/runtime_execution/tests` | **192 passed, 0 skipped** (`68.70s`) |
| Rust `ailee-verify` tests (debug & release) | `cargo +1.93.1 test --offline --locked [--release] --manifest-path sdk/ailee-verify/Cargo.toml` | **46 passed each** (7 lib, 0 bin, 27 adversarial, 10 `execution_history`, 2 `history_matrix`, 0 doc) |
| Legacy offline demo | `sh pilots/execution_history/demo.sh` | **4 PASS lines**, exit 0 |
| Metadata check | `bash scripts/check-metadata.sh` | PASSED (`46.0.0`) |
| Frozen/unchanged diff vs `d7f0330` | `spec/v1 conformance/v1 vcp **/*v45* sdk/ailee-verify sdk/ailee-interop pilots/execution_history pilots/runtime_execution api CMakeLists.txt pyproject.toml package.json package-lock.json .github/workflows/execution-history.yml` | **empty** (`exit 0`) |
| Offline CMake + CTest | `CARGO_NET_OFFLINE=true cmake -S . -B "$REG/cmake" -DBUILD_TESTS=ON`; `ctest --output-on-failure --timeout 120 -j 2` | **19/19 passed** (`3.13s`; compatibility FFI, libp2p stub, real ZK unavailable) |
| Full repository pytest | `pytest -o addopts='' -q -ra -p no:cacheprovider` (with temp `build/` aliases removed on EXIT) | **171 passed, 13 subtests passed, 2 existing warnings, 0 skipped** (`26.87s`; Starlette `httpx` and Pydantic class-based `config` deprecations) |
| Python SDK tests | `pytest -o addopts='' -q -rs -p no:cacheprovider sdk/ailee-interop/tests` | **16 passed** (`1.56s`) |

No failures occurred during the Phase 47D qualification run.

---

## 5. Remaining Gaps & Next Phase

- **Hosted CI**: `.github/workflows/interchange-v47.yml` is validated locally only; hosted execution awaits Don's push/PR decision.
- **Separate hosts & external operator**: both operators executed on one macOS host under UID `501`. Running across separate physical hosts and inviting an independent external operator remain pending Don's authorization.
- **Non-claims unchanged**: no claims of administrative independence, arbitrary Wasm, native WasmEdge execution, physical/historical execution proof, ZK proofs, exact wall-clock time, global non-equivocation, automated key rotation, live Bitcoin finality, or production throughput/SLAs.
- **Exact next phase** (only after Don and DOT review 47A–47D): **Phase 47E — Documentation, evidence pack, and release** (including personally reproduced two-direction demonstration by Don with DOT as reviewer, and version bump to `47.0.0` only when all gates close).
