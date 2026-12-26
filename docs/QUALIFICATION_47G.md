# Phase 47G local qualification

Phase 47G corrects the independent review findings on `feature/v47-interoperability`. This record supersedes the readiness and range-check claims in [47F](QUALIFICATION_47F.md).

| Revision | Git commit |
| --- | --- |
| Released baseline | `d7f03301413f471ae065f652c08ce0129e254313` |
| Reviewed implementation | `49eb2ebadb4079546f32c60edc792182e7e43619` |
| Before, with only the new tests added | `fc54b0ae82fbe208a913d498592686d417d96a76` |
| After, including runtime and workflow corrections | `1afe6bd78a17d1aff656751caa58ba80911259df` |

## Reproducing the comparison

Use a disposable checkout of each of the last two commits with Python 3.11, the workflow prerequisites, Node 24 and an absolute `AILEE_VERIFY_BIN` pointing to the locked 1.1.0 verifier. Run from the repository root.

```sh
export PYTHONPATH="$PWD:$PWD/sdk/ailee-interop"
python -B -m pytest -o addopts='' -vv -s --tb=short -p no:cacheprovider pilots/interchange/tests/test_*_47g.py
```

The three test files were identical across both runs. The before run exited 1 with **39 failed and 13 passed in 7.75 s**. Four failures exercised a missing deadline argument. Two separate handler tests reproduced the actual wait. The after run exited 0 with **52 passed in 9.43 s**. Counts include parameterized cases and controls.

| Check under `pilots/interchange/` | Before | After |
| --- | --- | --- |
| `store.py` transaction ownership | A second thread inspecting, reading a snapshot, entering a transaction or registering local trust released an active writer's SQLite locks. An independent process acquired a write transaction in all four cases. | SQLite owns the descriptors. Metadata checks use `lstat` and recheck identity after connect and after `BEGIN IMMEDIATE`. The probe reported `SQLITE_BUSY` before and during overlap and acquired only after release. |
| `transport.py` absolute deadline | With a 500 ms budget and a real 900 ms exclusive lock, the index and package handlers took 905.65 and 905.59 ms. | Nonblocking shared and exclusive acquisition retries use the remaining monotonic budget. The handlers took 500.33 and 500.95 ms, sent no late response, released the slot and served the next request. Index scans check the budget between entries. |
| `importer.py` verifier lifecycle | Failing either reader startup leaked resources. Successful exit could mask a pipe error. | Startup faults on either reader in the helper and CLI reaped the child, closed both pipes and left no reader alive. The CLI retained row version zero. Failed stdout or stderr reads return `ERR_INTERCHANGE_VERIFIER_BIN`. |
| `cli.py` operator preflight | Invalid output arguments could advance execution before the CLI rejected the command. | Six invalid output combinations on both profiles preserved journal and witness database bytes. Reusing the nonce with valid output produced exactly one event. A later publication failure signals `execution_committed: true`. |
| `transport.py` staged publication | Process exits immediately before or after linking blocked restaging. | Readers leave residue alone. Under the exclusive lock, explicit same-package restaging recovers either complete cut point to one valid singly linked file. Ambiguous files remain untouched. See [recovery limits](INTERCHANGE_TRANSPORT_47C.md#23-phase-47g-recovery). |
| `contract.py` and `store.py` persistence | Injected directory `EIO` returned success. A temporary-name collision could delete another file. | Real sync errors propagate, retry rechecks durability, and failed creation leaves the other file in place. Only explicit unsupported directory sync errors are tolerated. |
| Fetch diagnostics | A missing parent looked like an existing destination. | File and HTTPS fetch return `ERR_INTERCHANGE_FILE` for this error. A concurrent winner stays intact and returns `ERR_TRANSPORT_EXISTS`. |

The deadline tests supplied a simulated authenticated connection and a real directory lock. The HTTPS output fault tests substituted the response. Separate live loopback tests and both demo runs used real TLS. The before/after SQLite commit controls recovered at version 0 or 1, then converged on version 1 with two retained events. Local and peer key overlap was rejected in either registration order. Import and duplicate delivery preserved the recipient's own local trust and execution database.

## Qualification on the corrected code

The local environment was macOS 26.7.4 arm64, Python 3.11.14, SQLite 3.55.0, Node v24.3.0, Rust 1.93.1 and CMake 4.2.3. All tests used disposable data. Run the Python suites with `python -B -m pytest -o addopts='' -q -p no:cacheprovider` and the paths below. Omit the paths to use the repository's root test selection.

| Check | Observed result |
| --- | --- |
| `pilots/interchange/tests` with `--ignore-glob='*_47g.py'` | 51 passed in 59.24s |
| `pilots/interchange/tests` including 47G | 103 passed in 68.72s (0:01:08) |
| `pilots/execution_history/tests pilots/runtime_execution/tests` | 192 passed in 89.02s (0:01:29) |
| `sdk/ailee-interop/tests` | 16 passed in 1.54s |
| Root pytest with the built node | 171 passed, 1 warning, 13 subtests passed in 27.57s. Existing Pydantic config deprecation. |
| Offline CMake build with `-DBUILD_TESTS=ON` and CTest | 19/19 in 6.86 s. Compatibility FFI and libp2p stub. Real ZK unavailable. |
| Locked offline Rust tests in debug and release | 46 passed in each configuration |
| Two separately installed offline Rust verifiers with empty PATH and a non-editable Python wheel outside the checkout | 43/43 frozen conformance cases on each of the three runs |
| `python -B -m pilots.interchange.vectors` | 31 fixtures, manifest SHA-256 `d501e90e05f913e91b8cf6fb8d3d523d1ac51b5cbbdc24130d609c1ee7e38da6` |
| Separate import sweep, one fresh peer store per fixture | 4 accepted, 27 rejected with expected codes and unchanged store bytes |
| `python -B -m pilots.interchange.measure_47d` | Witnessed packages of 3,273, 4,103 and 15,723 bytes for 1, 2 and 16 events |
| Optimized Python | Provisioning succeeded. Measurement and demo correctly refused `-O`. |
| `sh pilots/execution_history/demo.sh` | 4 PASS |
| `sh pilots/interchange/demo_47e.sh` | 9 PASS on each of two runs, matching the [saved transcript](DEMO_TRANSCRIPT_47E.md) |
| Metadata and documentation | Runtime 46.0.0, verifier 1.1.0 and Python SDK 1.0.0 unchanged. All 45 error codes and the 7 envelope and 24 manifest field names matched. |

During heavy host load an earlier 47-case development run timed out once on a valid retry. The first 52-case before run included seven subprocess timeouts and the first full 103-case run had three subprocess timeouts. The comparison and full suite above were rerun with unchanged timeouts after interpreter latency recovered. Pytest also emitted a pytest-asyncio configuration deprecation at startup.

## Range integrity and workflow scope

`git diff --check d7f0330 49eb2eb` exited 2 at `pilots/interchange/tests/test_transport.py:940`. Phase 47G removes that blank line. The corrected range passes `git diff --check d7f0330 HEAD`. All 1,378 paths in the baseline retain their mode and Git object ID. The frozen protocol, vectors, released versions and execution-history workflow remain unchanged.

The v47 workflow uses the released workflow's 40-character action pins, including `actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065`. Its read-only matrix uses `ubuntu-22.04` and `macos-26`. Its PR filters cover all changed paths, including the demo transcript and readiness document. It runs the v46 pilot and SDK suites, frozen conformance, and both demos. The separate frozen execution-history workflow has no matching path in this change. A separate hosted result requires an authorized manual dispatch on the same revision.

These are local results on one machine under one user. Hosted CI and separate operator administration remain unverified. Process exits and injected errors do not simulate physical power loss. A userspace deadline bounds lock retries but cannot interrupt a stalled kernel filesystem operation. File identity checks assume trusted local custody of the private directory.
