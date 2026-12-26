# Phase 6 — partial checkpoint, not qualified

Worktree: `/Users/donfeeney/ailee-runtime-verifiable-phase6`
Branch: `feature/runtime-verifiable-execution`
Base: `17d6bccdd8f9871f9b30f5b83aeb0aa213b426f3`
Implementation checkpoints: `da0d5f2` and `7ed48c9`.

These commits add only a bounded add/multiply Python/Node scaffold and a
test-only Rust interpreter. The scaffold's allowlist is caller supplied
and is not ARP authorization. The Rust code is compiled only for tests.
There is no Phase 6 runtime API or CLI to validate, and no new execution
history or verified receipt is produced. Do not use this as evidence.

From the worktree root, these checks ran locally:
- `python3 -m pytest -o addopts='' -q pilots/runtime_execution/tests` — 16 passed.
- `PYTHONPATH=sdk/ailee-interop python3 -m pytest -o addopts='' -q pilots/execution_history/tests pilots/runtime_execution/tests` — 137 passed.
- `cargo test --offline --manifest-path sdk/ailee-verify/Cargo.toml` — 44 passed (7 unit, 27 adversarial, 8 history, 2 matrix).
- `git diff --name-only 17d6bccdd8f9871f9b30f5b83aeb0aa213b426f3..HEAD` showed only the scaffold and test-only Rust files. `spec/v1` has no diff.

These checks do not qualify the requested integrated system. The initial
Rust scaffold test exposed an instruction-offset and a copied digest error;
both were fixed before the passing run.

Still missing: authenticated binding of module/input to ARP authorization;
durable pre-execution reservation and fail-closed restart/retry; integration
with execution and receipt interfaces; authenticated multi-module history and
independently selected authority/history pins; signed false-output, tampering,
fork and witness tests; end-to-end demo; benchmark; native, cross-language,
frozen-conformance and independent offline-installation regressions. No claim
is made about simulated task completion, historical host execution, proof
capabilities, exact timing or global non-equivocation.

No merge, tag, publication, deployment or mainnet action was performed.
This checkpoint is not ready for a PR or Phase 6 acceptance.

## Working tree vertical slice (unqualified)
On top of 95394f8, an uncommitted default-off ARP router delegates signed
grants to the existing execution-history dispatcher. Its server-side scope and
policy pin the add artifact digest; input and policy digest are signed. The
service checks private state and loads trust pins at startup. These changes are
a prototype, not an accepted or deployed execution service.

Local checks from the worktree:
- `export VERIFY_ROOT=$(mktemp -d); echo "$VERIFY_ROOT"; cargo +1.93.1 install --offline --locked --path sdk/ailee-verify --root "$VERIFY_ROOT"`: installed ailee-verify 1.0.1 in a temporary root.
- `AILEE_VERIFY_BIN="$VERIFY_ROOT/bin/ailee-verify" PYTHONPATH=sdk/ailee-interop python3 -m pytest -o addopts='' -q pilots/execution_history/tests pilots/runtime_execution/tests --ignore=pilots/runtime_execution/tests/test_api_e2e.py`: 141 passed in 19.12s.
- `python3 -m py_compile pilots/runtime_execution/tests/{api_server,test_api_e2e}.py`: passed.
- `PYTHONPATH=sdk/ailee-interop python3 -m pytest -o addopts='' -q pilots/runtime_execution/tests/test_api_e2e.py -k default_off`: 1 failed, 5 deselected; the child could not import uvicorn. No API acceptance claim follows.
- `git diff 95394f8 -- spec/v1`: empty.

The real-loopback API tests are written but unqualified. Install the repo's
API dependencies in an isolated environment, run and fix those tests, and
independently review the implementation before treating the first gate as
passed. In particular, API submission, two-process operation, replay,
conflict, restart/hold, and signed-false-output checks remain unverified here.
No catalog expansion or authenticated Rust interpreter integration has been
done after 95394f8. Native WasmEdge execution remains fail-closed. No push,
PR, merge, release, or live deployment was performed.
Qualification re-run (working tree): `AILEE_VERIFY_BIN="$VERIFY_ROOT/bin/ailee-verify" PYTHONPATH=sdk/ailee-interop "$API_VENV/bin/python" -m pytest -o addopts='' -q pilots/execution_history/tests pilots/runtime_execution/tests` returned **147 passed in 30.27s**. The API E2E tests use two independent server processes and the independently installed offline Rust CLI; the durable export assertion was included. This is a test result, not production qualification.

## Add-only API test checkpoint (supersedes the unexecuted-test note above)
In the approved isolated Python 3.11 environment, with an independently installed offline CLI (`cargo +1.93.1 install --offline --locked --path sdk/ailee-verify --root "$VERIFY_ROOT"`), the following ran from the worktree root:
- `AILEE_VERIFY_BIN="$VERIFY_ROOT/bin/ailee-verify" PYTHONPATH=sdk/ailee-interop "$API_VENV/bin/python" -m pytest -o addopts='' -q pilots/runtime_execution/tests/test_api_e2e.py` — 6 passed in 11.48s.
- `AILEE_VERIFY_BIN="$VERIFY_ROOT/bin/ailee-verify" PYTHONPATH=sdk/ailee-interop "$API_VENV/bin/python" -m pytest -o addopts='' -q pilots/execution_history/tests pilots/runtime_execution/tests` — 148 passed in 30.20s.
- `PYTHONPATH=sdk/ailee-interop python3 -m pytest -o addopts='' -q pilots/runtime_execution/tests/test_api_service.py -k symlink` — 1 passed, 4 deselected in 0.11s.
- `git diff 95394f8 -- spec/v1` — empty.
The loopback tests launch two independent ARP processes with the same protected durable journal and server-selected trust pin. They exercise default-off behavior, missing/wrong bearer keys, invalid signatures, correctly signed wrong policy and extra caller allowlist, committed add, idempotent replay, conflicting nonce, canonical durable-history export and installed CLI replay. Each process is also targeted for post-reservation crash/restart and for a test-only correctly signed false output; CLI replay rejects the latter with `ERR_REPLAY_OUTPUT_MISMATCH`.
This is a local add-only test checkpoint, not acceptance of Phase 6 or a production deployment. It assumes protected local state and coordinated processes on a filesystem supporting the SQLite locking/durability model; rollback or replacement of that state is not prevented by a local signature. Restart preserves an unresolved hold rather than resolving or retrying it. The authenticated versioned add/multiply catalog, per-event module digest, Rust experimental interpreter integration, and repeated multi-module E2E matrix remain unfinished. Native WasmEdge execution remains fail-closed. No push, PR, merge, release or live deployment was performed.

## Unwired versioned catalog prototype (not qualified)
The working tree now includes a separate versioned add/multiply policy, per-grant and per-receipt module digest binding, pinned offline trust provisioning, and a catalog journal using the existing sealed reservation and bounded-worker primitives. It is not wired into the API or the authenticated Rust verifier. This prototype is not an end-to-end result, and must not be used as execution authority yet.
After extracting the legacy bounded worker helper, `AILEE_VERIFY_BIN="$VERIFY_ROOT/bin/ailee-verify" PYTHONPATH=sdk/ailee-interop "$API_VENV/bin/python" -m pytest -o addopts='' -q pilots/execution_history/tests pilots/runtime_execution/tests` passed 152 tests in 30.16s. This includes four new auth-profile/journal unit tests. After that run, `PYTHONPATH=sdk/ailee-interop python3 -m pytest -o addopts='' -q pilots/runtime_execution/tests/test_catalog_operator.py` passed 1 test in 0.06s. The latter was not part of the 152-test run.
Remaining: independently reconstruct and pin the versioned policy in Rust; authenticate the entire multi-module history before replay with the independent interpreter; connect only server-selected catalog trust and protected state to the API; repeat the two-process API, export, replay/conflict, unauthorized, crash/restart and signed-false-output tests with a newly independently installed CLI; rerun compatibility and frozen-artifact checks. Native WasmEdge remains fail-closed. No deployment or release is authorized until Don and DOT verify the complete path.

## Working-tree catalog API checkpoint (supersedes the unwired note)

The opt-in ARP router now selects `single-add` by default or `catalog-v1` from server configuration, not from the caller. The catalog path uses a distinct pinned trust version and a root-signed versioned policy for the exact add and multiply byte strings. Issuer-signed grants bind the module digest, exact input and policy; executor-signed receipts repeat the digest. The catalog journal reuses the sealed SQLite reservation/commit primitives and leaves ambiguous dispatches held. The Rust operator verifier reconstructs the pinned policy and authenticates the complete history before independently interpreting the selected pinned module. Legacy trust remains a separate path.

Local commands/results from the repository root (Python 3.11 isolated venv with the approved `requirements.txt` and pytest; Node used for execution):
- `export VERIFY_V2_ROOT=$(mktemp -d); cargo +1.93.1 install --offline --locked --path sdk/ailee-verify --root "$VERIFY_V2_ROOT"`: installed a separate `ailee-verify` 1.0.1 binary from this working tree.
- `AILEE_VERIFY_BIN="$VERIFY_V2_ROOT/bin/ailee-verify" PYTHONPATH=sdk/ailee-interop "$API_VENV/bin/python" -m pytest -o addopts='' -q pilots/execution_history/tests pilots/runtime_execution/tests`: 163 passed in 51.68s. This run predates the additional catalog default-off test below.
- `cargo +1.93.1 test --offline --locked --manifest-path sdk/ailee-verify/Cargo.toml`: 7 library, 27 adversarial, 8 execution-history and 2 history-matrix tests passed; 0 doc tests.
- `PYTHONPATH=sdk/ailee-interop python3 -m pytest -o addopts='' -q sdk/ailee-interop/tests`: 16 passed in 1.62s.
- `git diff --check`: exit 0 for tracked changes; `git diff --quiet 95394f8 -- spec/v1`: exit 0 (no frozen spec/v1 diff).
- `cargo +1.93.1 fmt --manifest-path sdk/ailee-verify/Cargo.toml -- --check`: exit 1, with widespread formatting differences including unchanged `src/bitcoin.rs`; broad formatting was not applied. This is not a passing formatting check.

The first catalog API run had 2 failures and 8 passes: unsupported signed module digests were rejected with 503 rather than the expected 403. The router mapping was corrected to reject those grants as 403; the two-process subset then passed 2/2. The 163-test run includes the corrected path and additional verifier refusal checks for a tampered artifact and a correctly signed receipt with a mismatched module digest.

The loopback tests use two independent ARP processes sharing the protected state and server-selected pins. They alternate which process executes each module, compare exported durable canonical history to the API bundle, and invoke the separately installed Rust CLI. They cover missing/wrong bearer credentials, invalid signatures, signed wrong policy, unknown module and caller allowlist, replay and conflicting nonce; both processes are independently faulted after reservation for each module, followed by restart and persistent hold checks. A test-only worker fault signs false output for each module/process; Rust replay rejects it with `ERR_REPLAY_OUTPUT_MISMATCH`.

This is a local bounded fixture checkpoint, not production qualification or proof of historical execution. Only the two exact no-import i32 modules are supported, not arbitrary Wasm. The state directory/key and SQLite locking remain trusted local prerequisites; signed snapshots alone do not prevent filesystem rollback or replacement. No general hostile-process isolation, key-management service, operational recovery procedure, production load test or external security review is supplied. Catalog provisioning/export here are exercised through local Python helpers, not a polished operator CLI. Full repository regression was not run. Native WasmEdge execution remains fail-closed and is not claimed supported. Changes remain uncommitted on `feature/runtime-verifiable-execution` at HEAD `95394f8`; no push, PR, merge, release or live deployment has occurred. Don and DOT must verify the entire path before those actions.

Additional setup/result:
- `export API_VENV=$(mktemp -d); echo "$API_VENV"; /opt/homebrew/bin/python3.11 -m venv "$API_VENV" && "$API_VENV/bin/python" -m pip install -r requirements.txt pytest`: succeeded using cached PyPI wheels, with the user's approval.
- After adding the catalog default-off case, `AILEE_VERIFY_BIN="$VERIFY_V2_ROOT/bin/ailee-verify" PYTHONPATH=sdk/ailee-interop "$API_VENV/bin/python" -m pytest -o addopts='' -q pilots/runtime_execution/tests/test_catalog_api_e2e.py`: 11 passed in 23.08s.
- After adding two concurrent same-grant cases, the same command with `-k concurrent`: 2 passed, 11 deselected in 3.96s. Each module was submitted simultaneously to two server processes; successful results converged to one committed event and both processes returned the same bundle on retry. This observation does not prove general exactly-once execution under all failures.

## Phase 6 integration checkpoint — incomplete

The security review is not complete and this is not a release qualification. The opt-in path remains default-off and native WasmEdge remains fail-closed. See `QUALIFICATION_PHASE6.md` for threat boundaries and the disposable test-driven demo. Signatures are not proof of physical execution; synthetic anchor tests do not establish live Bitcoin finality.

A new mixed API history test uses real add and multiply receipts and the independently installed Rust CLI. It checks retained extension, rollback, stale-head truncation, a separate valid fork, independent witness-key validation and synthetic invalid anchor evidence. The witness is freshly signed in the test, not an independently persistent witness service. Initial run failed because the test expected `ERR_CHECKPOINT_WITNESS` for a wrong key; the verifier correctly returned `ERR_SIGNATURE_INVALID`. After correcting that expectation, `AILEE_VERIFY_BIN="$VERIFY_V2_ROOT/bin/ailee-verify" PYTHONPATH=.:sdk/ailee-interop "$API_VENV/bin/python" -m pytest -o addopts='' -q pilots/runtime_execution/tests/test_catalog_checkpoint_e2e.py` passed 1 in 3.11s.

The exact disposable demo commands in `QUALIFICATION_PHASE6.md` were run with the approved Python 3.11 venv: offline locked install of `ailee-verify` 1.0.1 in a fresh temporary root succeeded; the two named test files passed 14 in 28.99s and the exit trap removed that root. This is test-level loopback evidence, not a production operator procedure. The full pilot rerun with `AILEE_VERIFY_BIN="$VERIFY_V2_ROOT/bin/ailee-verify" PYTHONPATH=.:sdk/ailee-interop "$API_VENV/bin/python" -m pytest -o addopts='' -q pilots/execution_history/tests pilots/runtime_execution/tests` passed 167 in 59.46s.

Rust release: `cargo +1.93.1 test --offline --locked --release --manifest-path sdk/ailee-verify/Cargo.toml` passed 7 library, 27 adversarial, 8 execution-history, 2 matrix and 0 doc tests. The prior debug result and SDK result are recorded above. Python and independently installed Rust `conformance --conformance-dir conformance/v1` each passed 43/43. `git diff --exit-code 95394f8 -- spec/v1 conformance/v1 vcp ':(glob)**/v45*' sdk/ailee-verify/Cargo.toml sdk/ailee-verify/Cargo.lock sdk/ailee-interop/pyproject.toml` returned 0.

Native build used `CARGO_NET_OFFLINE=true cmake -S . -B "$REG_ROOT/cmake" -DBUILD_TESTS=ON -DCMAKE_RUNTIME_OUTPUT_DIRECTORY="$REG_ROOT/cmake/test-bin"` and `CARGO_NET_OFFLINE=true cmake --build "$REG_ROOT/cmake" -j 4`: both exited 0 with compiler warnings. `ctest --test-dir "$REG_ROOT/cmake" --output-on-failure` passed 19/19 in 4.55s. The first repository pytest run without native binaries failed 2, passed 161, skipped 8 and passed 13 subtests in 16.37s; both failures expected hardcoded `build/ailee_independence_audit` or `build/ailee_resilience_lab`. After the build, a temporary `build` symlink to `$REG_ROOT/cmake/test-bin` was created and removed by an exit trap; `AILEE_VERIFY_BIN="$VERIFY_V2_ROOT/bin/ailee-verify" AILEE_AUDIT_LOG_PATH="$REG_ROOT/audit2.log" PYTHONPATH=.:sdk/ailee-interop "$API_VENV/bin/python" -m pytest -o addopts='' -q` passed 170, skipped 1 and passed 13 subtests in 24.69s, with a Pydantic deprecation warning. The skip is being investigated, not treated as a pass.

Timings above are bounded local observations including process startup and testing, not latency distribution, load testing or production resource guarantees. Outstanding: finish systematic adversarial security review and fixes, identify the remaining repository skip, run bounded performance measurements and verify every gate before changing this status. No push, PR, merge, tag, publish, deployment or mainnet use.

Additional bounded observations (one sample, not a benchmark or production bound): `PYTHONPATH=sdk/ailee-interop /usr/bin/time -l "$API_VENV/bin/python" -m pytest -o addopts='' -q pilots/execution_history/tests/test_journal.py::test_bounded_history` passed 1 in 1.27s; time reported 1.48s real and 51,019,776 bytes maximum RSS. This legacy test fills 16 events and rejects the 17th; it is not a catalog API load test. `/usr/bin/time -l "$VERIFY_V2_ROOT/bin/ailee-verify" verify-execution-replay --qualification --bundle sdk/ailee-verify/tests/fixtures/execution-history-matrix-v1/max-events.cbor --history-id 0f1e2d3c4b5a69788796a5b4c3d2e1f0` matched replay for the public 16-event fixture, 0.00s at timer resolution and 3,342,336 bytes maximum RSS. It uses qualification keys, not operator authority. Repeat under controlled conditions before drawing performance conclusions.

The `-rs` repository rerun with the temporary binary symlink passed 170, skipped 1 and passed 13 subtests in 23.77s. The skip was `tests/test_l2_proof_boundary.py:62`: generated metadata was not in the binary output directory. This is distinct from the runtime test and was not counted as passed. A further rerun was started with the built L2 binary copied into the temporary CMake directory alongside its cache and metadata, with `AILEE_PROOF_BOUNDARY_BUILD_DIR="$REG_ROOT/cmake"` and an exit trap for both temporary links/copy.

Final repository rerun: with a fresh `build` symlink to `$REG_ROOT/cmake/test-bin`, `cp "$REG_ROOT/cmake/test-bin/ailee_l2_verify" "$REG_ROOT/cmake/ailee_l2_verify"`, and `AILEE_PROOF_BOUNDARY_BUILD_DIR="$REG_ROOT/cmake" AILEE_VERIFY_BIN="$VERIFY_V2_ROOT/bin/ailee-verify" AILEE_AUDIT_LOG_PATH="$REG_ROOT/audit4.log" PYTHONPATH=.:sdk/ailee-interop "$API_VENV/bin/python" -m pytest -o addopts='' -q -rs`, the result was 171 passed, 13 subtests passed, 1 Pydantic warning, no skips, in 23.51s. The exit trap removed the symlink and copied binary; their absence was checked. These build results do not establish real ZK verification or live-network properties.

`PYTHONPATH=sdk/ailee-interop "$API_VENV/bin/python" -m pytest -o addopts='' -q sdk/ailee-interop/tests` passed 16 in 1.55s. The same scoped frozen-artifact, package version and lockfile diff against `65cc4a9` as well as against `95394f8` returned 0. Documentation-only corrections replaced obsolete “unwired” descriptions in the catalog service and journal; they do not change behavior.

## Additional secret-handling review — incomplete

The shared API authentication code logged prefixes of generated and rejected bearer keys. `test_api_secret_logging.py` first failed on both fragments; after removing those log fields the same isolated Python 3.11 test passed (1 in 0.18s). Key values remain in server memory and environment, and logs/proxies outside this path have not been exhaustively reviewed. See `QUALIFICATION_PHASE6.md` for the worker-input and remaining confidentiality boundaries.

A worker change passes the bounded eight-byte input over stdin instead of argv. The initial `test_journal.py` run failed 1 and passed 20 because the fake child lacked stdin; the fake was updated without weakening the stdout EOF assertion. The combined journal/assertions/privacy run then passed 74 in 6.94s. `PYTHONPATH=sdk/ailee-interop python3 -m pytest -o addopts='' -q pilots/runtime_execution/tests/test_worker_input_privacy.py` subsequently passed 3 in 0.36s, covering argv exclusion, short/extra worker input and short/broken parent writes.

A full pilot rerun mistakenly used the older `$VERIFY_ROOT` CLI: 9 catalog API/checkpoint tests failed with `ERR_OPERATOR_TRUST` and 159 passed in 58.61s. The older installed binary predates catalog trust; rerun with `$VERIFY_V2_ROOT` is required. This failure is not silently counted as a pass. The systematic security review and qualification remain incomplete.
The corrected rerun, `AILEE_VERIFY_BIN="$VERIFY_V2_ROOT/bin/ailee-verify" PYTHONPATH=sdk/ailee-interop "$API_VENV/bin/python" -m pytest -o addopts='' -q pilots/execution_history/tests pilots/runtime_execution/tests`, passed 170 in 59.94s with the catalog-capable independently installed CLI. This does not erase the failed older-CLI run above. After that collection, the API log test was strengthened to use distinct generated and rejected prefixes; the isolated venv run passed 1 in 0.18s. An attempted isolated rerun from another shell with unset `$API_VENV` did not start (`/bin/python` absent); the successful rerun used the existing isolated Python 3.11 venv.

A further root `tests` rerun with the temporary build link and L2 verifier copy passed 171, including 13 subtests, with one Pydantic deprecation warning and no skips in 24.00s. Its exit trap removed the temporary link and copy. The evidence is still local and bounded; systematic security review, independent validation, and qualification remain incomplete.

## API error-boundary review — incomplete

Malformed canonical grant inputs were initially conflated with service unavailability: the initial targeted run of the two new API tests failed 3 in 2.87s when a valid CBOR empty map returned 503 instead of 403. The service now validates caller bytes and authorization against the fixed scope before dispatch, and separates subsequent journal/dispatch pilot errors from grant rejects. Conflict, hold and history-full remain 409; other post-boundary pilot errors are unavailable. The same bytes are revalidated in dispatch. This is an error-classification change, not recovery or rollback protection.

The initial boundary implementation normalized every grant error to INVALID_GRANT. A full pilot run using `AILEE_VERIFY_BIN="$VERIFY_V2_ROOT/bin/ailee-verify" PYTHONPATH=sdk/ailee-interop "$API_VENV/bin/python" -m pytest -o addopts='' -q pilots/execution_history/tests pilots/runtime_execution/tests` failed 1 and passed 173 in 62.98s: `test_unauthorized_grant_never_reserves` expected INVALID_SIGNATURE. Code was edited during that run; its result is not a clean final snapshot. The revision preserves existing mapped caller codes while normalizing otherwise unmapped grant validation errors; post-boundary failures remain separated.

After revision, the targeted command `PYTHONPATH=sdk/ailee-interop /var/folders/*/*/T/tmp.owe*/bin/python -m pytest -o addopts='' -q pilots/runtime_execution/tests/test_api_service.py pilots/runtime_execution/tests/test_api_e2e.py::test_malformed_grants_are_rejected_without_reservation pilots/runtime_execution/tests/test_api_e2e.py::test_single_corrupt_state_is_unavailable pilots/runtime_execution/tests/test_catalog_api_e2e.py::test_catalog_malformed_grants_and_corrupt_state_are_distinct` passed 12 in 7.28s using the isolated Python 3.11 venv. It covers malformed caller CBOR, no reservation, subsequent success, and truncated, non-map and bad-signature stored snapshots in both profiles. An earlier 6-case corrupt-state targeted run passed in 5.92s before the compatibility revision. The same complete pilot command was rerun after revision and passed 178 in 67.78s; broader security review and Phase 6 remain incomplete.

## Shared bearer comparison review — incomplete

A non-ASCII bearer value reached shared `api/auth.py` and raised `TypeError` in `hmac.compare_digest(str, str)`; a real loopback runtime request returned 500, not 401. This was an error-handling defect, not evidence of an authorization bypass. The shared comparison now encodes exact strings as UTF-8 with `surrogatepass` before `compare_digest`, without normalization. Operators should use generated high-entropy ASCII keys; transport/header decoding and logs outside this path remain separate concerns.

The targeted command was `AILEE_VERIFY_BIN="$VERIFY_V2_ROOT/bin/ailee-verify" PYTHONPATH=sdk/ailee-interop "$API_VENV/bin/python" -m pytest -o addopts='' -q pilots/runtime_execution/tests/test_api_secret_logging.py pilots/runtime_execution/tests/test_api_e2e.py::test_non_ascii_bearer_rejected_without_reservation`. Before the fix it failed 4 and passed 2 in 1.26s (three non-ASCII unit cases and the real API 500). After the fix, the first rerun passed 7 and failed 1 in 1.17s because the new test unpacked `_load` incorrectly; the corrected test passed 8 in 1.21s. The loopback test verifies 401 and no reservation; unit cases include exact matches, normalization-distinct strings and surrogate values. Security review and Phase 6 remain incomplete.

After the shared bearer change, the same final root regression command described above was repeated with the temporary build aliases and independently installed catalog CLI: 171 passed, 13 subtests passed, one Pydantic deprecation warning, no skips, in 23.75s. The trap removed the aliases and their absence was checked. This was a bounded local regression, not closure of the broader review.

The post-change full pilot/API command `AILEE_VERIFY_BIN="$VERIFY_V2_ROOT/bin/ailee-verify" PYTHONPATH=sdk/ailee-interop "$API_VENV/bin/python" -m pytest -o addopts='' -q pilots/execution_history/tests pilots/runtime_execution/tests` passed 185 in 67.95s. This includes the new shared-auth cases; Phase 6 remains incomplete.

## Bounded loopback measurements — Phase 6 still incomplete
The qualification-only `measure_phase6.py` uses fresh temporary role keys and durable state, two real loopback API processes, 16 sequential new requests (8 add and 8 multiply, balanced across the servers), and a duplicate sent to the other process after each commit. It checks each output and digest, byte-identical duplicate evidence, and independently replays the final 16-event history five times. Server/key setup and grant signing are excluded; new/duplicate timings cover the HTTP request through response, and replay includes bundle file and CLI startup. Cleanup occurs on normal exit and Python exceptions, not a guarantee after forced termination. This is a small serial local observation, not a load, scaling, hostile-host or production benchmark.

On macOS 26.7.4 arm64, Python 3.11.14, Node 24.3.0, with the independently offline-installed catalog CLI in `$VERIFY_V2_ROOT/bin/ailee-verify` and the isolated API venv, the exact final runs were:

```sh
PERF_DIR=$(mktemp -d); echo "Performance log directory: $PERF_DIR"
(set -o pipefail; AILEE_VERIFY_BIN="$VERIFY_V2_ROOT/bin/ailee-verify" PYTHONPATH=.:sdk/ailee-interop "$API_VENV/bin/python" -m pilots.runtime_execution.measure_phase6 2>&1 | tee "$PERF_DIR/run1.log")
(set -o pipefail; AILEE_VERIFY_BIN="$VERIFY_V2_ROOT/bin/ailee-verify" PYTHONPATH=.:sdk/ailee-interop "$API_VENV/bin/python" -m pilots.runtime_execution.measure_phase6 2>&1 | tee "$PERF_DIR/run2.log")
```

Both completed successfully. Milliseconds as min / median / max (n per run): run 1: new add (8) 71.394 / 82.656 / 93.686; new multiply (8) 72.564 / 79.551 / 89.228; duplicate (16) 3.071 / 5.883 / 15.848; Rust replay (5) 5.095 / 5.257 / 6.168. Run 2: new add 73.564 / 80.939 / 94.773; new multiply 74.510 / 78.718 / 88.689; duplicate 3.015 / 5.792 / 14.963; Rust replay 4.815 / 5.075 / 5.662. No throughput or latency guarantee follows.

An intentional guard check with the same environment and `"$API_VENV/bin/python" -O -m pilots.runtime_execution.measure_phase6` exited 1 with `RuntimeError: run without Python -O`: the reused test helpers rely on assertions. Earlier exploratory measurements preceded balancing new requests across both servers and are not used as final evidence. The complete adversarial review, independent validation and qualification remain open; Phase 6 is explicitly incomplete.

The reproduction block in QUALIFICATION_PHASE6.md was then run as a one-line subshell using the same `$API_VENV`, freshly installing the CLI into a disposable root with `cargo +1.93.1 install --offline --locked --path sdk/ailee-verify --root "$MEASURE_ROOT/verify"` before the script. It exited 0 and the trap removed the installed root. This third run (same counts, min / median / max ms) measured add 74.568 / 80.249 / 96.198; multiply 74.672 / 81.176 / 90.169; duplicate 3.207 / 5.782 / 17.266; replay 5.906 / 6.135 / 278.954. The first replay sample was 278.954 ms, followed by 6.950, 6.135, 6.025 and 5.906 ms; cold process/filesystem effects are included and not controlled. The small sample is not a percentile estimate.

## Request-body boundary regression — security review incomplete

The router's 32,768-byte grant cap was exercised against real loopback ARP processes using chunked HTTP bodies without Content-Length in both fixed profiles. An invalid 32,768-byte body returned 403 from validation; 32,769 bytes returned 413 before dispatch. Neither created a pending or committed reservation; a following valid grant committed and independently replayed. Exact targeted command: `AILEE_VERIFY_BIN="$VERIFY_V2_ROOT/bin/ailee-verify" PYTHONPATH=sdk/ailee-interop "$API_VENV/bin/python" -m pytest -o addopts='' -q pilots/runtime_execution/tests/test_api_body_limits.py` — 2 passed in 2.04s.

This checks only the application byte cap, not admission, timeouts, server buffering or exhaustion resistance. Worker timeout, fixed input and history bounds are not a substitute for external deployment resource controls. No production availability guarantee is established, and the broader systematic security review remains incomplete.

After adding the body-cap regression, the full pilot/API rerun `AILEE_VERIFY_BIN="$VERIFY_V2_ROOT/bin/ailee-verify" PYTHONPATH=sdk/ailee-interop "$API_VENV/bin/python" -m pytest -o addopts='' -q pilots/execution_history/tests pilots/runtime_execution/tests` passed 187 in 70.95s. This is a test-only addition; it does not close the outstanding security review or Phase 6 qualification.

## Mixed catalog capacity and retry — qualification incomplete

The real loopback catalog API was exercised with 16 alternating add/multiply commits across two servers. The final history independently replayed; a new seventeenth grant returned 409 and left no pending reservation. Duplicates of the first and last grants returned byte-identical original evidence at capacity and after both servers stopped and a new server started. This is not a load test or an anti-rollback guarantee.

Exact targeted command (temporary test state cleaned by the EXIT trap):
```sh
(set -eu; RUN_ROOT=$(mktemp -d); trap 'rm -rf "$RUN_ROOT"' EXIT; AILEE_VERIFY_BIN="$VERIFY_V2_ROOT/bin/ailee-verify" PYTHONPATH=sdk/ailee-interop "$API_VENV/bin/python" -m pytest -o addopts='' -q --basetemp="$RUN_ROOT/pytest" pilots/runtime_execution/tests/test_catalog_capacity_e2e.py); echo "target exit=$?"
```
Result: 1 passed in 4.38s, exit 0. The comprehensive audit and independent qualification remain open.

After the capacity test, the full pilot/API snapshot was rerun:
```sh
(set -eu; RUN_ROOT=$(mktemp -d); trap 'rm -rf "$RUN_ROOT"' EXIT; AILEE_VERIFY_BIN="$VERIFY_V2_ROOT/bin/ailee-verify" PYTHONPATH=sdk/ailee-interop "$API_VENV/bin/python" -m pytest -o addopts='' -q --basetemp="$RUN_ROOT/pytest" pilots/execution_history/tests pilots/runtime_execution/tests); echo "full pilot exit=$?"
```
Result: 188 passed in 74.93s, exit 0. This is not completion of the security review or independent qualification.

## Catalog trust substitution regression — security review incomplete

A mixed add/multiply history from a real loopback ARP process replayed and produced a checkpoint with its provisioned trust and pin through the independently installed CLI. A separately provisioned catalog trust with the same history ID was rejected both with the original pin and with its own pin against the original bundle (`ERR_OPERATOR_TRUST`). A nonminimal top-level trust-map encoding was rejected (`ERR_CBOR_NONCANONICAL_INT`) even when its altered raw bytes were hashed as the supplied pin. Each rejected invocation had no stdout or checkpoint output. This does not protect a verifier whose independently obtained pin and evidence are both replaced.

Exact targeted command (disposable state removed by the EXIT trap):
```sh
(set -eu; RUN_ROOT=$(mktemp -d); trap 'rm -rf "$RUN_ROOT"' EXIT; AILEE_VERIFY_BIN="$VERIFY_V2_ROOT/bin/ailee-verify" PYTHONPATH=sdk/ailee-interop "$API_VENV/bin/python" -m pytest -o addopts='' -q --basetemp="$RUN_ROOT/pytest" pilots/runtime_execution/tests/test_catalog_trust_e2e.py); echo "trust target exit=$?"
```
Result: 1 passed in 1.27s, exit 0. The comprehensive adversarial audit and independent qualification remain open.

Full pilot/API rerun after the trust regression used the same disposable-basetemp command recorded above for the capacity snapshot. Result: 189 passed in 76.37s, exit 0. This remains test evidence, not closure of the security review or independent qualification.

## Independent DOT checkpoint — 191/191, qualification remains incomplete

At `306f831` with the untracked catalog conflict-race test, an early independent run encountered Node and API startup timeouts while the Mac reported a load average of 272.57. After reboot, a fresh Python 3.11 environment and newly offline-installed locked Rust CLI were used. The targeted five previously affected cases passed in 12.54s; the full pilot/API suite passed **191 in 80.35s**, exit 0. No code or limit changes were made. See `DOT_SECURITY_REVIEW.md` for exact reproduction, independent findings and remaining closure: persistent catalog witness, read-only CI coverage, per-event authenticated module identity in CLI reporting, and accurate runtime documentation. The conflict race test is still uncommitted. No push, PR, merge, tag, release, deployment or mainnet use.

## Closure of DOT findings — independent rerun on local checkpoint

All four findings in `DOT_SECURITY_REVIEW.md` are implemented and `tests/test_catalog_conflict_race_e2e.py` is included in this local checkpoint:

1. **Persistent catalog witness (`pilots/execution_history/witness.py`, `pilots/execution_history/operator.py`, `pilots/runtime_execution/catalog_operator.py`, `pilots/runtime_execution/tests/test_catalog_checkpoint_e2e.py`)**: `witness` validates both `ailee-operator-trust/1` and `ailee-runtime-operator-trust/1` against `--trust-sha256`, verifies the exact catalog policy digest and `auth_profile.check_history`, preserves key separation, sealed SQLite journal transactions, deterministic same-head retries, rollback/fork refusal, and commit-before-export durability, and rejects legacy/catalog cross-scope switches (`WITNESS_SCOPE` / `INVALID_FIELDS`). Real catalog `add`/`mul` API histories are exercised through separate `witness` CLI processes across restarts, including rollback, signed valid forks at count 1 and count 2, export-failure durability, corrupt/missing DB refusal, and signed false output (which Rust replay still rejects with `ERR_REPLAY_OUTPUT_MISMATCH`). Separate local witness directories/keys do not establish independent administration or global non-equivocation.
2. **Read-only CI coverage (`.github/workflows/execution-history.yml`)**: Triggers on PRs touching execution-history, runtime-execution, relevant API/auth (`api/auth.py`, `api/config.py`, `api/database.py`, `api/main.py`, `api/security_audit.py`, `api/routers/runtime_execution.py`), SDK, `spec/v1`, `conformance/v1`, `requirements.txt`, docs, and the workflow file; remains `permissions: contents: read` and non-publishing; installs `requirements.txt` and `sdk/ailee-interop[dev]`; and runs locked Rust debug/release tests, Python/Rust frozen conformance, `sdk/ailee-interop/tests`, the full `pilots/execution_history/tests` and `pilots/runtime_execution/tests` suites against a separately installed locked `ailee-verify` in a disposable root, and `pilots/execution_history/demo.sh`. Local verification does not substitute for hosted GitHub Actions CI execution.
3. **Per-event authenticated module identity (`sdk/ailee-verify/src/history.rs`, `history/operator.rs`, `history/experimental_wasm.rs`, `sdk/ailee-verify/tests/execution_history.rs`, `test_catalog_api_e2e.py`, `test_api_e2e.py`)**: Catalog `verify-operator-history` reports retain top-level `operation: "catalog"` and `artifact_sha256: null` while adding authenticated per-assertion `module_sha256` and `operation` (`"add"` or `"mul"`). Legacy operator and qualification output shapes are preserved (byte-identical on qualification vectors). Rust and loopback API tests verify same-input `add`/`mul` outputs alongside matching per-event identities.
4. **Runtime documentation (`pilots/runtime_execution/README.md`, `pilots/runtime_execution/QUALIFICATION_PHASE6.md`)**: Clarifies that the "no ARP path or authenticated verifier" notice applies only to the standalone `run_uncommitted` scaffold, documents the default-off `POST /runtime/execution` route, server-pinned profiles (`single-add`, `catalog-v1`), trust inputs, persistent witness/Rust CLI usage, qualification evidence, and explicit loopback, host/state, and external transport/admission-control limits.

Independent post-edit rerun in a fresh isolated Python 3.11 environment (`requirements.txt` + `sdk/ailee-interop[dev]`) and a newly offline-installed locked `ailee-verify` 1.0.1 binary in disposable directories (cleaned by `EXIT` trap):
- Workflow YAML check (`yaml.safe_load` on `.github/workflows/execution-history.yml`): exit 0.
- `cargo +1.93.1 test --offline --locked --manifest-path sdk/ailee-verify/Cargo.toml`: 46 passed (7 unit, 0 main unit, 27 adversarial, 10 execution_history, 2 history_matrix, 0 doc-tests), exit 0.
- `cargo +1.93.1 test --offline --locked --release --manifest-path sdk/ailee-verify/Cargo.toml`: 46 passed (7 unit, 0 main unit, 27 adversarial, 10 execution_history, 2 history_matrix, 0 doc-tests), exit 0.
- `conformance --conformance-dir conformance/v1` (separately installed `ailee-verify` and out-of-checkout `ailee-interop` with `PYTHONPATH` unset): 43/43 passed in Rust and 43/43 passed in Python, exit 0.
- `PYTHONPATH=.:sdk/ailee-interop "$RUN_ROOT/api-venv/bin/python" -m pytest -o addopts='' -q -p no:cacheprovider sdk/ailee-interop/tests`: 16 passed in 1.44s, exit 0.
- Targeted witness/runtime/API suite (`test_witness.py`, `test_catalog_checkpoint_e2e.py`, `test_catalog_conflict_race_e2e.py`, `test_catalog_api_e2e.py`, `test_api_e2e.py`, `test_catalog_trust_e2e.py`, `test_catalog_capacity_e2e.py`, `test_api_body_limits.py`, `test_api_secret_logging.py`, `test_worker_input_privacy.py`, and `test_assertions.py::test_worker_rejects_hex_aliases_and_unpinned_code`) with `AILEE_VERIFY_BIN="$RUN_ROOT/verify/bin/ailee-verify"`: 51 passed in 72.69s, exit 0.
- Full pilot/API suite (`pilots/execution_history/tests pilots/runtime_execution/tests`) with `AILEE_VERIFY_BIN="$RUN_ROOT/verify/bin/ailee-verify"` and `PYTHONPATH=.:sdk/ailee-interop`: **192 passed in 87.16s**, exit 0.
- `sh pilots/execution_history/demo.sh` (using isolated venv python3): 4 PASS lines, exit 0.
- Offline CMake + CTest (`CARGO_NET_OFFLINE=true cmake -S . -B "$RUN_ROOT/cmake" -DBUILD_TESTS=ON`, `cmake --build`, `ctest --output-on-failure`): 19/19 passed in 4.64s (compatibility FFI, stub libp2p, real ZK unavailable).
- Full repository `pytest -o addopts='' -q -rs -p no:cacheprovider` (with temporary `build` symlink and `ailee_l2_verify` copy cleaned on exit): 171 passed, 13 subtests passed, 1 Pydantic deprecation warning, 0 skips in 23.89s, exit 0.
- `bash scripts/check-metadata.sh`: passed, exit 0.
- `git diff --exit-code 65cc4a9 -- spec/v1 conformance/v1 vcp ':(glob)**/*v45*' sdk/ailee-verify/Cargo.toml sdk/ailee-verify/Cargo.lock sdk/ailee-interop/pyproject.toml`: exit 0 (empty).

No push, PR, merge, tag, publish, deployment or mainnet action was performed. Hosted CI execution on a PR remains pending; local qualification remains bounded to loopback and the documented trust/custody limits.

## v46.0.0 release-candidate version reconciliation

Runtime metadata, changelog, release documentation and version assertions were reconciled to 46.0.0; historical v45 evidence, frozen Wire Spec v1, Python interop SDK 1.0.0 and Rust verifier source 1.0.1 remain unchanged. Independent post-version local verification in a disposable Python 3.11 environment (`requirements.txt`, `sdk/ailee-interop[dev]`, PyYAML) and fresh offline-locked Rust 1.93.1 CLI installation: `bash scripts/check-metadata.sh` passed, including CITATION YAML validation; fresh offline CMake build with `-DBUILD_TESTS=ON` succeeded; `ctest --output-on-failure` passed 19/19 in 4.91s; full repository pytest with the temporary native binary aliases passed 171 tests plus 13 subtests, one existing Pydantic deprecation warning, zero skips (26.22s); full pilot/API pytest passed 192/192 (87.77s). Temporary build aliases and disposable roots were cleaned. Hosted PR CI still needs to pass on the exact versioned head. No tag, merge, package publication, deployment or mainnet action is authorized by these checks.
