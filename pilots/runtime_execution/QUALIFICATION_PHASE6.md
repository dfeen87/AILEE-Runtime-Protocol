# Phase 6 local qualification (incomplete)

This is a test-driven loopback demonstration, not a production operator workflow or proof of physical execution. Phase 6 is incomplete until the full security review, regression and compatibility gates are closed and Don and DOT independently validate the path. No mainnet, deployment or publication is authorized.

## Repeatable disposable demo

Prerequisites: Node, Rust 1.93.1 with the locked dependencies cached for offline Cargo, and a Python 3.11 virtual environment containing the repository requirements and pytest. From the worktree, set API_VENV to that environment. This creates a fresh temporary root, installs the Rust CLI independently offline, provisions fresh role keys and protected state in each test, launches two loopback ARP processes, and deletes the root on exit, including on failure. It does not publish or contact Bitcoin. The output is pytest case-level evidence; assertions and failure codes are in the named tests.

```sh
cd ~/ailee-runtime-verifiable-phase6
export API_VENV=/absolute/path/to/python311-venv
(
  set -eu
  DEMO_ROOT=$(mktemp -d)
  trap 'rm -rf "$DEMO_ROOT"' EXIT
  cargo +1.93.1 install --offline --locked --path sdk/ailee-verify --root "$DEMO_ROOT/verify"
  AILEE_VERIFY_BIN="$DEMO_ROOT/verify/bin/ailee-verify" PYTHONPATH=.:sdk/ailee-interop \
    "$API_VENV/bin/python" -m pytest -o addopts='' -v --basetemp "$DEMO_ROOT/pytest" \
    pilots/runtime_execution/tests/test_catalog_api_e2e.py \
    pilots/runtime_execution/tests/test_catalog_checkpoint_e2e.py
)
```

The two-process cases execute and independently replay add and multiply, compare export with the API bundle, return the same bundle for duplicate requests, reject unauthorized grants, conflicting requests and mismatched artifacts, inject a signed false output and reject it on replay, and preserve a hold after a post-reservation crash and restart. The mixed-history case tests retained extension, rollback, stale-head truncation, valid signed catalog forks, persistent witness restart/retry/rollback/fork checks via `pilots.execution_history.witness`, and synthetic invalid anchor evidence. Separate local witness keys/processes on one host do not establish independent administration or global non-equivocation. Fault injection is test-only. Test outputs and keys are disposable.

## Boundaries

The runtime remains opt-in and default-off; native WasmEdge remains fail-closed. Authorization and consistency depend on protected role keys, server-owned trust pins and state, SQLite locking and the separately retained checkpoint. A signature authenticates an assertion, not physical execution. Rust replay checks the bounded pinned modules, not arbitrary Wasm or a hostile host. Signed snapshots alone do not prevent filesystem rollback or replacement. A compromised issuer, executor, host, state directory or retained checkpoint is outside this fixture's guarantees. The synthetic anchor check is not evidence of live Bitcoin inclusion or finality. No general hostile-process isolation, production key management, operational recovery or production performance claim is established.

## Worker input boundary
The internal history and catalog Node workers now receive the fixed eight-byte input over a pipe rather than in process arguments. Each worker reads at most nine bytes, rejects short or extra input, and the parent closes stdin before its bounded wait. This reduces process-list exposure; it is not encryption or a confidentiality guarantee. Inputs remain present in signed requests, durable history and exported evidence and can be read by authorized readers or a compromised host. Protect those artifacts and transports. The internal direct-worker invocation protocol changed; the external API and frozen wire format did not. The broader adversarial security review remains incomplete.

The shared ARP API authentication layer previously logged the first eight characters of a generated key and of rejected bearer values. Those fragments are now omitted; the warning remains. This does not address every possible log, proxy, transport or host disclosure. Authenticated requesters still use the same shared bearer-key mechanism, and the signature, pin and protected-state boundaries above remain necessary.

## API error boundary
The service validates canonical grant bytes and their signature against its fixed scope before dispatch. Caller grant validation failures return a generic rejection; after that boundary, unexpected pilot errors from dispatch or journal validation return unavailable rather than being misclassified by a shared error code. Explicit conflict, unresolved hold and history-full conditions remain conflicts. Dispatch still revalidates the same immutable bytes before reserving; no new caller-selected trust is introduced.

Real API regressions cover malformed and wrong-shape CBOR without a reservation, followed by a successful valid request, and truncated, wrong-shape and bad-signature stored snapshots returning unavailable in both profiles. These cases do not establish recovery from corruption or protection against filesystem rollback; use independently retained checkpoints and the stated host trust boundary.

## Shared bearer input boundary

The auth layer compares exact encoded strings using `compare_digest`, avoiding a non-ASCII `str` exception. It does not normalize Unicode, guarantee header transport encoding, or replace the signed grant and trust pin. Use generated high-entropy ASCII bearer keys. Local unit and loopback regression details, including the failed runs, are in STATUS.md. This is one narrow fix, not completion of the adversarial review.

## Bounded measurement reproduction

From the worktree root with the isolated Python 3.11 API test environment described above and a cached Rust 1.93.1 toolchain/dependencies, run the following. The independent CLI install is local and offline. The script imports qualification test helpers, so the venv must include their dependencies and Python optimization must be off.

```sh
export API_VENV=/absolute/path/to/python311-venv
(
  set -eu
  MEASURE_ROOT=$(mktemp -d)
  trap 'rm -rf "$MEASURE_ROOT"' EXIT
  cargo +1.93.1 install --offline --locked --path sdk/ailee-verify --root "$MEASURE_ROOT/verify"
  AILEE_VERIFY_BIN="$MEASURE_ROOT/verify/bin/ailee-verify" PYTHONPATH=.:sdk/ailee-interop \
    "$API_VENV/bin/python" -m pilots.runtime_execution.measure_phase6
)
```

The script provisions disposable state, runs two loopback API processes, validates 16 sequential mixed commits and duplicates across the processes, and checks five independent CLI replays of the final history. It reports individual samples and min/median/max with setup and signing excluded. Context, three actual observations, an intentional optimization-guard failure and limitations are recorded in STATUS.md. This is not a production performance claim; interruptions that cannot run cleanup may leave temporary artifacts.

## Request-body bound

The opt-in endpoint accumulates at most 32,768 grant bytes and rejects a larger stream before dispatch. Loopback regressions in both fixed profiles send an invalid body exactly at the cap and one byte above it using chunked transfer without Content-Length, check rejection and no pending or committed reservation, then successfully execute and independently replay a valid grant. This is a narrowly scoped body-size check, not a denial-of-service or overall resource guarantee: transport/server buffering, slow clients, concurrent request admission and rate control are outside this assertion. Keep deployment access and resource controls outside the pilot.

## Mixed-history capacity check

A separate real-API regression fills a catalog history with 16 alternating add/multiply events across two processes, independently replays the full history, and checks that a fresh 17th request is rejected without a pending reservation. Retries of the first and last committed grants return their original byte-identical evidence both before and after server restart. This is one bounded capacity/retry observation, not proof of availability under load or filesystem rollback resistance.

### Catalog trust boundary regression

`tests/test_catalog_trust_e2e.py` exercises a mixed real API history with independent CLI replay and checkpoint output, then rejects a separately provisioned same-history trust under either the original pin or its own pin against that bundle. It also rejects a nonminimal trust-map encoding even with a hash of the altered bytes; failures emit no stdout and create no checkpoint. See STATUS.md for the exact command and result. The pin must be obtained and protected independently; replacing both the pin and the evidence is outside this check. This regression is not a complete security audit.
