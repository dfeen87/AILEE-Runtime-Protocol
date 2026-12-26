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

The two-process cases execute and independently replay add and multiply, compare export with the API bundle, return the same bundle for duplicate requests, reject unauthorized grants, conflicting requests and mismatched artifacts, inject a signed false output and reject it on replay, and preserve a hold after a post-reservation crash and restart. The mixed-history case tests retained extension, rollback, stale-head truncation, a separately initialized fork, independently pinned witness signature validation and synthetic invalid anchor evidence. It signs the current checkpoint with a fresh witness key; it does not exercise an independently persistent witness service. Fault injection is test-only. Test outputs and keys are disposable.

## Boundaries

The runtime remains opt-in and default-off; native WasmEdge remains fail-closed. Authorization and consistency depend on protected role keys, server-owned trust pins and state, SQLite locking and the separately retained checkpoint. A signature authenticates an assertion, not physical execution. Rust replay checks the bounded pinned modules, not arbitrary Wasm or a hostile host. Signed snapshots alone do not prevent filesystem rollback or replacement. A compromised issuer, executor, host, state directory or retained checkpoint is outside this fixture's guarantees. The synthetic anchor check is not evidence of live Bitcoin inclusion or finality. No general hostile-process isolation, production key management, operational recovery or production performance claim is established.
