# Execution history qualification and personal repeat

This is an offline synthetic pilot, not a production authority. Read `../../docs/EXECUTION_HISTORY.md`, `README.md` and `OPERATOR.md` for the model and operator procedure. Do not use the demo keys for anything else.

## Don and DOT: repeat on the Mac

In the existing worktree, verify `git status --short`, `git branch --show-current` and `git log --oneline -5`. Use Python 3.10+ with cryptography (raw Ed25519) and pytest, Node 20/22/24/26, Rust 1.93.1 and cached locked Cargo dependencies. The commands below do not download. A missing prerequisite is a failed/incomplete run, not a pass.

From the repository root, the single-command demo is:

```sh
sh pilots/execution_history/demo.sh
```

It builds the Rust verifier offline, generates separate fresh synthetic operator and witness keys, appends two events, replays them in Rust, checks a retained extension and witness, and expects rollback, forged receipt and signed false output to fail. Four PASS lines and exit zero are required. It prints a private scratch directory containing unencrypted keys and evidence: inspect it, then discard it. The witness is simulated on the same machine; administrative independence is not established. The demo uses the test operator helper and refuses optimized Python.

Repeat regression and cross-language vectors:

```sh
cargo +1.93.1 test --offline --locked --manifest-path sdk/ailee-verify/Cargo.toml
cargo +1.93.1 test --offline --locked --release --manifest-path sdk/ailee-verify/Cargo.toml
PYTHONPATH=sdk/ailee-interop python3 -m pytest -o addopts='' -q pilots/execution_history/tests
PYTHONPATH=sdk/ailee-interop python3 -m pytest -o addopts='' -q sdk/ailee-interop/tests
PYTHONPATH=sdk/ailee-interop python3 -c 'from ailee_interop.cli import main; import sys; sys.exit(main())' conformance --conformance-dir conformance/v1
sdk/ailee-verify/target/release/ailee-verify conformance --conformance-dir conformance/v1
git diff --exit-code 65cc4a9 HEAD -- spec/v1 conformance/v1 vcp ':(glob)**/*v45*' sdk/ailee-verify/Cargo.toml sdk/ailee-verify/Cargo.lock sdk/ailee-interop/pyproject.toml
```

Expect 121 pilot tests, 16 SDK tests and 43/43 conformance fixtures in each language. The final diff must be empty; also inspect `git diff --name-status 65cc4a9 HEAD` and `git status --short`. Counts can change with later changes: record actual results, not just expected ones.

Independent Rust installation test (temporary root; no registry/network access):
```sh
install_root=$(mktemp -d "${TMPDIR:-/tmp}/ailee-install.XXXXXXXX")
cargo +1.93.1 install --locked --offline --path sdk/ailee-verify --root "$install_root"
AILEE_VERIFY_BIN="$install_root/bin/ailee-verify" PYTHONPATH=sdk/ailee-interop python3 -m pytest -o addopts='' -q pilots/execution_history/tests
```

Python packaging check: build a wheel with `pip wheel --no-index --no-deps --no-build-isolation` into a temporary directory; install it with `--no-index --no-deps --ignore-installed` in a separate venv, then run its `ailee-interop conformance` from outside the checkout with `PYTHONPATH` unset. This run used `--system-site-packages` for already-installed dependencies, so it was not a dependency-isolated installation. A fully isolated offline dependency install remains to be repeated with a prepared wheelhouse.

## Bounds, observations and failure modes

The profile enforces a 32,768-byte canonical prefix and at most 16 events. The fixed 41-byte integer Wasm has no imports, WASI, guest memory, floats or loops; each input is 8 bytes and output 4. Independent replay is bounded to 64 instructions for 16 events. Operator trust is capped at 1,024 bytes; checkpoint and witness evidence at 512 bytes each. These are format/algorithm caps, not a host RSS ceiling.

The producer gives the worker three seconds. It reads at most 15 response bytes, accepts 10–14 and requires EOF; stderr is discarded. A full pipe times out; a descendant holding the pipe open is refused. The timeout is not general memory, process-tree or host isolation. Corrupt/missing stores, malformed/noncanonical evidence, wrong pins or signatures, rollback/fork and replay mismatches fail closed. After ambiguous dispatch or crash the reservation remains held: no automatic reset or timeout override; exact completed retry returns the prior prefix. Preserve the sealed database and separately retained checkpoint digest; restoring old snapshots can erase local memory.

One warm run on macOS 26.7.4 arm64, Python 3.13.13, Node 24.3.0 and Rust 1.93.1: the two-event demo took 0.50s and `/usr/bin/time -l` reported 46,776,320 bytes maximum RSS. `test_bounded_history` produced 16 events and refused the 17th: 1.51s wall, 52,019,200 bytes reported RSS. The 16-event public fixture is 12,492 bytes; release Rust replay returned exit 0, `replay_verified=true`, 16 assertions, 0.00s at the timer's displayed resolution and 3,358,720 bytes reported RSS. These single observations include different processes and are neither worst-case guarantees nor process-tree limits; repeat on the target Mac.

Authentication binds the supplied canonical prefix and pinned policy; replay recomputes the narrow Wasm result from those same bytes. Retained-head checks compare against the independently preserved digest; a witness signs the checkpoint after assertion checks, not replay. Without independent pins and retained state, old valid prefixes can be presented. A withheld suffix or divergent history elsewhere is not ruled out. These results do not prove historical host execution, exact wall-clock time, production authority, ZK, completeness, witness independence or global non-equivocation. Optional Bitcoin evidence is conditional on an independently trusted tip, not a freshness or consensus proof.

## Recorded run

Pilot 121/121 and Python SDK 16/16 passed; Rust offline locked debug and release tests passed; separate installed Rust binary passed the 121-test pilot suite. Python and Rust Wire Spec conformance each passed 43/43. A separately installed Python wheel passed 43/43 using inherited system dependencies as noted above. The scoped frozen-artifact diff against 65cc4a9 was empty.

Repository-wide `PYTHONPATH=sdk/ailee-interop python3 -m pytest -o addopts='' -q` did not run to completion: 12 collection errors due to missing `fastapi` (93 tests collected). Do not describe that as a full regression pass. Provision the project test dependencies in an approved environment and repeat before claiming repository-wide coverage.

## Exact packaging and measurement commands

From the root, this reproduces the limited system-dependency wheel check above:
```sh
repo=$PWD
pyroot=$(mktemp -d "${TMPDIR:-/tmp}/ailee-python.XXXXXXXX")
python3 -m pip wheel --no-index --no-deps --no-build-isolation --wheel-dir "$pyroot" sdk/ailee-interop
python3 -m venv --system-site-packages "$pyroot/venv"
"$pyroot/venv/bin/pip" install --no-index --no-deps --ignore-installed "$pyroot"/ailee_interop*.whl
(cd "$pyroot" && env -u PYTHONPATH "$pyroot/venv/bin/ailee-interop" conformance --conformance-dir "$repo/conformance/v1")
```

On macOS, repeat the samples (the max fixture uses public qualification keys, not operator keys):
```sh
PYTHONPATH=sdk/ailee-interop /usr/bin/time -l python3 -m pilots.execution_history.demo
PYTHONPATH=sdk/ailee-interop /usr/bin/time -l python3 -m pytest -o addopts='' -q pilots/execution_history/tests/test_journal.py::test_bounded_history
wc -c sdk/ailee-verify/tests/fixtures/execution-history-matrix-v1/max-events.cbor
/usr/bin/time -l sdk/ailee-verify/target/release/ailee-verify verify-execution-replay --qualification --bundle sdk/ailee-verify/tests/fixtures/execution-history-matrix-v1/max-events.cbor --history-id 0f1e2d3c4b5a69788796a5b4c3d2e1f0
```

`.github/workflows/execution-history.yml` is a narrowly scoped, read-only, non-publishing PR/manual check for the pilot, Rust tests and demo. Its YAML parsed locally; the hosted workflow has not been run in this local qualification.

## Local stages since the supplied HEAD

- `6dd8b97ca99f114e5eb3db19c054396860e16b55` Bound worker response reads and reject open pipes
- `ff81088d2936753ac2ce03ea32e59b96e0839eed` Test canonical inputs and concurrent witnesses
- `d2338608a9e101bceff6d26eaf1a2364be972f31` Add reproducible offline execution history demo
- `bb7a2ddd693529212731b6d56bf686561e830a3c` Add non-publishing execution history check

Additional attempt with `--continue-on-collection-errors` ended with 105 errors: 12 collection errors for missing FastAPI and 93 test setup errors for missing psutil. No repository-wide pass was obtained.
