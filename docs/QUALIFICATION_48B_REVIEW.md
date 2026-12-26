# Phase 48B local review gate

The isolated checkout started clean at
`b534e7b166593145f96b123dde0c2abfd097a9bd`, on top of 48A
`27f3ebb9f74dc727177fc56cf5ae236d46667121` and PR #279
`5bb81fa997e53ce11ec969912b7a082b14fec6de`. See the
[operator runbook](OPERATOR_RUNBOOK_48B.md) for the revised 22-file
closure, offline response migration, installation assumptions and recovery.

## Before and after

The original 55 tests passed at the starting revision. All eleven new
controls in `test_review_48b.py` failed against that implementation.
Two further startup controls in `test_bootstrap_48b.py` failed against a
clean archive of the same operator sources. These are observations on
synthetic local state only.

| Control | Before correction | Required result |
| --- | --- | --- |
| Genuine response, request and artifact hashes edited after replacing the bundle | Invalid bytes accepted | Reject substitution, including another valid bundle, reject changed scope or assertion, require local native replay |
| A1, A2, then A3 with prior A1 | Advanced | Retain A2, require its exact bytes and digest inside the journal transaction |
| Producer, witness and peer SQLite files, each under BEGIN IMMEDIATE | Independent writer initially busy, then acquired after another thread inspected the file | Still busy until original rollback, then acquires. Only SQLite opens live databases |
| Drift in installed history module | Launcher and RECORD passed | Compare file hashes, lengths and pinned release tree before use |
| Version probe | Reopened original executable | Execute private copy of checked bytes |
| PID marker in unrelated command | Matched | Require ownership, never signal from a record |
| Malformed role | Uncaught type error | Typed refusal including malformed peer IDs and paths |
| Simultaneous changes at generation 1 | Both reported generation 2 | Exactly one CAS winner |
| Directory sync failure following witness commit | Generic I/O failure | Explicit committed state with publication uncertain. Same-head retry succeeds at a fresh path |
| CLI import and old unmanaged server directory | Changed package loaded, absent PID implied stopped | Reject before import, require supervised provisioning |

Additional positive and interruption tests exercise two simultaneous
same-head signers, a signed assertion paired with a different valid bundle,
mutation during replay, a wrong prior digest, startup pipe loss, ambiguous
lease, startup PID publication failure and real loopback listener shutdown
after record loss. The tests use one host, local subprocesses, disposable
keys and controlled faults. No remote administrator or host was observed.

## Reproduction

Use the offline 1.1.0 wheel, 1.2.0 native verifier and Node prerequisites
from the runbook. Select the venv on PATH, unset PYTHONPATH, set
`AILEE_VERIFY_BIN` to the absolute installed executable and
`AILEE_INTEROP_REQUIRE_HISTORY_TESTS=1`. Run from the repo as a non-root
user. Allow loopback sockets and child process inspection.

```sh
python -B -m pytest -o addopts='' -p no:cacheprovider -q -ra pilots/network/tests
python -B -m pytest -o addopts='' -p no:cacheprovider -q -ra pilots/interchange/tests
python -B -m pytest -o addopts='' -p no:cacheprovider -q -ra pilots/execution_history/tests pilots/runtime_execution/tests
python -B -m pytest -o addopts='' -p no:cacheprovider -q -ra sdk/ailee-interop/tests
python -B -m pytest -o addopts='' -p no:cacheprovider -q -ra tests/test_metadata_check.py
bash scripts/check-metadata.sh
cargo +1.93.1 test --offline --locked --manifest-path sdk/ailee-verify/Cargo.toml
cargo +1.93.1 test --offline --locked --release --manifest-path sdk/ailee-verify/Cargo.toml
env -i PATH='' "$AILEE_VERIFY_BIN" conformance --conformance-dir conformance/v1
ailee-interop conformance --conformance-dir conformance/v1
python -B -m pilots.interchange.vectors
git diff --check b534e7b166593145f96b123dde0c2abfd097a9bd
```

The 48B regression run passed 103 interchange tests, 192 execution history
and runtime tests, 19 SDK tests, 52 Rust tests in each of debug and release,
43 frozen cases in each conformance runner, all 31 unchanged interchange
vectors and 13 metadata tests plus the metadata script. The metadata suite
emitted one Pydantic deprecation warning. The closure hashes matched and
the CLI help smoke test succeeded in an isolated copy.

The local checks assume protected operator files, trusted prerequisites
and cooperating writers. Witness state, disable and generation history
can still be rolled back together. External custody, independent fencing,
distinct hosts and administrators, hosted CI, real power loss and public
operation remain unqualified.

For this rerun the installed launcher SHA-256 was
`939ac1ccb9b251a5581730719ff3364a56f456ed533dd134f225de90f4bf1668`,
RECORD was
`ae655f1efa523145a13f7379fbf3cbe80c1b15480cb078ce8c79a5b874f79622`
and the native executable was
`53a250ddf602183319e50e1d3207408f62a7c378971db2af09ad02477d0cc1f6`.
The local venv path changes the launcher and RECORD hashes relative to
the original runbook. Both passed explicit verification including the
fixed SDK source tree. Python was 3.11.14 and Node was 24.3.0.

The final local gate passed 68 network tests plus the three separate
bootstrap controls (71 total), including the eleven original failures.
The staged whitespace check passed. No unresolved serious local finding
from this review remained at the gate.

A follow-up at `e512ccb734b464e4be1b9c0ca7cc6307ec5991df` exercised
control loss after ownership transfer. Both a removed supervision marker
and a renamed component directory left a disposable child alive beyond
the one-second test bound. The child now checks the original directory
identity and ownership, the leased run directory and the exact marker
alongside the config and PID record. Both new failures passed after the
fix, along with all five related bootstrap and lifecycle controls.
