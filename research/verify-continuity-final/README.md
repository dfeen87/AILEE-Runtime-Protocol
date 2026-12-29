# Continuity final qualification

This directory is a detached, offline review of verifier commit
`eeeef10c602bd24c12a76a9fc63f5871e8589527` against published 2.2.0.
It changes no crate, runtime, signed type, site inventory or workflow. Only
trusted local executables and exact reviewed extractions should be supplied.

## Run the checks

From this directory set `old_archive` and `archive` to the two retained
crate files. Use a compatible Rust compiler, preferably 1.93.1 as pinned
by the crate workflow. The repository root selects 1.85.0, which fails the
unchanged lockfile. With rustup, select an installed toolchain first.
Use an isolated shell, a populated dependency cache and private scratch space.

```sh
umask 077
python3 -IB packages.py "$old_archive" "$archive"
work=$(mktemp -d)
export AILEE_HOME="$work/unused"
export CARGO_NET_OFFLINE=true
mkdir "$work/published" "$work/candidate"
tar -xzf "$old_archive" --strip-components=1 -C "$work/published"
tar -xzf "$archive" --strip-components=1 -C "$work/candidate"
for kind in published candidate
do
  export CARGO_TARGET_DIR="$work/target-$kind"
  manifest="$work/$kind/Cargo.toml"
  cargo test --frozen --all-targets --manifest-path "$manifest"
  cargo test --frozen --release --all-targets --manifest-path "$manifest"
  cargo install --frozen --path "$work/$kind" --root "$work/bin-$kind"
done
old="$work/bin-published/bin/ailee-verify"
v="$work/bin-candidate/bin/ailee-verify"
python3 -IB exercise.py --published "$old" --native "$v" --published-crate "$work/published" --crate "$work/candidate"
python3 -IB "$work/candidate/qualification/continuity.py" --native "$v" --published "$old"
```

Use Python 3.11+ and OpenSSL 3+ for the independent fixture oracle.
`exercise.py` uses each archive's existing synthetic exchange exercise.
It creates disposable regtest identities, explicitly skips registration,
checks the opposite build's journal and deliveries, tests archived reorg
fixtures and compares historical Ignite links during a missing-input case.
It does not construct a transaction, submit work or use a real account.
The output contains neither operator keys nor delivery packets. Test-only
temporary state is scoped to the run.

## View offline status

```sh
f="$work/candidate/tests/fixtures/continuity-v1"
python3 -IB observe.py --binary "$v" --evidence "$f/evidence.json" --policy "$f/policy.json" --policy-sha256 32fe001025416ba70e9133d554abe12dc0400e41269010db33de3c291a6ac001 --at 1798503900
```

`observe.py` invokes only `service verify-continuity`. It reads the
verifier's stdout directly, without operator state, a server, a report
cache or credentials. Pin the verifier independently and obtain approval
for the policy hash and evaluation time outside the transport. The printed
digest above applies only to public/synthetic test data.

| Exit | Meaning |
|---|---|
| 0 | The archived comparison matched the supplied policy and time. |
| 3 | Historical verification succeeded but one or more time or tip conditions failed. |
| 1 | Result unavailable. Clear prior success and show unknown values. |
| 2 | Invalid adapter command line. |

A consuming application should also clear its current view on timeout,
invalid output or any other error. Separate historical panels can retain
their own immutable records. A positive comparison does not attest latest
state or authorize work. The projection has no independent authority and
is unsuitable for import into a v50 snapshot. Never map the archived
transaction to a selected Observatory checkpoint.

## Repository-level controls

From a clean repository root at the exact candidate, set `tools` to this
directory and `acceptance` to the saved stdout of `exercise.py`. The
Python and Node suites use local fixtures. Node 24.3.0 was tested.

```sh
python3 -B -m unittest discover -s tests -p 'test_observatory*.py' -v
python3 -IB "$tools/observatory_check.py" "$acceptance"
"$v" conformance --conformance-dir conformance/v1 --output "$work/vectors.json"
```

The loader needs a built H.6 site. The helper uses the existing SiteTests
fixture to assemble a temporary 12-file site. It verifies that the v50
reader refuses the separate projection, that adding an extra file breaks
the exact site inventory, and that the original bytes verify again after
removing the test file. The Node tests use mocked requests. No live
endpoint, hosting account or deployment step is involved.

When qualifying the exact crate, run `cargo package --frozen` from the
clean **candidate** commit before any additional local qualification commit.
Cargo includes the checkout commit in its package provenance. Repackaging
later commits with unchanged verifier source can yield different bytes.
