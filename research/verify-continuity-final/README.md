# Continuity qualification for AILEE Verify 2.3.0

These detached checks compare the versioned candidate with published
2.2.0. They keep the original runtime, signed types, site inventory and
workflows unchanged. Use only reviewed local executables and archives.

## Run the checks

Set `old_archive` to the published 2.2.0 crate and `archive` to the 2.3.0
candidate. Obtain `candidate_sha256` independently from the qualification
record for the exact reviewed commit. Do not derive the expected value
from the file under review. For the original **pre-version** experiment
only, `packages.py` checks the two frozen 2.2.0-format archives at the
published merge and research commit `eeeef10c602bd24c12a76a9fc63f5871e8589527`.
Its pins deliberately exclude every later versioned package.

The verifier workflow uses Rust 1.93.1. With rustup select that installed
toolchain in an isolated shell. The root toolchain 1.85.0 cannot build
the existing lockfile. Use a populated dependency cache and private
scratch space. Resolve the physical work directory before extraction.
On macOS the default temporary path can traverse a symlink, which both
verifiers rightly refuse for collective package inputs.

```sh
set -eu
umask 077
export RUSTUP_TOOLCHAIN=1.93.1
printf '%s  %s\n' b67092857acf341bef0d14eeae09bd8181e99de2617b042842de92e5342ded77 "$old_archive" | shasum -a 256 -c -
printf '%s  %s\n' "$candidate_sha256" "$archive" | shasum -a 256 -c -
work=$(mktemp -d)
work=$(cd "$work" && pwd -P)
export TMPDIR="$work"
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

Run `cargo package --frozen` at the exact clean versioned candidate commit.
Cargo includes the checkout commit in its package provenance. Repackaging
later commits with unchanged verifier source can yield different bytes.
