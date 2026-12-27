# V51 local qualification and replay measurements

Base `12d541ced4290ec6a89a733c93836dec3ef39db2` includes #284 and #285.
V51A is `a089f9f9e697f9a544c50dbb9be22d68694a50a9`. V51B is the commit adding
this report. Both were local review changes measured before version reconciliation,
when runtime metadata remained 50.0.0. The versioned candidate is 51.0.0.

## Where to review

* [Operator handoff](OPERATOR_AUTHORITY_V51A.md) covers v50D/E/F/G/I/J reuse,
  one-shot authority, failure states, recovery and the reasons live use is blocked.
* `pilots/mainnet/evidence_density.py` adds `verify_pair`. Its caller in
  `pilots/mainnet/tests/qualify_evidence_density.py` requires `--paired-members`.
  The default remains two independent calls. Each opt-in request validates
  two exact paths in index order against one selected manifest, replays the
  entire pinned context once, then compares both reconstructed proofs byte
  for byte before returning either member. No cross-request cache, added wait
  for work, shared mutable verdict, altered deadline or durability change.
* `pilots/operations/metrics.py` captures process-scoped, timestamped host
  pressure. An optional delay of at most 10 ms is **shadow only**. No sleeping,
  altered clocks, deadline extensions, thermal controls or learning. Missing,
  stale, invalid or out-of-scope samples advise zero. The benchmark uses a
  hypothetical 100 ms gap with 90 ms reserved in both arms.
* `pilots/operations/benchmark.py` and `tests/test_efficiency.py` pin inputs,
  exercise both paths and check fresh intent and all nine candidate proof
  checks per paired call. Initial red tests covered missing APIs and CLI.
  Additional tests caught the missing workload guard, raw sensor adapter
  and absence of opt-in support on the existing operator entry point.

## Measurement boundary

On the same Mac15,9 (arm64, 16 logical CPUs, 48 GiB RAM, macOS 26.7.4,
Python 3.11.14), the benchmark reconstructs a synthetic native selection and
the public v50J two-member request. The v50F fixtures deliberately disagree
about a historical tip. This is a read-only proof verification workload,
ineligible for submission. Input SHA-256 over the canonical list of manifest
and proof hashes is `24c2bf819c2b08267c1631031f84b16e867d3eb747db7c0a79afe637dfa76ca7`.
The canonical result digest is
`9a7ed0c7cdbddbe11fbebd4af36b56bed481defc8e0f87266aac3c6f3d3f730b`.

### Cross-platform benchmark fixture

The first hosted Linux V51 gate exposed a platform-dependent regenerated
workload digest. The original predeclared input and output digests above
remain unchanged. Both benchmark entry points now load the exact synthetic
native selection and snapshot metadata from
`pilots/operations/fixtures/paired-native-sample.b64` and
`paired-native-meta.b64`. Base64 preserves the original unmodified JsonCpp
bytes, including whitespace; decoded SHA-256 pins are
`4c84f70a546ad851868e7603d79a9efb44ab2f47d20d1ad93a01c3ce4c15adf3` and
`b72857bcfd59508a02769b0d95222d9a6bbe2223d4cecf796e5c844c0b1ef0d6`.
The frozen evidence is independently checked for exact size, digest,
selection semantics and snapshot metadata binding before reconstructing
the two-member workload. It is not a cached verdict. All pinned native
history, custody, heartbeat and member-proof replays still execute
on the current qualified executables for each request. The separate
live synthetic selection, regtest and paired-density gates continue to
exercise fresh native state. A mutation test rejects either altered fixture.

One completed, byte-matched pair earns four replayed execution records. A
repeat request verifies them anew. Repeated records are not distinct new
executions. Replaying the batch twice in one request earns no extra credit.
There is no throughput target for passing. The Mac's separately captured
[pre-optimization baseline](../pilots/operations/results/preflight.json)
completed four requests, 16 records and 224 child invocations in 33.964 s
(2.798 CPU s) during other regression work. It predates the optional registry
sampler. Use the [interleaved results](../pilots/operations/results/paired.json)
for comparisons.

Each round alternates the order of the two arms. Cold means the first call
in a spawned process, warm the second in that process, and restart a fresh
process receiving the same exact evidence again. System caches were never
flushed. Noisy adds a sibling repeatedly replaying the pinned native heartbeat.
Its CPU is excluded. No Bitcoin Core process is required for these measurements.
Per-request wall time uses `perf_counter_ns`. CPU is the combined user and
system time of the worker and its reaped children. CPython audit events count
process launches, logical opens and writes of scratch executable snapshots.
They do not measure disk bytes or native-internal file opens. Raw getrusage
block counters are retained even when zero. Measured overhead includes
worker launch, registry sampling and IPC outside the request timer. Shared
fixture construction, controller work and noise setup are excluded. The
latency statistic is nearest-rank p95 for the whole pair, without dividing
by the record count. This is a small local comparison without confidence bounds.

### Power evidence

The existing `EnergyProfile` and `TelemetrySample` are reports. The hash in
`src/AmbientAI.cpp` does not authenticate physical work, and the unconfigured
`verifyComputationProof` returns false. `AmbientNode` can enter safe mode on
temperature or latency. This pilot neither feeds that path nor bypasses it.
`src/l1/AILEEEnergyAdapter.cpp` produces modeled estimates.

macOS denied unprivileged `powermetrics`. Registry samples taken immediately
before and after each timed request retain only selected raw integer fields
from `AppleSmartBattery/PowerTelemetryData`, local read timestamps and power
source flags. Missing readings stay null. These are whole-host values with
uncalibrated units, unknown update cadence and charging/background activity.
Read timestamps do not establish sensor acquisition times. No modeled wall
estimate, battery serial, physical energy proof, watt conversion or discarded
negative sample. Reliable workload energy is unavailable. Measured joules
divided by fully verified records would give joules per record. Both values
are null here. No energy, whole-node or Bitcoin performance claim.

### Six-round results

All 24 matched pairs produced the same pinned output. The opt-in path was
faster in all 24, including the six noisy trials. In this request shape
elapsed time fell 50.5% and measured foreground CPU time fell 52.5%.

| Across 24 requests per arm | Two v50 member calls | Paired |
| --- | ---: | ---: |
| Fully verified records | 96 | 96 |
| Elapsed seconds | 200.574 | 99.288 |
| CPU seconds including children | 22.029 | 10.469 |
| Additional worker overhead, seconds | 7.094 | 7.042 |
| Verified records per second | 0.4786 | 0.9669 |
| Pair latency p95, seconds | 10.046 | 4.927 |
| Subprocess launches | 1,344 | 672 |
| Scratch executable writes | 720 | 360 |
| Read opens / write opens | 7,740 / 3,522 | 3,924 / 1,770 |
| Input / output blocks reported | 0 / 0 | 0 / 0 |

| Median request seconds, six per case | Two v50 member calls | Paired |
| --- | ---: | ---: |
| Process cold | 7.765 | 3.898 |
| Warm | 7.874 | 3.857 |
| Concurrent native work | 9.992 | 4.919 |
| Restart | 7.798 | 3.855 |

The noisy worker increased latency in both arms. No systematic warm-start
benefit was demonstrated. All 96 registry snapshots reported AC power and
charging. Raw SystemLoad ranged from 18,162 to 30,953 in registry units.
Host one-minute load ranged from 4.28 to 6.48. All 48 shadow suggestions
were zero. Saturated load was tested with synthetic input only. The profiler
cannot establish any pacing benefit. Single-member, observer and transaction
paths remain unchanged. There is no automatic batching or pacing.

### Local regression results

* v50 pilot 296/296 at baseline and again with the paired API. v49 bridge
  140/140 and v48 network 161/161. No skips in their XML reports.
* 37 v51A and seven v51B tests passed. Six v51B cases ran together and the
  additional existing-command opt-in case ran separately. Both default
  and paired compact-evidence commands passed in fresh isolated labs.
* Native DualClockTests 11/11, Observatory 6/6, frozen conformance 43/43 and
  metadata 13/13 plus the metadata script. Existing Pydantic and pytest-asyncio
  deprecation warnings remain. No wire, SDK, live-observer, version or
  dependency changes.

## Reproduce on this Mac

Start in the v51 worktree with the existing private qualification directories.
The workflow recipes in `.github/workflows/dual-clock-v50.yml` and
`bridge-v49.yml` describe fresh environments. The clock used throughout was
built from the clean base with CMake Release, BUILD_TESTS=ON,
AILEE_USE_RUST_PROVER=OFF and OPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3.
Rebuilding may produce a different binary. Independently qualify new binaries
and repeat **both** arms together. Do not take a publisher-supplied pin.

```sh
set -eu
umask 077
work="$(cd .. && pwd -P)"
gate="$work/v51-gate"
export PATH="$work/venv/bin:$gate/node-bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin"
export PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1 AILEE_INTEROP_REQUIRE_HISTORY_TESTS=1 AILEE_REQUIRE_REGTEST=1
unset PYTHONPATH
export BRIDGE_CLOCK="$gate/build/ailee_dual_clock" V50_CONTINUITY_CLOCK="$gate/build/ailee_dual_clock"
export BRIDGE_CLOCK_SHA256=3179995cfd5f4b59ef87bfb4be0430d66428e380b472a2cd1f601ff6c1540f88
export BRIDGE_VERIFY="$work/v49-gate/offline-bin/ailee-verify"
export BRIDGE_VERIFY_SHA256=2023ee79bfd6668aabf85d559aa8ed99ac1bfeae80fd7522292f9a8ccccba0c0
export AILEE_VERIFY_BIN="$work/v49-gate/v48-bin/ailee-verify"
export CORE_DAEMON_SHA256=585df08b4e59f2adb731f41888b0a56a5d075accc404af22c0ef88a4d226e869
export CORE_CLI_SHA256=322af019cbc68d90cbb1a5592abc5d673e54ff2d53721ccd932420ce4eaa3cc8
export BRIDGE_SAMPLE="$gate/fixture"
export BRIDGE_APPROVAL=fdc6f03340abda1fe76aec5f3fe085d1aac789926bfdca3f584a316169e38848

# Public fixture only. If missing, materialize into a new private path.
if ! test -d "$BRIDGE_SAMPLE"; then
  python -B -m pilots.bridge.tests.materialize_public_fixture "$BRIDGE_SAMPLE"
fi
python -B -m pilots.operations.qualify_authority
python -B -m pilots.operations.qualify_authority --isolated-regtest
python -B -m pilots.mainnet.tests.qualify_peer_exchange
python -B -m pilots.mainnet.tests.qualify_rbf
python -B -m pilots.mainnet.tests.qualify_evidence_density
python -B -m pilots.mainnet.tests.qualify_evidence_density --paired-members
for suite in pilots/operations/tests pilots/mainnet/tests pilots/bridge/tests pilots/network/tests tests/test_metadata_check.py; do
  python -B -m pytest -o addopts='' -q -p no:cacheprovider "$suite"
done
ctest --test-dir "$gate/build" --no-tests=error --output-on-failure -R '^DualClockTests$'
node --test tests/test_observatory_v50.cjs
env -i PATH='' "$BRIDGE_VERIFY" conformance --conformance-dir conformance/v1
bash scripts/check-metadata.sh
python -B -m pilots.operations.benchmark --baseline --rounds 1
python -B -m pilots.operations.benchmark --rounds 6
```

## Qualification boundary

The isolated lab used ephemeral synthetic credentials. Its [sample
result](../pilots/operations/results/regtest.json) records a real Core refusal,
an accepted original and replacement, recovery following child process
exit before acknowledgement and selective orphaning followed by requalification.
The default and opt-in v50J gates both replayed 1, 0, 1. The v50F exchange
preserved disagreement without inferring malicious behavior.
These tests establish local regtest behavior only. Independent administration,
mainnet authorization, live settlement, physical energy, hosted CI and Linux
qualification remain unverified. No production wallet, key, funds, deployment,
publication or release was used.
