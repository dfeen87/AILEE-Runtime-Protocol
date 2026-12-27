# V51C local node feedback and bounded replay

Parent `518e2d9c1ae0a0bde5884b0a40dc016fba1a7524`. The pilot changes only
AILEE's optional work admission. The operator command defaults to disconnected.
The test adapter supports only a disposable local regtest. No installed node
connection, transaction handoff, wallet, peer policy, fee decision or model
activation is involved.

## Reviewer map

* `pilots/operations/scheduler.py` contains the single-owner queue, pressure
  checks and in-memory forecast. Untrusted observations can only delay
  eligible work within a fixed bound. They cannot add capacity, launch a
  transaction or yield a proof verdict.
* `pilots/operations/node_trials.py` contains the operator command, the two
  read-only RPCs, a prestarted proof worker and a separate native heartbeat.
  It runs the existing v51B proof pair API with exact input and output pins.
* `pilots/operations/tests/test_scheduler.py` covers malformed signals,
  authority boundaries, rollback, deadline and queue behavior, failure
  isolation and the real CLI. [Trial data](../pilots/operations/results/node-feedback.json)
  includes all RPC timings and per-arm sample standard deviations.

## Controller

1. The private v49 lab pins Core and its CLI. Setup creates a new data
   directory and 48 regtest blocks using a synthetic descriptor. No wallet
   is created. Setup and teardown are outside observation. A pinned block
   height, hash, genesis, local process, port and fresh random epoch select
   the source. The observer uses private cookie authentication on loopback
   and permits only `getblockchaininfo` and `verifychain 2 48`.
2. Require contiguous windows less than 150 ms old, a matching synchronized
   tip outside IBD, finite progress and plausible call times. Require
   process-scoped load from v51B and a local, error-free macOS battery
   telemetry channel read within two seconds. Registry magnitude never
   drives a verdict or increases a budget. Missing telemetry, overload,
   wrong origin, stale samples or an unqualified policy revert to v51B.
   A new epoch starts without pressure, forecasts or outstanding tickets.
   Clock regression invalidates interrupted work. A stale completion cannot
   acknowledge it. Rejected or interrupted requests require fresh submission.
3. Two consecutive high windows enter pressure and two low windows release it.
   High means observed RPC duty at least 75%, one call at least 5 ms, or
   one-minute load at least the CPU count. Duty measures client occupancy,
   not node CPU. Over twice the CPU count is outside the policy. A queue
   holds at most four pending tickets, FIFO, one active at a time. A job
   can be delayed by pressure until the earliest of sample expiry, 250 ms
   since arrival and its deadline minus the 15 s replay reserve. The 250 ms
   budget is for intentional waiting. OS wake and dispatch latency are
   additional. Backlog may cause an explicit refusal. The original absolute
   deadline stays fixed, at most 30 s from admission, and late completion
   is refused. No existing verifier timeout is extended.
4. After admission both arms perform the same complete request-local
   `verify_pair` replay. No deferred or partial result earns credit. The
   observer runs separately with a bounded mailbox and a 10 s trial limit.
   A stalled observation cannot block independent proof and heartbeat
   delivery. Missing node work invalidates the comparison.
5. A local shadow forecast reuses the v50L robust summary and v50M integer
   arithmetic on five completed windows of six RPC latency order statistics.
   A window must be fresh when admitted. History can span five such intervals.
   Four of five rows must jointly support the median within 2 ms. A local
   next-window p95 forecast expires after one signal lifetime. The pilot
   scores only a prior forecast against the following window. The forecast
   has no dispatch authority. Only the current in-memory proposal is
   reviewable. No external updates, federation votes or transfer of a fee
   model to CPU scheduling. V50I risk and fee caps, native continuity,
   AmbientNode safety controls and 51A are unchanged.

## Held-out comparison

The smoke run checked controller operation and exposed a mismatch between
single-signal expiry and the history needed for a local forecast. The history
bound was corrected before the measured series. Code hashes were recorded
before measurement and checked again afterward. The predeclared comparisons
were within-round local RPC p95 and throughput. No timing criterion determines
whether the tests pass.

* Same Mac15,9, 16 logical CPUs, 48 GiB, Python 3.11.14 and v51B native
  binaries. The comparison runs after the separate regression work. One
  Core 30.2 process and one unchanged tip for all 18 trials. All six order
  permutations of paired v51B, opt-in v51C and node-only control.
* Two warm-up calls outside timing. Each timed workload has 32 windows
  of eight level-2 chain checks followed by one status call, then two
  status calls after 10 ms gaps. Each arm completes 1,740 calls. Latency
  covers local HTTP round trips including response parsing. Throughput
  includes the quiet gaps and client overhead. The control has the same
  measurement client without AILEE replay or heartbeat.
* Each replay arrives after the second observation window, verifies four
  records and requires the same v51B result hash. Six requests per AILEE arm
  give 24 verified records per arm. They replay identical evidence. These
  are not 24 new executions. A separate pinned simulated native clock
  advances twelve times by 50 ticks at 500 ms intervals, reloading the
  previous snapshot pin and checking the prefix each time. This measures a
  finite local service window, not real-time validation or production liveness.
* Foreground CPU includes reaped verification children. Open counts come
  from the CPython audit hook. During-burst counts cover the first 32
  windows. They are contention proxies, not disk bytes, network propagation
  or direct Core CPU counters. Full trial CPU also includes the controller
  and heartbeat, excluding the resident Core process. Timing can vary with
  unrelated Mac activity. No calibrated energy attribution is available.

## Results on this Mac

**No local Bitcoin Core responsiveness improvement was demonstrated.**
Keep 51B as the default. The adaptive queue responded to all six bursts and
shifted optional work later. Total replay work did not fall. AILEE service
took longer in every round. Six short comparisons do not establish the cause
of small timing differences or predict behavior under sustained validation
load.

Values below are means of six trial statistics ± sample standard deviation.
Latency is a nearest-rank statistic per trial, in milliseconds. Each trial
contains the same 290 measured requests. No rounds were omitted.

| Node RPC measure | Paired 51B | Adaptive 51C | Node only |
|---|---:|---:|---:|
| p50 ms | 6.379 ± 0.032 | 6.347 ± 0.101 | 6.112 ± 0.059 |
| p95 ms | 6.979 ± 0.080 | 7.085 ± 0.238 | 6.864 ± 0.299 |
| Calls/s | 173.423 ± 0.973 | 172.702 ± 3.249 | 177.869 ± 3.110 |

| Round and order (N is node only) | 51B p95 ms | 51C p95 ms | N p95 ms | Change in calls/s, C minus B |
|---|---:|---:|---:|---:|
| 1 B C N | 6.923 | 7.036 | 7.325 | −3.158 |
| 2 C B N | 6.951 | 7.559 | 6.503 | −6.597 |
| 3 N B C | 7.061 | 6.968 | 6.883 | +0.608 |
| 4 N C B | 6.885 | 7.052 | 7.055 | −1.708 |
| 5 B N C | 6.964 | 6.982 | 6.808 | +1.929 |
| 6 C N B | 7.090 | 6.913 | 6.612 | +4.601 |

Paired changes were +0.106 ± 0.277 ms for p95 and −0.721 ± 3.964 calls/s
for throughput. Two of six p95 comparisons improved, three of six throughput
comparisons improved. The control omits both the proof worker and heartbeat,
so it cannot separate their individual contributions.

| AILEE cost per replay | Paired 51B | Adaptive 51C |
|---|---:|---:|
| Queue wait ms | 0.012 ± 0.005 | 252.327 ± 1.953 |
| Replay elapsed ms | 3,036.92 ± 53.29 | 3,046.16 ± 81.14 |
| Queue through proof completion ms | 3,036.99 ± 53.30 | 3,298.54 ± 81.29 |
| Proof CPU ms including children | 304.52 ± 13.11 | 314.54 ± 23.10 |
| All trial CPU ms excluding Core | 1,100.38 ± 25.78 | 1,102.83 ± 49.17 |
| Signal processing ms | 0.141 ± 0.009 | 1.388 ± 0.097 |
| Overlap with busy burst ms | 1,538.28 ± 10.01 | 1,290.89 ± 26.02 |
| Subprocesses in burst / total | 13.33 / 28 | 11 / 28 |
| Write opens in burst / total | 36.83 / 74 | 31 / 74 |

All 12 proofs matched the pinned output, 24 records per AILEE arm.
During-burst launches fell from 80 to 66 and write opens from 221 to 186.
Total launches were 168 per arm and total write opens 444. The longest
observed 51C queue wait was 255.041 ms, including about 5 ms beyond the
intentional wait budget. No deadline was extended. Each arm replayed the
same native heartbeat root. No 500 ms cadence deadlines were missed across
144 observations. Completion p95 was 173.59 ms for 51B and 179.58 ms for 51C.
The local shadow scored 142 next-window forecasts. Mean trial absolute
error was 318 microseconds. There is no prediction superiority or activation
claim.

A stronger test would require a longer fixed workload with demonstrable
CPU or storage contention, separately instrumented node service time,
multiple representative machines and a fresh independent evaluation set.
The present results do not justify promotion or any energy-saving claim.

### Evidence integrity

The checked source SHA-256 values before and after the run were
`2668ac912bcaf943665e731c1cf9a3295d179d54436976d11cec382d0a499967`
for the scheduler and
`236aff1ef9705efa5da6ee861e197e76a8e177d3c3a19b62a64d9aa6c344b4d8`
for the trial command. The raw report preserves the clock, verifier,
Core and input pins. All 5,220 timings were checked against the reported
latencies, throughput, arm order and summary. The 290 timings per trial
are in call order as described above. Warm-up calls are excluded.

## Reproduce

Use the environment and pinned binaries in [V51 local qualification](LOCAL_QUALIFICATION_V51.md).
The dedicated comparison requires Core 30.2 and its CLI on PATH and both
independent Core hashes. Run the comparison separately from regressions.

```sh
python -B -m pilots.operations.node_trials
python -B -m pytest -o addopts='' -q -p no:cacheprovider pilots/operations/tests/test_scheduler.py
python -B -m pilots.operations.node_trials --isolated-regtest --adaptive --rounds 6
```

For regression coverage use the suites in the linked runbook and the
additional native blocked-observer check below.

```sh
python -B -m pilots.mainnet.tests.qualify_clock_isolation "$BRIDGE_CLOCK" "$BRIDGE_CLOCK_SHA256"
```

### Test-first record

The 28 initial cases were red on missing APIs. Subsequent red tests caught
idle and in-flight clock regression, the history horizon, offline cancellation
and an observer that blocked delivery beyond the deadline. All 37 passed,
including actual isolated Core and both native executables. Cumulative
runs passed 44 v51A/B, 296 v50, 140 v49 and 161 v48 cases, with zero skips.
All 11 native dual-clock tests, six Observatory tests, 43 frozen conformance
cases, 13 metadata tests, the metadata script and blocked-observer isolation
gate passed. The existing pytest-asyncio and Pydantic deprecation warnings
remain.

No production deployment, real wallet, mainnet action or independent-host
qualification. Local RPC and verification costs do not establish any change
in consensus, validation, block time, mining or the Bitcoin network.
