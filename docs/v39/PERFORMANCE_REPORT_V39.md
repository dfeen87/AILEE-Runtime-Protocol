# AILEE v39.0.0 (Proposed) — Local and Isolated Regtest Performance Report

## 1. Execution Environment and Measurement Methodology

All timing data below were recorded exclusively from local C++ and isolated localhost Bitcoin Core `-regtest` campaigns executed via `scripts/run_phase39f_laboratory.py` and persisted in `artifacts/v39/phase39f_laboratory_report.json`.

- **Hardware:** `Apple M3 Max`, 16 logical CPUs, 48 GiB RAM (`51539607552` bytes), `arm64`
- **OS / Runtime:** `Darwin 25.6.0`, Python `3.11.14`, OpenSSL `3.6.3`, `Bitcoin Core daemon version v30.2.0 bitcoind`
- **C++ Timing Method:** `std::chrono::steady_clock` (microsecond resolution) after warmup iterations
- **Regtest Timing Method:** `time.perf_counter_ns()` wall-clock subprocess invocations of `./build/ailee_dual_clock --mode REGTEST_OBSERVATION` against a local `bitcoind -regtest` instance (2 warmup + measured runs)

## 2. Measured C++ Local Throughput and Latency

| Benchmark Workload | Warmup / Samples ($n$) | Mean ($\mu$s) | Median ($\mu$s) | p95 ($\mu$s) | Min / Max ($\mu$s) | StdDev ($\mu$s) | Measured Throughput |
|---|---|---|---|---|---|---|---|
| 500-tick WNN Heartbeat Simulation | 2 / 10 | 1265.53 | 1263.94 | 1314.54 | 1235.17 / 1314.54 | 25.45 | 790.19 runs/s (395k ticks/s eq.) |
| Context-Bound 3-Signer Authorization (`Ed25519` + `secp256k1`) | 20 / 100 | 199.74 | 193.65 | 246.08 | 182.79 / 309.71 | 22.43 | 5006.62 ops/s |
| Dual-Oracle 6-Node / $q=4$ Structural Cut Cross-Check | 10 / 50 | 399.86 | 383.19 | 500.17 | 378.29 / 548.13 | 38.43 | 2500.89 solves/s |

## 3. Measured Isolated Bitcoin Core `-regtest` Dual-Clock Campaign

| Campaign Metric | Samples ($n$) | Mean (ms) | Median (ms) | p95 (ms) | Min / Max (ms) | StdDev (ms) | Notes |
|---|---|---|---|---|---|---|---|
| Subprocess `ailee_dual_clock` RPC Poll & State Reconcile | 8 (2 warmup) | 21.45 | 21.60 | 22.04 | 20.44 / 22.04 | 0.61 | Includes OS process spawn, HTTP JSON-RPC local cookie auth, journal append, and 50 fast ticks |
| Controlled 2-Block Regtest Reorg (`invalidateblock`) Reconcile | 1 | 28.95 | — | — | — | — | Observed 1 checkpoint orphan rollback cleanly (`rollbacks = 1`) |

## 4. Explicit Scientific Non-Extrapolation Boundaries

- **No Mainnet Inference:** Localhost `-regtest` RPC latencies reflect loopback IPC over single-node empty test blocks and MUST NOT be used to predict Bitcoin mainnet propagation latency, mempool inclusion times, or confirmation delay under fee contention.
- **No Energy Consumption Extrapolation:** Local execution duration on Apple Silicon does not support quantitative claims regarding global network power draw or hardware energy savings.
- **No Production Safety Guarantee:** High synthetic throughput does not substitute for distributed fault tolerance or institutional operational assurance (`mainnet_inference_permitted: false`).
