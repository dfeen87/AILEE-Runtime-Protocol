#!/usr/bin/env python3
"""Phase 39F Cryptographic Failure & Real-Time Resilience Laboratory Runner.

Executes:
1. Native C++ laboratory (`build/ailee_resilience_lab`) covering reset snapshots,
   seeded multi-epoch trajectories, bounded exhaustive oracle verification, and
   local microsecond benchmarks.
2. Live isolated Bitcoin Core `-regtest` RPC/DualClock timing campaign (when
   `bitcoind` / `bitcoin-cli` are installed) with actual hardware/software metadata,
   sample counts, timing methodology, and variability.

Strictly refuses to extrapolate synthetic or regtest metrics to mainnet latency,
energy consumption, or production safety.
"""

from __future__ import annotations

import json
import math
import platform
import shutil
import socket
import statistics
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List

REPO_ROOT = Path(__file__).resolve().parent.parent
LAB_BIN = REPO_ROOT / "build" / "ailee_resilience_lab"
DUAL_CLOCK_BIN = REPO_ROOT / "build" / "ailee_dual_clock"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _stats_ms(samples_ms: List[float]) -> Dict[str, Any]:
    ordered = sorted(samples_ms)
    n = len(ordered)
    if n == 0:
        return {"sample_count": 0}
    mean_v = statistics.mean(ordered)
    p95_idx = min(n - 1, math.ceil(0.95 * n) - 1)
    return {
        "sample_count": n,
        "mean_ms": mean_v,
        "median_ms": statistics.median(ordered),
        "p95_ms": ordered[p95_idx],
        "min_ms": ordered[0],
        "max_ms": ordered[-1],
        "stddev_ms": statistics.stdev(ordered) if n > 1 else 0.0,
    }


def collect_environment_metadata() -> Dict[str, Any]:
    cpu_brand = platform.processor() or platform.machine()
    if platform.system() == "Darwin":
        try:
            cp = subprocess.run(
                ["sysctl", "-n", "machdep.cpu.brand_string"],
                capture_output=True, text=True, timeout=5,
            )
            if cp.returncode == 0 and cp.stdout.strip():
                cpu_brand = cp.stdout.strip()
        except Exception:
            pass
    mem_bytes = None
    if platform.system() == "Darwin":
        try:
            mp = subprocess.run(["sysctl", "-n", "hw.memsize"], capture_output=True, text=True, timeout=5)
            if mp.returncode == 0 and mp.stdout.strip().isdigit():
                mem_bytes = int(mp.stdout.strip())
        except Exception:
            pass

    btc_ver = "unavailable"
    if shutil.which("bitcoind"):
        try:
            bp = subprocess.run(["bitcoind", "--version"], capture_output=True, text=True, timeout=5)
            if bp.returncode == 0 and bp.stdout.splitlines():
                btc_ver = bp.stdout.splitlines()[0].strip()
        except Exception:
            pass

    return {
        "os": platform.system(),
        "os_release": platform.release(),
        "machine": platform.machine(),
        "cpu_model": cpu_brand,
        "logical_cpus": __import__("os").cpu_count(),
        "ram_bytes": mem_bytes,
        "python_version": platform.python_version(),
        "bitcoind_version": btc_ver,
    }


def run_regtest_campaign(samples: int = 8) -> Dict[str, Any]:
    if not DUAL_CLOCK_BIN.exists() or not shutil.which("bitcoind") or not shutil.which("bitcoin-cli"):
        return {
            "executed": False,
            "reason": "bitcoind, bitcoin-cli, or ailee_dual_clock binary missing",
        }

    with tempfile.TemporaryDirectory(prefix="ailee_39f_regtest_") as tmp:
        tmp_path = Path(tmp)
        datadir = tmp_path / "btc"
        datadir.mkdir(parents=True)
        state_dir = tmp_path / "dc_state"
        rpc_port = _free_port()
        p2p_port = _free_port()
        zmq_port = _free_port()
        rpc_url = f"http://127.0.0.1:{rpc_port}"
        cookie_file = datadir / "regtest" / ".cookie"

        def btc(*args: str) -> str:
            res = subprocess.run(
                ["bitcoin-cli", "-regtest", f"-datadir={datadir}", f"-rpcport={rpc_port}", *args],
                capture_output=True, text=True, timeout=15,
            )
            if res.returncode != 0:
                raise RuntimeError(f"bitcoin-cli {' '.join(args)}: {res.stderr}")
            return res.stdout.strip()

        proc = subprocess.Popen(
            [
                "bitcoind", "-regtest", f"-datadir={datadir}", f"-rpcport={rpc_port}",
                f"-port={p2p_port}", "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1",
                "-server=1", "-listen=0", "-fallbackfee=0.0001",
                f"-zmqpubhashblock=tcp://127.0.0.1:{zmq_port}",
                f"-zmqpubsequence=tcp://127.0.0.1:{zmq_port}",
            ],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            deadline = time.monotonic() + 20.0
            while time.monotonic() < deadline:
                if cookie_file.exists():
                    try:
                        info = json.loads(btc("getblockchaininfo"))
                        if info.get("chain") == "regtest":
                            break
                    except Exception:
                        pass
                time.sleep(0.1)

            btc("createwallet", "miner")
            addr_a = btc("-rpcwallet=miner", "getnewaddress")
            addr_b = btc("-rpcwallet=miner", "getnewaddress")
            btc("-rpcwallet=miner", "generatetoaddress", "6", addr_a)

            reconcile_ms: List[float] = []
            for i in range(samples + 2):  # 2 warmup invocations
                t0 = time.perf_counter_ns()
                cp = subprocess.run(
                    [
                        str(DUAL_CLOCK_BIN),
                        "--mode", "REGTEST_OBSERVATION",
                        "--rpc-url", rpc_url,
                        "--cookie-file", str(cookie_file),
                        "--fast-ticks", "50",
                        "--required-confs", "3",
                        "--state-dir", str(state_dir),
                    ],
                    capture_output=True, text=True, timeout=20, check=True,
                )
                dt_ms = (time.perf_counter_ns() - t0) / 1e6
                if i >= 2:
                    reconcile_ms.append(dt_ms)
                btc("-rpcwallet=miner", "generatetoaddress", "1", addr_a)

            # Controlled 2-block reorg timing + verification
            tip_before = int(btc("getblockcount"))
            h_fork = btc("getblockhash", str(tip_before - 1))
            btc("invalidateblock", h_fork)
            btc("-rpcwallet=miner", "generatetoaddress", "3", addr_b)

            t0 = time.perf_counter_ns()
            reorg_cp = subprocess.run(
                [
                    str(DUAL_CLOCK_BIN),
                    "--mode", "REGTEST_OBSERVATION",
                    "--rpc-url", rpc_url,
                    "--cookie-file", str(cookie_file),
                    "--fast-ticks", "50",
                    "--required-confs", "3",
                    "--state-dir", str(state_dir),
                ],
                capture_output=True, text=True, timeout=20, check=True,
            )
            reorg_reconcile_ms = (time.perf_counter_ns() - t0) / 1e6
            reorg_json = json.loads(reorg_cp.stdout)
            return {
                "executed": True,
                "mode": "REGTEST_OBSERVATION (isolated localhost bitcoind)",
                "timing_methodology": "time.perf_counter_ns() wall-clock subprocess invocation of build/ailee_dual_clock (2 warmup + measured samples)",
                "configuration": {"fast_ticks_per_invocation": 50, "required_confs": 3, "warmup_samples": 2},
                "rpc_dual_clock_reconcile_latency": _stats_ms(reconcile_ms),
                "controlled_reorg_reconcile_ms": reorg_reconcile_ms,
                "reorg_rollbacks_observed": len(reorg_json.get("rollbacks", [])),
                "mainnet_inference_permitted": False,
            }
        finally:
            try:
                btc("stop")
                proc.wait(timeout=10)
            except Exception:
                proc.kill()
                proc.wait(timeout=5)


def run_all(output_path: Path) -> Dict[str, Any]:
    if not LAB_BIN.exists():
        raise FileNotFoundError(f"Missing C++ binary {LAB_BIN}")
    proc = subprocess.run([str(LAB_BIN)], capture_output=True, text=True, check=True, timeout=60)
    cpp_report = json.loads(proc.stdout)
    report: Dict[str, Any] = {
        **cpp_report,
        "environment": collect_environment_metadata(),
        "track_d_isolated_regtest_campaign": run_regtest_campaign(samples=8),
        "scientific_distinctions": {
            "simulated_vs_observed": "Track A/B C++ simulations are synthetic models; Track D regtest uses real isolated bitcoind RPC observations.",
            "local_commit_vs_settlement": "Local ALCOA commitments do not constitute Bitcoin on-chain finality; reorgs return checkpoints to LOCALLY_COMMITTED.",
            "cryptographic_diversity_vs_independence": "Nominal 5-algorithm diversity collapses to cut=1 under shared cloud infra; structural independence requires disjoint dependency closures.",
            "authorized_modeled_transition_vs_production": "Lab metrics reflect local isolated software behavior and do not assert production safety, mainnet latency, or energy consumption.",
        },
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return report


def main() -> int:
    out_file = REPO_ROOT / "artifacts" / "v39" / "phase39f_laboratory_report.json"
    report = run_all(out_file)
    print(f"Wrote Phase 39F laboratory report to {out_file}")
    print(
        f"Bounded exhaustive oracle mismatches: "
        f"T3={report['track_c_bounded_exhaustive_oracle']['theorem_t3_mismatches']}, "
        f"hypergraph={report['track_c_bounded_exhaustive_oracle']['forward_vs_dual_disagreements']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
