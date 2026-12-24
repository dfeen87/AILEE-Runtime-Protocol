"""Phase 39B isolated Bitcoin Core regtest & dual-clock replay verification."""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import time
from pathlib import Path
from typing import Dict

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
DUAL_CLOCK_BIN = REPO_ROOT / "build" / "ailee_dual_clock"


def _require_or_skip(condition: bool, reason: str) -> None:
    if not condition:
        if os.environ.get("AILEE_REQUIRE_REGTEST") == "1":
            pytest.fail(reason)
        pytest.skip(reason)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _run_cli(args: list[str], timeout: int = 20) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(DUAL_CLOCK_BIN), *args],
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def _btc_cli(datadir: Path, rpc_port: int, *args: str) -> str:
    proc = subprocess.run(
        [
            "bitcoin-cli",
            "-regtest",
            f"-datadir={datadir}",
            f"-rpcport={rpc_port}",
            *args,
        ],
        capture_output=True,
        text=True,
        timeout=15,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"bitcoin-cli {' '.join(args)} failed: {proc.stderr}")
    return proc.stdout.strip()


def test_dual_clock_cli_mode_guards_and_replay(tmp_path: Path):
    _require_or_skip(DUAL_CLOCK_BIN.is_file(), "ailee_dual_clock binary not built")

    # MAINNET_READ_ONLY without explicit opt-in must fail closed
    denied = _run_cli([
        "--mode", "MAINNET_READ_ONLY",
        "--rpc-url", "http://127.0.0.1:8332",
        "--cookie-file", str(tmp_path / "missing.cookie"),
    ])
    assert denied.returncode != 0
    assert "opt_in_mainnet_read_only" in denied.stderr

    # Deterministic replay equivalence via CLI
    replay_events = [
        {"kind": 0, "fast_ticks": 60},
        {
            "kind": 2,
            "source": "REPLAY_INPUT",
            "source_seq": 1,
            "block": {
                "height": 1,
                "block_hash": "a" * 64,
                "prev_block_hash": "0" * 64,
                "chainwork": ("0" * 63) + "4",
                "confirmations": 1,
                "chain_name": "simulated",
                "informational_block_time": 1700000001,
                "connected": True,
            },
        },
        {"kind": 0, "fast_ticks": 60},
    ]
    replay_path = tmp_path / "replay.json"
    replay_path.write_text(json.dumps(replay_events), encoding="utf-8")

    r1 = _run_cli(["--mode", "SIMULATED", "--replay", str(replay_path)])
    r2 = _run_cli(["--mode", "SIMULATED", "--replay", str(replay_path)])
    assert r1.returncode == 0, r1.stderr
    assert r2.returncode == 0, r2.stderr
    d1 = json.loads(r1.stdout)
    d2 = json.loads(r2.stdout)
    assert d1["fast_tick_index"] == 120
    assert d1["completed_epochs"] == 2
    assert d1["local_state_root"] == d2["local_state_root"]
    assert d1["last_journal_entry_hash"] == d2["last_journal_entry_hash"]


def test_regtest_observation_unavailable_and_controlled_reorg(tmp_path: Path):
    _require_or_skip(DUAL_CLOCK_BIN.is_file(), "ailee_dual_clock binary not built")
    _require_or_skip(bool(shutil.which("bitcoind") and shutil.which("bitcoin-cli")),
                     "bitcoind/bitcoin-cli not installed")

    datadir = tmp_path / "btc_regtest"
    datadir.mkdir(parents=True)
    state_dir = tmp_path / "dual_clock_state"

    rpc_port = _free_port()
    p2p_port = _free_port()
    rpc_url = f"http://127.0.0.1:{rpc_port}"
    cookie_file = datadir / "regtest" / ".cookie"

    def start_bitcoind() -> subprocess.Popen[str]:
        proc = subprocess.Popen(
            [
                "bitcoind",
                "-regtest",
                f"-datadir={datadir}",
                f"-rpcport={rpc_port}",
                f"-port={p2p_port}",
                "-rpcbind=127.0.0.1",
                "-rpcallowip=127.0.0.1",
                "-server=1",
                "-listen=0",
                "-connect=0",
                "-dnsseed=0",
                "-discover=0",
                "-printtoconsole=0",
                "-fallbackfee=0.0001",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            if cookie_file.exists():
                try:
                    info = json.loads(_btc_cli(datadir, rpc_port, "getblockchaininfo"))
                    if info.get("chain") == "regtest":
                        return proc
                except Exception:
                    pass
            if proc.poll() is not None:
                raise RuntimeError(f"bitcoind exited early: {proc.stderr.read() if proc.stderr else ''}")
            time.sleep(0.2)
        proc.kill()
        proc.wait(timeout=5)
        raise TimeoutError("Timed out waiting for regtest bitcoind")

    def stop_bitcoind(proc: subprocess.Popen[str]) -> None:
        if proc.poll() is not None:
            return
        try:
            _btc_cli(datadir, rpc_port, "stop")
            proc.wait(timeout=10)
        except Exception:
            proc.kill()
            proc.wait(timeout=5)

    bitcoind_proc = start_bitcoind()
    try:
        _btc_cli(datadir, rpc_port, "createwallet", "miner")
        addr = _btc_cli(datadir, rpc_port, "-rpcwallet=miner", "getnewaddress")

        # Step 1: Mine 4 blocks -> height 4
        _btc_cli(datadir, rpc_port, "-rpcwallet=miner", "generatetoaddress", "4", addr)
        res1 = _run_cli([
            "--mode", "REGTEST_OBSERVATION",
            "--rpc-url", rpc_url,
            "--cookie-file", str(cookie_file),
            "--fast-ticks", "60",
            "--required-confs", "3",
            "--state-dir", str(state_dir),
        ])
        assert res1.returncode == 0, res1.stderr
        d1: Dict = json.loads(res1.stdout)
        assert d1["external_connected"] is True
        assert d1["external_height"] == 4
        assert d1["completed_epochs"] == 1
        cp0 = d1["checkpoints"][0]
        assert cp0["state"] == "EXTERNALLY_OBSERVED"
        assert cp0["on_chain_settled"] is False

        # Step 2: Mine 2 empty blocks -> height 6 -> cp0 has 3 header confirmations,
        # YET empty regtest blocks contain NO anchor settlement proof -> MUST stay EXTERNALLY_OBSERVED (on_chain_settled=False)
        _btc_cli(datadir, rpc_port, "-rpcwallet=miner", "generatetoaddress", "2", addr)
        res2 = _run_cli([
            "--mode", "REGTEST_OBSERVATION",
            "--rpc-url", rpc_url,
            "--cookie-file", str(cookie_file),
            "--fast-ticks", "0",
            "--required-confs", "3",
            "--state-dir", str(state_dir),
        ])
        assert res2.returncode == 0, res2.stderr
        d2 = json.loads(res2.stdout)
        assert d2["external_height"] == 6
        assert d2["checkpoints"][0]["observed_confirmations"] >= 3
        assert d2["checkpoints"][0]["state"] == "EXTERNALLY_OBSERVED"
        assert d2["checkpoints"][0]["anchor_inclusion_verified"] is False
        assert d2["checkpoints"][0]["on_chain_settled"] is False

        # Step 3: Node unavailable -> fast clock continues, local commitments remain non-settled
        stop_bitcoind(bitcoind_proc)
        res3 = _run_cli([
            "--mode", "REGTEST_OBSERVATION",
            "--rpc-url", rpc_url,
            "--cookie-file", str(cookie_file),
            "--fast-ticks", "60",
            "--required-confs", "3",
            "--state-dir", str(state_dir),
        ])
        assert res3.returncode == 0, res3.stderr
        d3 = json.loads(res3.stdout)
        assert d3["external_connected"] is False
        assert d3["fast_tick_index"] == 120
        assert d3["completed_epochs"] == 2
        assert d3["checkpoints"][1]["state"] == "LOCALLY_COMMITTED"
        assert d3["checkpoints"][1]["on_chain_settled"] is False

        # Step 4: Restart bitcoind, trigger controlled reorg (invalidate height 3, mine 5 blocks to a fresh address -> height 7)
        bitcoind_proc = start_bitcoind()
        _btc_cli(datadir, rpc_port, "loadwallet", "miner")
        alt_addr = _btc_cli(datadir, rpc_port, "-rpcwallet=miner", "getnewaddress")
        hash_at_3 = _btc_cli(datadir, rpc_port, "getblockhash", "3")
        _btc_cli(datadir, rpc_port, "invalidateblock", hash_at_3)
        _btc_cli(datadir, rpc_port, "-rpcwallet=miner", "generatetoaddress", "5", alt_addr)

        res4 = _run_cli([
            "--mode", "REGTEST_OBSERVATION",
            "--rpc-url", rpc_url,
            "--cookie-file", str(cookie_file),
            "--fast-ticks", "0",
            "--required-confs", "3",
            "--state-dir", str(state_dir),
        ])
        assert res4.returncode == 0, res4.stderr
        d4 = json.loads(res4.stdout)
        assert d4["external_connected"] is True
        assert d4["external_height"] == 7
        assert d4["checkpoints"][0]["state"] == "ORPHANED"
        assert d4["checkpoints"][0]["on_chain_settled"] is False
        assert len(d4["rollbacks"]) >= 1

        # Step 5: Explicit rollback/reconciliation re-anchors orphaned checkpoint onto new branch tip
        res5 = _run_cli([
            "--mode", "REGTEST_OBSERVATION",
            "--rpc-url", rpc_url,
            "--cookie-file", str(cookie_file),
            "--fast-ticks", "0",
            "--required-confs", "3",
            "--reconcile-orphans",
            "--state-dir", str(state_dir),
        ])
        assert res5.returncode == 0, res5.stderr
        d5 = json.loads(res5.stdout)
        assert d5["checkpoints"][0]["state"] == "EXTERNALLY_OBSERVED"
        assert d5["checkpoints"][0]["observed_height"] == 7
        assert d5["checkpoints"][0]["on_chain_settled"] is False

        # Step 6: isolated regtest fixture (not the runtime) creates a test
        # transaction with the exact OP_RETURN PUSH32 commitment. Mature only
        # synthetic coinbase outputs; no real wallet or mainnet transaction.
        _btc_cli(datadir, rpc_port, "-rpcwallet=miner", "generatetoaddress", "101", alt_addr)
        target = d5["checkpoints"][0]["local_anchor_commitment"].removeprefix("0x")
        def mine_test_commitment(data: str) -> str:
            raw = _btc_cli(datadir, rpc_port, "-rpcwallet=miner", "createrawtransaction",
                           "[]", json.dumps({"data": data}))
            funded = json.loads(_btc_cli(datadir, rpc_port, "-rpcwallet=miner", "fundrawtransaction", raw))
            signed = json.loads(_btc_cli(datadir, rpc_port, "-rpcwallet=miner", "signrawtransactionwithwallet", funded["hex"]))
            assert signed["complete"]
            txid = _btc_cli(datadir, rpc_port, "-rpcwallet=miner", "sendrawtransaction", signed["hex"])
            _btc_cli(datadir, rpc_port, "-rpcwallet=miner", "generatetoaddress", "1", alt_addr)
            return txid
        def observe():
            result = _run_cli([
                "--mode", "REGTEST_OBSERVATION", "--rpc-url", rpc_url,
                "--cookie-file", str(cookie_file), "--fast-ticks", "0",
                "--required-confs", "3", "--state-dir", str(state_dir),
            ], timeout=60)
            assert result.returncode == 0, result.stderr
            return json.loads(result.stdout)["checkpoints"][0]

        # Substring is not the exact canonical commitment.
        mine_test_commitment("ff" + target)
        assert not observe()["anchor_inclusion_verified"]
        anchor_tx = mine_test_commitment(target)
        included = observe()
        assert included["anchor_inclusion_verified"]
        assert included["settlement_txid"] == anchor_tx
        assert not included["on_chain_settled"]
        _btc_cli(datadir, rpc_port, "-rpcwallet=miner", "generatetoaddress", "2", alt_addr)
        qualified = observe()
        assert qualified["anchor_inclusion_verified"]
        assert qualified["on_chain_settled"]
        assert qualified["state"] == "CONFIRMATION_QUALIFIED"

        # Step 7: invalidate the actual anchor-containing block after it qualified.
        # A previous confirmation is conditional on active-chain membership.
        _btc_cli(datadir, rpc_port, "invalidateblock", qualified["settlement_block_hash"])
        orphaned = observe()
        assert orphaned["state"] == "ORPHANED"
        assert orphaned["on_chain_settled"] is False
        assert orphaned["anchor_inclusion_verified"] is False
        assert orphaned["settlement_txid"] == ""
        assert orphaned["settlement_block_hash"] == ""
    finally:
        stop_bitcoind(bitcoind_proc)
