"""Tests for Phase 39A verified heartbeat activation and artifact integrity."""

from __future__ import annotations

import hashlib
import json
import math
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.verify_heartbeat_log import (
    GENESIS_ROOT,
    HeartbeatVerificationError,
    _compute_expected_local_anchor,
    _compute_expected_state_root,
    verify_heartbeat_log_text,
)

BUILD_DIR = REPO_ROOT / "build"
NODE_BIN = BUILD_DIR / "ailee_node"
CMAKE_CACHE = BUILD_DIR / "CMakeCache.txt"


def _is_heartbeat_enabled_in_build() -> bool | None:
    if not CMAKE_CACHE.exists():
        return None
    for line in CMAKE_CACHE.read_text(encoding="utf-8", errors="ignore").splitlines():
        if line.startswith("ENABLE_HEARTBEAT:BOOL="):
            return line.split("=", 1)[1].strip().upper() == "ON"
    return None


def _rechain_and_resummary(recs: list[dict], ticks: int) -> str:
    prev_root = GENESIS_ROOT
    last_anchor = "none"
    completed_epochs = 0
    final_epoch = 0
    lines = []
    for rec in recs:
        cp = dict(rec)
        cp["previous_root"] = prev_root
        outcome = cp["transition_outcome"]
        epoch_id = int(cp["epoch_id"])
        phase_repr = cp["phase_repr"]
        if outcome == "EPOCH_ROLLOVER":
            completed_epochs += 1
            final_epoch = epoch_id
            cp["completed_epochs"] = completed_epochs
            epoch_exec_root = "0x" + hashlib.sha256(f"epoch-{epoch_id}".encode()).hexdigest()
        else:
            cp["completed_epochs"] = completed_epochs
            final_epoch = epoch_id
            epoch_exec_root = "none"
        cp["epoch_exec_root"] = epoch_exec_root
        state_root = _compute_expected_state_root(
            previous_root=prev_root,
            tick_index=int(cp["tick_index"]),
            phase_repr=phase_repr,
            epoch_id=epoch_id,
            transition_outcome=outcome,
            epoch_exec_root=epoch_exec_root,
        )
        cp["state_root"] = state_root
        if outcome == "EPOCH_ROLLOVER":
            local_anchor = _compute_expected_local_anchor(epoch_id, state_root)
            last_anchor = local_anchor
        else:
            local_anchor = "none"
        cp["local_anchor_commitment"] = local_anchor
        prev_root = state_root
        lines.append(json.dumps(cp))

    summary = {
        "record_type": "heartbeat_summary",
        "status": "COMPLETED",
        "build_heartbeat_enabled": True,
        "ticks_requested": ticks,
        "ticks_executed": ticks,
        "initial_tick_index": 0,
        "final_tick_index": ticks,
        "completed_epochs": completed_epochs,
        "final_epoch_id": final_epoch,
        "genesis_root": GENESIS_ROOT,
        "final_state_root": prev_root,
        "final_local_anchor_commitment": last_anchor,
        "error_message": "",
    }
    lines.append(json.dumps(summary))
    return "\n".join(lines) + "\n"


def _build_synthetic_valid_records(ticks: int = 10, with_rollover: bool = True) -> list[dict]:
    two_pi = 2.0 * math.pi
    step = 1.15 if with_rollover else 0.50
    epoch_id = 0
    prev_cycle = 0
    completed_epochs = 0
    recs = []
    for idx in range(1, ticks + 1):
        raw_theta = idx * step
        cur_cycle = math.floor(raw_theta / two_pi)
        wrapped = raw_theta - cur_cycle * two_pi
        phase_repr = f"{wrapped:.12f}"
        if cur_cycle > prev_cycle:
            epoch_id += cur_cycle - prev_cycle
            completed_epochs += cur_cycle - prev_cycle
            outcome = "EPOCH_ROLLOVER"
        else:
            outcome = "PHASE_ADVANCE"
        prev_cycle = cur_cycle
        recs.append({
            "record_type": "heartbeat_tick",
            "tick_index": idx,
            "phase": float(phase_repr),
            "phase_repr": phase_repr,
            "raw_theta": raw_theta,
            "epoch_id": epoch_id,
            "completed_epochs": completed_epochs,
            "previous_root": GENESIS_ROOT,
            "state_root": GENESIS_ROOT,
            "epoch_exec_root": "none",
            "transition_outcome": outcome,
            "local_anchor_commitment": "none",
            "state_accepted": True,
        })
    return recs


def _build_synthetic_valid_log(ticks: int = 10, rollover_tick: int = 6) -> str:
    recs = _build_synthetic_valid_records(ticks=ticks, with_rollover=(rollover_tick <= ticks))
    return _rechain_and_resummary(recs, ticks=ticks)


def test_verifier_accepts_valid_log_and_rejects_empty_truncated_and_fabricated():
    valid_log = _build_synthetic_valid_log(ticks=10, rollover_tick=6)
    report = verify_heartbeat_log_text(valid_log, expected_ticks=10, min_epochs=1)
    assert report["verified"] is True
    assert report["ticks_executed"] == 10
    assert report["epochs_completed_in_run"] == 1

    # Mutation 1: Empty artifact
    with pytest.raises(HeartbeatVerificationError, match="empty"):
        verify_heartbeat_log_text("", expected_ticks=10, min_epochs=1)

    # Mutation 2: Truncated artifact (missing summary)
    truncated_no_summary = "\n".join(valid_log.splitlines()[:-1]) + "\n"
    with pytest.raises(HeartbeatVerificationError, match="heartbeat_summary"):
        verify_heartbeat_log_text(truncated_no_summary, expected_ticks=10, min_epochs=1)

    # Mutation 3: Missing tick count (truncated ticks with altered summary)
    lines = valid_log.splitlines()
    fewer_ticks = "\n".join(lines[:5] + [lines[-1]]) + "\n"
    with pytest.raises(HeartbeatVerificationError, match="Tick count mismatch"):
        verify_heartbeat_log_text(fewer_ticks, expected_ticks=10, min_epochs=1)

    # Mutation 4: Fabricated state_root
    tampered_obj = json.loads(lines[2])
    tampered_obj["state_root"] = "0x" + ("a" * 64)
    tampered_log = "\n".join(lines[:2] + [json.dumps(tampered_obj)] + lines[3:]) + "\n"
    with pytest.raises(HeartbeatVerificationError, match="state_root mismatch"):
        verify_heartbeat_log_text(tampered_log, expected_ticks=10, min_epochs=1)

    # Mutation 5: Fabricated local_anchor_commitment
    rollover_obj = json.loads(lines[5])
    rollover_obj["local_anchor_commitment"] = "0x" + ("b" * 64)
    tampered_anchor_log = "\n".join(lines[:5] + [json.dumps(rollover_obj)] + lines[6:]) + "\n"
    with pytest.raises(HeartbeatVerificationError, match="local_anchor_commitment mismatch"):
        verify_heartbeat_log_text(tampered_anchor_log, expected_ticks=10, min_epochs=1)

    # Mutation 6: Zero epochs completed
    no_epoch_log = _build_synthetic_valid_log(ticks=10, rollover_tick=999)
    with pytest.raises(HeartbeatVerificationError, match="minimum required"):
        verify_heartbeat_log_text(no_epoch_log, expected_ticks=10, min_epochs=1)

    # Mutation 7: Non-canonical / unrelated daemon stdout rejected
    with pytest.raises(HeartbeatVerificationError, match="unexpected non-canonical"):
        verify_heartbeat_log_text("INFO AILEE-Core Node is now RUNNING\n", expected_ticks=10, min_epochs=1)

    # Mutation 8 (Phase 39I): Bogus EPOCH_ROLLOVER without 2*pi crossing (even with valid SHA-256 chain!)
    fake_roll_recs = _build_synthetic_valid_records(ticks=10, with_rollover=False)
    for i in range(4, 10):
        fake_roll_recs[i]["epoch_id"] = 1
    fake_roll_recs[4]["transition_outcome"] = "EPOCH_ROLLOVER"
    with pytest.raises(HeartbeatVerificationError):
        verify_heartbeat_log_text(_rechain_and_resummary(fake_roll_recs, 10), expected_ticks=10, min_epochs=1)

    # Mutation 9 (Phase 39I): Bogus PHASE_ADVANCE across a 2*pi crossing (suppressed rollover)
    fake_adv_recs = _build_synthetic_valid_records(ticks=10, with_rollover=True)
    for i in range(5, 10):
        fake_adv_recs[i]["epoch_id"] = 0
    fake_adv_recs[5]["transition_outcome"] = "PHASE_ADVANCE"
    with pytest.raises(HeartbeatVerificationError):
        verify_heartbeat_log_text(_rechain_and_resummary(fake_adv_recs, 10), expected_ticks=10, min_epochs=0)


def test_ailee_node_cli_gates_and_bounded_execution(tmp_path: Path):
    if not NODE_BIN.exists():
        pytest.skip("ailee_node binary not built")

    # --help must exit cleanly without starting daemon
    help_proc = subprocess.run(
        [str(NODE_BIN), "--help"],
        capture_output=True,
        text=True,
        timeout=5,
    )
    assert help_proc.returncode == 0
    assert "--simulate-wnn" in help_proc.stdout

    # Invalid arguments must fail immediately (never hang as daemon)
    for bad_args in [
        ["--unknown-flag"],
        ["--heartbeat"],
        ["--simulate-wnn", "--ticks", "5"],
        ["--heartbeat", "--simulate-wnn", "--ticks", "0"],
        ["--heartbeat", "--simulate-wnn", "--ticks", "-3"],
    ]:
        proc = subprocess.run(
            [str(NODE_BIN), *bad_args],
            capture_output=True,
            text=True,
            timeout=5,
        )
        assert proc.returncode != 0, f"Expected non-zero for {bad_args}"

    hb_enabled = _is_heartbeat_enabled_in_build()
    sim_proc = subprocess.run(
        [str(NODE_BIN), "--heartbeat", "--simulate-wnn", "--ticks", "500"],
        capture_output=True,
        text=True,
        timeout=15,
    )

    if hb_enabled is False:
        # When compiled without -DENABLE_HEARTBEAT=ON, must fail closed.
        assert sim_proc.returncode != 0
        assert "ENABLE_HEARTBEAT=ON" in sim_proc.stderr
    elif hb_enabled is True:
        assert sim_proc.returncode == 0, sim_proc.stderr
        report = verify_heartbeat_log_text(sim_proc.stdout, expected_ticks=500, min_epochs=1)
        assert report["ticks_executed"] == 500
        assert report["epochs_completed_in_run"] > 0
        assert report["epochs_completed_in_run"] != 500

        # Verify restart equivalence via CLI --state-file (250 + 250 == 500)
        ckpt_file = tmp_path / "restart.ckpt"
        p1 = subprocess.run(
            [str(NODE_BIN), "--heartbeat", "--simulate-wnn", "--ticks", "250", "--state-file", str(ckpt_file)],
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert p1.returncode == 0, p1.stderr
        p2 = subprocess.run(
            [str(NODE_BIN), "--heartbeat", "--simulate-wnn", "--ticks", "250", "--state-file", str(ckpt_file)],
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert p2.returncode == 0, p2.stderr
        summary2 = json.loads(p2.stdout.strip().splitlines()[-1])
        assert summary2["final_tick_index"] == 500
        assert summary2["final_state_root"] == report["final_state_root"]
        assert summary2["final_local_anchor_commitment"] == report["final_local_anchor_commitment"]
