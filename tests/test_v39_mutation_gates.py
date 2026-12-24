"""Phase 39G Mutation Gate Verification Tests.

Proves that mutating or omitting critical evidence, heartbeats, signatures,
epochs, or transitions causes each respective gate to fail closed rather than
silently succeeding. Also enforces preservation of v38.0.0 metadata and
historical artifacts.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from api.main import app
from api.routers.v39_epoch_recovery import get_epoch_store, reset_epoch_store
from api.routers.v39_governance import get_governance_state, reset_governance_state
from scripts.verify_heartbeat_log import HeartbeatVerificationError, verify_heartbeat_log_text

REPO_ROOT = Path(__file__).resolve().parent.parent
client = TestClient(app)


@pytest.fixture(autouse=True)
def _reset_state(tmp_path):
    reset_governance_state()
    reset_epoch_store(str(tmp_path / "mut_wal"))
    yield
    reset_governance_state()
    reset_epoch_store()


def test_heartbeat_mutation_gates_reject_empty_truncated_and_fabricated_logs():
    # 1. Empty heartbeat output fails gate
    with pytest.raises(HeartbeatVerificationError):
        verify_heartbeat_log_text("", expected_ticks=500, min_epochs=1)

    # 2. Truncated output (< 500 ticks) fails gate
    partial = json.dumps({
        "record_type": "tick",
        "tick_index": 1,
        "phase": "0.100000000000",
        "epoch_id": 1,
        "previous_root": "0x" + ("0" * 64),
        "state_root": "0x" + ("a" * 64),
        "transition_outcome": "CONTINUE",
        "local_anchor_commitment": "none",
    })
    with pytest.raises(HeartbeatVerificationError):
        verify_heartbeat_log_text(partial + "\n", expected_ticks=500, min_epochs=1)

    # 3. Fabricated NaN / non-canonical record fails gate
    fabricated = '{"record_type":"tick","tick_index":1,"phase":NaN}'
    with pytest.raises(HeartbeatVerificationError):
        verify_heartbeat_log_text(fabricated, expected_ticks=1, min_epochs=1)


def test_malformed_evidence_and_invalid_transition_mutation_gates():
    gov = get_governance_state()

    # 1. Malformed payload_digest fails request validation (422)
    bad_env = {
        "principal_id": "operator:alice",
        "operation": "ANCHOR_STATE",
        "payload_digest": "NOT_A_64_HEX_DIGEST",
        "policy_version": gov.policy_version,
        "policy_digest": gov.policy_digest(),
        "runtime_network_id": gov.runtime_network_id,
        "key_epoch": 1,
        "expiry_tick": 999,
        "replay_nonce": "mut-bad-digest",
    }
    resp = client.post(
        "/v39/governance/authorize",
        json={
            "telemetry": {
                "current_fee_rate": 25.0,
                "high_fee_band": 50.0,
                "recent_volatility": 0.2,
                "block_interval_avg": 600,
                "time_since_last_block": 300,
                "daily_change_pct": 1.0,
                "signal_coherence": 0.95,
            },
            "envelope": bad_env,
            "approvals": [],
            "zk_recursion_root": "0x" + ("1" * 64),
        },
    )
    assert resp.status_code == 422

    # 2. Invalid epoch renewal with wrong operation fails gate without mutating epoch
    bad_renew = {
        **bad_env,
        "payload_digest": "0x" + ("ab" * 32),
        "operation": "NOT_RENEW_OP",
        "replay_nonce": "mut-wrong-op",
    }
    r_ren = client.post(
        "/v39/epoch/renew",
        json={
            "telemetry": {
                "current_fee_rate": 25.0,
                "high_fee_band": 50.0,
                "recent_volatility": 0.2,
                "block_interval_avg": 600,
                "time_since_last_block": 300,
                "daily_change_pct": 1.0,
                "signal_coherence": 0.95,
            },
            "envelope": bad_renew,
            "approvals": [],
            "zk_recursion_root": "0x" + ("1" * 64),
        },
    )
    assert r_ren.status_code == 200
    assert r_ren.json()["accepted"] is False
    assert get_epoch_store().active_epoch_id == 1

    # 3. Wrong epoch on /v39/epoch/execute fails gate
    wrong_ep = {**bad_env, "payload_digest": "0x" + ("cd" * 32), "key_epoch": 99, "replay_nonce": "mut-ep99"}
    r_ep = client.post(
        "/v39/epoch/execute",
        json={
            "telemetry": {
                "current_fee_rate": 25.0,
                "high_fee_band": 50.0,
                "recent_volatility": 0.2,
                "block_interval_avg": 600,
                "time_since_last_block": 300,
                "daily_change_pct": 1.0,
                "signal_coherence": 0.95,
            },
            "envelope": wrong_ep,
            "approvals": [],
            "zk_recursion_root": "0x" + ("1" * 64),
        },
    )
    assert r_ep.status_code == 200
    assert r_ep.json()["accepted"] is False


def test_historical_v38_metadata_and_artifacts_preserved():
    checks = [
        ("CMakeLists.txt", r"project\(AILEE_Core VERSION (\d+\.\d+\.\d+)"),
        ("pyproject.toml", r'^version = "(\d+\.\d+\.\d+)"'),
        ("CITATION.cff", r"^version:\s*(\d+\.\d+\.\d+)"),
        ("api/config.py", r'app_version:.*default="(\d+\.\d+\.\d+)"'),
        ("examples/WebServerDemo.cpp", r'status\.version\s*=\s*"(\d+\.\d+\.\d+)'),
        ("src/ailee/protocol/RuntimeProtocol.cpp", r'state\.version\s*=\s*"(\d+\.\d+\.\d+)"'),
        ("README.md", r"Current Version number:.*?(\d+\.\d+\.\d+)"),
    ]
    versions = {}
    for rel, pattern in checks:
        text = (REPO_ROOT / rel).read_text(encoding="utf-8")
        m = re.search(pattern, text, re.MULTILINE | re.DOTALL)
        assert m is not None, f"Version pattern not found in {rel}"
        versions[rel] = m.group(1)

    pkg = json.loads((REPO_ROOT / "package.json").read_text(encoding="utf-8"))
    versions["package.json"] = pkg["version"]

    assert set(versions.values()) == {"38.0.0"}, f"Unexpected version divergence: {versions}"
    assert (REPO_ROOT / "artifacts" / "v12").exists()
