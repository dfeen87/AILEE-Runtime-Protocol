"""Phase 39G Mutation Gate Verification Tests.

Proves that mutating or omitting critical evidence, heartbeats, signatures,
epochs, or transitions causes each respective gate to fail closed rather than
silently succeeding. Also enforces reconciled v44.0.0 metadata and exact frozen v12 artifact bytes.
"""

from __future__ import annotations

import json
import hashlib
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from api.main import app
from api.routers.v39_epoch_recovery import get_epoch_store, reset_epoch_store
from api.routers.v39_governance import get_governance_state, reset_governance_state
from scripts.verify_heartbeat_log import HeartbeatVerificationError, verify_heartbeat_log_text

REPO_ROOT = Path(__file__).resolve().parent.parent
RESEARCH_TOKEN = "test-only-v39-isolated-research-token"
client = TestClient(app, headers={"X-AILEE-Research-Token": RESEARCH_TOKEN})


@pytest.fixture(autouse=True)
def _reset_state(tmp_path, monkeypatch):
    monkeypatch.setenv("AILEE_V39_RESEARCH_TOKEN", RESEARCH_TOKEN)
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
            "base_payload_digest": "0x" + ("ab" * 32),
            "approvals": [],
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
            "base_payload_digest": "0x" + ("cd" * 32),
            "approvals": [],
        },
    )
    assert r_ep.status_code == 200
    assert r_ep.json()["accepted"] is False


def test_v39_release_metadata_and_frozen_artifacts_preserved():
    checks = [
        ("CMake project", "CMakeLists.txt", r"project\(AILEE_Core VERSION (\d+\.\d+\.\d+)"),
        ("CMake protocol default", "CMakeLists.txt", r'set\(AILEE_PROTOCOL_VERSION "(\d+\.\d+\.\d+)"'),
        ("pyproject.toml", "pyproject.toml", r'^version = "(\d+\.\d+\.\d+)"'),
        ("CITATION.cff", "CITATION.cff", r"^version:\s*(\d+\.\d+\.\d+)"),
        ("api/config.py", "api/config.py", r'app_version:.*default="(\d+\.\d+\.\d+)"'),
        ("api v37 status", "api/routers/v37.py", r'^\s*"version": "(\d+\.\d+\.\d+)"'),
        ("WebServerDemo", "examples/WebServerDemo.cpp", r'status\.version\s*=\s*"(\d+\.\d+\.\d+)'),
        ("RuntimeProtocol.hpp", "include/ailee/protocol/RuntimeProtocol.hpp", r'version\{"(\d+\.\d+\.\d+)"\}'),
        ("README.md", "README.md", r"Current Version number:.*?(\d+\.\d+\.\d+)"),
    ]
    versions = {}
    for label, rel, pattern in checks:
        text = (REPO_ROOT / rel).read_text(encoding="utf-8")
        m = re.search(pattern, text, re.MULTILINE | re.DOTALL)
        assert m is not None, f"Version pattern not found in {label}"
        versions[label] = m.group(1)

    pkg = json.loads((REPO_ROOT / "package.json").read_text(encoding="utf-8"))
    versions["package.json"] = pkg["version"]

    lock = json.loads((REPO_ROOT / "package-lock.json").read_text(encoding="utf-8"))
    versions["package-lock root"] = lock["version"]
    versions["package-lock package"] = lock["packages"][""]["version"]
    runtime_versions = re.findall(
        r'state\.version\s*=\s*"(\d+\.\d+\.\d+)"',
        (REPO_ROOT / "src/ailee/protocol/RuntimeProtocol.cpp").read_text(encoding="utf-8"),
    )
    assert len(runtime_versions) == 2, f"Expected both runtime version assignments, got {runtime_versions}"
    versions.update({f"RuntimeProtocol.cpp assignment {i + 1}": value for i, value in enumerate(runtime_versions)})
    assert len(versions) == 14, f"Authoritative version field inventory changed: {versions}"
    assert set(versions.values()) == {"44.0.0"}, f"Unexpected version divergence: {versions}"
    historical = json.loads((REPO_ROOT / "artifacts/v39/v39_evidence_manifest.json").read_text())["artifact_sha256_hashes"]
    expected = {p: v for p, v in historical.items() if p.startswith("artifacts/v12/")}
    actual = {p.relative_to(REPO_ROOT).as_posix(): "0x" + hashlib.sha256(p.read_bytes()).hexdigest()
              for p in (REPO_ROOT / "artifacts/v12").iterdir() if p.is_file()}
    assert len(expected) == 9 and actual == expected, "Frozen v12 artifact inventory or bytes changed"


def test_fresh_process_wal_failure_crash_tail_and_durable_replay_recovery(tmp_path: Path):
    import subprocess

    probe = REPO_ROOT / "build" / "ailee_recovery_probe"
    if not probe.exists():
        pytest.skip("ailee_recovery_probe binary not built")

    wal_dir = tmp_path / "fresh_proc_wal"
    wal_dir.mkdir(parents=True, exist_ok=True)

    # Process 1: Commit tx1 + stale snapshot + renew epoch 2 + governed enroll k-op-2 + governed revoke k-val
    p1 = subprocess.run(
        [str(probe), "bootstrap-commit", "--dir", str(wal_dir)],
        capture_output=True, text=True, check=True, timeout=15,
    )
    boot_info = json.loads(p1.stdout)
    assert boot_info["ok"] is True
    expected_root = boot_info["state_root"]

    # Process 2: Fresh OS process recovers WAL, injects WAL write failure -> abort atomically without consuming nonce
    p2 = subprocess.run(
        [str(probe), "inject-wal-fail", "--dir", str(wal_dir)],
        capture_output=True, text=True, check=True, timeout=15,
    )
    fail_info = json.loads(p2.stdout)
    assert fail_info["ok"] is True
    assert fail_info["durable_write_failed"] is True
    assert fail_info["nonce_consumed"] is False
    assert fail_info["state_root"] == expected_root

    # Process 3: Append partial crash tail to accepted_journal.jsonl
    p3 = subprocess.run(
        [str(probe), "partial-crash-wal", "--dir", str(wal_dir)],
        capture_output=True, text=True, check=True, timeout=15,
    )
    assert json.loads(p3.stdout)["ok"] is True

    # Process 4: Brand-new OS process verifies stale snapshot + discarded partial tail + recovered k-op-2 + revoked k-val + blocked replay + retry succeeds
    p4 = subprocess.run(
        [str(probe), "verify-restart", "--dir", str(wal_dir), "--expected-root", expected_root],
        capture_output=True, text=True, check=True, timeout=15,
    )
    res_info = json.loads(p4.stdout)
    assert res_info["ok"] is True
    assert res_info["stale_snapshot_detected"] is True
    assert res_info["partial_journal_tail_discarded"] is True
    assert res_info["enrolled_key_recovered"] is True
    assert res_info["revoked_key_enforced"] is True
    assert res_info["replay_blocked"] is True
    assert res_info["retry_after_wal_fail_accepted"] is True
