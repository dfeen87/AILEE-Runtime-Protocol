"""Phase 39B Dual-Clock API and failover boundary tests."""

import pytest
from fastapi.testclient import TestClient

from api.bitcoin_rpc_failover import (
    BitcoinRPCEndpoint,
    BitcoinRPCFailoverManager,
    DualClockOperatingMode,
)
from api.main import app

client = TestClient(app)


def test_dual_clock_status_and_mode_separation():
    resp = client.get("/v39/dual-clock/status")
    assert resp.status_code == 200
    data = resp.json()
    assert data["timestamps_used_as_global_clock"] is False
    assert data["wallet_authority_enabled"] is False
    assert data["tx_submission_enabled"] is False
    assert data["auto_fallback_allowed"] is False

    # MAINNET_READ_ONLY without opt-in must be rejected
    r_denied = client.post(
        "/v39/dual-clock/mode/validate",
        json={"mode": "MAINNET_READ_ONLY", "opt_in_mainnet_read_only": False, "rpc_endpoint_configured": True},
    )
    assert r_denied.status_code == 403

    # MAINNET_READ_ONLY with explicit opt-in and endpoint succeeds read-only
    r_ok = client.post(
        "/v39/dual-clock/mode/validate",
        json={"mode": "MAINNET_READ_ONLY", "opt_in_mainnet_read_only": True, "rpc_endpoint_configured": True},
    )
    assert r_ok.status_code == 200
    assert r_ok.json()["tx_submission_enabled"] is False


def test_dual_clock_checkpoint_lifecycle_distinctions():
    base = {
        "checkpoint_id": "ckpt-1-e1",
        "fast_tick_index": 50,
        "local_epoch_id": 1,
        "local_state_root": "0x" + "a" * 64,
        "local_anchor_commitment": "0x" + "b" * 64,
        "required_confirmations": 3,
    }

    # Local commitment without external connection must NOT report on_chain_settled
    r_local = client.post("/v39/dual-clock/checkpoint/evaluate", json={**base, "external_connected": False})
    assert r_local.status_code == 200
    assert r_local.json()["state"] == "LOCALLY_COMMITTED"
    assert r_local.json()["on_chain_settled"] is False

    # External observation below confirmation threshold
    r_obs = client.post(
        "/v39/dual-clock/checkpoint/evaluate",
        json={
            **base,
            "external_connected": True,
            "observed_height": 100,
            "observed_block_hash": "c" * 64,
            "observed_chainwork": "0" * 63 + "a",
            "confirmations": 1,
        },
    )
    assert r_obs.status_code == 200
    assert r_obs.json()["state"] == "EXTERNALLY_OBSERVED"
    assert r_obs.json()["on_chain_settled"] is False

    # Negative regression: sufficient confirmations WITHOUT anchor inclusion proof MUST NOT settle!
    r_depth_only = client.post(
        "/v39/dual-clock/checkpoint/evaluate",
        json={
            **base,
            "external_connected": True,
            "observed_height": 100,
            "observed_block_hash": "c" * 64,
            "confirmations": 3,
            "anchor_inclusion_verified": False,
        },
    )
    assert r_depth_only.status_code == 200
    assert r_depth_only.json()["state"] == "EXTERNALLY_OBSERVED"
    assert r_depth_only.json()["header_confirmations_qualified"] is False
    assert r_depth_only.json()["reported_header_depth_met"] is True
    assert r_depth_only.json()["on_chain_settled"] is False

    # Even a correctly formatted claimed proof is not trusted by the stateless evaluator
    r_qual = client.post(
        "/v39/dual-clock/checkpoint/evaluate",
        json={
            **base,
            "external_connected": True,
            "observed_height": 100,
            "observed_block_hash": "c" * 64,
            "confirmations": 3,
            "anchor_inclusion_verified": True,
            "settlement_txid": "d" * 64,
            "settlement_commitment_hash": "0x" + "b" * 64,
        },
    )
    assert r_qual.status_code == 200
    assert r_qual.json()["state"] == "EXTERNALLY_OBSERVED"
    assert r_qual.json()["on_chain_settled"] is False
    assert r_qual.json()["anchor_inclusion_verified"] is False
    assert r_qual.json()["advisory_only"] is True
    assert r_qual.json()["observation_verified"] is False

    # Orphaned by reorg
    r_orph = client.post(
        "/v39/dual-clock/checkpoint/evaluate",
        json={**base, "external_connected": True, "orphaned_by_reorg": True},
    )
    assert r_orph.status_code == 200
    assert r_orph.json()["state"] == "ORPHANED"
    assert r_orph.json()["on_chain_settled"] is False
    assert r_orph.json()["rollback_required"] is True

    # Contradictory observation quarantined
    r_quar = client.post(
        "/v39/dual-clock/checkpoint/evaluate",
        json={**base, "contradictory_observation": True},
    )
    assert r_quar.status_code == 200
    assert r_quar.json()["state"] == "QUARANTINED"
    assert r_quar.json()["on_chain_settled"] is False


def test_failover_manager_blocks_writes_and_mock_fallback():
    ep = BitcoinRPCEndpoint(url="https://127.0.0.1:8332", username="u", password="p")

    with pytest.raises(PermissionError, match="opt_in_mainnet_read_only"):
        BitcoinRPCFailoverManager(
            [ep],
            read_only=True,
            operating_mode=DualClockOperatingMode.MAINNET_READ_ONLY,
            opt_in_mainnet_read_only=False,
        )

    mgr = BitcoinRPCFailoverManager(
        [ep],
        read_only=True,
        operating_mode=DualClockOperatingMode.MAINNET_READ_ONLY,
        opt_in_mainnet_read_only=True,
    )
    with pytest.raises(PermissionError, match="read-only observation mode"):
        mgr.rpc_call("sendrawtransaction", ["deadbeef"])

    sim_mgr = BitcoinRPCFailoverManager(
        [ep],
        read_only=True,
        operating_mode=DualClockOperatingMode.SIMULATED,
    )
    with pytest.raises(PermissionError, match="SIMULATED mode"):
        sim_mgr.rpc_call("getblockcount")
