import pytest
from fastapi.testclient import TestClient
from api.main import app

client = TestClient(app)


def test_state_snapshot_fails_closed_when_cpp_offline():
    """Fail-closed guarantee: /state/snapshot must return 503 when C++ core is offline."""
    response = client.get("/state/snapshot")
    assert response.status_code == 503
    assert "unavailable" in response.json()["detail"].lower()


def test_state_snapshot_endpoint_when_cpp_online(monkeypatch):
    """Test state snapshot endpoint proxies structured V35 attributes from C++ core."""
    class _OnlineClient:
        async def get_state_snapshot(self):
            return {
                "active_sessions": [{"session_id": "session_1", "status": "idle"}],
                "broadcast_queues": [{"pending_count": 5, "queue_id": "mempool_queue"}],
                "current_tick_index": 7,
                "global_tick_count": 42,
                "replay_active": False,
                "subsystem_tick_count": 7,
                "total_ticks": 100,
            }

    import api.routers.state as state_router
    monkeypatch.setattr(state_router, "get_ailee_client", lambda: _OnlineClient())

    response = client.get("/state/snapshot")
    assert response.status_code == 200

    data = response.json()
    assert data["current_tick_index"] == 7
    assert isinstance(data["active_sessions"], list)
    for session in data["active_sessions"]:
        assert not session["session_id"].startswith("0x")
    assert isinstance(data["broadcast_queues"], list)


def test_replay_endpoints_fail_closed_when_cpp_offline():
    """Fail-closed guarantee: /replay/* must return 503 when C++ core is offline."""
    r_tick = client.get("/replay/tick/42")
    assert r_tick.status_code == 503
    r_audit = client.get("/replay/audit")
    assert r_audit.status_code == 503
    r_neg = client.get("/replay/tick/-1")
    assert r_neg.status_code == 422


def test_replay_tick_and_audit_when_cpp_online(monkeypatch):
    """Test replay tick & audit proxy passthrough when C++ core responds."""
    sample_tick = {
        "cluster_view": {
            "clock": {"consensus_time": 1000.0, "height": 10, "interval_seconds": 600.0},
            "coherence": 100.0,
            "envelopes": [],
            "node_count": 4,
            "replay_events": [],
        },
        "replay_mode_state": "active",
        "replay_phase": "execution",
        "scheduler_state_hash": "a" * 64,
        "telemetry_json": "{}",
        "tick_index": 42,
    }

    class _OnlineClient:
        async def get_replay_tick_by_index(self, index: int):
            return {**sample_tick, "tick_index": index}

        async def get_replay_audit(self):
            return [sample_tick]

    import api.routers.replay as replay_router
    monkeypatch.setattr(replay_router, "get_ailee_client", lambda: _OnlineClient())

    response = client.get("/replay/tick/42")
    assert response.status_code == 200
    assert response.json()["tick_index"] == 42
    audit_resp = client.get("/replay/audit")
    assert audit_resp.status_code == 200
    assert isinstance(audit_resp.json(), list)
    assert len(audit_resp.json()) == 1


def test_energy_advisory_endpoint():
    """Test the newly hardened energy advisory endpoint with strict schemas"""
    # 1. Valid payload
    payload = {
        "voltage": 400.0,
        "current": 150.0,
        "temperature": 35.0,
        "soc": 0.8,
        "dt": 1.0
    }
    response = client.post("/energy/advisory", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert "torque_scale" in data
    assert "risk_score" in data
    assert "confidence" in data
    assert data["require_derating"] is False

    # 2. Extreme but valid inputs triggering derating
    payload_extreme = {
        "voltage": 450.0,
        "current": 450.0, # triggers derating
        "temperature": 55.0, # triggers derating
        "soc": 0.4,
        "dt": 1.0
    }
    response = client.post("/energy/advisory", json=payload_extreme)
    assert response.status_code == 200
    data_ext = response.json()
    assert data_ext["require_derating"] is True
    assert data_ext["torque_scale"] == 0.5
    assert data_ext["confidence"] == 0.6

    # 3. Invalid inputs rejected by strict Pydantic models (SoC out of range)
    payload_invalid = {
        "voltage": 400.0,
        "current": 100.0,
        "temperature": 25.0,
        "soc": 1.2, # Out of range [0.0, 1.0]
        "dt": 1.0
    }
    response = client.post("/energy/advisory", json=payload_invalid)
    assert response.status_code == 422 # Validation error
