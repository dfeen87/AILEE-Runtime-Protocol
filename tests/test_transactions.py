"""Tests for fail-closed, cryptographically authenticated transaction endpoints."""

import json
import hashlib
from datetime import datetime, timezone

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient

from api.main import app

client = TestClient(app)


class _OnlineCppClient:
    async def submit_transaction(self, tx_payload: dict):
        return {
            "status": "accepted",
            "tx_hash": tx_payload["tx_hash"],
            "message": "Transaction submitted to mempool",
        }

    async def get_l2_state(self):
        return {
            "state_root": "a" * 64,
            "block_height": 12,
            "total_transactions": 1,
            "last_anchor_height": 100,
        }


def _signed_payload(
    from_address: str,
    to_address: str,
    amount: int,
    data: str | None = None,
    ts_offset_ms: int = 0,
):
    priv = ec.generate_private_key(ec.SECP256K1())
    pub_hex = priv.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.CompressedPoint,
    ).hex()
    ts = datetime.now(timezone.utc).isoformat() + (f".{ts_offset_ms}" if ts_offset_ms else "")
    canonical = json.dumps(
        {
            "from_address": from_address,
            "to_address": to_address,
            "amount": amount,
            "data": data or "",
            "timestamp": ts,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    tx_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    sig_hex = priv.sign(tx_hash.encode("utf-8"), ec.ECDSA(hashes.SHA256())).hex()
    payload = {
        "from_address": from_address,
        "to_address": to_address,
        "amount": amount,
        "timestamp": ts,
        "public_key": pub_hex,
        "signature": sig_hex,
    }
    if data is not None:
        payload["data"] = data
    return payload, tx_hash


@pytest.fixture
def online_cpp_node(monkeypatch):
    import api.routers.transactions as tx_router

    monkeypatch.setattr(tx_router, "get_ailee_client", lambda: _OnlineCppClient())


def test_submit_fails_closed_503_when_cpp_offline(auth_headers):
    """Operational transaction submission must fail closed (503) when C++ node is offline."""
    payload, tx_hash = _signed_payload("alice", "bob", 1000, "Test payment")
    response = client.post("/transactions/submit", json=payload, headers=auth_headers)
    assert response.status_code == 503
    # Ensure rejected transaction was NOT persisted to SQLite.
    lookup = client.get(f"/transactions/hash/{tx_hash}")
    assert lookup.status_code == 404


def test_submit_rejects_unsigned_and_tampered_signatures(auth_headers, online_cpp_node):
    """Unsigned or forged transaction signatures must fail closed with 401."""
    unsigned_resp = client.post(
        "/transactions/submit",
        json={"from_address": "alice", "to_address": "bob", "amount": 500},
        headers=auth_headers,
    )
    assert unsigned_resp.status_code == 401

    payload, _ = _signed_payload("alice", "bob", 500, "Legit payment")
    tampered = dict(payload)
    tampered["amount"] = 999999
    bad_sig_resp = client.post("/transactions/submit", json=tampered, headers=auth_headers)
    assert bad_sig_resp.status_code == 401


def test_submit_transaction(auth_headers, online_cpp_node):
    """Test submitting a valid signed transaction when C++ core accepts."""
    payload, expected_hash = _signed_payload("alice", "bob", 1000, "Test payment")
    response = client.post("/transactions/submit", json=payload, headers=auth_headers)

    assert response.status_code == 200
    data = response.json()
    assert data["tx_hash"] == expected_hash
    assert data["from_address"] == "alice"
    assert data["to_address"] == "bob"
    assert data["amount"] == 1000
    assert data["status"] == "pending"
    assert data["block_height"] == 13
    assert "timestamp" in data


def test_submit_transaction_same_address(auth_headers, online_cpp_node):
    """Test that submitting to same address fails."""
    payload, _ = _signed_payload("alice", "alice", 100)
    response = client.post("/transactions/submit", json=payload, headers=auth_headers)
    assert response.status_code == 400
    assert "same address" in response.json()["detail"]


def test_submit_transaction_invalid_amount(auth_headers):
    """Test that invalid amount fails validation."""
    response = client.post(
        "/transactions/submit",
        json={"from_address": "alice", "to_address": "bob", "amount": 0},
        headers=auth_headers,
    )
    assert response.status_code == 422


def test_list_transactions(auth_headers, online_cpp_node):
    """Test listing all transactions."""
    payload, _ = _signed_payload("alice", "bob", 500)
    assert client.post("/transactions/submit", json=payload, headers=auth_headers).status_code == 200

    response = client.get("/transactions/list")
    assert response.status_code == 200
    data = response.json()
    assert "transactions" in data
    assert "total_count" in data
    assert "page" in data
    assert "page_size" in data


def test_get_transaction_by_hash(auth_headers, online_cpp_node):
    """Test getting a transaction by hash."""
    payload, _ = _signed_payload("alice", "charlie", 750)
    submit_response = client.post("/transactions/submit", json=payload, headers=auth_headers)
    assert submit_response.status_code == 200
    tx_hash = submit_response.json()["tx_hash"]

    response = client.get(f"/transactions/hash/{tx_hash}")
    assert response.status_code == 200
    data = response.json()
    assert data["tx_hash"] == tx_hash
    assert data["from_address"] == "alice"
    assert data["to_address"] == "charlie"
    assert data["amount"] == 750


def test_get_nonexistent_transaction():
    """Test getting a nonexistent transaction."""
    response = client.get("/transactions/hash/nonexistent123")
    assert response.status_code == 404
    assert "not found" in response.json()["detail"]


def test_get_transactions_by_address(auth_headers, online_cpp_node):
    """Test getting transactions for an address."""
    p1, _ = _signed_payload("alice", "bob", 100)
    p2, _ = _signed_payload("bob", "charlie", 200)
    assert client.post("/transactions/submit", json=p1, headers=auth_headers).status_code == 200
    assert client.post("/transactions/submit", json=p2, headers=auth_headers).status_code == 200

    response = client.get("/transactions/address/alice")
    assert response.status_code == 200
    assert response.json()["total_count"] >= 1

    response = client.get("/transactions/address/bob")
    assert response.status_code == 200
    assert response.json()["total_count"] >= 2


def test_transaction_pagination(auth_headers, online_cpp_node):
    """Test transaction list pagination."""
    for i in range(5):
        p, _ = _signed_payload(f"user{i}", f"user{i+1}", 100 * (i + 1))
        assert client.post("/transactions/submit", json=p, headers=auth_headers).status_code == 200

    response = client.get("/transactions/list?page=1&page_size=2")
    assert response.status_code == 200
    data = response.json()
    assert data["page"] == 1
    assert data["page_size"] == 2
    assert len(data["transactions"]) <= 2

    response = client.get("/transactions/list?page=2&page_size=2")
    assert response.status_code == 200
    assert response.json()["page"] == 2


def test_transaction_hash_deterministic(auth_headers, online_cpp_node):
    """Test distinct timestamps produce distinct canonical transaction hashes."""
    p1, _ = _signed_payload("alice", "bob", 1000, "Test", ts_offset_ms=1)
    p2, _ = _signed_payload("alice", "bob", 1000, "Test", ts_offset_ms=2)

    r1 = client.post("/transactions/submit", json=p1, headers=auth_headers)
    r2 = client.post("/transactions/submit", json=p2, headers=auth_headers)
    assert r1.status_code == 200 and r2.status_code == 200
    assert r1.json()["tx_hash"] != r2.json()["tx_hash"]
