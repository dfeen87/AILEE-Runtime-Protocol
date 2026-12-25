"""Tests for fail-closed, cryptographically authenticated transaction endpoints."""

import secrets
import struct
import time
import hashlib

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from fastapi.testclient import TestClient

from api.main import app

client = TestClient(app)


class _OnlineCppClient:
    async def submit_transaction(self, tx_payload: dict):
        return {
            "status": "accepted",
            "tx_hash": _digest(tx_payload).hex(),
            "message": "Transaction submitted to mempool",
        }


ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


def _key(label):
    # Fixed synthetic keys for testing only.
    seed = int.from_bytes(hashlib.sha256(label.encode()).digest(), "big")
    return ec.derive_private_key(seed % (ORDER - 1) + 1, ec.SECP256K1())


def address(label):
    return _key(label).public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint
    ).hex()


def _digest(payload):
    memo = payload["data"].encode("utf-8")
    canonical = b"".join((
        b"AILEE/L2/Transaction/v1\x00",
        bytes.fromhex(payload["from_address"]),
        bytes.fromhex(payload["to_address"]),
        struct.pack(">QQ", payload["amount"], payload["timestamp_ms"]),
        bytes.fromhex(payload["nonce"]),
        struct.pack(">H", len(memo)),
        memo,
    ))
    return hashlib.sha256(canonical).digest()


def _signed_payload(
    sender: str, recipient: str, amount: int, data: str = "", ts_offset_ms: int = 0
):
    payload = {
        "version": 1,
        "from_address": address(sender),
        "to_address": address(recipient),
        "amount": amount,
        "timestamp_ms": time.time_ns() // 1_000_000 + ts_offset_ms,
        "nonce": secrets.token_hex(16),
        "data": data,
    }
    digest = _digest(payload)
    der = _key(sender).sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    r, s = utils.decode_dss_signature(der)
    compact = r.to_bytes(32, "big") + min(s, ORDER - s).to_bytes(32, "big")
    payload["signature"] = compact.hex()
    return payload, digest.hex()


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
    assert unsigned_resp.status_code == 422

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
    assert data["from_address"] == address("alice")
    assert data["to_address"] == address("bob")
    assert data["amount"] == 1000
    assert data["status"] == "pending"
    assert data["block_height"] is None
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
    assert data["from_address"] == address("alice")
    assert data["to_address"] == address("charlie")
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

    response = client.get(f"/transactions/address/{address('alice')}")
    assert response.status_code == 200
    assert response.json()["total_count"] >= 1

    response = client.get(f"/transactions/address/{address('bob')}")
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


def test_timestamp_is_bound(auth_headers, online_cpp_node):
    payload, _ = _signed_payload("alice", "bob", 1000, "Test")
    altered = {**payload, "timestamp_ms": payload["timestamp_ms"] + 1}
    assert client.post("/transactions/submit", json=altered, headers=auth_headers).status_code == 401
    assert client.post("/transactions/submit", json=payload, headers=auth_headers).status_code == 200


@pytest.mark.parametrize("field,value", [
    ("version", 2), ("version", True), ("amount", 500.0), ("amount", "500"),
    ("amount", 2_100_000_000_000_001), ("data", "🚀" * 251), ("data", None),
    ("timestamp_ms", -1), ("tx_hash", "0" * 64), ("public_key", address("alice")),
])
def test_submit_strict_shapes(auth_headers, online_cpp_node, field, value):
    payload, _ = _signed_payload("alice", "bob", 500)
    payload[field] = value
    assert client.post("/transactions/submit", json=payload, headers=auth_headers).status_code == 422


@pytest.mark.parametrize("offset", [-301_000, 16_000])
def test_submit_rejects_signed_timestamp_outside_window(auth_headers, online_cpp_node, offset):
    payload, _ = _signed_payload("alice", "bob", 500, ts_offset_ms=offset)
    assert client.post("/transactions/submit", json=payload, headers=auth_headers).status_code == 422


def test_submit_rejects_unbound_signer(auth_headers, online_cpp_node):
    payload, _ = _signed_payload("alice", "bob", 500)
    payload["from_address"] = address("charlie")
    assert client.post("/transactions/submit", json=payload, headers=auth_headers).status_code == 401
