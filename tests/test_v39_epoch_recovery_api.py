"""Phase 39E Governed Epoch Renewal, Revocation Isolation, and Recovery API Tests."""

from __future__ import annotations

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from fastapi.testclient import TestClient

from api.main import app
from api.routers.v39_epoch_recovery import get_epoch_store, reset_epoch_store
from api.routers.v39_governance import (
    AuthorizationEnvelopeModel,
    compute_envelope_bytes,
    compute_envelope_digest,
    get_governance_state,
    reset_governance_state,
)

client = TestClient(app)

VALID_ROOT = "0x123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0"
PAYLOAD = "0x" + ("cd" * 32)


@pytest.fixture(autouse=True)
def _reset_all(tmp_path):
    reset_governance_state()
    reset_epoch_store(str(tmp_path / "epoch_wal"))
    yield
    reset_governance_state()
    reset_epoch_store()


def _telemetry():
    return {
        "current_fee_rate": 25.0,
        "high_fee_band": 50.0,
        "recent_volatility": 0.2,
        "block_interval_avg": 600,
        "time_since_last_block": 300,
        "daily_change_pct": 1.0,
        "signal_coherence": 0.95,
    }


def _gen_ed():
    p = ed25519.Ed25519PrivateKey.generate()
    return p, p.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


def _gen_secp():
    p = ec.generate_private_key(ec.SECP256K1())
    return p, p.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint).hex()


def _register_signers():
    op_p, op_h = _gen_ed()
    sys_p, sys_h = _gen_secp()
    val_p, val_h = _gen_ed()
    rec1_p, rec1_h = _gen_ed()
    rec2_p, rec2_h = _gen_secp()
    for kid, sid, role, alg, pub in [
        ("k-op", "alice", "OPERATOR", "ED25519", op_h),
        ("k-sys", "bob", "SYSTEM", "SECP256K1_ECDSA_SHA256", sys_h),
        ("k-val", "carol", "VALIDATOR", "ED25519", val_h),
        ("k-rec1", "rec1", "RECOVERY_AUTHORITY", "ED25519", rec1_h),
        ("k-rec2", "rec2", "RECOVERY_AUTHORITY", "SECP256K1_ECDSA_SHA256", rec2_h),
    ]:
        r = client.post(
            "/v39/governance/keys/register",
            json={
                "key_id": kid,
                "signer_id": sid,
                "role": role,
                "algorithm": alg,
                "public_key_hex": pub,
                "allowed_network_id": "ailee-v39-sim",
            },
        )
        assert r.status_code == 200
    return {
        "op": ("k-op", "alice", "ED25519", op_p),
        "sys": ("k-sys", "bob", "SECP256K1_ECDSA_SHA256", sys_p),
        "val": ("k-val", "carol", "ED25519", val_p),
        "rec1": ("k-rec1", "rec1", "ED25519", rec1_p),
        "rec2": ("k-rec2", "rec2", "SECP256K1_ECDSA_SHA256", rec2_p),
    }


def _env(op_name: str, epoch: int, nonce: str) -> AuthorizationEnvelopeModel:
    gov = get_governance_state()
    return AuthorizationEnvelopeModel(
        principal_id="operator:alice",
        operation=op_name,
        payload_digest=PAYLOAD,
        policy_version=gov.policy_version,
        policy_digest=gov.policy_digest(),
        runtime_network_id=gov.runtime_network_id,
        key_epoch=epoch,
        expiry_tick=5000,
        replay_nonce=nonce,
    )


def _sign(tup, env: AuthorizationEnvelopeModel):
    kid, sid, alg, priv = tup
    msg = compute_envelope_bytes(env)
    sig = priv.sign(msg).hex() if alg == "ED25519" else priv.sign(msg, ec.ECDSA(hashes.SHA256())).hex()
    return {
        "key_id": kid,
        "signer_id": sid,
        "algorithm": alg,
        "signature_hex": sig,
        "bound_envelope_digest": compute_envelope_digest(env),
    }


def test_epoch_renewal_no_cross_epoch_pooling_and_governed_recovery():
    s = _register_signers()

    # Renew epoch 1 -> 2
    env_r = _env("RENEW_AUTHORIZATION_EPOCH", 1, "ren-1")
    r_ren = client.post(
        "/v39/epoch/renew",
        json={
            "telemetry": _telemetry(),
            "envelope": env_r.model_dump(),
            "approvals": [_sign(s["op"], env_r), _sign(s["sys"], env_r), _sign(s["val"], env_r)],
            "zk_recursion_root": VALID_ROOT,
            "new_epoch_duration_ticks": 100,
        },
    )
    assert r_ren.status_code == 200
    assert r_ren.json()["accepted"] is True
    assert r_ren.json()["active_epoch_id"] == 2
    assert r_ren.json()["entry"]["epoch_id"] == 1
    assert r_ren.json()["entry"]["transition_context"] == "governed-epoch-renewal"

    # Attempt cross-epoch share pooling (epoch 1 share pooled into epoch 2) -> rejected cleanly
    env_p = _env("ANCHOR_STATE", 2, "pool-1")
    r_pool = client.post(
        "/v39/epoch/execute",
        json={
            "telemetry": _telemetry(),
            "envelope": env_p.model_dump(),
            "approvals": [_sign(s["op"], env_p), _sign(s["sys"], env_p), _sign(s["val"], env_p)],
            "approval_claimed_epochs": [1, 2, 2],
            "zk_recursion_root": VALID_ROOT,
        },
    )
    assert r_pool.json()["accepted"] is False
    assert get_epoch_store().accepted_entries[-1]["epoch_id"] == 1
    assert len(get_epoch_store().rejection_evidence) == 1

    # Revoke authority and verify governed recovery (no bypass, bitcoin_consensus_restored=False)
    assert client.post("/v39/epoch/revoke", json={"epoch_id": 2, "key_id": "k-val", "reason": "compromise"}).json()["revoked"] is True

    env_rec = _env("GOVERNED_EPOCH_RECOVERY", 2, "rec-1")
    r_rec = client.post(
        "/v39/epoch/recover",
        json={
            "telemetry": _telemetry(),
            "envelope": env_rec.model_dump(),
            "recovery_approvals": [_sign(s["rec1"], env_rec), _sign(s["rec2"], env_rec)],
            "zk_recursion_root": VALID_ROOT,
            "min_recovery_quorum": 2,
        },
    )
    body = r_rec.json()
    assert body["accepted"] is True
    assert body["local_recovery_valid"] is True
    assert body["bitcoin_consensus_restored"] is False
    assert body["active_epoch_id"] == 3
    assert body["entry"]["transition_context"] == "governed-recovery-local-only"
    get_epoch_store().save_snapshot()
