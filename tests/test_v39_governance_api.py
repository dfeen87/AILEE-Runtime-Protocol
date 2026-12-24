"""Phase 39C Context-Bound Cryptographic Authorization FastAPI Tests."""

from __future__ import annotations

import hashlib
from typing import Dict, Tuple

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from fastapi.testclient import TestClient

from api.main import app
from api.routers.v39_governance import (
    AuthorizationEnvelopeModel,
    canonical_key_enrollment_digest,
    compute_envelope_bytes,
    compute_envelope_digest,
    get_governance_state,
    reset_governance_state,
)

RESEARCH_TOKEN = "test-only-v39-isolated-research-token"
client = TestClient(app, headers={"X-AILEE-Research-Token": RESEARCH_TOKEN})

VALID_ROOT = "0x123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0"
PAYLOAD_DIGEST = "0x" + ("ab" * 32)


@pytest.fixture(autouse=True)
def _reset_v39_gov(monkeypatch):
    monkeypatch.setenv("AILEE_V39_RESEARCH_TOKEN", RESEARCH_TOKEN)
    reset_governance_state()
    yield
    reset_governance_state()


def _healthy_telemetry() -> Dict[str, object]:
    return {
        "current_fee_rate": 25.0,
        "high_fee_band": 50.0,
        "recent_volatility": 0.2,
        "block_interval_avg": 600,
        "time_since_last_block": 300,
        "daily_change_pct": 1.0,
        "signal_coherence": 0.95,
    }


def _gen_ed25519() -> Tuple[ed25519.Ed25519PrivateKey, str]:
    priv = ed25519.Ed25519PrivateKey.generate()
    pub_hex = priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ).hex()
    return priv, pub_hex


def _gen_secp256k1() -> Tuple[ec.EllipticCurvePrivateKey, str]:
    priv = ec.generate_private_key(ec.SECP256K1())
    pub_hex = priv.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint
    ).hex()
    return priv, pub_hex


def _sign(priv, alg: str, env: AuthorizationEnvelopeModel) -> str:
    msg = compute_envelope_bytes(env)
    if alg == "ED25519":
        return priv.sign(msg).hex()
    return priv.sign(msg, ec.ECDSA(hashes.SHA256())).hex()


def _register_default_signers():
    op_priv, op_pub = _gen_ed25519()
    sys_priv, sys_pub = _gen_secp256k1()
    val_priv, val_pub = _gen_ed25519()
    extra_op_priv, extra_op_pub = _gen_ed25519()

    specs = [
        ("key-op-1", "op-alice", "OPERATOR", "ED25519", op_pub, 1, 0, []),
        ("key-sys-1", "sys-bob", "SYSTEM", "SECP256K1_ECDSA_SHA256", sys_pub, 1, 0, []),
        ("key-val-1", "val-carol", "VALIDATOR", "ED25519", val_pub, 1, 0, []),
        ("key-op-1b", "op-alice", "OPERATOR", "ED25519", extra_op_pub, 1, 0, []),
    ]
    for kid, sid, role, alg, pub, vf, vu, ops in specs:
        resp = client.post(
            "/v39/governance/keys/register",
            json={
                "key_id": kid,
                "signer_id": sid,
                "role": role,
                "algorithm": alg,
                "public_key_hex": pub,
                "allowed_network_id": "ailee-v39-sim",
                "valid_from_epoch": vf,
                "valid_until_epoch": vu,
                "allowed_operations": ops,
            },
        )
        assert resp.status_code == 200, resp.text
    return {
        "op": ("key-op-1", "op-alice", "ED25519", op_priv),
        "sys": ("key-sys-1", "sys-bob", "SECP256K1_ECDSA_SHA256", sys_priv),
        "val": ("key-val-1", "val-carol", "ED25519", val_priv),
        "op_dup": ("key-op-1b", "op-alice", "ED25519", extra_op_priv),
    }


def _make_envelope(**overrides) -> AuthorizationEnvelopeModel:
    st = get_governance_state()
    data = {
        "principal_id": "operator:alice",
        "operation": "ANCHOR_EPOCH_COMMIT",
        "payload_digest": PAYLOAD_DIGEST,
        "policy_version": st.policy_version,
        "policy_digest": st.policy_digest(),
        "runtime_network_id": st.runtime_network_id,
        "key_epoch": st.active_epoch,
        "expiry_tick": st.current_tick + 100,
        "replay_nonce": "nonce-001",
    }
    data.update(overrides)
    return AuthorizationEnvelopeModel(**data)


def _signed_approval(signer_tuple, env: AuthorizationEnvelopeModel, digest_override: str | None = None):
    kid, sid, alg, priv = signer_tuple
    digest = compute_envelope_digest(env)
    return {
        "key_id": kid,
        "signer_id": sid,
        "algorithm": alg,
        "signature_hex": _sign(priv, alg, env),
        "bound_envelope_digest": digest_override or digest,
    }


def test_legacy_v36_and_v37_endpoints_are_advisory_only():
    legacy_payload = {
        "quorum_count": 4,
        "total_validators": 5,
        "operator_signature_valid": True,
        "system_signature_valid": True,
        "zk_state_consistent": True,
        "posture_score": 1.0,
        "temporal_coherence_index": 0.95,
        "zk_recursion_root": VALID_ROOT,
    }
    for url in ("/v36/governance/gate/evaluate", "/v37/governance/gate/evaluate"):
        resp = client.post(url, json=legacy_payload)
        assert resp.status_code == 200
        body = resp.json()
        assert body["approved"] is True
        assert body["advisory_only"] is True
        assert body["qualified_authorization"] is False


def test_capabilities_report_explicit_pq_status():
    resp = client.get("/v39/governance/capabilities")
    assert resp.status_code == 200
    caps = resp.json()
    assert caps["classical"]["ED25519"]["supported"] is True
    assert caps["classical"]["SECP256K1_ECDSA_SHA256"]["supported"] is True
    assert caps["post_quantum"]["ML_DSA_65"]["supported"] is False
    assert caps["post_quantum"]["ML_DSA_65"]["status"] == "UNSUPPORTED_CAPABILITY"


def test_valid_context_bound_authorization_succeeds():
    signers = _register_default_signers()
    env = _make_envelope()
    resp = client.post(
        "/v39/governance/authorize",
        json={
            "telemetry": _healthy_telemetry(),
            "envelope": env.model_dump(),
            "approvals": [
                _signed_approval(signers["op"], env),
                _signed_approval(signers["sys"], env),
                _signed_approval(signers["val"], env),
            ],
            "zk_recursion_root": VALID_ROOT,
            "zk_state_consistent": True,
            "require_post_quantum": False,
        },
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["approved"] is True
    assert body["qualified_authorization"] is False
    assert body["advisory_only"] is True
    assert body["model_authorization_passed"] is True
    assert body["durable_authority"] is False
    assert body["capability_supported"] is True
    assert body["distinct_verified_signers"] == 3


def test_attack_matrix_context_bound_rejections():
    signers = _register_default_signers()

    # 1. Wrong action (key scoped to allowed operation only)
    scoped_priv, scoped_pub = _gen_ed25519()
    assert (
        client.post(
            "/v39/governance/keys/register",
            json={
                "key_id": "key-op-scoped",
                "signer_id": "op-scoped",
                "role": "OPERATOR",
                "algorithm": "ED25519",
                "public_key_hex": scoped_pub,
                "allowed_network_id": "ailee-v39-sim",
                "valid_from_epoch": 1,
                "valid_until_epoch": 0,
                "allowed_operations": ["READ_AUDIT"],
            },
        ).status_code
        == 200
    )
    env_action = _make_envelope(replay_nonce="n-action")
    resp = client.post(
        "/v39/governance/authorize",
        json={
            "telemetry": _healthy_telemetry(),
            "envelope": env_action.model_dump(),
            "approvals": [
                _signed_approval(("key-op-scoped", "op-scoped", "ED25519", scoped_priv), env_action),
                _signed_approval(signers["sys"], env_action),
                _signed_approval(signers["val"], env_action),
            ],
            "zk_recursion_root": VALID_ROOT,
        },
    )
    assert resp.json()["approved"] is False

    # 2. Wrong epoch
    env_epoch = _make_envelope(key_epoch=2, replay_nonce="n-epoch")
    resp = client.post(
        "/v39/governance/authorize",
        json={
            "telemetry": _healthy_telemetry(),
            "envelope": env_epoch.model_dump(),
            "approvals": [
                _signed_approval(signers["op"], env_epoch),
                _signed_approval(signers["sys"], env_epoch),
                _signed_approval(signers["val"], env_epoch),
            ],
            "zk_recursion_root": VALID_ROOT,
        },
    )
    assert resp.json()["approved"] is False
    assert "epoch" in resp.json()["rejection_reason"].lower()

    # 3. Unknown / wrong key
    rogue_priv, _ = _gen_ed25519()
    env_wrong_key = _make_envelope(replay_nonce="n-wrong-key")
    resp = client.post(
        "/v39/governance/authorize",
        json={
            "telemetry": _healthy_telemetry(),
            "envelope": env_wrong_key.model_dump(),
            "approvals": [
                _signed_approval(("key-op-1", "op-alice", "ED25519", rogue_priv), env_wrong_key),
                _signed_approval(signers["sys"], env_wrong_key),
                _signed_approval(signers["val"], env_wrong_key),
            ],
            "zk_recursion_root": VALID_ROOT,
        },
    )
    assert resp.json()["approved"] is False

    # 4. Stale policy digest
    env_policy = _make_envelope(policy_digest="0x" + ("99" * 32), replay_nonce="n-policy")
    resp = client.post(
        "/v39/governance/authorize",
        json={
            "telemetry": _healthy_telemetry(),
            "envelope": env_policy.model_dump(),
            "approvals": [
                _signed_approval(signers["op"], env_policy),
                _signed_approval(signers["sys"], env_policy),
                _signed_approval(signers["val"], env_policy),
            ],
            "zk_recursion_root": VALID_ROOT,
        },
    )
    assert resp.json()["approved"] is False
    assert "policy" in resp.json()["rejection_reason"].lower()

    # 5. Expired envelope
    get_governance_state().current_tick = 200
    env_expired = _make_envelope(expiry_tick=150, replay_nonce="n-expired")
    resp = client.post(
        "/v39/governance/authorize",
        json={
            "telemetry": _healthy_telemetry(),
            "envelope": env_expired.model_dump(),
            "approvals": [
                _signed_approval(signers["op"], env_expired),
                _signed_approval(signers["sys"], env_expired),
                _signed_approval(signers["val"], env_expired),
            ],
            "zk_recursion_root": VALID_ROOT,
        },
    )
    assert resp.json()["approved"] is False
    assert "expired" in resp.json()["rejection_reason"].lower()
    get_governance_state().current_tick = 1

    # 6. Duplicate signer identity across two keys must only count as 1 distinct signer
    env_dup = _make_envelope(replay_nonce="n-dup")
    resp = client.post(
        "/v39/governance/authorize",
        json={
            "telemetry": _healthy_telemetry(),
            "envelope": env_dup.model_dump(),
            "approvals": [
                _signed_approval(signers["op"], env_dup),
                _signed_approval(signers["op_dup"], env_dup),
                _signed_approval(signers["sys"], env_dup),
            ],
            "zk_recursion_root": VALID_ROOT,
        },
    )
    assert resp.json()["approved"] is False
    assert resp.json()["distinct_verified_signers"] == 2

    # 7. Malformed hex signature
    env_mal = _make_envelope(replay_nonce="n-mal")
    bad_sig = _signed_approval(signers["op"], env_mal)
    bad_sig["signature_hex"] = "zzzz"
    resp = client.post(
        "/v39/governance/authorize",
        json={
            "telemetry": _healthy_telemetry(),
            "envelope": env_mal.model_dump(),
            "approvals": [bad_sig, _signed_approval(signers["sys"], env_mal), _signed_approval(signers["val"], env_mal)],
            "zk_recursion_root": VALID_ROOT,
        },
    )
    assert resp.json()["approved"] is False

    # 8. Mixed-context approval (signed for another action)
    env_a = _make_envelope(operation="ANCHOR_EPOCH_COMMIT", replay_nonce="n-mix")
    env_b = _make_envelope(operation="EMERGENCY_PAUSE", replay_nonce="n-mix")
    resp = client.post(
        "/v39/governance/authorize",
        json={
            "telemetry": _healthy_telemetry(),
            "envelope": env_a.model_dump(),
            "approvals": [
                _signed_approval(signers["op"], env_b),
                _signed_approval(signers["sys"], env_a),
                _signed_approval(signers["val"], env_a),
            ],
            "zk_recursion_root": VALID_ROOT,
        },
    )
    assert resp.json()["approved"] is False

    # 9. Replay protection
    env_ok = _make_envelope(replay_nonce="n-replay")
    req_ok = {
        "telemetry": _healthy_telemetry(),
        "envelope": env_ok.model_dump(),
        "approvals": [
            _signed_approval(signers["op"], env_ok),
            _signed_approval(signers["sys"], env_ok),
            _signed_approval(signers["val"], env_ok),
        ],
        "zk_recursion_root": VALID_ROOT,
    }
    assert client.post("/v39/governance/authorize", json=req_ok).json()["approved"] is True
    replay_resp = client.post("/v39/governance/authorize", json=req_ok).json()
    assert replay_resp["approved"] is False
    assert "replay" in replay_resp["rejection_reason"].lower()

    # 10. Insufficient quorum (only 2 distinct signers)
    env_insuff = _make_envelope(replay_nonce="n-insuff")
    resp = client.post(
        "/v39/governance/authorize",
        json={
            "telemetry": _healthy_telemetry(),
            "envelope": env_insuff.model_dump(),
            "approvals": [
                _signed_approval(signers["op"], env_insuff),
                _signed_approval(signers["sys"], env_insuff),
            ],
            "zk_recursion_root": VALID_ROOT,
        },
    )
    assert resp.json()["approved"] is False
    assert resp.json()["distinct_verified_signers"] == 2

    # 11. Degraded authoritative telemetry cannot be bypassed -> fails posture check
    stressed_telemetry = {
        "current_fee_rate": 500.0,
        "high_fee_band": 50.0,
        "recent_volatility": 0.99,
        "block_interval_avg": 600,
        "time_since_last_block": 3600,
        "daily_change_pct": 18.0,
        "signal_coherence": 0.4,
    }
    env_posture = _make_envelope(replay_nonce="n-posture")
    resp = client.post(
        "/v39/governance/authorize",
        json={
            "telemetry": stressed_telemetry,
            "envelope": env_posture.model_dump(),
            "approvals": [
                _signed_approval(signers["op"], env_posture),
                _signed_approval(signers["sys"], env_posture),
                _signed_approval(signers["val"], env_posture),
            ],
            "zk_recursion_root": VALID_ROOT,
        },
    )
    assert resp.json()["approved"] is False
    assert resp.json()["authoritative_posture_score"] > 2.5

    # 12. PQ mandatory policy never silently downgrades
    env_pq = _make_envelope(replay_nonce="n-pq")
    resp = client.post(
        "/v39/governance/authorize",
        json={
            "telemetry": _healthy_telemetry(),
            "envelope": env_pq.model_dump(),
            "approvals": [
                _signed_approval(signers["op"], env_pq),
                _signed_approval(signers["sys"], env_pq),
                _signed_approval(signers["val"], env_pq),
            ],
            "zk_recursion_root": VALID_ROOT,
            "require_post_quantum": True,
        },
    )
    body_pq = resp.json()
    assert body_pq["approved"] is False
    assert body_pq["capability_supported"] is False
    assert "UNSUPPORTED_CAPABILITY" in body_pq["rejection_reason"]


def test_phase39i_bootstrap_sealing_governed_enrollment_and_no_proof_bypass():
    signers = _register_default_signers()

    # 1. Invalid key encoding rejected before sealing (both short ED25519 and invalid SECP256K1 curve point)
    bad_key_resp = client.post(
        "/v39/governance/keys/register",
        json={
            "key_id": "key-bad-enc",
            "signer_id": "mallory",
            "role": "OPERATOR",
            "algorithm": "ED25519",
            "public_key_hex": "abcd",
            "allowed_network_id": "ailee-v39-sim",
        },
    )
    assert bad_key_resp.status_code in (400, 422)
    bad_secp_resp = client.post(
        "/v39/governance/keys/register",
        json={
            "key_id": "key-bad-secp",
            "signer_id": "mallory2",
            "role": "SYSTEM",
            "algorithm": "SECP256K1_ECDSA_SHA256",
            "public_key_hex": "00" * 33,
            "allowed_network_id": "ailee-v39-sim",
        },
    )
    assert bad_secp_resp.status_code in (400, 422)

    # 2. Seal bootstrap -> unauthenticated /keys/register returns 403
    assert client.post("/v39/governance/seal-bootstrap").status_code == 200
    assert get_governance_state().bootstrap_sealed is True

    _, late_pub = _gen_ed25519()
    sealed_reg = client.post(
        "/v39/governance/keys/register",
        json={
            "key_id": "key-unauth-late",
            "signer_id": "rogue",
            "role": "OPERATOR",
            "algorithm": "ED25519",
            "public_key_hex": late_pub,
            "allowed_network_id": "ailee-v39-sim",
        },
    )
    assert sealed_reg.status_code == 403

    # 3. Governed key enrollment via signed ENROLL_TRUSTED_KEY succeeds; RECOVERY_AUTHORITY misuse fails
    rec_priv, rec_pub = _gen_ed25519()
    # Enroll RECOVERY_AUTHORITY key using quorum signatures
    from api.routers.v39_governance import RegisterKeyRequest

    rec_key_req = RegisterKeyRequest(
        key_id="key-rec-1",
        signer_id="rec-one",
        role="RECOVERY_AUTHORITY",
        algorithm="ED25519",
        public_key_hex=rec_pub,
        allowed_network_id="ailee-v39-sim",
        valid_from_epoch=1,
        valid_until_epoch=0,
        allowed_operations=[],
    )
    env_enroll = _make_envelope(
        operation="ENROLL_TRUSTED_KEY",
        payload_digest=canonical_key_enrollment_digest(rec_key_req),
        replay_nonce="n-enroll-rec",
    )
    enroll_resp = client.post(
        "/v39/governance/keys/enroll",
        json={
            "new_key": rec_key_req.model_dump(),
            "telemetry": _healthy_telemetry(),
            "envelope": env_enroll.model_dump(),
            "approvals": [
                _signed_approval(signers["op"], env_enroll),
                _signed_approval(signers["sys"], env_enroll),
                _signed_approval(signers["val"], env_enroll),
            ],
        },
    )
    assert enroll_resp.status_code == 200, enroll_resp.text
    assert enroll_resp.json()["enrolled"] is True

    # 4. RECOVERY_AUTHORITY key cannot authorize standard operational transitions
    env_role_mix = _make_envelope(operation="ANCHOR_EPOCH_COMMIT", replay_nonce="n-rec-role-block")
    role_resp = client.post(
        "/v39/governance/authorize",
        json={
            "telemetry": _healthy_telemetry(),
            "envelope": env_role_mix.model_dump(),
            "approvals": [
                _signed_approval(signers["op"], env_role_mix),
                _signed_approval(signers["sys"], env_role_mix),
                _signed_approval(("key-rec-1", "rec-one", "ED25519", rec_priv), env_role_mix),
            ],
        },
    )
    assert role_resp.json()["approved"] is False

    # 5. Caller proof validity assertion is ignored, and mandatory ZK proof policy fails closed
    env_ok = _make_envelope(replay_nonce="n-proof-ignore")
    ok_resp = client.post(
        "/v39/governance/authorize",
        json={
            "telemetry": _healthy_telemetry(),
            "envelope": env_ok.model_dump(),
            "approvals": [
                _signed_approval(signers["op"], env_ok),
                _signed_approval(signers["sys"], env_ok),
                _signed_approval(signers["val"], env_ok),
            ],
            "zk_state_consistent": True,
            "zk_recursion_root": VALID_ROOT,
        },
    )
    ok_body = ok_resp.json()
    assert ok_body["approved"] is True
    assert ok_body["caller_proof_assertion_ignored"] is True
    assert ok_body["proof_verified"] is False

    env_zk = _make_envelope(replay_nonce="n-zk-req")
    zk_resp = client.post(
        "/v39/governance/authorize",
        json={
            "telemetry": _healthy_telemetry(),
            "envelope": env_zk.model_dump(),
            "approvals": [
                _signed_approval(signers["op"], env_zk),
                _signed_approval(signers["sys"], env_zk),
                _signed_approval(signers["val"], env_zk),
            ],
            "zk_state_consistent": True,
            "require_verified_zk_proof": True,
        },
    )
    zk_body = zk_resp.json()
    assert zk_body["approved"] is False
    assert zk_body["capability_supported"] is False
    assert "UNSUPPORTED_CAPABILITY" in zk_body["rejection_reason"]
