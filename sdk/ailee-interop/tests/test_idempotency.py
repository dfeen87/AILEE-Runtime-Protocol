"""Unit and negative tests for idempotency digests, reject schema privacy, and 4-axis binding."""
from __future__ import annotations

import pytest

from ailee_interop.cbor import encode_cbor
from ailee_interop.crypto import (
    PROFILE_AILEE_COSE,
    PROFILE_VCP_NATIVE,
    cose_pair_digest_hex,
    generate_role_keys,
    sha256_hex,
    sign_ailee_cose_pair,
    sign_vcp_hybrid_bundle,
)
from ailee_interop.idempotency import (
    build_canonical_request,
    evaluate_four_axes,
    idempotency_key_hex,
    slot_key_hex,
    validate_idempotency_conflict_reject,
    validate_terminal_transition,
)
from ailee_interop.transport import PROTOCOL_VERSION_42B


def test_idempotency_keys_and_conflict_privacy() -> None:
    wasm_sha = "11" * 32
    _, req_bytes, req_dig = build_canonical_request(
        wasm_module_sha256=wasm_sha,
        input_bytes=b"\x01\x02",
        fuel_limit=1000,
        execution_timeout_ms=500,
    )
    sk = slot_key_hex("iss", "exe", 1, "n1")
    ik = idempotency_key_hex("iss", "exe", req_dig, 1, "n1")
    assert len(sk) == 64 and len(ik) == 64 and sk != ik

    valid_reject = {
        "authority_granted": False,
        "detail": "slot_key reused with different request",
        "epoch": 1,
        "error_code": "IDEMPOTENCY_CONFLICT",
        "idempotency_key": ik,
        "msg_type": "WireReject",
        "nonce": "n1",
        "pre_auth": False,
        "profile_id": PROFILE_VCP_NATIVE,
        "protocol_version": PROTOCOL_VERSION_42B,
        "receiver_node_id": "iss",
        "sender_node_id": "exe",
        "sender_tls_spki_sha256": "aa" * 32,
        "slot_key": sk,
    }
    assert validate_idempotency_conflict_reject(valid_reject) is True

    leaking_reject = dict(valid_reject, output_hex="deadbeef")
    with pytest.raises(ValueError, match="ERR_IDEMPOTENCY_CONFLICT_LEAKAGE"):
        validate_idempotency_conflict_reject(leaking_reject)

    with pytest.raises(ValueError, match="ERR_TERMINAL_STATE_IMMUTABLE"):
        validate_terminal_transition("TERMINAL_HOLD", "VERIFIED_SUCCESS")


def test_four_axis_evaluation_and_broken_binding() -> None:
    iss_kp = generate_role_keys("iss")
    exe_kp = generate_role_keys("exe")
    iss_entry = {
        "node_id": "urn:iss",
        "tls_spki_sha256": "aa" * 32,
        "ed25519_pub_hex": iss_kp.ed_pub_raw.hex(),
        "mldsa65_pub_hex": iss_kp.pq_pub_raw.hex(),
    }
    exe_entry = {
        "node_id": "urn:exe",
        "tls_spki_sha256": "bb" * 32,
        "ed25519_pub_hex": exe_kp.ed_pub_raw.hex(),
        "mldsa65_pub_hex": exe_kp.pq_pub_raw.hex(),
    }
    _, req_bytes, req_dig = build_canonical_request(
        wasm_module_sha256="22" * 32,
        input_bytes=b"\x01",
        fuel_limit=1000,
        execution_timeout_ms=500,
    )
    sk = slot_key_hex("urn:iss", "urn:exe", 1, "n1")
    ik = idempotency_key_hex("urn:iss", "urn:exe", req_dig, 1, "n1")
    g_cbor = encode_cbor({
        "canonical_request_bytes": req_bytes,
        "canonical_request_digest": req_dig,
        "epoch": 1,
        "idempotency_key": ik,
        "input_bytes": b"\x01",
        "msg_type": "DispatchGrant",
        "nonce": "n1",
        "profile_id": PROFILE_AILEE_COSE,
        "protocol_version": PROTOCOL_VERSION_42B,
        "receiver_node_id": "urn:exe",
        "sender_node_id": "urn:iss",
        "sender_tls_spki_sha256": "aa" * 32,
        "slot_key": sk,
    })
    g_pair = sign_ailee_cose_pair(iss_kp, g_cbor, 1, "ailee-42b-dispatch-v1")
    pair_dig = cose_pair_digest_hex(g_pair)
    r_cbor = encode_cbor({
        "ailee_grant_pair_digest": pair_dig,
        "canonical_request_digest": req_dig,
        "epoch": 1,
        "execution_time_ms": 1,
        "gas_used": 10,
        "idempotency_key": ik,
        "msg_type": "ExecutionReceipt",
        "nonce": "n1",
        "outcome": "VERIFIED_SUCCESS",
        "output_digest": sha256_hex(b"\x02"),
        "output_hex": "02",
        "profile_id": PROFILE_VCP_NATIVE,
        "promotion_allowed": True,
        "protocol_version": PROTOCOL_VERSION_42B,
        "reason": "completed",
        "receiver_node_id": "urn:iss",
        "sender_ed25519_pub_hex": exe_kp.ed_pub_raw.hex(),
        "sender_node_id": "urn:exe",
        "sender_tls_spki_sha256": "bb" * 32,
        "slot_key": sk,
        "spawn_count": 1,
    })
    r_bundle = sign_vcp_hybrid_bundle(exe_kp, r_cbor, 1, "n1")
    exp = {
        "slot_key": sk,
        "idempotency_key": ik,
        "canonical_request_digest": req_dig,
        "ailee_grant_pair_digest": pair_dig,
        "epoch": 1,
        "nonce": "n1",
    }
    ok = evaluate_four_axes(
        grant_pair_bytes=g_pair,
        grant_payload_cbor=g_cbor,
        grant_epoch=1,
        receipt_bundle=r_bundle,
        receipt_payload_cbor=r_cbor,
        receipt_epoch=1,
        issuer_entry=iss_entry,
        executor_entry=exe_entry,
        expected_binding=exp,
    )
    assert ok["verdict_vector"] == [True, True, True, True] and ok["admitted"] is True

    # Break binding (wrong slot_key in expected_binding) -> [True, True, True, False]
    bad_exp = dict(exp, slot_key="ff" * 32)
    bad = evaluate_four_axes(
        grant_pair_bytes=g_pair,
        grant_payload_cbor=g_cbor,
        grant_epoch=1,
        receipt_bundle=r_bundle,
        receipt_payload_cbor=r_cbor,
        receipt_epoch=1,
        issuer_entry=iss_entry,
        executor_entry=exe_entry,
        expected_binding=bad_exp,
    )
    assert bad["verdict_vector"] == [True, True, True, False] and bad["admitted"] is False
