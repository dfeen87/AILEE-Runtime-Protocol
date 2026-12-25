"""Canonical requests, slot/idempotency digests, reject privacy, and 4-axis bindings."""
from __future__ import annotations

from typing import Any

from ailee_interop.cbor import WireParseError, decode_cbor, encode_cbor
from ailee_interop.crypto import (
    ED25519_PUB_BYTES,
    MLDSA65_PUB_BYTES,
    PROFILE_AILEE_COSE,
    PROFILE_VCP_NATIVE,
    assert_raw_keys_distinct,
    cose_pair_digest_hex,
    decode_hex,
    sha256_hex,
    verify_ailee_cose_pair,
    verify_vcp_hybrid_bundle,
)
from ailee_interop.transport import PROTOCOL_VERSION_42B, PROTOCOL_VERSION_42D

CANONICAL_REQUEST_KEYS = (
    "execution_timeout_ms",
    "fuel_limit",
    "input_digest",
    "max_output_bytes",
    "memory_limit_bytes",
    "profile_id",
    "protocol_version",
    "wasm_module_sha256",
)

TERMINAL_OUTCOMES = (
    "VERIFIED_SUCCESS",
    "VERIFIED_EXECUTION_FAILURE",
    "TERMINAL_HOLD",
)

EXECUTOR_ACTIVE_STATES = (
    "ADMITTED_PRE_SPAWN",
    "WORKER_ARMED",
    "EXECUTING",
)

# Exact 14-key allowlist for IDEMPOTENCY_CONFLICT WireReject payloads (zero receipt leakage).
IDEMPOTENCY_CONFLICT_ALLOWED_KEYS = frozenset({
    "authority_granted",
    "detail",
    "epoch",
    "error_code",
    "idempotency_key",
    "msg_type",
    "nonce",
    "pre_auth",
    "profile_id",
    "protocol_version",
    "receiver_node_id",
    "sender_node_id",
    "sender_tls_spki_sha256",
    "slot_key",
})


def canonical_request_digest_hex(canonical_request_bytes: bytes) -> str:
    """Compute SHA-256('ailee-42b-req-v1\\0' || canonical_request_bytes)."""
    if type(canonical_request_bytes) is not bytes:
        raise TypeError("canonical_request_bytes must be bytes")
    return sha256_hex(b"ailee-42b-req-v1\x00" + canonical_request_bytes)


def slot_key_hex(issuer_node_id: str, executor_node_id: str, epoch: int, nonce: str) -> str:
    """Compute SHA-256('ailee-42b-slot-v1\\0' || cbor([issuer_node_id, executor_node_id, epoch, nonce]))."""
    return sha256_hex(
        b"ailee-42b-slot-v1\x00"
        + encode_cbor([issuer_node_id, executor_node_id, int(epoch), nonce])
    )


def idempotency_key_hex(
    issuer_node_id: str,
    executor_node_id: str,
    req_digest_hex: str,
    epoch: int,
    nonce: str,
) -> str:
    """Compute SHA-256('ailee-42b-idem-v1\\0' || cbor([issuer, executor, req_digest, epoch, nonce]))."""
    return sha256_hex(
        b"ailee-42b-idem-v1\x00"
        + encode_cbor([issuer_node_id, executor_node_id, req_digest_hex, int(epoch), nonce])
    )


def build_canonical_request(
    *,
    wasm_module_sha256: str,
    input_bytes: bytes,
    fuel_limit: int,
    execution_timeout_ms: int,
    memory_limit_bytes: int = 65536,
    max_output_bytes: int = 64,
    profile_id: str = PROFILE_AILEE_COSE,
    protocol_version: str = PROTOCOL_VERSION_42B,
) -> tuple[dict[str, Any], bytes, str]:
    """Construct canonical request dict, deterministic CBOR bytes, and domain-separated digest."""
    decode_hex(wasm_module_sha256, expected_bytes=32)
    if type(input_bytes) is not bytes or len(input_bytes) > 8:
        raise ValueError("input_bytes must be bytes of length <= 8")
    obj: dict[str, Any] = {
        "execution_timeout_ms": int(execution_timeout_ms),
        "fuel_limit": int(fuel_limit),
        "input_digest": sha256_hex(input_bytes),
        "max_output_bytes": int(max_output_bytes),
        "memory_limit_bytes": int(memory_limit_bytes),
        "profile_id": profile_id,
        "protocol_version": protocol_version,
        "wasm_module_sha256": wasm_module_sha256,
    }
    raw = encode_cbor(obj)
    validate_canonical_request_bytes(raw, input_bytes, allowed_wasm_sha256={wasm_module_sha256})
    return obj, raw, canonical_request_digest_hex(raw)


def validate_canonical_request_bytes(
    canonical_request_bytes: bytes,
    input_bytes: bytes,
    *,
    allowed_wasm_sha256: set[str] | frozenset[str] | None = None,
    expected_protocol_version: str | None = None,
) -> tuple[dict[str, Any], str]:
    """Strictly validate canonical request CBOR, bounds, input digest, and optional module catalog."""
    if type(canonical_request_bytes) is not bytes or type(input_bytes) is not bytes:
        raise WireParseError("ERR_REQUEST_BYTES_TYPE", "canonical_request_bytes and input_bytes must be bytes")
    if len(input_bytes) > 8:
        raise WireParseError("ERR_INPUT_TOO_LARGE", "input_bytes exceeds 8 bytes")
    obj = decode_cbor(canonical_request_bytes, allow_tag18=False)
    if type(obj) is not dict or tuple(sorted(obj.keys())) != CANONICAL_REQUEST_KEYS:
        raise WireParseError("ERR_CANONICAL_REQUEST_SHAPE", "canonical_request keys mismatch")
    if encode_cbor(obj) != canonical_request_bytes:
        raise WireParseError("ERR_CANONICAL_REQUEST_NONCANONICAL", "canonical_request not deterministic CBOR")
    ver = obj["protocol_version"]
    if ver not in (PROTOCOL_VERSION_42B, PROTOCOL_VERSION_42D):
        raise WireParseError("ERR_VERSION_MISMATCH", f"unsupported canonical_request protocol_version {ver}")
    if expected_protocol_version is not None and ver != expected_protocol_version:
        raise WireParseError("ERR_VERSION_MISMATCH", f"expected {expected_protocol_version}, got {ver}")
    if obj["profile_id"] != PROFILE_AILEE_COSE:
        raise WireParseError("ERR_PROFILE_MISMATCH", "canonical_request profile_id mismatch")
    if not (type(obj["execution_timeout_ms"]) is int and 1 <= obj["execution_timeout_ms"] <= 30_000):
        raise WireParseError("ERR_REQUEST_TIMEOUT_BOUNDS", "execution_timeout_ms out of bounds")
    if not (type(obj["fuel_limit"]) is int and 1 <= obj["fuel_limit"] <= 1_000_000_000):
        raise WireParseError("ERR_REQUEST_FUEL_BOUNDS", "fuel_limit out of bounds")
    if not (type(obj["memory_limit_bytes"]) is int and 4096 <= obj["memory_limit_bytes"] <= 16 * 1024 * 1024):
        raise WireParseError("ERR_REQUEST_MEMORY_BOUNDS", "memory_limit_bytes out of bounds")
    if not (type(obj["max_output_bytes"]) is int and 1 <= obj["max_output_bytes"] <= 4096):
        raise WireParseError("ERR_REQUEST_OUTPUT_BOUNDS", "max_output_bytes out of bounds")
    mod_sha = obj["wasm_module_sha256"]
    if type(mod_sha) is not str or len(mod_sha) != 64:
        raise WireParseError("ERR_UNKNOWN_WASM_MODULE", "invalid wasm_module_sha256")
    if allowed_wasm_sha256 is not None and mod_sha not in allowed_wasm_sha256:
        raise WireParseError("ERR_UNKNOWN_WASM_MODULE", "wasm_module_sha256 not in pinned catalog")
    if obj["input_digest"] != sha256_hex(input_bytes):
        raise WireParseError("ERR_INPUT_DIGEST_MISMATCH", "input_bytes SHA-256 != input_digest")
    return obj, canonical_request_digest_hex(canonical_request_bytes)


def validate_idempotency_conflict_reject(payload_obj: dict[str, Any]) -> bool:
    """Enforce exact 14-key privacy schema for IDEMPOTENCY_CONFLICT WireReject payloads."""
    if type(payload_obj) is not dict:
        raise ValueError("ERR_REJECT_PAYLOAD_TYPE: reject payload must be dict")
    extra = set(payload_obj.keys()) - IDEMPOTENCY_CONFLICT_ALLOWED_KEYS
    missing = IDEMPOTENCY_CONFLICT_ALLOWED_KEYS - set(payload_obj.keys())
    if extra:
        raise ValueError(f"ERR_IDEMPOTENCY_CONFLICT_LEAKAGE: forbidden extra keys {sorted(extra)}")
    if missing:
        raise ValueError(f"ERR_IDEMPOTENCY_CONFLICT_SHAPE: missing required keys {sorted(missing)}")
    if payload_obj["msg_type"] != "WireReject":
        raise ValueError("ERR_IDEMPOTENCY_CONFLICT_SHAPE: msg_type must be WireReject")
    if payload_obj["error_code"] != "IDEMPOTENCY_CONFLICT":
        raise ValueError("ERR_IDEMPOTENCY_CONFLICT_SHAPE: error_code must be IDEMPOTENCY_CONFLICT")
    if payload_obj["authority_granted"] is not False:
        raise ValueError("ERR_AUTHORITY_BOUNDARY: authority_granted must be false")
    if payload_obj["pre_auth"] is not False:
        raise ValueError("ERR_IDEMPOTENCY_CONFLICT_SHAPE: pre_auth must be false")
    decode_hex(payload_obj["slot_key"], expected_bytes=32)
    decode_hex(payload_obj["idempotency_key"], expected_bytes=32)
    return True


def validate_terminal_transition(
    current_state: str,
    proposed_state: str,
    *,
    current_receipt_sha256: str | None = None,
    proposed_receipt_sha256: str | None = None,
) -> bool:
    """Enforce strict terminal-state and TERMINAL_HOLD immutability."""
    if current_state in TERMINAL_OUTCOMES:
        if proposed_state != current_state:
            raise ValueError(
                f"ERR_TERMINAL_STATE_IMMUTABLE: cannot transition {current_state} -> {proposed_state}"
            )
        if (
            current_receipt_sha256 is not None
            and proposed_receipt_sha256 is not None
            and current_receipt_sha256 != proposed_receipt_sha256
        ):
            raise ValueError("ERR_TERMINAL_RECEIPT_MUTATED: verbatim persisted receipt bytes differ")
        return True
    if proposed_state not in (*EXECUTOR_ACTIVE_STATES, *TERMINAL_OUTCOMES):
        raise ValueError(f"ERR_INVALID_STATE: {proposed_state}")
    return True


def evaluate_four_axes(
    *,
    grant_pair_bytes: list[bytes],
    grant_payload_cbor: bytes,
    grant_epoch: int,
    receipt_bundle: dict[str, Any],
    receipt_payload_cbor: bytes,
    receipt_epoch: int,
    issuer_entry: dict[str, Any],
    executor_entry: dict[str, Any],
    expected_binding: dict[str, Any],
    dispatch_kind: str = "ailee-42b-dispatch-v1",
    expected_protocol_version: str = PROTOCOL_VERSION_42B,
    now: int | None = None,
) -> dict[str, Any]:
    """Evaluate all 4 independent trust axes for a DispatchGrant / ExecutionReceipt pair."""
    iss_ed = decode_hex(issuer_entry["ed25519_pub_hex"], expected_bytes=ED25519_PUB_BYTES)
    iss_pq = decode_hex(issuer_entry["mldsa65_pub_hex"], expected_bytes=MLDSA65_PUB_BYTES)
    exe_ed = decode_hex(executor_entry["ed25519_pub_hex"], expected_bytes=ED25519_PUB_BYTES)
    exe_pq = decode_hex(executor_entry["mldsa65_pub_hex"], expected_bytes=MLDSA65_PUB_BYTES)

    ailee_valid = verify_ailee_cose_pair(
        grant_pair_bytes,
        iss_ed,
        iss_pq,
        grant_payload_cbor,
        role_name="issuer",
        epoch=grant_epoch,
        kind=dispatch_kind,
        content_type="application/cbor",
        require_empty_uh=True,
    )

    try:
        receipt_obj = decode_cbor(receipt_payload_cbor, allow_tag18=False)
    except WireParseError:
        receipt_obj = {}

    vcp_valid = (
        isinstance(receipt_obj, dict)
        and receipt_obj.get("sender_ed25519_pub_hex", executor_entry["ed25519_pub_hex"])
        == executor_entry["ed25519_pub_hex"]
        and verify_vcp_hybrid_bundle(
            receipt_bundle,
            receipt_payload_cbor,
            exe_ed,
            exe_pq,
            receipt_epoch,
            now=now,
        )
    )

    try:
        assert_raw_keys_distinct([issuer_entry, executor_entry])
        keys_distinct = True
    except ValueError:
        keys_distinct = False

    pair_dig = cose_pair_digest_hex(grant_pair_bytes) if len(grant_pair_bytes) == 2 else ""
    shared_binding = (
        isinstance(receipt_obj, dict)
        and receipt_obj.get("protocol_version") == expected_protocol_version
        and receipt_obj.get("profile_id") == PROFILE_VCP_NATIVE
        and receipt_obj.get("msg_type") == "ExecutionReceipt"
        and receipt_obj.get("sender_node_id") == executor_entry["node_id"]
        and receipt_obj.get("receiver_node_id") == issuer_entry["node_id"]
        and receipt_obj.get("sender_tls_spki_sha256") == executor_entry["tls_spki_sha256"]
        and receipt_obj.get("slot_key") == expected_binding["slot_key"]
        and receipt_obj.get("idempotency_key") == expected_binding["idempotency_key"]
        and receipt_obj.get("canonical_request_digest") == expected_binding["canonical_request_digest"]
        and receipt_obj.get("ailee_grant_pair_digest") == expected_binding.get("ailee_grant_pair_digest", pair_dig)
        and receipt_obj.get("epoch") == expected_binding["epoch"]
        and receipt_obj.get("nonce") == expected_binding["nonce"]
        and receipt_obj.get("outcome") in TERMINAL_OUTCOMES
        and (
            receipt_obj.get("outcome") == "VERIFIED_SUCCESS"
            or receipt_obj.get("promotion_allowed", False) is False
        )
    )

    vector = [bool(ailee_valid), bool(vcp_valid), bool(keys_distinct), bool(shared_binding)]
    return {
        "ailee_native_cose_valid": bool(ailee_valid),
        "vcp_native_bundle_valid": bool(vcp_valid),
        "raw_key_roles_distinct": bool(keys_distinct),
        "shared_context_binding_valid": bool(shared_binding),
        "verdict_vector": vector,
        "admitted": all(vector),
    }
