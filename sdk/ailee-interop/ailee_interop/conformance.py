"""Conformance suite runner verifying frozen conformance/v1 fixtures against SDK or external targets."""
from __future__ import annotations

import base64
import json
from pathlib import Path
import subprocess
from typing import Any

from cryptography.exceptions import InvalidSignature

from ailee_interop.cbor import WireParseError, decode_cbor, encode_cbor, parse_wire_frame
from ailee_interop.crypto import (
    ED25519_PUB_BYTES,
    MLDSA65_PUB_BYTES,
    VCP_CTX,
    assert_raw_keys_distinct,
    decode_hex,
    sha256_bytes,
    sha256_hex,
    verify_ailee_cose_pair,
    verify_vcp_hybrid_bundle,
)
from ailee_interop.graph import (
    analyze_manifests,
    validate_dependency_report_epistemics,
    verify_opening,
    verify_public_graph_data,
)
from ailee_interop.idempotency import (
    idempotency_key_hex,
    slot_key_hex,
    validate_idempotency_conflict_reject,
    validate_terminal_transition,
)
from ailee_interop.transparency import (
    evaluate_corc_round,
    evaluate_five_axes,
    merkle_root,
    parse_c2sp_checkpoint_note,
    verify_bare_continuity_chain,
    verify_c2sp_cosignature,
    verify_merkle_consistency,
)
from ailee_interop.transport import (
    PreAuthMetrics,
    validate_allowlist,
    verify_wire_frame_message,
)


def _eval_vector_sdk(vec: dict[str, Any]) -> tuple[bool, str]:
    kind = vec["vector_kind"]

    if kind == "wire_frame":
        framed = decode_hex(vec["frame_hex"])
        allowlist = vec["allowlist"]
        metrics = PreAuthMetrics()
        try:
            res = verify_wire_frame_message(
                framed,
                allowlist=allowlist,
                expected_protocol_version=vec.get("expected_protocol_version"),
                peer_node_id=vec.get("peer_node_id"),
                peer_spki_sha256=vec.get("peer_spki_sha256"),
                expected_receiver_id=vec.get("expected_receiver_id"),
                min_epoch=int(vec.get("min_epoch", 1)),
                metrics=metrics,
                now=vec.get("now"),
            )
            if vec.get("expected_pre_auth_zero_crypto"):
                if metrics.crypto_verifications != 0:
                    return False, "expected zero crypto verifications"
            return bool(res["verified"]), "OK"
        except (WireParseError, ValueError) as exc:
            if vec.get("expected_pre_auth_zero_crypto") and metrics.crypto_verifications != 0:
                return False, f"crypto_verifications incremented ({metrics.crypto_verifications}) on pre-auth reject"
            return False, str(exc)

    if kind == "allowlist_validate":
        try:
            validate_allowlist(vec["allowlist"])
            return True, "OK"
        except ValueError as exc:
            return False, str(exc)

    if kind == "cose_pair_verify":
        ed_pub = decode_hex(vec["ed_pub_hex"], expected_bytes=ED25519_PUB_BYTES)
        pq_pub = decode_hex(vec["pq_pub_hex"], expected_bytes=MLDSA65_PUB_BYTES)
        payload = decode_hex(vec["payload_hex"])
        pair = [decode_hex(x) for x in vec["pair_hex"]]
        pq_ctx = decode_hex(vec.get("pq_context_hex", ""))
        ok = verify_ailee_cose_pair(
            pair,
            ed_pub,
            pq_pub,
            payload,
            role_name=vec.get("role_name", "issuer"),
            epoch=int(vec["epoch"]),
            kind=vec["kind"],
            content_type=vec.get("content_type", "application/cbor"),
            pq_context=pq_ctx,
        )
        return ok, "OK" if ok else "ERR_SIGNATURE_INVALID"

    if kind == "vcp_bundle_verify":
        ed_pub = decode_hex(vec["ed_pub_hex"], expected_bytes=ED25519_PUB_BYTES)
        pq_pub = decode_hex(vec["pq_pub_hex"], expected_bytes=MLDSA65_PUB_BYTES)
        payload = decode_hex(vec["payload_hex"])
        pq_ctx = decode_hex(vec.get("pq_context_hex", VCP_CTX.hex()))
        ok = verify_vcp_hybrid_bundle(
            vec["bundle"],
            payload,
            ed_pub,
            pq_pub,
            int(vec["epoch"]),
            now=vec.get("now"),
            pq_context=pq_ctx,
        )
        return ok, "OK" if ok else "ERR_SIGNATURE_INVALID"

    if kind == "raw_keys_distinct":
        try:
            assert_raw_keys_distinct(vec["roles"])
            return True, "OK"
        except ValueError as exc:
            return False, str(exc)

    if kind == "idempotency_keys":
        sk = slot_key_hex(vec["issuer_node_id"], vec["executor_node_id"], vec["epoch"], vec["nonce"])
        ik = idempotency_key_hex(
            vec["issuer_node_id"],
            vec["executor_node_id"],
            vec["canonical_request_digest"],
            vec["epoch"],
            vec["nonce"],
        )
        ok = sk == vec["expected_slot_key"] and ik == vec["expected_idempotency_key"]
        return ok, "OK" if ok else "ERR_IDEMPOTENCY_TUPLE_MISMATCH"

    if kind == "verbatim_receipt_match":
        ok = (
            sha256_hex(decode_hex(vec["first_receipt_hex"]))
            == sha256_hex(decode_hex(vec["retry_receipt_hex"]))
            == vec["expected_sha256"]
        )
        return ok, "OK" if ok else "ERR_TERMINAL_RECEIPT_MUTATED"

    if kind == "idempotency_conflict_reject":
        try:
            validate_idempotency_conflict_reject(vec["reject_payload"])
            return True, "OK"
        except ValueError as exc:
            return False, str(exc)

    if kind == "terminal_transition":
        try:
            validate_terminal_transition(
                vec["current_state"],
                vec["proposed_state"],
                current_receipt_sha256=vec.get("current_receipt_sha256"),
                proposed_receipt_sha256=vec.get("proposed_receipt_sha256"),
            )
            return True, "OK"
        except ValueError as exc:
            return False, str(exc)

    if kind == "five_axis_eval":
        ev = evaluate_five_axes(
            ailee_native_cose_valid=vec["axes"][0],
            vcp_native_bundle_valid=vec["axes"][1],
            raw_key_roles_distinct=vec["axes"][2],
            shared_context_binding_valid=vec["axes"][3],
            transparency_and_witness_valid=vec["axes"][4],
        )
        return bool(ev["admitted"]), ev["verdict"]

    if kind == "chain_walk_completeness":
        try:
            ts_entries = [decode_hex(x) for x in vec["ts_entries_hex"]]
            verify_bare_continuity_chain(
                vec["bare_records"],
                vec["retained_head"],
                decode_hex(vec["issuer_ed_hex"], expected_bytes=ED25519_PUB_BYTES),
                decode_hex(vec["issuer_pq_hex"], expected_bytes=MLDSA65_PUB_BYTES),
                ts_entries=ts_entries,
            )
            if vec.get("consistency_check"):
                cc = vec["consistency_check"]
                verify_merkle_consistency(
                    cc["old_size"],
                    cc["new_size"],
                    decode_hex(cc["old_root_hex"], expected_bytes=32),
                    decode_hex(cc["new_root_hex"], expected_bytes=32),
                    [base64.b64decode(x) for x in cc["proof_b64"]],
                )
            return True, "OK"
        except ValueError as exc:
            return False, str(exc)

    if kind == "c2sp_note":
        try:
            parse_c2sp_checkpoint_note(
                decode_hex(vec["note_hex"]),
                decode_hex(vec["log_ed_hex"], expected_bytes=ED25519_PUB_BYTES),
            )
            return True, "OK"
        except (ValueError, InvalidSignature) as exc:
            return False, str(exc)

    if kind == "c2sp_cosig":
        try:
            verify_c2sp_cosignature(
                vec["cosignature"],
                decode_hex(vec["checkpoint_body_hex"]),
                decode_hex(vec["witness_ed_hex"], expected_bytes=ED25519_PUB_BYTES),
                vec["witness_id"],
            )
            return True, "OK"
        except (ValueError, Exception) as exc:
            return False, str(exc)

    if kind == "corc_round":
        try:
            wpubs = {
                w: (
                    decode_hex(pubs["ed_raw_hex"], expected_bytes=ED25519_PUB_BYTES),
                    decode_hex(pubs["pq_raw_hex"], expected_bytes=MLDSA65_PUB_BYTES),
                )
                for w, pubs in vec["witness_pubs"].items()
            }
            res = evaluate_corc_round(
                vec["config"],
                vec["req"],
                vec["timely_votes"],
                wpubs,
                late_votes=vec.get("late_votes"),
            )
            return bool(res["qualified"]), res["verdict"]
        except ValueError as exc:
            return False, str(exc)

    if kind == "c2sp_equivocation_fork":
        try:
            n1 = parse_c2sp_checkpoint_note(decode_hex(vec["note_a_hex"]), decode_hex(vec["log_ed_hex"], expected_bytes=32))
            n2 = parse_c2sp_checkpoint_note(decode_hex(vec["note_b_hex"]), decode_hex(vec["log_ed_hex"], expected_bytes=32))
            if n1["size"] == n2["size"] and n1["root_bytes"] != n2["root_bytes"]:
                return False, "ERR_C2SP_EQUIVOCATION: same-size conflicting roots"
            return True, "OK"
        except ValueError as exc:
            return False, str(exc)

    if kind == "opening_verify":
        try:
            res = verify_opening(
                vec["public_bundle"],
                vec["public_context"],
                vec["opening"],
                private_keys_ctx=vec.get("private_keys_ctx"),
            )
            return bool(res["public_relationships_valid"]), res["opening_kind"]
        except ValueError as exc:
            return False, str(exc)

    if kind == "public_graph_verify":
        try:
            res = verify_public_graph_data(
                vec["public_bundle"],
                vec["public_context"],
                forbidden_canaries=vec.get("forbidden_canaries"),
            )
            return bool(res["public_relationships_valid"]), "OK"
        except ValueError as exc:
            return False, str(exc)

    if kind == "dependency_analyze":
        try:
            rep = analyze_manifests(
                expected_roles=vec["expected_roles"],
                manifests=vec["manifests"],
                expected_epoch=int(vec["epoch"]),
                observed_rounds=vec.get("observed_rounds"),
                observed_endpoint_prefixes=vec.get("observed_endpoint_prefixes"),
            )
            validate_dependency_report_epistemics(rep)
            if vec.get("expected_warning_codes"):
                for code in vec["expected_warning_codes"]:
                    if code not in rep["warning_codes"]:
                        return False, f"missing expected warning {code}"
            if "expected_overlap_status" in vec and rep["overlap_status"] != vec["expected_overlap_status"]:
                return False, f"overlap_status {rep['overlap_status']} != {vec['expected_overlap_status']}"
            return rep["independence_proven"] is False, rep["overlap_status"]
        except ValueError as exc:
            return False, str(exc)

    if kind == "dependency_report_guard":
        try:
            validate_dependency_report_epistemics(vec["report"])
            return True, "OK"
        except ValueError as exc:
            return False, str(exc)

    raise ValueError(f"unknown conformance vector_kind {kind}")


def run_conformance_suite(
    conformance_dir: str | Path,
    *,
    target_cmd: list[str] | None = None,
) -> dict[str, Any]:
    """Run every fixture listed in FIXTURES_MANIFEST.json and verify exact expected verdicts."""
    cdir = Path(conformance_dir).resolve()
    manifest_path = cdir / "FIXTURES_MANIFEST.json"
    manifest = json.loads(manifest_path.read_bytes())
    if manifest.get("schema") != "ailee-conformance-manifest-v1":
        raise ValueError("invalid FIXTURES_MANIFEST schema")

    results: list[dict[str, Any]] = []
    passed = 0
    for entry in manifest["fixtures"]:
        vec_path = cdir / entry["path"]
        raw_bytes = vec_path.read_bytes()
        actual_sha = sha256_hex(raw_bytes)
        if actual_sha != entry["sha256"]:
            raise ValueError(f"fixture SHA-256 mismatch for {entry['id']}: {actual_sha} != {entry['sha256']}")
        vec = json.loads(raw_bytes)
        expected_accept = bool(entry["expected_accept"])

        if target_cmd is not None:
            proc = subprocess.run(
                target_cmd,
                input=raw_bytes,
                capture_output=True,
                timeout=30,
                check=True,
            )
            out = json.loads(proc.stdout)
            actual_accept = bool(out["accepted"])
            detail = str(out.get("detail", ""))
        else:
            actual_accept, detail = _eval_vector_sdk(vec)

        matched = actual_accept == expected_accept
        if not matched:
            raise AssertionError(
                f"conformance mismatch on {entry['id']} ({entry['path']}): "
                f"expected_accept={expected_accept}, actual_accept={actual_accept}, detail={detail}"
            )
        if "expected_error_substring" in entry and not actual_accept:
            if entry["expected_error_substring"] not in detail:
                raise AssertionError(
                    f"conformance error substring mismatch on {entry['id']}: "
                    f"expected '{entry['expected_error_substring']}' in '{detail}'"
                )
        passed += 1
        results.append({
            "id": entry["id"],
            "layer": entry["layer"],
            "expected_accept": expected_accept,
            "actual_accept": actual_accept,
            "matched": True,
            "detail": detail,
        })

    return {
        "schema": "ailee-conformance-report-v1",
        "fixture_count": len(manifest["fixtures"]),
        "passed": passed,
        "failed": len(manifest["fixtures"]) - passed,
        "all_passed": passed == len(manifest["fixtures"]),
        "results": results,
    }
