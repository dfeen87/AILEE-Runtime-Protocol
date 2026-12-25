"""Default-closed opt-in public graph, openings, standalone verifier, and warning-only manifests."""
from __future__ import annotations

import base64
import hashlib
import json
import math
from pathlib import Path
from typing import Any

from ailee_interop.cbor import decode_cbor, encode_cbor
from ailee_interop.crypto import (
    ED25519_PUB_BYTES,
    MLDSA65_PUB_BYTES,
    RoleKeyPair,
    compute_field_commitment,
    compute_public_event_id,
    cose_pair_digest_hex,
    decode_hex,
    generate_salt_32b,
    raw_json,
    sha256_bytes,
    sha256_hex,
    sign_ailee_cose_pair,
    sign_vcp_hybrid_bundle,
    verify_ailee_cose_pair,
    verify_vcp_hybrid_bundle,
)
from ailee_interop.transparency import (
    WITNESS_IDS,
    evaluate_corc_round,
    merkle_root,
    parse_c2sp_checkpoint_note,
    verify_c2sp_cosignature,
    verify_merkle_consistency,
    verify_rfc9942_sidecar,
)

PUBLIC_GRAPH_SCOPE = "ailee-42e-public-graph-v1"
DEFAULT_COARSE_WINDOW_SECONDS = 900

EP_NOTICE = (
    "Signed dependency manifests are self-declared and observable operational signals "
    "are inherently incomplete; absence of warnings NEVER proves physical, "
    "administrative, or failure-mode independence."
)

FORBIDDEN_PUBLIC_VERTEX_KEYS = frozenset({
    "slot_key",
    "idempotency_key",
    "nonce",
    "wasm_module_sha256",
    "input_digest",
    "output_digest",
    "input_hex",
    "output_hex",
    "advisory_utc_s",
    "advisory_utc_ns",
    "exec_elapsed_mono_ms",
    "elapsed_ms",
    "stdout",
    "stderr",
    "hostname",
    "host_a_ip",
    "host_b_ip",
    "file_path",
    "gas_used",
})


def _need(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def _canary_scan(raw_files: list[bytes], forbidden_canaries: list[str] | None) -> dict[str, Any]:
    canaries = [tok for tok in (forbidden_canaries or []) if tok]
    if not canaries:
        return {"canary_scan_performed": False, "canary_leaks": None}
    serialized_lower = b"\n".join(raw_files).decode("utf-8", errors="strict").lower()
    for tok in canaries:
        _need(tok.lower() not in serialized_lower, f"ERR_PUBLIC_LEAKAGE_DETECTED: {tok[:24]}")
    return {"canary_scan_performed": True, "canary_leaks": 0}


def _safe_bundle_path(root: Path, relative: str | Path, *, directory: bool = False) -> Path:
    """Resolve an explicitly named public bundle path without following symlink escapes."""
    rel = Path(relative)
    _need(bool(rel.parts) and not rel.is_absolute() and ".." not in rel.parts, "ERR_PUBLIC_BUNDLE_PATH: path must stay within bundle")
    current = root
    for part in rel.parts:
        current = current / part
        _need(not current.is_symlink(), "ERR_PUBLIC_BUNDLE_PATH: symlinks are not allowed")
    resolved = current.resolve(strict=True)
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise ValueError("ERR_PUBLIC_BUNDLE_PATH: path escapes bundle") from exc
    _need(resolved.is_dir() if directory else resolved.is_file(), "ERR_PUBLIC_BUNDLE_PATH: unexpected path type")
    return resolved


def coarse_window_id(advisory_utc_s: int, coarse_window_seconds: int = DEFAULT_COARSE_WINDOW_SECONDS) -> int:
    """Bucket advisory UTC seconds into coarse window index."""
    if coarse_window_seconds <= 0:
        raise ValueError("coarse_window_seconds must be > 0")
    return int(math.floor(advisory_utc_s / coarse_window_seconds))


def make_opt_in_decision(
    *,
    issuer_kp: RoleKeyPair,
    idempotency_key: str,
    epoch: int,
    publish_opt_in: bool,
    coarse_window_seconds: int = DEFAULT_COARSE_WINDOW_SECONDS,
) -> dict[str, Any]:
    """Construct issuer-signed default-closed opt-in decision."""
    payload_obj = {
        "coarse_window_seconds": int(coarse_window_seconds),
        "epoch": int(epoch),
        "idempotency_key": idempotency_key,
        "public_graph_scope": PUBLIC_GRAPH_SCOPE if publish_opt_in else "PRIVATE_UNPUBLISHED",
        "publish_opt_in": bool(publish_opt_in),
        "schema": "ailee-42e-opt-in-decision-v1",
    }
    payload_cbor = encode_cbor(payload_obj)
    pair = sign_ailee_cose_pair(
        issuer_kp,
        payload_cbor,
        epoch,
        "ailee-42e-optin-v1",
        role_name="issuer",
        content_type="application/cbor",
    )
    return {
        "payload_obj": payload_obj,
        "payload_cbor_hex": payload_cbor.hex(),
        "pair_hex": [pair[0].hex(), pair[1].hex()],
    }


def export_opted_in_event(
    *,
    publisher_kp: RoleKeyPair,
    issuer_ed_pub: bytes,
    issuer_pq_pub: bytes,
    private_record: dict[str, Any],
    opt_in_decision: dict[str, Any],
    declared_manifest_digests: list[str],
    coarse_window_seconds: int = DEFAULT_COARSE_WINDOW_SECONDS,
    deterministic_salts: dict[str, bytes] | None = None,
) -> tuple[dict[str, Any] | None, dict[str, Any]]:
    """Export salted public vertex + private opening ONLY when signed opt-in is strictly true.

    Uses CSPRNG os.urandom(32) salts unless explicit deterministic_salts are provided for fixture testing.
    """
    decision_cbor = decode_hex(opt_in_decision["payload_cbor_hex"])
    decision_obj = decode_cbor(decision_cbor, allow_tag18=False)
    decision_pair = [decode_hex(h) for h in opt_in_decision["pair_hex"]]
    epoch = int(private_record["epoch"])
    if not verify_ailee_cose_pair(
        decision_pair,
        issuer_ed_pub,
        issuer_pq_pub,
        decision_cbor,
        role_name="issuer",
        epoch=epoch,
        kind="ailee-42e-optin-v1",
        content_type="application/cbor",
    ):
        raise ValueError("ERR_OPT_IN_SIGNATURE_INVALID")
    if decision_obj.get("idempotency_key") != private_record["idempotency_key"]:
        raise ValueError("ERR_OPT_IN_KEY_MISMATCH")
    if decision_obj.get("publish_opt_in") is not True or decision_obj.get("public_graph_scope") != PUBLIC_GRAPH_SCOPE:
        return None, {
            "status": "PRIVATE_UNPUBLISHED",
            "idempotency_key": private_record["idempotency_key"],
        }

    salts = deterministic_salts or {}
    s_grant = salts.get("grant_ref") or generate_salt_32b()
    s_spec = salts.get("workload_spec") or generate_salt_32b()
    s_io = salts.get("io_pair") or generate_salt_32b()
    s_cont = salts.get("continuity_ref") or generate_salt_32b()
    s_vtx = salts.get("vertex") or generate_salt_32b()

    grant_val = [private_record["idempotency_key"], private_record["ailee_grant_pair_digest"]]
    spec_val = [
        private_record["wasm_module_sha256"],
        int(private_record["fuel_limit"]),
        int(private_record["memory_limit_bytes"]),
    ]
    out_or_trap = (
        private_record["output_digest"]
        if private_record["outcome"] == "VERIFIED_SUCCESS"
        else str(private_record["reason"])
    )
    io_val = [private_record["input_digest"], out_or_trap]
    cont_val = private_record["private_bare_pair_digest"]

    c_grant = compute_field_commitment("grant_ref", s_grant, grant_val)
    c_spec = compute_field_commitment("workload_spec", s_spec, spec_val)
    c_io = compute_field_commitment("io_pair", s_io, io_val)
    c_cont = compute_field_commitment("continuity_ref", s_cont, cont_val)
    pub_event_id = compute_public_event_id(s_vtx, c_grant, c_spec, c_io)

    win_id = coarse_window_id(int(private_record["advisory_utc_s"]), coarse_window_seconds)
    vertex_payload = {
        "coarse_window_id": win_id,
        "coarse_window_seconds": int(coarse_window_seconds),
        "commitments": {
            "commit_grant_ref": c_grant,
            "commit_io_pair": c_io,
            "commit_private_continuity_ref": c_cont,
            "commit_workload_spec": c_spec,
        },
        "declared_manifest_digests": sorted(set(declared_manifest_digests)),
        "epoch": epoch,
        "outcome_class": str(private_record["outcome"]),
        "public_event_id": pub_event_id,
        "schema": "ailee-42e-public-vertex-v1",
    }
    vertex_cbor = encode_cbor(vertex_payload)
    pub_pair = sign_ailee_cose_pair(
        publisher_kp,
        vertex_cbor,
        epoch,
        "ailee-42e-public-vertex-v1",
        role_name="issuer",
        content_type="application/cbor",
    )
    public_vertex = {
        "public_event_id": pub_event_id,
        "coarse_window_id": win_id,
        "epoch": epoch,
        "outcome_class": str(private_record["outcome"]),
        "payload_obj": vertex_payload,
        "payload_cbor_hex": vertex_cbor.hex(),
        "bare_ed_hex": pub_pair[0].hex(),
        "bare_pq_hex": pub_pair[1].hex(),
        "pair_digest": cose_pair_digest_hex(pub_pair),
        "entry_id": sha256_hex(pub_pair[0]),
    }
    opening_bundle = {
        "schema": "ailee-42e-authorized-opening-v1",
        "public_event_id": pub_event_id,
        "vertex_salt_hex": s_vtx.hex(),
        "outcome_class": str(private_record["outcome"]),
        "fields": {
            "grant_ref": {"salt_hex": s_grant.hex(), "value": grant_val, "commitment": c_grant},
            "workload_spec": {"salt_hex": s_spec.hex(), "value": spec_val, "commitment": c_spec},
            "io_pair": {"salt_hex": s_io.hex(), "value": io_val, "commitment": c_io},
            "continuity_ref": {"salt_hex": s_cont.hex(), "value": cont_val, "commitment": c_cont},
        },
        "private_record": private_record,
        "opt_in_decision": opt_in_decision,
    }
    return public_vertex, opening_bundle


def make_selective_opening(opening_bundle: dict[str, Any], revealed_fields: list[str]) -> dict[str, Any]:
    """Produce selective opening revealing only requested field subset."""
    allowed = {"grant_ref", "workload_spec", "io_pair", "continuity_ref"}
    req = sorted(set(revealed_fields))
    if not req or not set(req).issubset(allowed):
        raise ValueError(f"invalid selective opening fields {req}")
    key_map = {
        "grant_ref": "commit_grant_ref",
        "workload_spec": "commit_workload_spec",
        "io_pair": "commit_io_pair",
        "continuity_ref": "commit_private_continuity_ref",
    }
    commitments = {key_map[k]: v["commitment"] for k, v in opening_bundle["fields"].items()}
    return {
        "schema": "ailee-42e-selective-opening-v1",
        "public_event_id": opening_bundle["public_event_id"],
        "vertex_salt_hex": opening_bundle["vertex_salt_hex"],
        "all_commitments": commitments,
        "revealed_fields": {f: opening_bundle["fields"][f] for f in req},
        "unrevealed_fields": sorted(allowed - set(req)),
    }


def build_public_window_batch(
    *,
    publisher_kp: RoleKeyPair,
    window_id: int,
    coarse_window_seconds: int,
    epoch: int,
    vertices_in_window: list[dict[str, Any]],
    prev_window_batch_digest: str,
    witness_admission_verdict: str,
    round_id: str,
    anchored_checkpoint_body_sha256: str,
    anchored_ts_tree_size: int,
    anchored_ts_root: str,
    declared_manifest_digests: list[str],
    extra_edges: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Aggregate closed-window vertices strictly sorted lexicographically by raw public_event_id bytes."""
    ordered = sorted(vertices_in_window, key=lambda v: bytes.fromhex(v["public_event_id"]))
    vertex_ids = [v["public_event_id"] for v in ordered]
    counts = {"TERMINAL_HOLD": 0, "VERIFIED_EXECUTION_FAILURE": 0, "VERIFIED_SUCCESS": 0}
    for v in ordered:
        oc = v["outcome_class"]
        counts[oc] = counts.get(oc, 0) + 1
    win_root = merkle_root([bytes.fromhex(vid) for vid in vertex_ids]).hex()

    batch_payload = {
        "anchored_ts_root": anchored_ts_root,
        "anchored_ts_tree_size": int(anchored_ts_tree_size),
        "coarse_window_id": int(window_id),
        "coarse_window_seconds": int(coarse_window_seconds),
        "declared_manifest_digests": sorted(set(declared_manifest_digests)),
        "epoch": int(epoch),
        "outcome_counts": counts,
        "prev_window_batch_digest": prev_window_batch_digest,
        "round_id": round_id,
        "schema": "ailee-42e-window-batch-v1",
        "vertex_ids": vertex_ids,
        "window_batch_root": win_root,
        "witness_admission_verdict": witness_admission_verdict,
    }
    batch_cbor = encode_cbor(batch_payload)
    batch_pair = sign_ailee_cose_pair(
        publisher_kp,
        batch_cbor,
        epoch,
        "ailee-42e-window-batch-v1",
        role_name="issuer",
        content_type="application/cbor",
    )
    batch_digest = sha256_hex(batch_cbor)

    edges: list[dict[str, Any]] = [
        {"edge_type": "ANCHORED_BY_CHECKPOINT", "from": vid, "to": anchored_checkpoint_body_sha256}
        for vid in vertex_ids
    ]
    edges.append({
        "edge_type": "WITNESSED_BY_ADMISSION",
        "from": batch_digest,
        "round_id": round_id,
        "verdict": witness_admission_verdict,
    })
    for m_dig in sorted(set(declared_manifest_digests)):
        edges.append({"edge_type": "DECLARES_MANIFEST_DIGEST", "from": batch_digest, "to": m_dig})
    if prev_window_batch_digest != "0" * 64:
        edges.append({"edge_type": "SUCCEEDS_PUBLIC_WINDOW", "from": batch_digest, "to": prev_window_batch_digest})
    if extra_edges:
        edges.extend(extra_edges)

    edges_payload = {"batch_digest": batch_digest, "edges": edges, "schema": "ailee-42e-graph-edges-v1"}
    edges_cbor = encode_cbor(edges_payload)
    edges_pair = sign_ailee_cose_pair(
        publisher_kp,
        edges_cbor,
        epoch,
        "ailee-42e-graph-edges-v1",
        role_name="issuer",
        content_type="application/cbor",
    )

    return {
        "window_id": int(window_id),
        "batch_digest": batch_digest,
        "payload_obj": batch_payload,
        "payload_cbor_hex": batch_cbor.hex(),
        "bare_ed_hex": batch_pair[0].hex(),
        "bare_pq_hex": batch_pair[1].hex(),
        "pair_digest": cose_pair_digest_hex(batch_pair),
        "entry_id": sha256_hex(batch_pair[0]),
        "edges_obj": edges_payload,
        "edges_cbor_hex": edges_cbor.hex(),
        "edges_pair_hex": [edges_pair[0].hex(), edges_pair[1].hex()],
    }


def build_dependency_manifest(
    *,
    role_id: str,
    role_kind: str,
    role_kp: RoleKeyPair,
    epoch: int,
    coarse_window_id_val: int,
    declared_operator_id: str,
    declared_provider: str,
    declared_asn: int,
    declared_region: str,
    declared_pki_ca: str,
    declared_trust_root: str,
    declared_runtime_lineage: str,
    use_vcp_bundle: bool = False,
    vcp_signer_key_id: str = "vcp-executor",
) -> dict[str, Any]:
    """Construct and sign a self-declared DependencyManifest (never proves independence)."""
    payload_obj = {
        "coarse_window_id": int(coarse_window_id_val),
        "declared_asn": int(declared_asn),
        "declared_operator_id": declared_operator_id,
        "declared_pki_ca": declared_pki_ca,
        "declared_provider": declared_provider,
        "declared_region": declared_region,
        "declared_runtime_lineage": declared_runtime_lineage,
        "declared_trust_root": declared_trust_root,
        "ed25519_pub_hex": role_kp.ed_pub_raw.hex(),
        "epoch": int(epoch),
        "mldsa65_pub_hex": role_kp.pq_pub_raw.hex(),
        "role_id": role_id,
        "role_kind": role_kind,
        "schema": "ailee-42e-dependency-manifest-v1",
    }
    payload_cbor = encode_cbor(payload_obj)
    if use_vcp_bundle:
        bundle = sign_vcp_hybrid_bundle(
            role_kp,
            payload_cbor,
            epoch,
            f"manifest-{role_id}-w{coarse_window_id_val}",
            signer_key_id=vcp_signer_key_id,
        )
        bundle_ser = {
            **{k: v for k, v in bundle.items() if k not in ("ed25519_sig", "mldsa65_sig")},
            "ed25519_sig_hex": bundle["ed25519_sig"].hex(),
            "mldsa65_sig_hex": bundle["mldsa65_sig"].hex(),
        }
        return {
            "role_id": role_id,
            "sig_format": "vcp_hybrid_bundle",
            "manifest_digest": sha256_hex(payload_cbor),
            "payload_obj": payload_obj,
            "payload_cbor_hex": payload_cbor.hex(),
            "vcp_bundle": bundle_ser,
        }
    pair = sign_ailee_cose_pair(
        role_kp,
        payload_cbor,
        epoch,
        "ailee-42e-manifest-v1",
        role_name="issuer",
        content_type="application/cbor",
    )
    return {
        "role_id": role_id,
        "sig_format": "ailee_cose",
        "manifest_digest": sha256_hex(payload_cbor),
        "payload_obj": payload_obj,
        "payload_cbor_hex": payload_cbor.hex(),
        "pair_hex": [pair[0].hex(), pair[1].hex()],
    }


def analyze_manifests(
    *,
    expected_roles: dict[str, dict[str, Any]],
    manifests: list[dict[str, Any]],
    expected_epoch: int,
    observed_rounds: list[dict[str, Any]] | None = None,
    observed_endpoint_prefixes: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Verify signed DependencyManifests and emit overlap warnings. Structurally sets independence_proven=False."""
    warnings: list[dict[str, Any]] = []
    verified_manifests: dict[str, dict[str, Any]] = {}
    seen_roles: set[str] = set()

    for m in manifests:
        rid = m.get("role_id")
        if rid not in expected_roles or rid in seen_roles:
            warnings.append({
                "code": "MISSING_OR_INVALID_MANIFEST",
                "role_id": rid,
                "detail": "unknown or duplicate role manifest",
            })
            continue
        seen_roles.add(rid)
        role_entry = expected_roles[rid]
        sig_fmt = m.get("sig_format", "ailee_cose")
        expected_fmt = role_entry.get("sig_format", "ailee_cose")
        ok = False
        obj: dict[str, Any] = {}
        try:
            ed_raw = decode_hex(role_entry["ed_raw_hex"], expected_bytes=ED25519_PUB_BYTES)
            pq_raw = decode_hex(role_entry["pq_raw_hex"], expected_bytes=MLDSA65_PUB_BYTES)
            cbor_b = decode_hex(m["payload_cbor_hex"])
            obj = decode_cbor(cbor_b, allow_tag18=False)
            if sig_fmt == "vcp_hybrid_bundle" and expected_fmt == "vcp_hybrid_bundle":
                vb = m.get("vcp_bundle") or {}
                ok = verify_vcp_hybrid_bundle(
                    vb,
                    cbor_b,
                    ed_raw,
                    pq_raw,
                    int(expected_epoch),
                    signer_key_id=role_entry.get("signer_key_id"),
                )
            elif sig_fmt == "ailee_cose" and expected_fmt == "ailee_cose":
                if isinstance(m.get("pair_hex"), list) and len(m["pair_hex"]) == 2:
                    pair = [decode_hex(h) for h in m["pair_hex"]]
                    ok = verify_ailee_cose_pair(
                        pair,
                        ed_raw,
                        pq_raw,
                        cbor_b,
                        role_name="issuer",
                        epoch=int(expected_epoch),
                        kind="ailee-42e-manifest-v1",
                        content_type="application/cbor",
                    )
        except Exception:
            ok = False
            obj = {}

        if (
            not ok
            or obj.get("role_id") != rid
            or obj.get("epoch") != int(expected_epoch)
            or obj.get("ed25519_pub_hex") != role_entry["ed_raw_hex"]
            or obj.get("mldsa65_pub_hex") != role_entry["pq_raw_hex"]
        ):
            warnings.append({
                "code": "MISSING_OR_INVALID_MANIFEST",
                "role_id": rid,
                "detail": "invalid manifest signature or raw key binding",
            })
            continue
        verified_manifests[rid] = obj

    for rid in sorted(expected_roles):
        if rid not in seen_roles:
            warnings.append({
                "code": "MISSING_OR_INVALID_MANIFEST",
                "role_id": rid,
                "detail": "no signed dependency manifest submitted",
            })

    attr_map = [
        ("declared_operator_id", "SHARED_DECLARED_OPERATOR"),
        ("declared_provider", "SHARED_DECLARED_PROVIDER"),
        ("declared_asn", "SHARED_DECLARED_ASN"),
        ("declared_region", "SHARED_DECLARED_REGION"),
        ("declared_pki_ca", "SHARED_DECLARED_PKI_CA"),
        ("declared_trust_root", "SHARED_DECLARED_TRUST_ROOT"),
    ]
    for field_name, wcode in attr_map:
        buckets: dict[Any, list[str]] = {}
        for rid, obj in sorted(verified_manifests.items()):
            buckets.setdefault(obj[field_name], []).append(rid)
        for val, rids in sorted(buckets.items(), key=lambda x: str(x[0])):
            if len(rids) > 1:
                warnings.append({
                    "code": wcode,
                    "attribute": field_name,
                    "value": val,
                    "roles": sorted(rids),
                })

    witness_rids = [rid for rid in verified_manifests if rid.startswith("w") or verified_manifests[rid].get("role_kind") == "witness"]
    cascade_groups: set[tuple[str, str, tuple[str, ...]]] = set()
    for field_name in ("declared_provider", "declared_asn", "declared_operator_id", "declared_trust_root"):
        vals: dict[Any, list[str]] = {}
        for wid in witness_rids:
            vals.setdefault(verified_manifests[wid][field_name], []).append(wid)
        for val, grp in vals.items():
            if len(grp) >= 2:
                cascade_groups.add((field_name, str(val), tuple(sorted(grp))))
    for field_name, val_s, grp in sorted(cascade_groups):
        warnings.append({
            "code": "CORC_POTENTIAL_COLLECTIVE_CASCADE_WARNING",
            "attribute": field_name,
            "value": val_s,
            "witnesses": list(grp),
        })

    timeout_pairs: dict[tuple[str, str], int] = {}
    for rnd in observed_rounds or []:
        late_or_err = sorted({
            a["witness_id"]
            for a in rnd.get("late_archive", {}).get("arrivals_telemetry", [])
            if (not a.get("timely")) or a.get("status", 200) != 200
        })
        for i in range(len(late_or_err)):
            for j in range(i + 1, len(late_or_err)):
                pair = (late_or_err[i], late_or_err[j])
                timeout_pairs[pair] = timeout_pairs.get(pair, 0) + 1
    for pair, cnt in sorted(timeout_pairs.items()):
        if cnt >= 2:
            warnings.append({
                "code": "OBSERVED_CORRELATED_TIMEOUT_OVERLAP",
                "witnesses": list(pair),
                "correlated_timeout_rounds": cnt,
                "detail": "repeated simultaneous timeout/non-response observed across rounds regardless of self-declared manifests",
            })

    if observed_endpoint_prefixes:
        pfx_buckets: dict[str, list[str]] = {}
        for rid, pfx in sorted(observed_endpoint_prefixes.items()):
            pfx_buckets.setdefault(str(pfx), []).append(rid)
        for pfx, rids in sorted(pfx_buckets.items()):
            if len(rids) > 1:
                warnings.append({
                    "code": "OBSERVED_SHARED_ENDPOINT_PREFIX",
                    "prefix": pfx,
                    "roles": sorted(rids),
                    "detail": "multiple roles share observable network routing prefix",
                })

    overlap_status = "OVERLAP_WARNINGS_PRESENT" if warnings else "NO_DECLARED_OR_OBSERVED_OVERLAP_DETECTED"
    return {
        "schema": "ailee-42e-dependency-report-v1",
        "verified_manifest_count": len(verified_manifests),
        "total_expected_roles": len(expected_roles),
        "warnings": warnings,
        "warning_codes": sorted({w["code"] for w in warnings}),
        "overlap_status": overlap_status,
        "independence_proven": False,  # Hard epistemic invariant: ALWAYS False.
        "epistemic_notice": EP_NOTICE,
    }


def validate_dependency_report_epistemics(report: dict[str, Any]) -> bool:
    """Reject any dependency report claiming independence_proven == True."""
    if type(report) is not dict:
        raise ValueError("ERR_EPISTEMIC_VIOLATION: dependency report must be dict")
    if report.get("independence_proven") is not False:
        raise ValueError("ERR_EPISTEMIC_VIOLATION: independence_proven MUST ALWAYS be false")
    if report.get("overlap_status") not in (
        "OVERLAP_WARNINGS_PRESENT",
        "NO_DECLARED_OR_OBSERVED_OVERLAP_DETECTED",
    ):
        raise ValueError("ERR_DEPENDENCY_REPORT_STATUS: invalid overlap_status")
    return True


def verify_public_graph_data(
    public_bundle: dict[str, Any],
    public_ctx: dict[str, Any],
    *,
    forbidden_canaries: list[str] | None = None,
) -> dict[str, Any]:
    """Verify public evidence graph offline with zero private keys or opening bundles."""
    _need(public_bundle.get("schema") == "ailee-42e-public-graph-v1", "ERR_SCHEMA: invalid public graph schema")
    _need(public_ctx.get("schema") == "ailee-42e-public-context-v1", "ERR_SCHEMA: invalid public context schema")

    pub_role = public_ctx["graph_publisher"]
    pub_ed = decode_hex(pub_role["ed_raw_hex"], expected_bytes=ED25519_PUB_BYTES)
    pub_pq = decode_hex(pub_role["pq_raw_hex"], expected_bytes=MLDSA65_PUB_BYTES)
    tb = public_ctx["public_trust_bundle"]
    ts_ed = decode_hex(tb["ts_role"]["ed_raw_hex"], expected_bytes=ED25519_PUB_BYTES)
    ts_pq = decode_hex(tb["ts_role"]["pq_raw_hex"], expected_bytes=MLDSA65_PUB_BYTES)
    log_ed = decode_hex(tb["log_key"]["ed_raw_hex"], expected_bytes=ED25519_PUB_BYTES)
    witness_pubs = {
        w: (
            decode_hex(tb["witnesses"][w]["ed_raw_hex"], expected_bytes=ED25519_PUB_BYTES),
            decode_hex(tb["witnesses"][w]["pq_raw_hex"], expected_bytes=MLDSA65_PUB_BYTES),
        )
        for w in WITNESS_IDS
    }

    all_ed = [pub_ed, ts_ed, log_ed, *[witness_pubs[w][0] for w in WITNESS_IDS]]
    all_pq = [pub_pq, ts_pq, *[witness_pubs[w][1] for w in WITNESS_IDS]]
    _need(len(set(all_ed)) == len(all_ed) and len(set(all_pq)) == len(all_pq), "ERR_RAW_KEY_ROLE_COLLISION")

    if "reported_public_verdict" in public_bundle:
        rv = public_bundle["reported_public_verdict"]
        _need(rv.get("private_workload_verified") is False, "ERR_EPISTEMIC_VIOLATION: private_workload_verified must be false")
        _need(rv.get("independence_proven") is False, "ERR_EPISTEMIC_VIOLATION: independence_proven must be false")

    canary_result = _canary_scan([raw_json(public_bundle), raw_json(public_ctx)], forbidden_canaries)

    vertices = public_bundle["vertices"]
    vertex_by_id: dict[str, dict[str, Any]] = {}
    for v in vertices:
        cbor_b = decode_hex(v["payload_cbor_hex"])
        obj = decode_cbor(cbor_b, allow_tag18=False)
        _need(set(obj.keys()).isdisjoint(FORBIDDEN_PUBLIC_VERTEX_KEYS), "ERR_PUBLIC_LEAKAGE_DETECTED: forbidden key in vertex")
        _need(v["payload_obj"] == obj, "ERR_VERTEX_MISMATCH: payload_obj != decoded CBOR")
        _need(obj["schema"] == "ailee-42e-public-vertex-v1", "ERR_VERTEX_SCHEMA")
        _need(obj["coarse_window_seconds"] == int(public_bundle["coarse_window_seconds"]), "ERR_WINDOW_SECONDS")
        _need(
            verify_ailee_cose_pair(
                [decode_hex(v["bare_ed_hex"]), decode_hex(v["bare_pq_hex"])],
                pub_ed,
                pub_pq,
                cbor_b,
                role_name="issuer",
                epoch=int(obj["epoch"]),
                kind="ailee-42e-public-vertex-v1",
                content_type="application/cbor",
                require_empty_uh=True,
            ),
            "ERR_SIGNATURE_INVALID: public vertex COSE invalid",
        )
        cm = obj["commitments"]
        _need(
            set(cm.keys())
            == {"commit_grant_ref", "commit_io_pair", "commit_private_continuity_ref", "commit_workload_spec"},
            "ERR_COMMITMENT_SHAPE",
        )
        for hval in cm.values():
            decode_hex(hval, expected_bytes=32)
        _need(v["public_event_id"] == obj["public_event_id"] and v["public_event_id"] not in vertex_by_id, "ERR_VERTEX_ID_DUP")
        vertex_by_id[v["public_event_id"]] = obj

    batches = public_bundle["window_batches"]
    prev_batch_dig = "0" * 64
    seen_vertices_in_batches: list[str] = []
    for b in batches:
        bcbor = decode_hex(b["payload_cbor_hex"])
        bobj = decode_cbor(bcbor, allow_tag18=False)
        _need(set(bobj.keys()).isdisjoint(FORBIDDEN_PUBLIC_VERTEX_KEYS), "ERR_PUBLIC_LEAKAGE_DETECTED: forbidden key in window batch")
        _need(bobj["schema"] == "ailee-42e-window-batch-v1", "ERR_BATCH_SCHEMA")
        _need(b["payload_obj"] == bobj, "ERR_BATCH_MISMATCH: payload_obj != decoded CBOR")
        _need(
            verify_ailee_cose_pair(
                [decode_hex(b["bare_ed_hex"]), decode_hex(b["bare_pq_hex"])],
                pub_ed,
                pub_pq,
                bcbor,
                role_name="issuer",
                epoch=int(bobj["epoch"]),
                kind="ailee-42e-window-batch-v1",
                content_type="application/cbor",
                require_empty_uh=True,
            ),
            "ERR_SIGNATURE_INVALID: window batch COSE invalid",
        )
        _need(bobj["prev_window_batch_digest"] == prev_batch_dig, "ERR_BATCH_CHAIN_BROKEN")
        bdig = sha256_hex(bcbor)
        _need(bdig == b["batch_digest"], "ERR_BATCH_DIGEST_MISMATCH")

        vids = list(bobj["vertex_ids"])
        _need(vids == sorted(vids, key=lambda s: bytes.fromhex(s)), "ERR_NON_LEXICOGRAPHIC_BATCH")
        _need(merkle_root([decode_hex(vid, expected_bytes=32) for vid in vids]).hex() == bobj["window_batch_root"], "ERR_BATCH_ROOT_MISMATCH")

        exp_counts = {"TERMINAL_HOLD": 0, "VERIFIED_EXECUTION_FAILURE": 0, "VERIFIED_SUCCESS": 0}
        for vid in vids:
            _need(vid in vertex_by_id and vertex_by_id[vid]["coarse_window_id"] == bobj["coarse_window_id"], "ERR_BATCH_VERTEX_WINDOW")
            oc = vertex_by_id[vid]["outcome_class"]
            exp_counts[oc] = exp_counts.get(oc, 0) + 1
            seen_vertices_in_batches.append(vid)
        _need(bobj["outcome_counts"] == exp_counts, "ERR_BATCH_OUTCOME_COUNTS")

        ecbor = decode_hex(b["edges_cbor_hex"])
        eobj = decode_cbor(ecbor, allow_tag18=False, max_array_items=256)
        _need(set(eobj.keys()).isdisjoint(FORBIDDEN_PUBLIC_VERTEX_KEYS), "ERR_PUBLIC_LEAKAGE_DETECTED: forbidden key in graph edges")
        _need(eobj["batch_digest"] == bdig, "ERR_EDGES_BATCH_DIGEST")
        _need(
            verify_ailee_cose_pair(
                [decode_hex(x) for x in b["edges_pair_hex"]],
                pub_ed,
                pub_pq,
                ecbor,
                role_name="issuer",
                epoch=int(bobj["epoch"]),
                kind="ailee-42e-graph-edges-v1",
                content_type="application/cbor",
                require_empty_uh=True,
            ),
            "ERR_SIGNATURE_INVALID: graph edges COSE invalid",
        )
        prev_batch_dig = bdig

    _need(
        set(seen_vertices_in_batches) == set(vertex_by_id.keys())
        and len(seen_vertices_in_batches) == len(vertex_by_id),
        "ERR_ORPHAN_VERTEX",
    )

    ts_entries = [decode_hex(x) for x in public_bundle["public_ts_entries_hex"]]
    sidecar = public_bundle["public_receipts_sidecar"]["entries"]
    expected_leaves: list[bytes] = []
    for v in vertices:
        expected_leaves.extend([decode_hex(v["bare_ed_hex"]), decode_hex(v["bare_pq_hex"])])
    for b in batches:
        expected_leaves.extend([decode_hex(b["bare_ed_hex"]), decode_hex(b["bare_pq_hex"])])
    _need(len(ts_entries) == len(expected_leaves), "ERR_TS_LEAF_COUNT")
    pub_root_bytes = merkle_root(ts_entries)
    pub_root_hex = pub_root_bytes.hex()
    ts_index_by_id = {sha256_hex(entry): i for i, entry in enumerate(ts_entries)}
    for leaf_b in expected_leaves:
        eid = sha256_hex(leaf_b)
        _need(eid in ts_index_by_id and eid in sidecar, f"ERR_MISSING_PUBLIC_RECEIPT: {eid[:12]}")
        verify_rfc9942_sidecar(
            sidecar[eid],
            leaf_b,
            ts_ed,
            ts_pq,
            expected_root=pub_root_bytes,
            expected_size=len(ts_entries),
            expected_index=ts_index_by_id[eid],
        )
        _need(sidecar[eid]["root_hash"] == pub_root_hex, "ERR_STALE_RECEIPT_ROOT")

    old_cp_sz, old_cp_root = 0, sha256_bytes(b"")
    for rnd in public_bundle["public_witness_rounds"]:
        cp_info = rnd["checkpoint_info"]
        r_note = parse_c2sp_checkpoint_note(decode_hex(cp_info["note_hex"]), log_ed)
        if old_cp_sz > 0 and r_note["size"] > old_cp_sz:
            proof_nodes = [base64.b64decode(x.encode("ascii"), validate=True) for x in cp_info["consistency_proof_b64"]]
            verify_merkle_consistency(old_cp_sz, r_note["size"], old_cp_root, r_note["root_bytes"], proof_nodes)
        old_cp_sz, old_cp_root = r_note["size"], r_note["root_bytes"]
        for wid, line in rnd["cosignatures"].items():
            verify_c2sp_cosignature(line, r_note["body"], witness_pubs[wid][0], wid)
        fr = rnd["frozen_record"]
        corc_res = evaluate_corc_round(
            tb["configs"][rnd["topology"]],
            rnd["wire_req"],
            fr["timely_votes"],
            witness_pubs,
            late_votes=rnd.get("late_archive", {}).get("late_votes"),
        )
        _need(corc_res["verdict"] == fr["evaluation"]["verdict"], "ERR_WITNESS_VERDICT_MISMATCH")

    expected_role_pubs = {
        wid: {"ed_raw_hex": tb["witnesses"][wid]["ed_raw_hex"], "pq_raw_hex": tb["witnesses"][wid]["pq_raw_hex"], "sig_format": "ailee_cose"}
        for wid in WITNESS_IDS
    }
    expected_role_pubs["receipt_service"] = {
        "ed_raw_hex": tb["ts_role"]["ed_raw_hex"],
        "pq_raw_hex": tb["ts_role"]["pq_raw_hex"],
        "sig_format": "ailee_cose",
    }
    expected_role_pubs["node_issuer"] = {
        "ed_raw_hex": public_ctx["issuer_pub"]["ed_raw_hex"],
        "pq_raw_hex": public_ctx["issuer_pub"]["pq_raw_hex"],
        "sig_format": "ailee_cose",
    }
    expected_role_pubs["node_executor"] = {
        "ed_raw_hex": public_ctx["executor_pub"]["ed_raw_hex"],
        "pq_raw_hex": public_ctx["executor_pub"]["pq_raw_hex"],
        "sig_format": "vcp_hybrid_bundle",
        "signer_key_id": public_ctx["executor_pub"].get("signer_key_id"),
    }

    dep_reports_checked = 0
    for dep_case in public_bundle.get("dependency_analyses", []):
        rep = dep_case["report"]
        validate_dependency_report_epistemics(rep)
        derived = analyze_manifests(
            expected_roles=expected_role_pubs,
            manifests=dep_case["manifests"],
            observed_rounds=dep_case.get("observed_rounds", []),
            expected_epoch=int(dep_case["epoch"]),
            observed_endpoint_prefixes=dep_case.get("observed_endpoint_prefixes"),
        )
        _need(derived["warning_codes"] == rep["warning_codes"], f"warning_codes mismatch: {derived['warning_codes']} != {rep['warning_codes']}")
        _need(derived["overlap_status"] == rep["overlap_status"], "overlap_status mismatch")
        dep_reports_checked += 1

    return {
        "mode": "public-only",
        "public_relationships_valid": True,
        "private_workload_verified": False,
        "independence_proven": False,
        "public_vertex_count": len(vertices),
        "window_batch_count": len(batches),
        "public_ts_leaf_count": len(ts_entries),
        "dependency_reports_verified": dep_reports_checked,
        **canary_result,
    }


def verify_public_bundle(
    bundle_dir: str | Path,
    *,
    forbidden_canaries: list[str] | None = None,
) -> dict[str, Any]:
    """Verify either a single-operator/42F public bundle or a multi-operator merged public graph offline."""
    root = Path(bundle_dir).resolve()
    multi_candidate = root / "multi_operator_bundle.json"
    if multi_candidate.exists():
        multi_path = _safe_bundle_path(root, "multi_operator_bundle.json")
        return _verify_multi_operator_bundle(root, multi_path, forbidden_canaries=forbidden_canaries)

    manifest_candidate = root / "PILOT_MANIFEST.json"
    manifest_path = _safe_bundle_path(root, "PILOT_MANIFEST.json") if manifest_candidate.exists() else None
    nested_graph = root / "public_evidence_bundle" / "public_graph.json"
    if nested_graph.exists():
        graph_path = _safe_bundle_path(root, "public_evidence_bundle/public_graph.json")
        ctx_path = _safe_bundle_path(root, "public_evidence_bundle/public_context.json")
    else:
        graph_path = _safe_bundle_path(root, "public_graph.json")
        ctx_path = _safe_bundle_path(root, "public_context.json")

    graph_bytes = graph_path.read_bytes()
    ctx_bytes = ctx_path.read_bytes()
    manifest_bytes: bytes | None = None
    if manifest_path is not None:
        manifest_bytes = manifest_path.read_bytes()
        manifest = json.loads(manifest_bytes)
        expected = manifest.get("file_sha256", {})
        if "public_evidence_bundle/public_graph.json" in expected:
            _need(sha256_hex(graph_bytes) == expected["public_evidence_bundle/public_graph.json"], "public_graph sha256 mismatch")
        if "public_evidence_bundle/public_context.json" in expected:
            _need(sha256_hex(ctx_bytes) == expected["public_evidence_bundle/public_context.json"], "public_context sha256 mismatch")

    public_graph = json.loads(graph_bytes)
    public_ctx = json.loads(ctx_bytes)
    result = verify_public_graph_data(public_graph, public_ctx)
    result.update(_canary_scan([x for x in (manifest_bytes, graph_bytes, ctx_bytes) if x is not None], forbidden_canaries))
    return result


def _verify_multi_operator_bundle(
    root: Path,
    multi_path: Path,
    *,
    forbidden_canaries: list[str] | None = None,
) -> dict[str, Any]:
    multi_bytes = multi_path.read_bytes()
    canary_result = _canary_scan([multi_bytes], forbidden_canaries)
    multi = json.loads(multi_bytes)
    _need(multi.get("schema") == "ailee-43-multi-operator-public-bundle-v1", "ERR_SCHEMA: multi-operator schema")
    _need(multi.get("private_workload_verified") is False, "ERR_EPISTEMIC_VIOLATION: private_workload_verified must be false")
    _need(multi.get("independence_proven") is False, "ERR_EPISTEMIC_VIOLATION: independence_proven must be false")

    all_canaries = list(forbidden_canaries or [])

    operators = multi["operators"]
    _need(len(operators) >= 2, "multi-operator bundle requires >= 2 operators")
    all_ed: list[bytes] = []
    all_pq: list[bytes] = []
    vertex_owners: dict[str, str] = {}
    batch_owners: dict[str, str] = {}
    total_vertices = 0
    total_batches = 0
    total_ts_leaves = 0
    op_pub_keys: dict[str, tuple[bytes, bytes]] = {}
    combined_role_pubs: dict[str, dict[str, Any]] = {}
    combined_manifests: list[dict[str, Any]] = []
    combined_prefixes: dict[str, str] = {}

    for op_id, op_entry in sorted(operators.items()):
        _need(type(op_entry) is dict and type(op_entry.get("bundle_subdir")) is str, "ERR_PUBLIC_BUNDLE_PATH: invalid operator bundle path")
        sub_rel = Path(op_entry["bundle_subdir"])
        _need(not sub_rel.is_absolute() and ".." not in sub_rel.parts, "ERR_PUBLIC_BUNDLE_PATH: path must stay within bundle")
        sub_dir = _safe_bundle_path(root, sub_rel, directory=True)
        _safe_bundle_path(sub_dir, "public_graph.json")
        _safe_bundle_path(sub_dir, "public_context.json")
        res = verify_public_bundle(sub_dir, forbidden_canaries=all_canaries)
        _need(res["public_relationships_valid"] is True, f"operator {op_id} public graph failed")
        pg = json.loads(_safe_bundle_path(sub_dir, "public_graph.json").read_bytes())
        pc = json.loads(_safe_bundle_path(sub_dir, "public_context.json").read_bytes())

        pub_ed = decode_hex(pc["graph_publisher"]["ed_raw_hex"], expected_bytes=ED25519_PUB_BYTES)
        pub_pq = decode_hex(pc["graph_publisher"]["pq_raw_hex"], expected_bytes=MLDSA65_PUB_BYTES)
        op_pub_keys[op_id] = (pub_ed, pub_pq)
        all_ed.append(pub_ed)
        all_pq.append(pub_pq)
        all_ed.append(decode_hex(pc["issuer_pub"]["ed_raw_hex"], expected_bytes=ED25519_PUB_BYTES))
        all_pq.append(decode_hex(pc["issuer_pub"]["pq_raw_hex"], expected_bytes=MLDSA65_PUB_BYTES))
        all_ed.append(decode_hex(pc["executor_pub"]["ed_raw_hex"], expected_bytes=ED25519_PUB_BYTES))
        all_pq.append(decode_hex(pc["executor_pub"]["pq_raw_hex"], expected_bytes=MLDSA65_PUB_BYTES))

        for v in pg["vertices"]:
            vertex_owners[v["public_event_id"]] = op_id
        for b in pg["window_batches"]:
            batch_owners[b["batch_digest"]] = op_id
        total_vertices += res["public_vertex_count"]
        total_batches += res["window_batch_count"]
        total_ts_leaves += res["public_ts_leaf_count"]

        for dep in pg.get("dependency_analyses", []):
            validate_dependency_report_epistemics(dep["report"])
            for m in dep["manifests"]:
                scoped_rid = f"{op_id}:{m['role_id']}"
                m_copy = json.loads(json.dumps(m))
                m_copy["role_id"] = scoped_rid
                p_obj = dict(m_copy["payload_obj"], role_id=scoped_rid)
                m_copy["payload_obj"] = p_obj
                combined_manifests.append(m_copy)

    _need(len(set(all_ed)) == len(all_ed) and len(set(all_pq)) == len(all_pq), "ERR_RAW_KEY_ROLE_COLLISION: operators share keys")

    # Verify cross-operator signed public graph links
    cross_links = multi.get("cross_operator_links", [])
    _need(len(cross_links) >= 1, "expected at least one cross_operator_link")
    for link in cross_links:
        src_op = link["source_operator"]
        dst_op = link["target_operator"]
        _need(src_op != dst_op and src_op in op_pub_keys and dst_op in op_pub_keys, "invalid cross-operator link endpoints")
        _need(vertex_owners.get(link["from_vertex_id"]) == src_op, "from_vertex_id not owned by source_operator")
        _need(vertex_owners.get(link["to_vertex_id"]) == dst_op, "to_vertex_id not owned by target_operator")
        cbor_b = decode_hex(link["payload_cbor_hex"])
        obj = decode_cbor(cbor_b, allow_tag18=False)
        _need(obj["from_vertex_id"] == link["from_vertex_id"] and obj["to_vertex_id"] == link["to_vertex_id"], "cross-link CBOR mismatch")
        src_ed, src_pq = op_pub_keys[src_op]
        _need(
            verify_ailee_cose_pair(
                [decode_hex(x) for x in link["pair_hex"]],
                src_ed,
                src_pq,
                cbor_b,
                role_name="issuer",
                epoch=int(obj["epoch"]),
                kind="ailee-43-cross-operator-link-v1",
                content_type="application/cbor",
            ),
            "ERR_SIGNATURE_INVALID: cross-operator link signature invalid",
        )

    # Verify combined multi-operator manifest analyses never claim independence and re-derive warnings.
    dep_reports = multi.get("combined_dependency_analyses", [])
    for d in dep_reports:
        validate_dependency_report_epistemics(d["report"])
        derived = analyze_manifests(
            expected_roles=d["expected_roles"],
            manifests=d["manifests"],
            expected_epoch=int(d["epoch"]),
            observed_rounds=d.get("observed_rounds", []),
            observed_endpoint_prefixes=d.get("observed_endpoint_prefixes"),
        )
        _need(
            derived["warning_codes"] == d["report"]["warning_codes"],
            f"combined warning_codes mismatch: {derived['warning_codes']} != {d['report']['warning_codes']}",
        )
        _need(
            derived["overlap_status"] == d["report"]["overlap_status"],
            "combined overlap_status mismatch",
        )

    return {
        "mode": "public-only-multi-operator",
        "operators_verified": sorted(operators.keys()),
        "public_relationships_valid": True,
        "cross_operator_links_verified": len(cross_links),
        "combined_dependency_reports_verified": len(dep_reports),
        "private_workload_verified": False,
        "independence_proven": False,
        "public_vertex_count": total_vertices,
        "window_batch_count": total_batches,
        "public_ts_leaf_count": total_ts_leaves,
        **canary_result,
    }


def verify_opening(
    public_bundle: dict[str, Any],
    public_ctx: dict[str, Any],
    opening: dict[str, Any],
    *,
    private_keys_ctx: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Verify selective or full authorized opening against published public vertex commitments."""
    pub_res = verify_public_graph_data(public_bundle, public_ctx)
    vertices_by_id = {v["public_event_id"]: v["payload_obj"] for v in public_bundle["vertices"]}
    vid = opening["public_event_id"]
    _need(vid in vertices_by_id, f"ERR_UNKNOWN_VERTEX: {vid}")
    vobj = vertices_by_id[vid]
    cm = vobj["commitments"]

    field_tags = {
        "grant_ref": ("commit_grant_ref", "grant_ref"),
        "workload_spec": ("commit_workload_spec", "workload_spec"),
        "io_pair": ("commit_io_pair", "io_pair"),
        "continuity_ref": ("commit_private_continuity_ref", "continuity_ref"),
    }

    schema = opening.get("schema")
    if schema == "ailee-42e-selective-opening-v1":
        _need(opening["all_commitments"] == cm, "ERR_OPENING_COMMITMENT_MISMATCH: commitments map mismatch")
        v_salt = decode_hex(opening["vertex_salt_hex"], expected_bytes=32)
        _need(
            compute_public_event_id(
                v_salt,
                cm["commit_grant_ref"],
                cm["commit_workload_spec"],
                cm["commit_io_pair"],
            )
            == vid,
            "ERR_OPENING_COMMITMENT_MISMATCH: selective vertex_id mismatch",
        )
        revealed = opening["revealed_fields"]
        _need(isinstance(revealed, dict) and len(revealed) >= 1, "ERR_EMPTY_OPENING")
        for fkey, rec in revealed.items():
            _need(fkey in field_tags, f"ERR_UNKNOWN_OPENING_FIELD: {fkey}")
            c_key, f_tag = field_tags[fkey]
            recomputed = compute_field_commitment(f_tag, decode_hex(rec["salt_hex"], expected_bytes=32), rec["value"])
            _need(recomputed == cm[c_key], f"ERR_OPENING_COMMITMENT_MISMATCH: {fkey}")
        return {
            "mode": "verify-opening",
            "opening_kind": "selective",
            "public_event_id": vid,
            "revealed_fields": sorted(revealed.keys()),
            "unrevealed_fields": sorted(opening["unrevealed_fields"]),
            "public_relationships_valid": pub_res["public_relationships_valid"],
            "private_workload_verified": False,
            "independence_proven": False,
        }

    _need(schema == "ailee-42e-authorized-opening-v1", f"ERR_OPENING_SCHEMA: {schema}")
    fields = opening["fields"]
    for fkey, (c_key, f_tag) in field_tags.items():
        rec = fields[fkey]
        recomputed = compute_field_commitment(f_tag, decode_hex(rec["salt_hex"], expected_bytes=32), rec["value"])
        _need(recomputed == cm[c_key], f"ERR_OPENING_COMMITMENT_MISMATCH: {fkey}")
    _need(
        compute_public_event_id(
            decode_hex(opening["vertex_salt_hex"], expected_bytes=32),
            cm["commit_grant_ref"],
            cm["commit_workload_spec"],
            cm["commit_io_pair"],
        )
        == vid,
        "ERR_OPENING_COMMITMENT_MISMATCH: full vertex_id mismatch",
    )

    prec = opening["private_record"]
    _need(
        prec["outcome"] == vobj["outcome_class"],
        f"ERR_OUTCOME_CLASS_MISMATCH: public {vobj['outcome_class']} != private {prec['outcome']}",
    )
    _need(fields["grant_ref"]["value"] == [prec["idempotency_key"], prec["ailee_grant_pair_digest"]], "grant_ref mismatch")
    _need(
        fields["workload_spec"]["value"]
        == [prec["wasm_module_sha256"], int(prec["fuel_limit"]), int(prec["memory_limit_bytes"])],
        "workload_spec mismatch",
    )
    exp_out = prec["output_digest"] if prec["outcome"] == "VERIFIED_SUCCESS" else str(prec["reason"])
    _need(fields["io_pair"]["value"] == [prec["input_digest"], exp_out], "io_pair mismatch")
    _need(fields["continuity_ref"]["value"] == prec["private_bare_pair_digest"], "continuity_ref mismatch")

    dec = opening["opt_in_decision"]
    dec_cbor = decode_hex(dec["payload_cbor_hex"])
    dec_obj = decode_cbor(dec_cbor, allow_tag18=False)
    _need(
        dec_obj["publish_opt_in"] is True
        and dec_obj["public_graph_scope"] == PUBLIC_GRAPH_SCOPE
        and dec_obj["idempotency_key"] == prec["idempotency_key"],
        "ERR_OPT_IN_CONSENT_MISMATCH",
    )

    if private_keys_ctx is not None:
        iss_ed = decode_hex(private_keys_ctx["issuer"]["ed_raw_hex"], expected_bytes=ED25519_PUB_BYTES)
        iss_pq = decode_hex(private_keys_ctx["issuer"]["pq_raw_hex"], expected_bytes=MLDSA65_PUB_BYTES)
        exe_ed = decode_hex(private_keys_ctx["executor"]["ed_raw_hex"], expected_bytes=ED25519_PUB_BYTES)
        exe_pq = decode_hex(private_keys_ctx["executor"]["pq_raw_hex"], expected_bytes=MLDSA65_PUB_BYTES)
        _need(iss_ed != exe_ed and iss_pq != exe_pq, "ERR_RAW_KEY_ROLE_COLLISION")
        _need(
            verify_ailee_cose_pair(
                [decode_hex(x) for x in dec["pair_hex"]],
                iss_ed,
                iss_pq,
                dec_cbor,
                role_name="issuer",
                epoch=int(prec["epoch"]),
                kind="ailee-42e-optin-v1",
                content_type="application/cbor",
            ),
            "ERR_OPT_IN_SIGNATURE_INVALID",
        )
        _need(int(prec["spawn_count"]) == 1, "ERR_SPAWN_COUNT")
        if "grant_payload_cbor_hex" in prec and "receipt_payload_cbor_hex" in prec:
            g_cbor = decode_hex(prec["grant_payload_cbor_hex"])
            r_cbor = decode_hex(prec["receipt_payload_cbor_hex"])
            b_cbor = decode_hex(prec["private_bare_payload_cbor_hex"])
            g_obj = decode_cbor(g_cbor, allow_tag18=False)
            r_obj = decode_cbor(r_cbor, allow_tag18=False)
            b_obj = decode_cbor(b_cbor, allow_tag18=False)
            dispatch_kind = prec.get("dispatch_kind", "ailee-42d-dispatch-v1")
            bare_kind = prec.get("bare_kind", "ailee-42d-bare-continuity-v1")
            _need(
                verify_ailee_cose_pair(
                    [decode_hex(prec["grant_pair_ed_hex"]), decode_hex(prec["grant_pair_pq_hex"])],
                    iss_ed,
                    iss_pq,
                    g_cbor,
                    role_name="issuer",
                    epoch=int(prec["epoch"]),
                    kind=dispatch_kind,
                    content_type="application/cbor",
                ),
                "ERR_SIGNATURE_INVALID: private grant COSE invalid",
            )
            rbundle = json.loads(prec["receipt_bundle_json"]) if isinstance(prec.get("receipt_bundle_json"), str) else prec["receipt_bundle"]
            _need(
                verify_vcp_hybrid_bundle(rbundle, r_cbor, exe_ed, exe_pq, int(prec["epoch"])),
                "ERR_SIGNATURE_INVALID: private VCP receipt invalid",
            )
            _need(
                verify_ailee_cose_pair(
                    [decode_hex(prec["private_bare_ed_hex"]), decode_hex(prec["private_bare_pq_hex"])],
                    iss_ed,
                    iss_pq,
                    b_cbor,
                    role_name="issuer",
                    epoch=int(prec["epoch"]),
                    kind=bare_kind,
                    content_type="application/json",
                    require_empty_uh=True,
                ),
                "ERR_SIGNATURE_INVALID: private bare continuity COSE invalid",
            )
            _need(
                g_obj["slot_key"] == prec["slot_key"]
                and g_obj["idempotency_key"] == prec["idempotency_key"]
                and g_obj["canonical_request_digest"] == r_obj["canonical_request_digest"] == b_obj["canonical_request_digest"]
                and r_obj["slot_key"] == prec["slot_key"]
                and r_obj["idempotency_key"] == prec["idempotency_key"]
                and r_obj["ailee_grant_pair_digest"] == prec["ailee_grant_pair_digest"]
                and r_obj["outcome"] == b_obj["outcome"] == prec["outcome"] == vobj["outcome_class"],
                "ERR_SHARED_CONTEXT_BINDING: private 5-axis binding mismatch",
            )
            if "private_ts_pub" in private_keys_ctx and "private_rfc9942_sidecar" in prec:
                pt_ed = decode_hex(private_keys_ctx["private_ts_pub"]["ed_raw_hex"], expected_bytes=ED25519_PUB_BYTES)
                pt_pq = decode_hex(private_keys_ctx["private_ts_pub"]["pq_raw_hex"], expected_bytes=MLDSA65_PUB_BYTES)
                verify_rfc9942_sidecar(
                    prec["private_rfc9942_sidecar"],
                    decode_hex(prec["private_bare_ed_hex"]),
                    pt_ed,
                    pt_pq,
                )

    return {
        "mode": "verify-opening",
        "opening_kind": "full",
        "public_event_id": vid,
        "outcome_class": vobj["outcome_class"],
        "public_relationships_valid": True,
        "private_workload_verified": True,
        "independence_proven": False,
    }
