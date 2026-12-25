"""Unit, negative, and CLI tests for public graph, openings, dependency manifests, and CLI."""
from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys

import pytest

from ailee_interop import __version__
from ailee_interop.cbor import encode_cbor
from ailee_interop.crypto import generate_role_keys, sha256_hex, sign_ailee_cose_pair
from ailee_interop.graph import (
    analyze_manifests,
    build_dependency_manifest,
    build_public_window_batch,
    export_opted_in_event,
    make_opt_in_decision,
    make_selective_opening,
    validate_dependency_report_epistemics,
    verify_opening,
)


def _sample_private_record(iss_kp, exe_kp, *, outcome: str = "VERIFIED_SUCCESS") -> dict:
    return {
        "slot_key": "aa" * 32,
        "idempotency_key": "bb" * 32,
        "epoch": 1,
        "nonce": "cc" * 16,
        "advisory_utc_s": 1767225610,
        "wasm_module_sha256": "dd" * 32,
        "fuel_limit": 1000,
        "memory_limit_bytes": 65536,
        "input_digest": "ee" * 32,
        "output_digest": "ff" * 32 if outcome == "VERIFIED_SUCCESS" else None,
        "outcome": outcome,
        "reason": "completed" if outcome == "VERIFIED_SUCCESS" else "indeterminate_termination",
        "spawn_count": 1,
        "ailee_grant_pair_digest": "12" * 32,
        "private_bare_pair_digest": "34" * 32,
    }


def test_default_closed_opt_in_and_manifest_epistemics() -> None:
    iss = generate_role_keys("issuer")
    pub = generate_role_keys("publisher")
    exe = generate_role_keys("executor")
    prec = _sample_private_record(iss, exe)

    # Default opted-out remains PRIVATE_UNPUBLISHED
    dec_out = make_opt_in_decision(issuer_kp=iss, idempotency_key=prec["idempotency_key"], epoch=1, publish_opt_in=False)
    pv_none, status = export_opted_in_event(
        publisher_kp=pub,
        issuer_ed_pub=iss.ed_pub_raw,
        issuer_pq_pub=iss.pq_pub_raw,
        private_record=prec,
        opt_in_decision=dec_out,
        declared_manifest_digests=[],
    )
    assert pv_none is None and status["status"] == "PRIVATE_UNPUBLISHED"

    # Opted-in draws fresh CSPRNG salts and opens selectively
    dec_in = make_opt_in_decision(issuer_kp=iss, idempotency_key=prec["idempotency_key"], epoch=1, publish_opt_in=True)
    pv1, op1 = export_opted_in_event(
        publisher_kp=pub,
        issuer_ed_pub=iss.ed_pub_raw,
        issuer_pq_pub=iss.pq_pub_raw,
        private_record=prec,
        opt_in_decision=dec_in,
        declared_manifest_digests=[],
    )
    pv2, _ = export_opted_in_event(
        publisher_kp=pub,
        issuer_ed_pub=iss.ed_pub_raw,
        issuer_pq_pub=iss.pq_pub_raw,
        private_record=prec,
        opt_in_decision=dec_in,
        declared_manifest_digests=[],
    )
    assert __version__ == "1.0.0"
    assert pv1 is not None and pv2 is not None
    assert pv1["public_event_id"] != pv2["public_event_id"]
    for cfield in ("commit_grant_ref", "commit_workload_spec", "commit_io_pair", "commit_private_continuity_ref"):
        assert pv1["payload_obj"]["commitments"][cfield] != pv2["payload_obj"]["commitments"][cfield]
    for stripped in ("advisory_utc_s", "advisory_utc_ns", "slot_key", "idempotency_key", "wasm_module_sha256"):
        assert stripped not in pv1["payload_obj"]
    sel = make_selective_opening(op1, ["workload_spec"])
    assert sel["unrevealed_fields"] == ["continuity_ref", "grant_ref", "io_pair"]

    # Dependency manifest analysis: disjoint still yields independence_proven=False
    m1 = build_dependency_manifest(
        role_id="node_issuer",
        role_kind="issuer",
        role_kp=iss,
        epoch=1,
        coarse_window_id_val=1,
        declared_operator_id="op-a",
        declared_provider="ProvA",
        declared_asn=64512,
        declared_region="us-east",
        declared_pki_ca="ca-a",
        declared_trust_root="tr-a",
        declared_runtime_lineage="lin-a",
    )
    m2 = build_dependency_manifest(
        role_id="node_executor",
        role_kind="executor",
        role_kp=exe,
        epoch=1,
        coarse_window_id_val=1,
        declared_operator_id="op-b",
        declared_provider="ProvB",
        declared_asn=64513,
        declared_region="eu-west",
        declared_pki_ca="ca-b",
        declared_trust_root="tr-b",
        declared_runtime_lineage="lin-b",
        use_vcp_bundle=True,
    )
    exp_roles = {
        "node_issuer": {"ed_raw_hex": iss.ed_pub_raw.hex(), "pq_raw_hex": iss.pq_pub_raw.hex(), "sig_format": "ailee_cose"},
        "node_executor": {"ed_raw_hex": exe.ed_pub_raw.hex(), "pq_raw_hex": exe.pq_pub_raw.hex(), "sig_format": "vcp_hybrid_bundle", "signer_key_id": "vcp-executor"},
    }
    rep = analyze_manifests(expected_roles=exp_roles, manifests=[m1, m2], expected_epoch=1)
    assert rep["overlap_status"] == "NO_DECLARED_OR_OBSERVED_OVERLAP_DETECTED"
    assert rep["independence_proven"] is False
    validate_dependency_report_epistemics(rep)

    with pytest.raises(ValueError, match="ERR_EPISTEMIC_VIOLATION"):
        validate_dependency_report_epistemics(dict(rep, independence_proven=True))


def test_cli_keygen_and_analyze_manifests(tmp_path: Path) -> None:
    kg_dir = tmp_path / "kg"
    res = subprocess.run(
        [sys.executable, "-m", "ailee_interop.cli", "keygen", "--role", "issuer", "--node-id", "urn:op:issuer", "--out-dir", str(kg_dir)],
        capture_output=True,
        text=True,
        check=True,
    )
    out = json.loads(res.stdout)
    assert Path(out["keys_file"]).exists()
    assert len(out["tls_spki_sha256"]) == 64

    iss = generate_role_keys("issuer")
    m = build_dependency_manifest(
        role_id="node_issuer",
        role_kind="issuer",
        role_kp=iss,
        epoch=1,
        coarse_window_id_val=1,
        declared_operator_id="op-a",
        declared_provider="ProvA",
        declared_asn=64512,
        declared_region="us-east",
        declared_pki_ca="ca-a",
        declared_trust_root="tr-a",
        declared_runtime_lineage="lin-a",
    )
    man_in = tmp_path / "manifests.json"
    man_in.write_text(
        json.dumps({
            "epoch": 1,
            "expected_roles": {
                "node_issuer": {"ed_raw_hex": iss.ed_pub_raw.hex(), "pq_raw_hex": iss.pq_pub_raw.hex(), "sig_format": "ailee_cose"},
            },
            "manifests": [m],
        })
    )
    am = subprocess.run(
        [sys.executable, "-m", "ailee_interop.cli", "analyze-manifests", "--input", str(man_in)],
        capture_output=True,
        text=True,
        check=True,
    )
    rep = json.loads(am.stdout)
    assert rep["independence_proven"] is False
