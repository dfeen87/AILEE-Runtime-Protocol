"""Two-operator public graph expansion simulation & Phase 42F standalone public bundle test."""
from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

import pytest

from ailee_interop.cbor import encode_cbor
from ailee_interop.crypto import (
    cose_pair_digest_hex,
    generate_role_keys,
    raw_json,
    sha256_bytes,
    sha256_hex,
    sign_ailee_cose_pair,
)
from ailee_interop.graph import (
    analyze_manifests,
    build_dependency_manifest,
    build_public_window_batch,
    coarse_window_id,
    export_opted_in_event,
    make_opt_in_decision,
    verify_public_bundle,
)
from ailee_interop.transparency import (
    ORIGIN,
    STRATA,
    WITNESS_IDS,
    cosign_c2sp_checkpoint,
    make_scrapi_receipt,
    merkle_root,
    parse_c2sp_checkpoint_note,
    signed_c2sp_checkpoint_note,
    wrap_header_394,
)


def _simulate_operator(
    op_id: str,
    *,
    state_dir: Path,
    provider: str,
    asn: int,
    canary_secret: str,
    utc_base: int,
) -> dict:
    """Run one completely isolated simulated operator with CSPRNG keys & salts."""
    state_dir.mkdir(parents=True, exist_ok=True)
    iss_kp = generate_role_keys(f"{op_id}-issuer")
    exe_kp = generate_role_keys(f"{op_id}-executor")
    pub_kp = generate_role_keys(f"{op_id}-publisher")
    ts_kp = generate_role_keys(f"{op_id}-ts")
    log_kp = generate_role_keys(f"{op_id}-log")
    wit_kps = {w: generate_role_keys(f"{op_id}-{w}") for w in WITNESS_IDS}

    # Build clean CORC D02+D14 config for this operator's witnesses
    roots = []
    seen_r = set()
    roster = []
    for wid in WITNESS_IDS:
        wroots = []
        for s in STRATA:
            rid = f"{s}:{wid}"
            if rid not in seen_r:
                seen_r.add(rid)
                roots.append({"id": rid, "stratum": s, "eligible": True})
            wroots.append(rid)
        wroots.sort()
        meta = wit_kps[wid].public_metadata()
        roster.append({
            "id": wid,
            "roots": wroots,
            "available": True,
            "unknown_dependencies": False,
            "keys": {"ed": meta["ed"], "pq": meta["pq"]},
        })
    roots.sort(key=lambda x: x["id"])
    cfg = {
        "schema": "ailee-40k-config-v1",
        "scope": "OFFLINE_DECLARED_STRATA_HYBRID_WITNESS_QUORUM_ONLY",
        "roster": roster,
        "roots": roots,
        "reductions": [],
        "prior_roots": [],
        "budget": 1,
        "q": 5,
        "min_independent_votes": 5,
        "epoch": 1,
        "now_ms": 1000,
        "expires_ms": 5000,
    }

    # Private canary tokens that MUST NEVER appear in any public output
    wasm_sha = sha256_hex(f"{op_id}-wasm-{canary_secret}".encode("utf-8"))
    priv_records = [
        {
            "slot_key": sha256_hex(f"{op_id}-slot-optout-{canary_secret}".encode()),
            "idempotency_key": sha256_hex(f"{op_id}-idem-optout-{canary_secret}".encode()),
            "epoch": 1,
            "nonce": os.urandom(16).hex(),
            "advisory_utc_s": utc_base + 10,
            "wasm_module_sha256": wasm_sha,
            "fuel_limit": 100_000,
            "memory_limit_bytes": 65536,
            "input_digest": sha256_hex(f"{op_id}-in-optout-{canary_secret}".encode()),
            "output_digest": sha256_hex(f"{op_id}-out-optout-{canary_secret}".encode()),
            "outcome": "VERIFIED_SUCCESS",
            "reason": "completed",
            "spawn_count": 1,
            "ailee_grant_pair_digest": sha256_hex(b"g0"),
            "private_bare_pair_digest": sha256_hex(b"b0"),
            "opt_in": False,
        },
        {
            "slot_key": sha256_hex(f"{op_id}-slot-optin-1-{canary_secret}".encode()),
            "idempotency_key": sha256_hex(f"{op_id}-idem-optin-1-{canary_secret}".encode()),
            "epoch": 1,
            "nonce": os.urandom(16).hex(),
            "advisory_utc_s": utc_base + 20,
            "wasm_module_sha256": wasm_sha,
            "fuel_limit": 150_000,
            "memory_limit_bytes": 65536,
            "input_digest": sha256_hex(f"{op_id}-in-optin-1-{canary_secret}".encode()),
            "output_digest": sha256_hex(f"{op_id}-out-optin-1-{canary_secret}".encode()),
            "outcome": "VERIFIED_SUCCESS",
            "reason": "completed",
            "spawn_count": 1,
            "ailee_grant_pair_digest": sha256_hex(b"g1"),
            "private_bare_pair_digest": sha256_hex(b"b1"),
            "opt_in": True,
        },
        {
            "slot_key": sha256_hex(f"{op_id}-slot-optin-2-{canary_secret}".encode()),
            "idempotency_key": sha256_hex(f"{op_id}-idem-optin-2-{canary_secret}".encode()),
            "epoch": 1,
            "nonce": os.urandom(16).hex(),
            "advisory_utc_s": utc_base + 30,
            "wasm_module_sha256": wasm_sha,
            "fuel_limit": 200_000,
            "memory_limit_bytes": 65536,
            "input_digest": sha256_hex(f"{op_id}-in-optin-2-{canary_secret}".encode()),
            "output_digest": None,
            "outcome": "TERMINAL_HOLD",
            "reason": "indeterminate_termination",
            "spawn_count": 1,
            "ailee_grant_pair_digest": sha256_hex(b"g2"),
            "private_bare_pair_digest": sha256_hex(b"b2"),
            "opt_in": True,
        },
    ]

    canaries = [canary_secret, wasm_sha]
    for r in priv_records:
        canaries.extend([r["slot_key"], r["idempotency_key"], r["nonce"], r["input_digest"]])
        if r["output_digest"]:
            canaries.append(r["output_digest"])

    win_id = coarse_window_id(utc_base + 20, 900)
    manifests = [
        build_dependency_manifest(
            role_id="node_issuer",
            role_kind="issuer",
            role_kp=iss_kp,
            epoch=1,
            coarse_window_id_val=win_id,
            declared_operator_id=op_id,
            declared_provider=provider,
            declared_asn=asn,
            declared_region=f"{op_id}-region",
            declared_pki_ca=f"{op_id}-ca",
            declared_trust_root=f"{op_id}-tr-iss",
            declared_runtime_lineage=f"{op_id}-v1",
        ),
        build_dependency_manifest(
            role_id="node_executor",
            role_kind="executor",
            role_kp=exe_kp,
            epoch=1,
            coarse_window_id_val=win_id,
            declared_operator_id=op_id,
            declared_provider=provider,
            declared_asn=asn,
            declared_region=f"{op_id}-region",
            declared_pki_ca=f"{op_id}-ca",
            declared_trust_root=f"{op_id}-tr-exe",
            declared_runtime_lineage=f"{op_id}-v1",
            use_vcp_bundle=True,
        ),
        build_dependency_manifest(
            role_id="receipt_service",
            role_kind="receipt_service",
            role_kp=ts_kp,
            epoch=1,
            coarse_window_id_val=win_id,
            declared_operator_id=f"{op_id}-ts",
            declared_provider=f"{op_id}-ts-provider",
            declared_asn=asn + 1,
            declared_region=f"{op_id}-ts-region",
            declared_pki_ca=f"{op_id}-ca",
            declared_trust_root=f"{op_id}-tr-ts",
            declared_runtime_lineage=f"{op_id}-v1",
        ),
    ]
    for i, wid in enumerate(WITNESS_IDS):
        manifests.append(
            build_dependency_manifest(
                role_id=wid,
                role_kind="witness",
                role_kp=wit_kps[wid],
                epoch=1,
                coarse_window_id_val=win_id,
                declared_operator_id=f"{op_id}-{wid}",
                declared_provider=f"{op_id}-wit-prov-{wid}",
                declared_asn=asn + 10 + i,
                declared_region=f"{op_id}-wit-reg-{wid}",
                declared_pki_ca=f"{op_id}-ca-{wid}",
                declared_trust_root=f"{op_id}-tr-{wid}",
                declared_runtime_lineage=f"{op_id}-v1",
            )
        )
    manifest_digests = [m["manifest_digest"] for m in manifests]

    public_vertices = []
    private_openings = []
    unpublished_statuses = []
    for prec in priv_records:
        dec = make_opt_in_decision(
            issuer_kp=iss_kp,
            idempotency_key=prec["idempotency_key"],
            epoch=1,
            publish_opt_in=bool(prec["opt_in"]),
        )
        pv, op_or_status = export_opted_in_event(
            publisher_kp=pub_kp,
            issuer_ed_pub=iss_kp.ed_pub_raw,
            issuer_pq_pub=iss_kp.pq_pub_raw,
            private_record=prec,
            opt_in_decision=dec,
            declared_manifest_digests=manifest_digests,
        )
        if pv is None:
            unpublished_statuses.append(op_or_status)
        else:
            public_vertices.append(pv)
            private_openings.append(op_or_status)

    assert len(unpublished_statuses) == 1 and unpublished_statuses[0]["status"] == "PRIVATE_UNPUBLISHED"
    assert len(public_vertices) == 2

    # Anchor public vertices + window batch in operator's isolated public TS + witness round
    pre_leaves = []
    for pv in public_vertices:
        pre_leaves.extend([bytes.fromhex(pv["bare_ed_hex"]), bytes.fromhex(pv["bare_pq_hex"])])
    pre_root = merkle_root(pre_leaves)
    pre_note = signed_c2sp_checkpoint_note(len(pre_leaves), pre_root, log_kp.ed_private)
    pre_cp = parse_c2sp_checkpoint_note(pre_note, log_kp.ed_pub_raw)

    batch = build_public_window_batch(
        publisher_kp=pub_kp,
        window_id=win_id,
        coarse_window_seconds=900,
        epoch=1,
        vertices_in_window=public_vertices,
        prev_window_batch_digest="0" * 64,
        witness_admission_verdict="QUALIFIED_TRANSPARENT_EVIDENCE",
        round_id=f"{op_id}-r1",
        anchored_checkpoint_body_sha256=pre_cp["body_sha256"],
        anchored_ts_tree_size=len(pre_leaves) + 2,
        anchored_ts_root=pre_root.hex(),
        declared_manifest_digests=manifest_digests,
    )

    pub_ts_entries = pre_leaves + [bytes.fromhex(batch["bare_ed_hex"]), bytes.fromhex(batch["bare_pq_hex"])]
    sidecar_entries = {}
    for idx, leaf in enumerate(pub_ts_entries):
        rc = make_scrapi_receipt(ts_kp, pub_ts_entries, idx)
        wrapped = wrap_header_394(leaf, rc["ed_receipt"])
        eid = sha256_hex(leaf)
        sidecar_entries[eid] = {
            "entry_id": eid,
            "ed_receipt_hex": rc["ed_receipt"].hex(),
            "pq_receipt_hex": rc["pq_receipt"].hex(),
            "wrapped_394_hex": wrapped.hex(),
            "tree_size": rc["tree_size"],
            "index": rc["index"],
            "root_hash": rc["root_hash"],
        }

    pub_root = merkle_root(pub_ts_entries)
    pub_note = signed_c2sp_checkpoint_note(len(pub_ts_entries), pub_root, log_kp.ed_private)
    pub_cp = parse_c2sp_checkpoint_note(pub_note, log_kp.ed_pub_raw)
    cosigs = {w: cosign_c2sp_checkpoint(pub_cp["body"], w, wit_kps[w].ed_private, timestamp_s=utc_base) for w in WITNESS_IDS}
    wire_req = {
        "budget_ms": 900,
        "checkpoint": pub_cp["body_sha256"],
        "config": "clean",
        "root_hash": pub_root.hex(),
        "round_id": f"{op_id}-r1",
        "scenario": f"{op_id}_w1",
        "tree_size": len(pub_ts_entries),
    }
    boundary = {
        "bitcoin_settlement": False,
        "external_execution_authorized": False,
        "physical_execution_attested": False,
        "production_witness_independence_verified": False,
        "vcp_authorized": False,
    }
    votes = []
    for wid in WITNESS_IDS:
        vbody = raw_json({
            "boundary": boundary,
            "checkpoint_sha256": wire_req["checkpoint"],
            "config_sha256": sha256_hex(raw_json(cfg)),
            "epoch": 1,
            "expires_ms": cfg["expires_ms"],
            "operation": "QUALIFY_LOCAL_CHECKPOINT_EVIDENCE_ONLY",
            "origin": ORIGIN,
            "root_hash": wire_req["root_hash"],
            "round_budget_ms": wire_req["budget_ms"],
            "round_id": wire_req["round_id"],
            "scenario": wire_req["scenario"],
            "schema": "ailee-42c-round-hybrid-vote-v1",
            "tree_size": wire_req["tree_size"],
            "witness_id": wid,
        })
        vpair = sign_ailee_cose_pair(wit_kps[wid], vbody, 1, "wire-round-vote-42c-v1", role_name="witness", content_type="application/json")
        votes.append({"witness_id": wid, "pair": [x.hex() for x in vpair]})

    exp_roles_local = {
        "node_issuer": {"ed_raw_hex": iss_kp.ed_pub_raw.hex(), "pq_raw_hex": iss_kp.pq_pub_raw.hex(), "sig_format": "ailee_cose"},
        "node_executor": {"ed_raw_hex": exe_kp.ed_pub_raw.hex(), "pq_raw_hex": exe_kp.pq_pub_raw.hex(), "sig_format": "vcp_hybrid_bundle", "signer_key_id": "vcp-executor"},
        "receipt_service": {"ed_raw_hex": ts_kp.ed_pub_raw.hex(), "pq_raw_hex": ts_kp.pq_pub_raw.hex(), "sig_format": "ailee_cose"},
        **{w: {"ed_raw_hex": wit_kps[w].ed_pub_raw.hex(), "pq_raw_hex": wit_kps[w].pq_pub_raw.hex(), "sig_format": "ailee_cose"} for w in WITNESS_IDS},
    }
    dep_rep = analyze_manifests(expected_roles=exp_roles_local, manifests=manifests, expected_epoch=1)

    public_graph = {
        "schema": "ailee-42e-public-graph-v1",
        "coarse_window_seconds": 900,
        "reported_public_verdict": {"public_relationships_valid": True, "private_workload_verified": False, "independence_proven": False},
        "vertices": public_vertices,
        "window_batches": [batch],
        "public_ts_entries_hex": [x.hex() for x in pub_ts_entries],
        "public_receipts_sidecar": {"entries": sidecar_entries},
        "public_witness_rounds": [{
            "scenario": wire_req["scenario"],
            "round_id": wire_req["round_id"],
            "topology": "clean",
            "budget_ms": 900,
            "checkpoint_info": {
                "size": pub_cp["size"],
                "root": pub_root.hex(),
                "note_hex": pub_note.hex(),
                "body_sha256": pub_cp["body_sha256"],
                "consistency_proof_b64": [],
            },
            "cosignatures": cosigs,
            "wire_req": wire_req,
            "frozen_record": {
                "timely_votes": votes,
                "timely_witness_ids": list(WITNESS_IDS),
                "evaluation": {"verdict": "QUALIFIED_TRANSPARENT_EVIDENCE", "qualified": True},
            },
        }],
        "dependency_analyses": [{"name": f"{op_id}_local", "epoch": 1, "manifests": manifests, "observed_rounds": [], "report": dep_rep}],
    }
    public_context = {
        "schema": "ailee-42e-public-context-v1",
        "graph_publisher": {"ed_raw_hex": pub_kp.ed_pub_raw.hex(), "pq_raw_hex": pub_kp.pq_pub_raw.hex()},
        "public_trust_bundle": {
            "configs": {"clean": cfg},
            "ts_role": {"ed_raw_hex": ts_kp.ed_pub_raw.hex(), "pq_raw_hex": ts_kp.pq_pub_raw.hex()},
            "log_key": {"ed_raw_hex": log_kp.ed_pub_raw.hex()},
            "witnesses": {w: {"ed_raw_hex": wit_kps[w].ed_pub_raw.hex(), "pq_raw_hex": wit_kps[w].pq_pub_raw.hex()} for w in WITNESS_IDS},
        },
        "issuer_pub": {"ed_raw_hex": iss_kp.ed_pub_raw.hex(), "pq_raw_hex": iss_kp.pq_pub_raw.hex()},
        "executor_pub": {"ed_raw_hex": exe_kp.ed_pub_raw.hex(), "pq_raw_hex": exe_kp.pq_pub_raw.hex()},
    }

    (state_dir / "private_openings.json").write_bytes(raw_json({"openings": private_openings, "unpublished": unpublished_statuses}))
    (state_dir / "public_graph.json").write_bytes(raw_json(public_graph))
    (state_dir / "public_context.json").write_bytes(raw_json(public_context))

    return {
        "op_id": op_id,
        "iss_kp": iss_kp,
        "exe_kp": exe_kp,
        "pub_kp": pub_kp,
        "public_graph": public_graph,
        "public_context": public_context,
        "manifests": manifests,
        "exp_roles_local": exp_roles_local,
        "canaries": canaries,
        "win_id": win_id,
    }


def run_two_operator_simulation() -> dict:
    """Execute full local_two_operator_conformance_sim in isolated temp dirs and return verdict."""
    with tempfile.TemporaryDirectory(prefix="ailee-43-two-op-") as tmp:
        root = Path(tmp)
        alpha = _simulate_operator(
            "operator-alpha",
            state_dir=root / "ops" / "alpha",
            provider="CloudShared",
            asn=64512,
            canary_secret="ALPHA-PRIVATE-CANARY-991",
            utc_base=1767225600,
        )
        beta = _simulate_operator(
            "operator-beta",
            state_dir=root / "ops" / "beta",
            provider="CloudShared",
            asn=64512,
            canary_secret="BETA-PRIVATE-CANARY-772",
            utc_base=1767225600,
        )

        # Build signed cross-operator link from beta vertex -> alpha vertex
        v_alpha = alpha["public_graph"]["vertices"][0]["public_event_id"]
        v_beta = beta["public_graph"]["vertices"][0]["public_event_id"]
        link_payload = {
            "schema": "ailee-43-cross-operator-link-v1",
            "edge_type": "REFERENCES_UPSTREAM_PUBLIC_VERTEX",
            "epoch": 1,
            "source_operator": "operator-beta",
            "target_operator": "operator-alpha",
            "from_vertex_id": v_beta,
            "to_vertex_id": v_alpha,
        }
        link_cbor = encode_cbor(link_payload)
        link_pair = sign_ailee_cose_pair(beta["pub_kp"], link_cbor, 1, "ailee-43-cross-operator-link-v1")

        # Combined dependency analysis Case 1: shared provider/ASN warning across operators
        shared_expected_roles = {
            "operator-alpha:node_issuer": alpha["exp_roles_local"]["node_issuer"],
            "operator-alpha:node_executor": alpha["exp_roles_local"]["node_executor"],
            "operator-beta:node_issuer": beta["exp_roles_local"]["node_issuer"],
            "operator-beta:node_executor": beta["exp_roles_local"]["node_executor"],
        }

        def scope_manifests(op_id: str, mans: list[dict]) -> list[dict]:
            out = []
            for m in mans:
                mc = copy.deepcopy(m)
                mc["role_id"] = f"{op_id}:{m['role_id']}"
                out.append(mc)
            return out

        # Note: for cross-operator manifest verification, sign scoped manifests using each role's actual keys
        m_alpha_iss = build_dependency_manifest(
            role_id="operator-alpha:node_issuer", role_kind="issuer", role_kp=alpha["iss_kp"], epoch=1,
            coarse_window_id_val=alpha["win_id"], declared_operator_id="operator-alpha",
            declared_provider="CloudShared", declared_asn=64512, declared_region="us-east",
            declared_pki_ca="ca-alpha", declared_trust_root="tr-alpha", declared_runtime_lineage="lin-alpha",
        )
        m_alpha_exe = build_dependency_manifest(
            role_id="operator-alpha:node_executor", role_kind="executor", role_kp=alpha["exe_kp"], epoch=1,
            coarse_window_id_val=alpha["win_id"], declared_operator_id="operator-alpha",
            declared_provider="CloudAlphaOnly", declared_asn=64520, declared_region="us-east",
            declared_pki_ca="ca-alpha", declared_trust_root="tr-alpha-exe", declared_runtime_lineage="lin-alpha", use_vcp_bundle=True,
        )
        m_beta_iss = build_dependency_manifest(
            role_id="operator-beta:node_issuer", role_kind="issuer", role_kp=beta["iss_kp"], epoch=1,
            coarse_window_id_val=beta["win_id"], declared_operator_id="operator-beta",
            declared_provider="CloudBetaOnly", declared_asn=64530, declared_region="eu-west",
            declared_pki_ca="ca-beta", declared_trust_root="tr-beta", declared_runtime_lineage="lin-beta",
        )
        m_beta_exe_shared = build_dependency_manifest(
            role_id="operator-beta:node_executor", role_kind="executor", role_kp=beta["exe_kp"], epoch=1,
            coarse_window_id_val=beta["win_id"], declared_operator_id="operator-beta",
            declared_provider="CloudShared", declared_asn=64512, declared_region="eu-west",
            declared_pki_ca="ca-beta", declared_trust_root="tr-beta-exe", declared_runtime_lineage="lin-beta", use_vcp_bundle=True,
        )
        shared_mans = [m_alpha_iss, m_alpha_exe, m_beta_iss, m_beta_exe_shared]
        shared_rep = analyze_manifests(expected_roles=shared_expected_roles, manifests=shared_mans, expected_epoch=1)
        assert shared_rep["overlap_status"] == "OVERLAP_WARNINGS_PRESENT"
        assert "SHARED_DECLARED_PROVIDER" in shared_rep["warning_codes"]
        assert "SHARED_DECLARED_ASN" in shared_rep["warning_codes"]
        assert shared_rep["independence_proven"] is False

        # Case 2: Completely disjoint manifests across all roles -> STILL independence_proven=False
        m_alpha_iss_disj = build_dependency_manifest(
            role_id="operator-alpha:node_issuer", role_kind="issuer", role_kp=alpha["iss_kp"], epoch=1,
            coarse_window_id_val=alpha["win_id"], declared_operator_id="operator-alpha-iss",
            declared_provider="CloudAlphaIss", declared_asn=64511, declared_region="us-east",
            declared_pki_ca="ca-alpha-1", declared_trust_root="tr-alpha-1", declared_runtime_lineage="lin-alpha-1",
        )
        m_alpha_exe_disj = build_dependency_manifest(
            role_id="operator-alpha:node_executor", role_kind="executor", role_kp=alpha["exe_kp"], epoch=1,
            coarse_window_id_val=alpha["win_id"], declared_operator_id="operator-alpha-exe",
            declared_provider="CloudAlphaExe", declared_asn=64520, declared_region="us-west",
            declared_pki_ca="ca-alpha-2", declared_trust_root="tr-alpha-2", declared_runtime_lineage="lin-alpha-2", use_vcp_bundle=True,
        )
        m_beta_iss_disj = build_dependency_manifest(
            role_id="operator-beta:node_issuer", role_kind="issuer", role_kp=beta["iss_kp"], epoch=1,
            coarse_window_id_val=beta["win_id"], declared_operator_id="operator-beta-iss",
            declared_provider="CloudBetaIss", declared_asn=64530, declared_region="eu-west",
            declared_pki_ca="ca-beta-1", declared_trust_root="tr-beta-1", declared_runtime_lineage="lin-beta-1",
        )
        m_beta_exe_disj = build_dependency_manifest(
            role_id="operator-beta:node_executor", role_kind="executor", role_kp=beta["exe_kp"], epoch=1,
            coarse_window_id_val=beta["win_id"], declared_operator_id="operator-beta-exe",
            declared_provider="CloudBetaExe", declared_asn=64531, declared_region="ap-south",
            declared_pki_ca="ca-beta-2", declared_trust_root="tr-beta-2", declared_runtime_lineage="lin-beta-2", use_vcp_bundle=True,
        )
        disjoint_mans = [m_alpha_iss_disj, m_alpha_exe_disj, m_beta_iss_disj, m_beta_exe_disj]
        disjoint_rep = analyze_manifests(expected_roles=shared_expected_roles, manifests=disjoint_mans, expected_epoch=1)
        assert disjoint_rep["overlap_status"] == "NO_DECLARED_OR_OBSERVED_OVERLAP_DETECTED"
        assert disjoint_rep["independence_proven"] is False

        # Stage ONLY public merged bundle in an isolated clean temp dir (zero private access!)
        clean_pub = root / "clean_public_only"
        (clean_pub / "operator-alpha").mkdir(parents=True)
        (clean_pub / "operator-beta").mkdir(parents=True)
        for op_name in ("alpha", "beta"):
            src = root / "ops" / op_name
            dst = clean_pub / f"operator-{op_name}"
            shutil.copyfile(src / "public_graph.json", dst / "public_graph.json")
            shutil.copyfile(src / "public_context.json", dst / "public_context.json")
        assert not (clean_pub / "operator-alpha" / "private_openings.json").exists()
        assert not (clean_pub / "operator-beta" / "private_openings.json").exists()

        multi_bundle = {
            "schema": "ailee-43-multi-operator-public-bundle-v1",
            "topology_mode": "local_two_operator_conformance_sim",
            "private_workload_verified": False,
            "independence_proven": False,
            "operators": {
                "operator-alpha": {"bundle_subdir": "operator-alpha"},
                "operator-beta": {"bundle_subdir": "operator-beta"},
            },
            "cross_operator_links": [{
                "source_operator": "operator-beta",
                "target_operator": "operator-alpha",
                "from_vertex_id": v_beta,
                "to_vertex_id": v_alpha,
                "payload_cbor_hex": link_cbor.hex(),
                "pair_hex": [x.hex() for x in link_pair],
            }],
            "combined_dependency_analyses": [
                {"name": "shared_provider_case", "epoch": 1, "expected_roles": shared_expected_roles, "manifests": shared_mans, "observed_rounds": [], "report": shared_rep},
                {"name": "disjoint_case", "epoch": 1, "expected_roles": shared_expected_roles, "manifests": disjoint_mans, "observed_rounds": [], "report": disjoint_rep},
            ],
        }
        (clean_pub / "multi_operator_bundle.json").write_bytes(raw_json(multi_bundle))

        canaries_file = root / "canaries.txt"
        all_canaries = alpha["canaries"] + beta["canaries"]
        canaries_file.write_text("\n".join(all_canaries) + "\n", encoding="utf-8")

        manifests_shared_in = root / "manifests_shared.json"
        manifests_shared_in.write_bytes(raw_json({"epoch": 1, "expected_roles": shared_expected_roles, "manifests": shared_mans}))
        manifests_disjoint_in = root / "manifests_disjoint.json"
        manifests_disjoint_in.write_bytes(raw_json({"epoch": 1, "expected_roles": shared_expected_roles, "manifests": disjoint_mans}))

        # Run real CLI subcommands in clean temp working directory
        cli_pub = subprocess.run(
            [sys.executable, "-m", "ailee_interop.cli", "verify-public-bundle", "--bundle-dir", str(clean_pub), "--canaries-file", str(canaries_file)],
            cwd=str(clean_pub),
            capture_output=True,
            text=True,
            check=True,
        )
        pub_verdict = json.loads(cli_pub.stdout)
        assert pub_verdict["public_relationships_valid"] is True
        assert pub_verdict["cross_operator_links_verified"] == 1
        assert pub_verdict["private_workload_verified"] is False
        assert pub_verdict["independence_proven"] is False
        assert pub_verdict["canary_scan_performed"] is True
        assert pub_verdict["canary_leaks"] == 0

        # An adjacent private audit file must not be opened or included in the public canary scan.
        private_decoy = clean_pub / "private_audit_bundle"
        private_decoy.mkdir()
        (private_decoy / "private.json").write_text(all_canaries[0], encoding="utf-8")
        isolated_pub = subprocess.run(
            [sys.executable, "-m", "ailee_interop.cli", "verify-public-bundle", "--bundle-dir", str(clean_pub), "--canaries-file", str(canaries_file)],
            cwd=str(clean_pub),
            capture_output=True,
            text=True,
            check=True,
        )
        isolated_verdict = json.loads(isolated_pub.stdout)
        assert isolated_verdict["public_relationships_valid"] is True
        assert isolated_verdict["canary_scan_performed"] is True
        assert isolated_verdict["canary_leaks"] == 0

        traversal_bundle = copy.deepcopy(multi_bundle)
        traversal_bundle["operators"]["operator-alpha"]["bundle_subdir"] = "../ops/alpha"
        (clean_pub / "multi_operator_bundle.json").write_bytes(raw_json(traversal_bundle))
        with pytest.raises(ValueError, match="ERR_PUBLIC_BUNDLE_PATH"):
            verify_public_bundle(clean_pub, forbidden_canaries=all_canaries)
        (clean_pub / "multi_operator_bundle.json").write_bytes(raw_json(multi_bundle))

        cli_sh = subprocess.run(
            [sys.executable, "-m", "ailee_interop.cli", "analyze-manifests", "--input", str(manifests_shared_in)],
            cwd=str(clean_pub),
            capture_output=True,
            text=True,
            check=True,
        )
        sh_out = json.loads(cli_sh.stdout)
        assert sh_out["overlap_status"] == "OVERLAP_WARNINGS_PRESENT" and sh_out["independence_proven"] is False

        cli_dj = subprocess.run(
            [sys.executable, "-m", "ailee_interop.cli", "analyze-manifests", "--input", str(manifests_disjoint_in)],
            cwd=str(clean_pub),
            capture_output=True,
            text=True,
            check=True,
        )
        dj_out = json.loads(cli_dj.stdout)
        assert dj_out["overlap_status"] == "NO_DECLARED_OR_OBSERVED_OVERLAP_DETECTED" and dj_out["independence_proven"] is False

        # Negative controls: independence_proven=true, canary leak, and tampered cross-link MUST reject
        mut_bundle = copy.deepcopy(multi_bundle)
        mut_bundle["independence_proven"] = True
        (clean_pub / "multi_operator_bundle.json").write_bytes(raw_json(mut_bundle))
        with pytest.raises(ValueError, match="ERR_EPISTEMIC_VIOLATION"):
            verify_public_bundle(clean_pub, forbidden_canaries=all_canaries)

        mut_canary = copy.deepcopy(multi_bundle)
        mut_canary["leaked_secret"] = alpha["canaries"][0]
        (clean_pub / "multi_operator_bundle.json").write_bytes(raw_json(mut_canary))
        with pytest.raises(ValueError, match="ERR_PUBLIC_LEAKAGE_DETECTED"):
            verify_public_bundle(clean_pub, forbidden_canaries=all_canaries)

        mut_link = copy.deepcopy(multi_bundle)
        bad_pair = bytearray.fromhex(mut_link["cross_operator_links"][0]["pair_hex"][0])
        bad_pair[-1] ^= 0xFF
        mut_link["cross_operator_links"][0]["pair_hex"][0] = bytes(bad_pair).hex()
        (clean_pub / "multi_operator_bundle.json").write_bytes(raw_json(mut_link))
        with pytest.raises(ValueError, match="ERR_SIGNATURE_INVALID"):
            verify_public_bundle(clean_pub, forbidden_canaries=all_canaries)

        return {
            "topology_mode": "local_two_operator_conformance_sim",
            "public_bundle_verdict": pub_verdict,
            "shared_warning_codes": sh_out["warning_codes"],
            "disjoint_overlap_status": dj_out["overlap_status"],
            "independence_proven": False,
        }


def test_two_operator_public_graph_expansion_sim() -> None:
    res = run_two_operator_simulation()
    assert res["topology_mode"] == "local_two_operator_conformance_sim"
    assert res["public_bundle_verdict"]["public_relationships_valid"] is True
    assert res["public_bundle_verdict"]["private_workload_verified"] is False
    assert res["public_bundle_verdict"]["canary_leaks"] == 0
    assert res["independence_proven"] is False


def test_backward_compat_phase42f_public_bundle_cli(tmp_path: Path) -> None:
    """Copy ONLY public files into a clean isolated temp dir and run ailee-interop verify-public-bundle."""
    src_raw = os.environ.get("PHASE42F_PUBLIC_BUNDLE_DIR", "")
    if not src_raw:
        pytest.fail("PHASE42F_PUBLIC_BUNDLE_DIR not set; fail-closed (no skip)")
    src_dir = Path(src_raw).resolve()
    if not src_dir.is_dir():
        pytest.fail(f"PHASE42F_PUBLIC_BUNDLE_DIR={src_raw!r} does not exist")

    clean_dir = tmp_path / "isolated_42f_public"
    clean_pub = clean_dir / "public_evidence_bundle"
    clean_pub.mkdir(parents=True)
    for rel in ("public_evidence_bundle/public_graph.json", "public_evidence_bundle/public_context.json"):
        src_file = src_dir / rel
        if not src_file.is_file():
            pytest.fail(f"Missing required Phase 42F public file {src_file}")
        shutil.copyfile(src_file, clean_dir / rel)
    manifest_src = src_dir / "PILOT_MANIFEST.json"
    if manifest_src.is_file():
        shutil.copyfile(manifest_src, clean_dir / "PILOT_MANIFEST.json")
    assert not (clean_dir / "private_audit_bundle").exists()

    canaries_file = tmp_path / "phase42f-canaries.txt"
    canaries_file.write_text("PHASE42F_PUBLIC_ONLY_SCAN_SENTINEL_43\n", encoding="utf-8")
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "ailee_interop.cli",
            "verify-public-bundle",
            "--bundle-dir",
            str(clean_dir),
            "--canaries-file",
            str(canaries_file),
        ],
        cwd=str(clean_dir),
        capture_output=True,
        text=True,
        check=True,
    )
    out = json.loads(proc.stdout)
    assert out["public_relationships_valid"] is True
    assert out["private_workload_verified"] is False
    assert out["independence_proven"] is False
    assert out["canary_scan_performed"] is True
    assert out["canary_leaks"] == 0
