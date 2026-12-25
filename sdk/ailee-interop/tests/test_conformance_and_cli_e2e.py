"""End-to-end CLI tests covering verify-wire, verify-public-bundle, verify-opening, and conformance."""
from __future__ import annotations

import ast
import json
import os
from pathlib import Path
import subprocess
import sys

import ailee_interop
from ailee_interop.cbor import encode_cbor, frame_encode
from ailee_interop.crypto import (
    PROFILE_AILEE_COSE,
    generate_role_keys,
    raw_json,
    sha256_hex,
    sign_ailee_cose_pair,
)
from ailee_interop.graph import (
    build_public_window_batch,
    export_opted_in_event,
    make_opt_in_decision,
)
from ailee_interop.transparency import (
    STRATA,
    WITNESS_IDS,
    cosign_c2sp_checkpoint,
    evaluate_corc_round,
    make_scrapi_receipt,
    merkle_root,
    parse_c2sp_checkpoint_note,
    signed_c2sp_checkpoint_note,
    wrap_header_394,
)
from ailee_interop.transport import PROTOCOL_VERSION_42B, WIRE_SCHEMA


def _find_repo_conformance_dir() -> Path | None:
    env_dir = os.environ.get("AILEE_CONFORMANCE_DIR")
    if env_dir:
        cand = Path(env_dir).resolve()
        if (cand / "FIXTURES_MANIFEST.json").exists():
            return cand
    for parent in Path(__file__).resolve().parents:
        cand = parent / "conformance" / "v1"
        if (cand / "FIXTURES_MANIFEST.json").exists():
            return cand
    return None


def _build_standalone_fixtures(tmp_path: Path) -> tuple[dict, dict, Path]:
    """Construct self-contained wire and public/opening bundles for out-of-repo wheel verification."""
    iss = generate_role_keys("issuer")
    exe = generate_role_keys("executor")
    pub = generate_role_keys("publisher")
    ts = generate_role_keys("ts")
    log = generate_role_keys("log")
    wits = {w: generate_role_keys(w) for w in WITNESS_IDS}

    allowlist = {
        "schema": "ailee-42a-allowlist-v1",
        "peers": {
            "urn:op:issuer": {
                "node_id": "urn:op:issuer",
                "protocol_version": PROTOCOL_VERSION_42B,
                "profile_id": PROFILE_AILEE_COSE,
                "tls_cert_sha256": "11" * 32,
                "tls_spki_sha256": "22" * 32,
                "ed25519_pub_hex": iss.ed_pub_raw.hex(),
                "mldsa65_pub_hex": iss.pq_pub_raw.hex(),
            },
            "urn:op:executor": {
                "node_id": "urn:op:executor",
                "protocol_version": PROTOCOL_VERSION_42B,
                "profile_id": "ambient-vcp-v4-hybrid-auth",
                "tls_cert_sha256": "33" * 32,
                "tls_spki_sha256": "44" * 32,
                "ed25519_pub_hex": exe.ed_pub_raw.hex(),
                "mldsa65_pub_hex": exe.pq_pub_raw.hex(),
            },
        },
    }
    hello_cbor = encode_cbor({
        "announced_epoch": 1,
        "epoch": 1,
        "msg_type": "NodeHello",
        "nonce": "ab" * 16,
        "profile_id": PROFILE_AILEE_COSE,
        "protocol_version": PROTOCOL_VERSION_42B,
        "receiver_node_id": "urn:op:executor",
        "sender_ed25519_pub_hex": iss.ed_pub_raw.hex(),
        "sender_mldsa65_pub_sha256": sha256_hex(iss.pq_pub_raw),
        "sender_node_id": "urn:op:issuer",
        "sender_tls_spki_sha256": "22" * 32,
    })
    hello_pair = sign_ailee_cose_pair(iss, hello_cbor, 1, "ailee-42b-hello-v1")
    w01 = {
        "vector_kind": "wire_frame",
        "allowlist": allowlist,
        "frame_hex": frame_encode(encode_cbor({
            "auth": {"kind": "cose_pair_v1", "pair": hello_pair},
            "msg_type": "NodeHello",
            "payload_cbor": hello_cbor,
            "profile_id": PROFILE_AILEE_COSE,
            "protocol_version": PROTOCOL_VERSION_42B,
            "wire_schema": WIRE_SCHEMA,
        })).hex(),
    }

    prec = {
        "slot_key": "aa" * 32,
        "idempotency_key": "bb" * 32,
        "epoch": 1,
        "nonce": "cc" * 16,
        "advisory_utc_s": 1767225610,
        "wasm_module_sha256": "dd" * 32,
        "fuel_limit": 1000,
        "memory_limit_bytes": 65536,
        "input_digest": "ee" * 32,
        "output_digest": "ff" * 32,
        "outcome": "VERIFIED_SUCCESS",
        "reason": "completed",
        "spawn_count": 1,
        "ailee_grant_pair_digest": "12" * 32,
        "private_bare_pair_digest": "34" * 32,
    }
    dec = make_opt_in_decision(issuer_kp=iss, idempotency_key=prec["idempotency_key"], epoch=1, publish_opt_in=True)
    pv, op = export_opted_in_event(
        publisher_kp=pub,
        issuer_ed_pub=iss.ed_pub_raw,
        issuer_pq_pub=iss.pq_pub_raw,
        private_record=prec,
        opt_in_decision=dec,
        declared_manifest_digests=[],
    )
    assert pv is not None
    ts_entries = [bytes.fromhex(pv["bare_ed_hex"]), bytes.fromhex(pv["bare_pq_hex"])]
    r_cp = merkle_root(ts_entries)
    note = signed_c2sp_checkpoint_note(len(ts_entries), r_cp, log.ed_private)
    cp = parse_c2sp_checkpoint_note(note, log.ed_pub_raw)
    batch = build_public_window_batch(
        publisher_kp=pub,
        window_id=pv["coarse_window_id"],
        coarse_window_seconds=900,
        epoch=1,
        vertices_in_window=[pv],
        prev_window_batch_digest="0" * 64,
        witness_admission_verdict="QUALIFIED_TRANSPARENT_EVIDENCE",
        round_id="r-standalone-1",
        anchored_checkpoint_body_sha256=cp["body_sha256"],
        anchored_ts_tree_size=len(ts_entries),
        anchored_ts_root=r_cp.hex(),
        declared_manifest_digests=[],
    )
    ts_entries = [
        bytes.fromhex(pv["bare_ed_hex"]),
        bytes.fromhex(pv["bare_pq_hex"]),
        bytes.fromhex(batch["bare_ed_hex"]),
        bytes.fromhex(batch["bare_pq_hex"]),
    ]
    pub_root = merkle_root(ts_entries)
    sidecar = {}
    for i, b in enumerate(ts_entries):
        rc = make_scrapi_receipt(ts, ts_entries, i)
        sidecar[sha256_hex(b)] = {
            "entry_id": sha256_hex(b),
            "ed_receipt_hex": rc["ed_receipt"].hex(),
            "pq_receipt_hex": rc["pq_receipt"].hex(),
            "wrapped_394_hex": wrap_header_394(b, rc["ed_receipt"]).hex(),
            "root_hash": rc["root_hash"],
            "tree_size": rc["tree_size"],
            "index": rc["index"],
        }
    note_pub = signed_c2sp_checkpoint_note(len(ts_entries), pub_root, log.ed_private)
    cp_pub = parse_c2sp_checkpoint_note(note_pub, log.ed_pub_raw)
    cosigs = {w: cosign_c2sp_checkpoint(cp_pub["body"], w, wits[w].ed_private, timestamp_s=1767225620) for w in WITNESS_IDS}

    roster = []
    roots = []
    for wid in WITNESS_IDS:
        wroots = sorted(f"{s}:{wid}" for s in STRATA)
        for rid in wroots:
            roots.append({"id": rid, "stratum": rid.split(":")[0], "eligible": True})
        m = wits[wid].public_metadata()
        roster.append({"id": wid, "roots": sorted(wroots), "available": True, "unknown_dependencies": False, "keys": {"ed": m["ed"], "pq": m["pq"]}})
    cfg = {
        "schema": "ailee-40k-config-v1",
        "roster": roster,
        "roots": sorted(roots, key=lambda x: x["id"]),
        "prior_roots": [],
        "budget": 1,
        "q": 5,
        "min_independent_votes": 5,
        "epoch": 1,
        "expires_ms": 5000,
    }
    wire_req = {"checkpoint": cp_pub["body_sha256"], "root_hash": cp_pub["root_hex"], "tree_size": len(ts_entries), "budget_ms": 1000, "round_id": "r-standalone-1", "scenario": "standalone"}
    cfg_sha = sha256_hex(raw_json(cfg))
    votes = []
    for wid in WITNESS_IDS:
        vb = raw_json({
            "boundary": {"bitcoin_settlement": False, "external_execution_authorized": False, "physical_execution_attested": False, "production_witness_independence_verified": False, "vcp_authorized": False},
            "checkpoint_sha256": wire_req["checkpoint"],
            "config_sha256": cfg_sha,
            "epoch": 1,
            "expires_ms": 5000,
            "operation": "QUALIFY_LOCAL_CHECKPOINT_EVIDENCE_ONLY",
            "origin": "ailee.invalid/42c-log",
            "root_hash": wire_req["root_hash"],
            "round_budget_ms": 1000,
            "round_id": "r-standalone-1",
            "scenario": "standalone",
            "schema": "ailee-42c-round-hybrid-vote-v1",
            "tree_size": len(ts_entries),
            "witness_id": wid,
        })
        vp = sign_ailee_cose_pair(wits[wid], vb, 1, "wire-round-vote-42c-v1", role_name="witness", content_type="application/json")
        votes.append({"witness_id": wid, "pair": [vp[0].hex(), vp[1].hex()]})
    ev = evaluate_corc_round(cfg, wire_req, votes, {w: (wits[w].ed_pub_raw, wits[w].pq_pub_raw) for w in WITNESS_IDS})

    g02 = {
        "vector_kind": "opening_verify",
        "public_bundle": {
            "schema": "ailee-42e-public-graph-v1",
            "coarse_window_seconds": 900,
            "vertices": [pv],
            "window_batches": [batch],
            "public_ts_entries_hex": [x.hex() for x in ts_entries],
            "public_receipts_sidecar": {"entries": sidecar},
            "public_witness_rounds": [{
                "topology": "clean",
                "wire_req": wire_req,
                "checkpoint_info": {"note_hex": note_pub.hex(), "consistency_proof_b64": []},
                "cosignatures": cosigs,
                "frozen_record": {"timely_votes": votes, "evaluation": ev},
                "late_archive": {"late_votes": []},
            }],
            "dependency_analyses": [],
            "reported_public_verdict": {"public_relationships_valid": True, "private_workload_verified": False, "independence_proven": False},
        },
        "public_context": {
            "schema": "ailee-42e-public-context-v1",
            "graph_publisher": pub.public_metadata(),
            "issuer_pub": iss.public_metadata(),
            "executor_pub": exe.public_metadata(),
            "public_trust_bundle": {
                "ts_role": ts.public_metadata(),
                "log_key": log.public_metadata(),
                "witnesses": {w: wits[w].public_metadata() for w in WITNESS_IDS},
                "configs": {"clean": cfg},
            },
        },
        "opening": op,
        "private_keys_ctx": {"issuer": iss.public_metadata(), "executor": exe.public_metadata()},
    }

    cdir = tmp_path / "standalone_conformance"
    (cdir / "vectors").mkdir(parents=True)
    w01_b = raw_json(w01)
    g02_b = raw_json(g02)
    (cdir / "vectors" / "w01.json").write_bytes(w01_b)
    (cdir / "vectors" / "g02.json").write_bytes(g02_b)
    (cdir / "FIXTURES_MANIFEST.json").write_bytes(raw_json({
        "schema": "ailee-conformance-manifest-v1",
        "fixtures": [
            {"id": "w01", "layer": "wire_cbor", "path": "vectors/w01.json", "expected_accept": True, "sha256": sha256_hex(w01_b)},
            {"id": "g02", "layer": "public_graph", "path": "vectors/g02.json", "expected_accept": True, "sha256": sha256_hex(g02_b)},
        ],
    }))
    return w01, g02, cdir


def test_cli_verify_wire_and_verify_opening_and_public_bundle(tmp_path: Path) -> None:
    conf_dir = _find_repo_conformance_dir()
    if conf_dir is not None:
        w01 = json.loads((conf_dir / "vectors" / "w01_valid_node_hello.json").read_bytes())
        g02 = json.loads((conf_dir / "vectors" / "g02_valid_full_authorized_opening.json").read_bytes())
    else:
        w01, g02, _ = _build_standalone_fixtures(tmp_path)

    frame_hex_p = tmp_path / "w01.hex"
    frame_hex_p.write_text(w01["frame_hex"], encoding="utf-8")
    allow_p = tmp_path / "allowlist.json"
    allow_p.write_text(json.dumps(w01["allowlist"]), encoding="utf-8")

    vw = subprocess.run(
        [sys.executable, "-m", "ailee_interop.cli", "verify-wire", "--frame-hex-file", str(frame_hex_p), "--allowlist", str(allow_p)],
        capture_output=True,
        text=True,
        check=True,
    )
    vw_out = json.loads(vw.stdout)
    assert vw_out["verified"] is True and vw_out["msg_type"] == "NodeHello"

    bdir = tmp_path / "pub_bundle"
    bdir.mkdir()
    pg_p = bdir / "public_graph.json"
    pc_p = bdir / "public_context.json"
    op_p = tmp_path / "opening.json"
    pk_p = tmp_path / "priv_keys.json"
    pg_p.write_text(json.dumps(g02["public_bundle"]), encoding="utf-8")
    pc_p.write_text(json.dumps(g02["public_context"]), encoding="utf-8")
    op_p.write_text(json.dumps(g02["opening"]), encoding="utf-8")
    pk_p.write_text(json.dumps(g02["private_keys_ctx"]), encoding="utf-8")

    vpb = subprocess.run(
        [sys.executable, "-m", "ailee_interop.cli", "verify-public-bundle", "--bundle-dir", str(bdir)],
        capture_output=True,
        text=True,
        check=True,
    )
    vpb_out = json.loads(vpb.stdout)
    assert vpb_out["public_relationships_valid"] is True
    assert vpb_out["private_workload_verified"] is False
    assert vpb_out["independence_proven"] is False
    assert vpb_out["canary_scan_performed"] is False
    assert vpb_out["canary_leaks"] is None

    vo = subprocess.run(
        [
            sys.executable, "-m", "ailee_interop.cli", "verify-opening",
            "--public-graph", str(pg_p),
            "--public-context", str(pc_p),
            "--opening", str(op_p),
            "--private-keys-context", str(pk_p),
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    vo_out = json.loads(vo.stdout)
    assert vo_out["opening_kind"] == "full"
    assert vo_out["private_workload_verified"] is True
    assert vo_out["independence_proven"] is False

    # Scan original serialized bytes so duplicate JSON keys cannot hide a leaked canary.
    canary = "RAW_PUBLIC_JSON_CANARY_43_TEST"
    canaries_p = tmp_path / "canaries.txt"
    canaries_p.write_text(canary + "\n", encoding="utf-8")
    original_graph = pg_p.read_bytes()
    graph_json = original_graph.rstrip()
    assert graph_json.endswith(b"}")
    pg_p.write_bytes(
        graph_json[:-1]
        + b',"shadowed_canary":"'
        + canary.encode("utf-8")
        + b'","shadowed_canary":"redacted"}\n'
    )
    leaked = subprocess.run(
        [sys.executable, "-m", "ailee_interop.cli", "verify-public-bundle", "--bundle-dir", str(bdir), "--canaries-file", str(canaries_p)],
        capture_output=True,
        text=True,
    )
    assert leaked.returncode != 0
    assert "ERR_PUBLIC_LEAKAGE_DETECTED" in leaked.stderr
    pg_p.write_bytes(original_graph)


def test_cli_conformance_all_43_vectors(tmp_path: Path) -> None:
    conf_dir = _find_repo_conformance_dir()
    if conf_dir is not None:
        target_dir = conf_dir
        expected_count = 43
    else:
        _, _, target_dir = _build_standalone_fixtures(tmp_path)
        expected_count = 2

    rep_p = tmp_path / "conformance_report.json"
    res = subprocess.run(
        [sys.executable, "-m", "ailee_interop.cli", "conformance", "--conformance-dir", str(target_dir), "--output", str(rep_p)],
        capture_output=True,
        text=True,
        check=True,
    )
    summary = json.loads(res.stdout)
    assert summary["all_passed"] is True
    assert summary["fixture_count"] == expected_count
    assert summary["passed"] == expected_count
    assert summary["failed"] == 0
    assert rep_p.exists()


def test_sdk_has_zero_internal_research_imports() -> None:
    sdk_pkg = Path(ailee_interop.__file__).resolve().parent
    forbidden = ("live_observer", "live-observer", "phase40", "phase41", "phase42", "protocol42", "cbor42")
    py_files = sorted(sdk_pkg.glob("*.py"))
    assert len(py_files) >= 8
    for pyfile in py_files:
        tree = ast.parse(pyfile.read_text(encoding="utf-8"), filename=str(pyfile))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""]
            else:
                continue
            for name in names:
                assert not any(tok in name for tok in forbidden), f"Forbidden internal import {name} in {pyfile}"
