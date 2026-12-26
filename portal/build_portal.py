#!/usr/bin/env python3
"""Build the $0-cost static GitHub Pages protocol portal and fail-closed OIDC heartbeat."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import html
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
from typing import Any
from urllib.request import Request, urlopen

from ailee_interop import __version__ as python_sdk_version
from ailee_interop.crypto import (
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

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "operators"))
import verify_registry as registry_verifier  # noqa: E402

PORTAL_BASE_URL = "https://dfeen87.github.io/AILEE-Runtime-Protocol"
MAX_HISTORY_ITEMS = 30
PUBLIC_VERIFY_CANARY_SENTINEL = "AILEE_PRIVATE_HEARTBEAT_CANARY"


def _fetch_readonly_observer(url: str | None, timeout_s: float = 5.0) -> dict[str, Any]:
    """Best-effort read-only GET against a public 40A observer endpoint; never mutates state."""
    if not url:
        return {"observer_fetch_status": "not_configured_fallback", "observer_advisory": None}
    if not url.startswith("https://"):
        return {"observer_fetch_status": "rejected_non_https_fallback", "observer_advisory": None}
    try:
        req = Request(url, headers={"Accept": "application/json", "User-Agent": "ailee-portal-heartbeat/1.0"})
        with urlopen(req, timeout=timeout_s) as resp:  # noqa: S310 (https validated above)
            if resp.status != 200:
                return {"observer_fetch_status": f"http_{resp.status}_fallback", "observer_advisory": None}
            payload = json.loads(resp.read(128 * 1024))
            return {
                "observer_fetch_status": "live_readonly_get",
                "observer_advisory": {
                    "schema": payload.get("schema"),
                    "freshness": payload.get("freshness"),
                },
            }
    except Exception as exc:
        return {"observer_fetch_status": f"unavailable_fallback ({type(exc).__name__})", "observer_advisory": None}


def _generate_heartbeat_bundle(now_utc_s: int) -> tuple[dict[str, Any], dict[str, Any], list[str], dict[str, Any]]:
    """Assemble a fresh public-only single-operator heartbeat bundle using CSPRNG salts."""
    op_id = "reference-ailee-node"
    iss_kp = generate_role_keys(f"{op_id}-issuer")
    exe_kp = generate_role_keys(f"{op_id}-executor")
    pub_kp = generate_role_keys(f"{op_id}-publisher")
    ts_kp = generate_role_keys(f"{op_id}-ts")
    log_kp = generate_role_keys(f"{op_id}-log")
    wit_kps = {w: generate_role_keys(f"{op_id}-{w}") for w in WITNESS_IDS}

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

    secret_token = f"{PUBLIC_VERIFY_CANARY_SENTINEL}_{os.urandom(16).hex()}"
    wasm_sha = sha256_hex(f"heartbeat-wasm-{secret_token}".encode("utf-8"))
    priv_records = [
        {
            "slot_key": sha256_hex(f"slot-unpublished-{secret_token}".encode()),
            "idempotency_key": sha256_hex(f"idem-unpublished-{secret_token}".encode()),
            "epoch": 1,
            "nonce": os.urandom(16).hex(),
            "advisory_utc_s": now_utc_s - 20,
            "wasm_module_sha256": wasm_sha,
            "fuel_limit": 100_000,
            "memory_limit_bytes": 65536,
            "input_digest": sha256_hex(f"in-unpublished-{secret_token}".encode()),
            "output_digest": sha256_hex(f"out-unpublished-{secret_token}".encode()),
            "outcome": "VERIFIED_SUCCESS",
            "reason": "completed",
            "spawn_count": 1,
            "ailee_grant_pair_digest": sha256_hex(os.urandom(32)),
            "private_bare_pair_digest": sha256_hex(os.urandom(32)),
            "opt_in": False,
        },
        {
            "slot_key": sha256_hex(f"slot-optin-1-{secret_token}".encode()),
            "idempotency_key": sha256_hex(f"idem-optin-1-{secret_token}".encode()),
            "epoch": 1,
            "nonce": os.urandom(16).hex(),
            "advisory_utc_s": now_utc_s - 10,
            "wasm_module_sha256": wasm_sha,
            "fuel_limit": 150_000,
            "memory_limit_bytes": 65536,
            "input_digest": sha256_hex(f"in-optin-1-{secret_token}".encode()),
            "output_digest": sha256_hex(f"out-optin-1-{secret_token}".encode()),
            "outcome": "VERIFIED_SUCCESS",
            "reason": "completed",
            "spawn_count": 1,
            "ailee_grant_pair_digest": sha256_hex(os.urandom(32)),
            "private_bare_pair_digest": sha256_hex(os.urandom(32)),
            "opt_in": True,
        },
        {
            "slot_key": sha256_hex(f"slot-optin-2-{secret_token}".encode()),
            "idempotency_key": sha256_hex(f"idem-optin-2-{secret_token}".encode()),
            "epoch": 1,
            "nonce": os.urandom(16).hex(),
            "advisory_utc_s": now_utc_s,
            "wasm_module_sha256": wasm_sha,
            "fuel_limit": 200_000,
            "memory_limit_bytes": 65536,
            "input_digest": sha256_hex(f"in-optin-2-{secret_token}".encode()),
            "output_digest": None,
            "outcome": "TERMINAL_HOLD",
            "reason": "indeterminate_termination",
            "spawn_count": 1,
            "ailee_grant_pair_digest": sha256_hex(os.urandom(32)),
            "private_bare_pair_digest": sha256_hex(os.urandom(32)),
            "opt_in": True,
        },
    ]

    canaries = [PUBLIC_VERIFY_CANARY_SENTINEL, secret_token, wasm_sha]
    for rec in priv_records:
        canaries.extend([rec["slot_key"], rec["idempotency_key"], rec["nonce"], rec["input_digest"]])
        if rec["output_digest"]:
            canaries.append(rec["output_digest"])

    win_id = coarse_window_id(now_utc_s, 900)
    manifests = [
        build_dependency_manifest(
            role_id="node_issuer",
            role_kind="issuer",
            role_kp=iss_kp,
            epoch=1,
            coarse_window_id_val=win_id,
            declared_operator_id=op_id,
            declared_provider="github-actions-reference",
            declared_asn=36459,
            declared_region="us-east",
            declared_pki_ca="github-pages-oidc",
            declared_trust_root="ailee-reference-v1",
            declared_runtime_lineage=f"python-ailee-interop-{python_sdk_version}",
        ),
        build_dependency_manifest(
            role_id="node_executor",
            role_kind="executor",
            role_kp=exe_kp,
            epoch=1,
            coarse_window_id_val=win_id,
            declared_operator_id=op_id,
            declared_provider="github-actions-reference",
            declared_asn=36459,
            declared_region="us-east",
            declared_pki_ca="github-pages-oidc",
            declared_trust_root="ailee-reference-v1",
            declared_runtime_lineage=f"python-ailee-interop-{python_sdk_version}",
            use_vcp_bundle=True,
        ),
        build_dependency_manifest(
            role_id="receipt_service",
            role_kind="receipt_service",
            role_kp=ts_kp,
            epoch=1,
            coarse_window_id_val=win_id,
            declared_operator_id=f"{op_id}-ts",
            declared_provider="github-actions-reference",
            declared_asn=36459,
            declared_region="us-east",
            declared_pki_ca="github-pages-oidc",
            declared_trust_root="ailee-reference-v1",
            declared_runtime_lineage=f"python-ailee-interop-{python_sdk_version}",
        ),
    ]
    for wid in WITNESS_IDS:
        manifests.append(
            build_dependency_manifest(
                role_id=wid,
                role_kind="witness",
                role_kp=wit_kps[wid],
                epoch=1,
                coarse_window_id_val=win_id,
                declared_operator_id=f"{op_id}-{wid}",
                declared_provider="github-actions-reference",
                declared_asn=36459,
                declared_region="us-east",
                declared_pki_ca="github-pages-oidc",
                declared_trust_root="ailee-reference-v1",
                declared_runtime_lineage=f"python-ailee-interop-{python_sdk_version}",
            )
        )
    manifest_digests = [m["manifest_digest"] for m in manifests]

    # Align vertices to the same closed coarse window so batch membership invariant holds even across 900s boundary.
    aligned_utc = (win_id * 900) + 120
    public_vertices = []
    unpublished_count = 0
    for rec in priv_records:
        rec["advisory_utc_s"] = aligned_utc
        dec = make_opt_in_decision(
            issuer_kp=iss_kp,
            idempotency_key=rec["idempotency_key"],
            epoch=1,
            publish_opt_in=bool(rec["opt_in"]),
        )
        pv, op_or_status = export_opted_in_event(
            publisher_kp=pub_kp,
            issuer_ed_pub=iss_kp.ed_pub_raw,
            issuer_pq_pub=iss_kp.pq_pub_raw,
            private_record=rec,
            opt_in_decision=dec,
            declared_manifest_digests=manifest_digests,
            coarse_window_seconds=900,
        )
        if pv is None:
            assert op_or_status["status"] == "PRIVATE_UNPUBLISHED"
            unpublished_count += 1
        else:
            public_vertices.append(pv)
    assert unpublished_count == 1 and len(public_vertices) == 2

    pre_leaves = []
    for pv in public_vertices:
        pre_leaves.extend([bytes.fromhex(pv["bare_ed_hex"]), bytes.fromhex(pv["bare_pq_hex"])])
    pre_root = merkle_root(pre_leaves)
    pre_note = signed_c2sp_checkpoint_note(len(pre_leaves), pre_root, log_kp.ed_private)
    pre_cp = parse_c2sp_checkpoint_note(pre_note, log_kp.ed_pub_raw)

    round_id = f"hb-w{win_id}"
    batch = build_public_window_batch(
        publisher_kp=pub_kp,
        window_id=win_id,
        coarse_window_seconds=900,
        epoch=1,
        vertices_in_window=public_vertices,
        prev_window_batch_digest="0" * 64,
        witness_admission_verdict="QUALIFIED_TRANSPARENT_EVIDENCE",
        round_id=round_id,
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
    cosigs = {w: cosign_c2sp_checkpoint(pub_cp["body"], w, wit_kps[w].ed_private, timestamp_s=aligned_utc) for w in WITNESS_IDS}
    wire_req = {
        "budget_ms": 900,
        "checkpoint": pub_cp["body_sha256"],
        "config": "clean",
        "root_hash": pub_root.hex(),
        "round_id": round_id,
        "scenario": f"hb_w{win_id}",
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

    exp_roles = {
        "node_issuer": {"ed_raw_hex": iss_kp.ed_pub_raw.hex(), "pq_raw_hex": iss_kp.pq_pub_raw.hex(), "sig_format": "ailee_cose"},
        "node_executor": {"ed_raw_hex": exe_kp.ed_pub_raw.hex(), "pq_raw_hex": exe_kp.pq_pub_raw.hex(), "sig_format": "vcp_hybrid_bundle", "signer_key_id": "vcp-executor"},
        "receipt_service": {"ed_raw_hex": ts_kp.ed_pub_raw.hex(), "pq_raw_hex": ts_kp.pq_pub_raw.hex(), "sig_format": "ailee_cose"},
        **{w: {"ed_raw_hex": wit_kps[w].ed_pub_raw.hex(), "pq_raw_hex": wit_kps[w].pq_pub_raw.hex(), "sig_format": "ailee_cose"} for w in WITNESS_IDS},
    }
    dep_rep = analyze_manifests(expected_roles=exp_roles, manifests=manifests, expected_epoch=1)
    assert dep_rep["independence_proven"] is False

    public_graph = {
        "schema": "ailee-42e-public-graph-v1",
        "coarse_window_seconds": 900,
        "reported_public_verdict": {
            "public_relationships_valid": True,
            "private_workload_verified": False,
            "independence_proven": False,
        },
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
        "dependency_analyses": [{"name": "reference_heartbeat_local", "epoch": 1, "manifests": manifests, "observed_rounds": [], "report": dep_rep}],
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
    key_summary = {
        "graph_publisher": public_context["graph_publisher"],
        "issuer_pub": public_context["issuer_pub"],
        "executor_pub": public_context["executor_pub"],
        "log_key": public_context["public_trust_bundle"]["log_key"],
    }
    return public_graph, public_context, canaries, key_summary


def _make_bundle_tar_gz(public_graph_bytes: bytes, public_ctx_bytes: bytes, manifest_bytes: bytes) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", format=tarfile.PAX_FORMAT) as tf:
        files = [
            ("public_evidence_bundle/public_graph.json", public_graph_bytes),
            ("public_evidence_bundle/public_context.json", public_ctx_bytes),
            ("public_evidence_bundle/public_manifest.json", manifest_bytes),
            ("public_evidence_bundle/PILOT_MANIFEST.json", manifest_bytes),
        ]
        for arcname, content in files:
            ti = tarfile.TarInfo(name=arcname)
            ti.size = len(content)
            ti.mode = 0o644
            ti.mtime = 0
            ti.uid = 0
            ti.gid = 0
            ti.uname = ""
            ti.gname = ""
            tf.addfile(ti, io.BytesIO(content))
    return buf.getvalue()


def _dual_verify_extracted_bundle(
    tar_gz_bytes: bytes,
    canaries: list[str],
    *,
    rust_bin: str | None,
    require_rust: bool,
) -> dict[str, Any]:
    """Fail-closed verification in a fresh clean temp directory containing ONLY extracted public files."""
    with tempfile.TemporaryDirectory(prefix="ailee-hb-verify-") as td:
        td_path = Path(td)
        extract_root = td_path / "extracted"
        extract_root.mkdir()
        with tarfile.open(fileobj=io.BytesIO(tar_gz_bytes), mode="r:gz") as tf:
            for member in tf.getmembers():
                if (
                    member.islnk()
                    or member.issym()
                    or member.isdev()
                    or member.isfifo()
                    or "\\" in member.name
                    or ".." in Path(member.name).parts
                    or Path(member.name).is_absolute()
                ):
                    raise RuntimeError(f"ERR_TAR_PATH_UNSAFE: {member.name}")
            tf.extractall(extract_root, filter="data")
        bundle_dir = extract_root / "public_evidence_bundle"
        if not bundle_dir.is_dir():
            raise RuntimeError("ERR_HEARTBEAT_BUNDLE: missing public_evidence_bundle directory in tar.gz")

        py_verdict = verify_public_bundle(bundle_dir, forbidden_canaries=canaries)
        if (
            py_verdict.get("public_relationships_valid") is not True
            or py_verdict.get("private_workload_verified") is not False
            or py_verdict.get("independence_proven") is not False
            or int(py_verdict.get("canary_leaks", -1)) != 0
        ):
            raise RuntimeError(f"ERR_FAIL_CLOSED_PYTHON: {py_verdict}")

        # Verify Python CLI entrypoint too
        canaries_file = td_path / "canaries.txt"
        canaries_file.write_text("\n".join(canaries) + "\n", encoding="utf-8")
        py_cli_exe = shutil.which("ailee-interop")
        py_cli_cmd = (
            [py_cli_exe] if py_cli_exe else [sys.executable, "-m", "ailee_interop.cli"]
        ) + ["verify-public-bundle", "--bundle-dir", str(bundle_dir), "--canaries-file", str(canaries_file)]
        py_cli = subprocess.run(py_cli_cmd, capture_output=True, text=True)
        if py_cli.returncode != 0:
            raise RuntimeError(f"ERR_FAIL_CLOSED_PYTHON_CLI: {py_cli.stderr.strip()}")

        rust_verdict = None
        if rust_bin:
            rs_proc = subprocess.run(
                [rust_bin, "verify-public-bundle", "--bundle-dir", str(bundle_dir), "--canaries-file", str(canaries_file)],
                capture_output=True,
                text=True,
            )
            if rs_proc.returncode != 0:
                raise RuntimeError(f"ERR_FAIL_CLOSED_RUST: {rs_proc.stderr.strip()}")
            rust_verdict = json.loads(rs_proc.stdout)
            if (
                rust_verdict.get("public_relationships_valid") is not True
                or rust_verdict.get("private_workload_verified") is not False
                or rust_verdict.get("independence_proven") is not False
                or int(rust_verdict.get("canary_leaks", -1)) != 0
                or rust_verdict.get("public_vertex_count") != py_verdict.get("public_vertex_count")
                or rust_verdict.get("window_batch_count") != py_verdict.get("window_batch_count")
                or rust_verdict.get("public_ts_leaf_count") != py_verdict.get("public_ts_leaf_count")
            ):
                raise RuntimeError(f"ERR_FAIL_CLOSED_RUST_PARITY: py={py_verdict} rs={rust_verdict}")
        elif require_rust:
            raise RuntimeError("ERR_RUST_VERIFIER_MISSING: ailee-verify binary required for fail-closed portal build")

        return {
            "python_verdict": py_verdict,
            "rust_verdict": rust_verdict,
        }


def _copy_exact_tree(src: Path, dst: Path) -> None:
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src, dst)


def _render_index_html(
    *,
    generated_iso: str,
    bundle_sha256: str,
    verdict: dict[str, Any],
    operators_index: dict[str, Any],
    observer_status: str,
    conformance_count: int,
) -> str:
    py_v = verdict["python_verdict"]
    rust_pkg = str(verdict.get("rust_verifier", {}).get("package", "ailee-verify==1.0.1"))
    rust_ver = rust_pkg.split("==", 1)[1] if "==" in rust_pkg else "1.0.1"
    rs_badge = "PASS (ailee-verify)" if verdict.get("rust_verdict") is not None else "SKIPPED (python-only mode)"
    op_rows = "\n".join(
        f"<tr><td><code>{html.escape(op['operator_id'])}</code></td>"
        f"<td>{html.escape(op['role'])}</td>"
        f"<td><code>{html.escape(op['topology_mode'])}</code></td>"
        f"<td><code>{html.escape(op['tls_spki_sha256'][:16])}…</code></td></tr>"
        for op in operators_index["operators"]
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>AILEE Protocol v1 — Public Evidence Portal</title>
<style>
  :root {{ color-scheme: light dark; --bg: #0d1117; --fg: #e6edf3; --card: #161b22; --border: #30363d; --accent: #58a6ff; --warn: #d29922; --ok: #3fb950; }}
  @media (prefers-color-scheme: light) {{ :root {{ --bg: #ffffff; --fg: #1f2328; --card: #f6f8fa; --border: #d0d7de; --accent: #0969da; --warn: #9a6700; --ok: #1a7f37; }} }}
  body {{ font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--fg); max-width: 960px; margin: 2rem auto; padding: 0 1rem; line-height: 1.55; }}
  .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 1rem 1.25rem; margin-bottom: 1.25rem; }}
  .banner {{ border-left: 4px solid var(--warn); }}
  code, pre {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.9em; }}
  pre {{ background: var(--bg); border: 1px solid var(--border); border-radius: 6px; padding: 0.9rem; overflow-x: auto; }}
  a {{ color: var(--accent); }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 0.5rem; }}
  th, td {{ text-align: left; padding: 0.45rem 0.6rem; border-bottom: 1px solid var(--border); }}
  .ok {{ color: var(--ok); font-weight: 600; }}
</style>
</head>
<body>
  <h1>AILEE Runtime Protocol — Wire Spec v1 Portal</h1>
  <div class="card banner">
    <strong>Epistemic Boundary Banner (Normative Non-Claims):</strong>
    <ul>
      <li><code>topology_mode</code>: <code>single_operator_public_heartbeat</code> (zero claim of live multi-operator production fleet)</li>
      <li><code>private_workload_verified</code>: <code>false</code> (public-only bundles commit salted hashes; authorized openings remain unpublished)</li>
      <li><code>independence_proven</code>: <code>false</code> (signed dependency manifests support overlap warnings only, never independence proofs)</li>
      <li>Lost connection != new authority; inclusion != authorization != completeness; default-closed <code>TERMINAL_HOLD</code>.</li>
    </ul>
  </div>

  <div class="card">
    <h2>2-Line Offline Verification</h2>
    <p>Verify the latest public-only heartbeat bundle completely offline using Python (<code>ailee-interop=={html.escape(python_sdk_version)}</code>) or Rust (<code>ailee-verify=={html.escape(rust_ver)}</code>):</p>
<pre>pip install ailee-interop
curl -sSL {PORTAL_BASE_URL}/heartbeat/latest/bundle.tar.gz | tar -xz &amp;&amp; ailee-interop verify-public-bundle --bundle-dir ./public_evidence_bundle</pre>
<pre># Independent Rust verifier parity check:
cargo install ailee-verify --version {html.escape(rust_ver)} --locked &amp;&amp; ailee-verify verify-public-bundle --bundle-dir ./public_evidence_bundle</pre>
  </div>

  <div class="card">
    <h2>Latest Verified Heartbeat</h2>
    <table>
      <tr><th>Published UTC</th><td><code>{html.escape(generated_iso)}</code></td></tr>
      <tr><th>Bundle SHA-256</th><td><code>{html.escape(bundle_sha256)}</code></td></tr>
      <tr><th>Dual Verifier Status</th><td><span class="ok">PASS (ailee-interop)</span> &amp; <span class="ok">{html.escape(rs_badge)}</span></td></tr>
      <tr><th>Metrics</th><td><code>vertices={py_v['public_vertex_count']} batches={py_v['window_batch_count']} ts_leaves={py_v['public_ts_leaf_count']} canary_leaks={py_v['canary_leaks']}</code></td></tr>
      <tr><th>Epistemic Verdict Flags</th><td><code>public_relationships_valid=true private_workload_verified=false independence_proven=false</code></td></tr>
      <tr><th>Observer Advisory</th><td><code>{html.escape(observer_status)}</code></td></tr>
    </table>
    <p>
      <a href="heartbeat/latest/bundle.tar.gz">bundle.tar.gz</a> ·
      <a href="heartbeat/latest/public_manifest.json">public_manifest.json</a> ·
      <a href="heartbeat/latest/verification_verdict.json">verification_verdict.json</a> ·
      <a href="heartbeat/latest/SHA256SUMS">SHA256SUMS</a> ·
      <a href="heartbeat/index.json">heartbeat/index.json</a>
    </p>
  </div>

  <div class="card">
    <h2>Frozen Specification &amp; Conformance ({conformance_count} Vectors)</h2>
    <ul>
      <li><a href="spec/v1/WIRE_SPEC_V1.md">spec/v1/WIRE_SPEC_V1.md</a></li>
      <li><a href="spec/v1/schema.cddl">spec/v1/schema.cddl</a></li>
      <li><a href="spec/v1/ERROR_CODES.md">spec/v1/ERROR_CODES.md</a></li>
      <li><a href="spec/v1/EPISTEMIC_BOUNDARIES.md">spec/v1/EPISTEMIC_BOUNDARIES.md</a></li>
      <li><a href="conformance/v1/FIXTURES_MANIFEST.json">conformance/v1/FIXTURES_MANIFEST.json</a></li>
      <li><a href=".well-known/ailee-node.json">.well-known/ailee-node.json</a></li>
    </ul>
  </div>

  <div class="card">
    <h2>Verified External Operator Registry ({operators_index['operator_count']})</h2>
    <p>Overlap Status: <code>{html.escape(operators_index['overlap_analysis']['overlap_status'])}</code> · <code>independence_proven=false</code> (<a href="operators/index.json">operators/index.json</a>)</p>
    <table>
      <tr><th>Operator ID</th><th>Role</th><th>Topology Mode</th><th>TLS SPKI Pin</th></tr>
      {op_rows}
    </table>
  </div>
</body>
</html>
"""


def build_portal(
    *,
    out_dir: str | Path,
    repo_root: Path = REPO_ROOT,
    rust_bin: str | None = None,
    require_rust: bool = True,
    observer_url: str | None = None,
    history_in: str | Path | None = None,
    inject_public_bundle_tamper_for_test: bool = False,
) -> dict[str, Any]:
    repo = Path(repo_root).resolve()
    out = Path(out_dir).resolve()
    if rust_bin is None:
        cand = shutil.which("ailee-verify")
        if cand:
            rust_bin = cand
        else:
            local_dbg = repo / "sdk" / "ailee-verify" / "target" / "debug" / "ailee-verify"
            local_rel = repo / "sdk" / "ailee-verify" / "target" / "release" / "ailee-verify"
            if local_rel.is_file():
                rust_bin = str(local_rel)
            elif local_dbg.is_file():
                rust_bin = str(local_dbg)

    # 1. Verify operators registry (with optional Rust parity)
    operators_index = registry_verifier.verify_registry(repo / "operators", rust_bin=rust_bin)
    assert operators_index["independence_proven"] is False
    assert operators_index["private_workload_verified"] is False

    # 2. Best-effort read-only observer check (never fails if unavailable/unconfigured)
    obs = _fetch_readonly_observer(observer_url)

    # 3. Assemble fresh public-only heartbeat using CSPRNG salts
    now_dt = datetime.now(timezone.utc)
    now_utc_s = int(now_dt.timestamp())
    generated_iso = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    public_graph, public_context, canaries, hb_keys = _generate_heartbeat_bundle(now_utc_s)
    if inject_public_bundle_tamper_for_test:
        public_graph["reported_public_verdict"]["independence_proven"] = True

    graph_bytes = raw_json(public_graph)
    ctx_bytes = raw_json(public_context)
    manifest_obj = {
        "schema": "ailee-44-public-heartbeat-manifest-v1",
        "spec_version": "v1",
        "topology_mode": "single_operator_public_heartbeat",
        "generated_utc": generated_iso,
        "coarse_window_id": public_graph["window_batches"][0]["window_id"],
        "coarse_window_seconds": 900,
        "private_workload_verified": False,
        "independence_proven": False,
        "file_sha256": {
            "public_evidence_bundle/public_graph.json": sha256_hex(graph_bytes),
            "public_evidence_bundle/public_context.json": sha256_hex(ctx_bytes),
        },
        "observer_context": obs,
    }
    manifest_bytes = raw_json(manifest_obj)
    tar_gz_bytes = _make_bundle_tar_gz(graph_bytes, ctx_bytes, manifest_bytes)
    bundle_sha256 = sha256_hex(tar_gz_bytes)

    # 4. Fail-closed verification gate in clean temp dir BEFORE writing _site
    dual_verdict = _dual_verify_extracted_bundle(
        tar_gz_bytes,
        canaries,
        rust_bin=rust_bin,
        require_rust=require_rust,
    )

    # 5. Populate static _site atomically only AFTER dual verification passed
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True, exist_ok=True)
    (out / ".nojekyll").write_text("", encoding="utf-8")

    # Byte-exact spec/v1 and conformance/v1 mirrors
    _copy_exact_tree(repo / "spec" / "v1", out / "spec" / "v1")
    conf_out = out / "conformance" / "v1"
    (conf_out).mkdir(parents=True, exist_ok=True)
    conf_manifest_src = repo / "conformance" / "v1" / "FIXTURES_MANIFEST.json"
    shutil.copy2(conf_manifest_src, conf_out / "FIXTURES_MANIFEST.json")
    _copy_exact_tree(repo / "conformance" / "v1" / "vectors", conf_out / "vectors")
    conf_manifest = json.loads(conf_manifest_src.read_bytes())

    # Operators mirror + /operators/index.json
    op_out = out / "operators"
    op_out.mkdir(parents=True, exist_ok=True)
    shutil.copy2(repo / "operators" / "REGISTRY_SCHEMA.json", op_out / "REGISTRY_SCHEMA.json")
    for op_entry in operators_index["operators"]:
        oid = op_entry["operator_id"]
        _copy_exact_tree(repo / "operators" / oid, op_out / oid)
    (op_out / "index.json").write_bytes(raw_json(operators_index))

    # Heartbeat artifacts
    hb_latest = out / "heartbeat" / "latest"
    hb_latest.mkdir(parents=True, exist_ok=True)
    (hb_latest / "bundle.tar.gz").write_bytes(tar_gz_bytes)
    (hb_latest / "public_manifest.json").write_bytes(manifest_bytes)

    rust_ver = tomllib.loads((repo / "sdk" / "ailee-verify" / "Cargo.toml").read_text(encoding="utf-8"))["package"]["version"]
    verdict_obj = {
        "schema": "ailee-44-heartbeat-verdict-v1",
        "generated_utc": generated_iso,
        "topology_mode": "single_operator_public_heartbeat",
        "bundle_sha256": bundle_sha256,
        "manifest_sha256": sha256_hex(manifest_bytes),
        "public_relationships_valid": True,
        "private_workload_verified": False,
        "independence_proven": False,
        "canary_leaks": 0,
        "python_verifier": {"package": f"ailee-interop=={python_sdk_version}", "verdict": dual_verdict["python_verdict"]},
        "rust_verifier": {"package": f"ailee-verify=={rust_ver}", "verdict": dual_verdict["rust_verdict"]},
    }
    verdict_bytes = raw_json(verdict_obj)
    (hb_latest / "verification_verdict.json").write_bytes(verdict_bytes)
    sha_lines = (
        f"{bundle_sha256}  bundle.tar.gz\n"
        f"{sha256_hex(manifest_bytes)}  public_manifest.json\n"
        f"{sha256_hex(verdict_bytes)}  verification_verdict.json\n"
    )
    (hb_latest / "SHA256SUMS").write_text(sha_lines, encoding="utf-8")

    # Bounded rolling history index
    prev_history: list[dict[str, Any]] = []
    if history_in and Path(history_in).is_file():
        try:
            old = json.loads(Path(history_in).read_bytes())
            prev_history = list(old.get("entries", []))
        except Exception:
            prev_history = []
    new_entry = {
        "generated_utc": generated_iso,
        "coarse_window_id": manifest_obj["coarse_window_id"],
        "bundle_sha256": bundle_sha256,
        "manifest_sha256": sha256_hex(manifest_bytes),
        "public_relationships_valid": True,
        "private_workload_verified": False,
        "independence_proven": False,
        "canary_leaks": 0,
    }
    history_entries = [new_entry, *[e for e in prev_history if e.get("bundle_sha256") != bundle_sha256]][:MAX_HISTORY_ITEMS]
    (out / "heartbeat" / "index.json").write_bytes(raw_json({
        "schema": "ailee-44-heartbeat-history-v1",
        "max_entries": MAX_HISTORY_ITEMS,
        "topology_mode": "single_operator_public_heartbeat",
        "private_workload_verified": False,
        "independence_proven": False,
        "entries": history_entries,
    }))

    # /.well-known/ailee-node.json
    wk_dir = out / ".well-known"
    wk_dir.mkdir(parents=True, exist_ok=True)
    ref_op = next(o for o in operators_index["operators"] if o["operator_id"] == "reference-ailee-node")
    well_known = {
        "schema": "ailee-well-known-node-v1",
        "spec_version": "v1",
        "sdk_versions": {"ailee-interop": python_sdk_version, "ailee-verify": rust_ver},
        "protocol_versions_supported": ["ailee-vcp-wire/42a-v1", "ailee-vcp-wire/42b-v1", "ailee-vcp-wire/42d-v1"],
        "topology_mode": "single_operator_public_heartbeat",
        "reference_operator_id": "reference-ailee-node",
        "reference_verification_keys": {
            "ed25519_pub_hex": ref_op["ed25519_pub_hex"],
            "mldsa65_pub_hex": ref_op["mldsa65_pub_hex"],
            "tls_spki_sha256": ref_op["tls_spki_sha256"],
        },
        "latest_heartbeat_ephemeral_keys": hb_keys,
        "dependency_manifest_url": f"{PORTAL_BASE_URL}/operators/reference-ailee-node/dependency_manifest.json",
        "conformance_manifest_url": f"{PORTAL_BASE_URL}/conformance/v1/FIXTURES_MANIFEST.json",
        "conformance_manifest_sha256": sha256_hex(conf_manifest_src.read_bytes()),
        "latest_heartbeat_url": f"{PORTAL_BASE_URL}/heartbeat/latest/bundle.tar.gz",
        "latest_heartbeat_manifest_url": f"{PORTAL_BASE_URL}/heartbeat/latest/public_manifest.json",
        "operators_index_url": f"{PORTAL_BASE_URL}/operators/index.json",
        "epistemic_non_claims": {
            "private_workload_verified": False,
            "independence_proven": False,
            "lost_connection_never_creates_authority": True,
            "universal_exactly_once_claimed": False,
        },
    }
    (wk_dir / "ailee-node.json").write_bytes(raw_json(well_known))

    # Landing page /index.html
    (out / "index.html").write_text(
        _render_index_html(
            generated_iso=generated_iso,
            bundle_sha256=bundle_sha256,
            verdict=dual_verdict,
            operators_index=operators_index,
            observer_status=obs["observer_fetch_status"],
            conformance_count=int(conf_manifest["fixture_count"]),
        ),
        encoding="utf-8",
    )

    return {
        "out_dir": str(out),
        "bundle_sha256": bundle_sha256,
        "verdict": verdict_obj,
        "operator_count": operators_index["operator_count"],
        "conformance_fixture_count": int(conf_manifest["fixture_count"]),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build static GitHub Pages portal with fail-closed dual heartbeat verification")
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--repo-root", default=str(REPO_ROOT))
    ap.add_argument("--rust-bin", default=None)
    ap.add_argument("--allow-python-only", action="store_true", help="Allow skipping Rust check when Rust binary is absent")
    ap.add_argument("--observer-url", default=None)
    ap.add_argument("--history-in", default=None)
    args = ap.parse_args(argv)
    try:
        summary = build_portal(
            out_dir=args.out_dir,
            repo_root=Path(args.repo_root),
            rust_bin=args.rust_bin,
            require_rust=not args.allow_python_only,
            observer_url=args.observer_url,
            history_in=args.history_in,
        )
    except Exception as exc:
        sys.stderr.write(f"PORTAL_BUILD_FAILED: {exc}\n")
        return 1
    sys.stdout.write(raw_json(summary).decode("utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
