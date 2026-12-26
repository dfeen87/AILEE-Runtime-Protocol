"""Tests for the GitHub Pages portal builder and fail-closed dual Python+Rust heartbeat."""
from __future__ import annotations

import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "portal"))
import build_portal as bp  # noqa: E402


def _find_rust_verifier() -> str:
    env_bin = os.environ.get("AILEE_VERIFY_BIN")
    if env_bin and Path(env_bin).is_file():
        return env_bin
    for rel in (
        REPO_ROOT / "sdk" / "ailee-verify" / "target" / "release" / "ailee-verify",
        REPO_ROOT / "sdk" / "ailee-verify" / "target" / "debug" / "ailee-verify",
    ):
        if rel.is_file():
            return str(rel)
    raise AssertionError("ailee-verify Rust binary missing; run cargo build in sdk/ailee-verify first")


def test_build_portal_dual_python_and_rust_verification_and_exact_mirrors(tmp_path: Path) -> None:
    rust_bin = _find_rust_verifier()
    site_dir = tmp_path / "_site"
    summary = bp.build_portal(out_dir=site_dir, repo_root=REPO_ROOT, rust_bin=rust_bin, require_rust=True)

    assert summary["verdict"]["public_relationships_valid"] is True
    assert summary["verdict"]["private_workload_verified"] is False
    assert summary["verdict"]["independence_proven"] is False
    assert summary["verdict"]["canary_leaks"] == 0
    assert summary["conformance_fixture_count"] == 43

    # Verify byte-for-byte mirrors of spec/v1 and conformance/v1
    for f in (REPO_ROOT / "spec" / "v1").iterdir():
        if f.is_file():
            assert (site_dir / "spec" / "v1" / f.name).read_bytes() == f.read_bytes()
    assert (site_dir / "conformance" / "v1" / "FIXTURES_MANIFEST.json").read_bytes() == (
        REPO_ROOT / "conformance" / "v1" / "FIXTURES_MANIFEST.json"
    ).read_bytes()
    for vf in (REPO_ROOT / "conformance" / "v1" / "vectors").glob("*.json"):
        assert (site_dir / "conformance" / "v1" / "vectors" / vf.name).read_bytes() == vf.read_bytes()

    # Check well-known discovery & HTML landing page
    wk = json.loads((site_dir / ".well-known" / "ailee-node.json").read_bytes())
    assert wk["spec_version"] == "v1"
    assert wk["sdk_versions"]["ailee-interop"] == bp.python_sdk_version
    assert wk["topology_mode"] == "single_operator_public_heartbeat"
    assert wk["epistemic_non_claims"]["private_workload_verified"] is False
    assert wk["epistemic_non_claims"]["independence_proven"] is False

    html_text = (site_dir / "index.html").read_text(encoding="utf-8")
    assert "ailee-interop verify-public-bundle --bundle-dir ./public_evidence_bundle" in html_text
    assert "single_operator_public_heartbeat" in html_text

    # Extract bundle.tar.gz into isolated clean directory and verify via BOTH CLI tools
    extracted = tmp_path / "clean_extract"
    extracted.mkdir()
    with tarfile.open(site_dir / "heartbeat" / "latest" / "bundle.tar.gz", "r:gz") as tf:
        tf.extractall(extracted, filter="data")
    bundle_dir = extracted / "public_evidence_bundle"
    assert bp.PUBLIC_VERIFY_CANARY_SENTINEL not in (bundle_dir / "public_graph.json").read_text(encoding="utf-8")

    canaries_file = tmp_path / "canaries.txt"
    canaries_file.write_text(bp.PUBLIC_VERIFY_CANARY_SENTINEL + "\n", encoding="utf-8")

    py_cli = subprocess.run(
        [sys.executable, "-m", "ailee_interop.cli", "verify-public-bundle", "--bundle-dir", str(bundle_dir), "--canaries-file", str(canaries_file)],
        capture_output=True,
        text=True,
    )
    assert py_cli.returncode == 0, py_cli.stderr
    py_out = json.loads(py_cli.stdout)

    rs_cli = subprocess.run(
        [rust_bin, "verify-public-bundle", "--bundle-dir", str(bundle_dir), "--canaries-file", str(canaries_file)],
        capture_output=True,
        text=True,
    )
    assert rs_cli.returncode == 0, rs_cli.stderr
    rs_out = json.loads(rs_cli.stdout)

    for out in (py_out, rs_out):
        assert out["public_relationships_valid"] is True
        assert out["private_workload_verified"] is False
        assert out["independence_proven"] is False
        assert out["canary_leaks"] == 0
    assert py_out["public_vertex_count"] == rs_out["public_vertex_count"] == 2
    assert py_out["window_batch_count"] == rs_out["window_batch_count"] == 1
    assert py_out["public_ts_leaf_count"] == rs_out["public_ts_leaf_count"] == 6


def test_portal_fail_closed_aborts_before_writing_site_on_epistemic_tamper(tmp_path: Path) -> None:
    rust_bin = _find_rust_verifier()
    site_dir = tmp_path / "_site_must_not_exist"
    with pytest.raises((RuntimeError, ValueError), match="ERR_FAIL_CLOSED|ERR_EPISTEMIC_VIOLATION"):
        bp.build_portal(
            out_dir=site_dir,
            repo_root=REPO_ROOT,
            rust_bin=rust_bin,
            require_rust=True,
            inject_public_bundle_tamper_for_test=True,
        )
    assert not site_dir.exists()


def test_portal_dual_verify_rejects_mutated_bundle_tarball(tmp_path: Path) -> None:
    rust_bin = _find_rust_verifier()
    pg, pc, canaries, _ = bp._generate_heartbeat_bundle(1_770_000_000)
    # Tamper a field inside public_graph after manifest commitment
    pg_bytes = bp.raw_json(pg)
    pc_bytes = bp.raw_json(pc)
    manifest_bytes = bp.raw_json({
        "schema": "ailee-44-public-heartbeat-manifest-v1",
        "spec_version": "v1",
        "file_sha256": {
            "public_evidence_bundle/public_graph.json": bp.sha256_hex(pg_bytes),
            "public_evidence_bundle/public_context.json": bp.sha256_hex(pc_bytes),
        },
    })
    pg["vertices"][0]["payload_obj"]["outcome_class"] = "TAMPERED_OUTCOME"
    tampered_tar = bp._make_bundle_tar_gz(bp.raw_json(pg), pc_bytes, manifest_bytes)
    with pytest.raises((RuntimeError, ValueError), match="ERR_FAIL_CLOSED_PYTHON|sha256 mismatch"):
        bp._dual_verify_extracted_bundle(tampered_tar, canaries, rust_bin=rust_bin, require_rust=True)


def test_portal_tar_path_traversal_and_symlink_rejected(tmp_path: Path) -> None:
    rust_bin = _find_rust_verifier()
    for bad_name, is_sym in (("../escape.json", False), ("public_evidence_bundle/link", True)):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            ti = tarfile.TarInfo(name=bad_name)
            if is_sym:
                ti.type = tarfile.SYMTYPE
                ti.linkname = "/etc/passwd"
            else:
                ti.size = 2
            tf.addfile(ti, None if is_sym else io.BytesIO(b"{}"))
        with pytest.raises(RuntimeError, match="ERR_TAR_PATH_UNSAFE"):
            bp._dual_verify_extracted_bundle(buf.getvalue(), [], rust_bin=rust_bin, require_rust=True)


def test_portal_csprng_salts_produce_distinct_commitments() -> None:
    pg1, _, _, _ = bp._generate_heartbeat_bundle(1_770_000_000)
    pg2, _, _, _ = bp._generate_heartbeat_bundle(1_770_000_000)
    assert pg1["vertices"][0]["public_event_id"] != pg2["vertices"][0]["public_event_id"]
    assert (
        pg1["vertices"][0]["payload_obj"]["commitments"]["commit_grant_ref"]
        != pg2["vertices"][0]["payload_obj"]["commitments"]["commit_grant_ref"]
    )
