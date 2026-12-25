"""Exercise the offline L2 CLI with self-contained local snapshot fixtures."""

import hashlib
import json
import os
from pathlib import Path
import subprocess

import pytest


BUILD_DIR = Path(os.getenv("AILEE_PROOF_BOUNDARY_BUILD_DIR", Path(__file__).parents[1] / "build"))


@pytest.fixture
def l2_verify():
    binary = BUILD_DIR / "ailee_l2_verify"
    if not binary.is_file():
        pytest.skip("Build ailee_l2_verify to run the snapshot CLI checks")
    return str(binary.resolve())


def _snapshot(tmp_path, anchored_root):
    canonical = b"L2STATE|v1\nbalances:0\nescrows:0\npegins:0\npegouts:0\ntasks:0\n"
    root = hashlib.sha256(canonical).hexdigest()
    payload = f"{anchored_root or root}:123:synthetic-local"
    digest = hashlib.sha256(payload.encode()).hexdigest()
    fixture = tmp_path / "snapshot.txt"
    fixture.write_text(
        "SNAPSHOT v1\ntimestamp_ms 123\nbalances 0\nescrows 0\npegins 0\n"
        f'pegouts 0\ntasks 0\nanchor "{root}" 123 "synthetic-local" "{payload}" "{digest}"\nEND_SNAPSHOT\n'
    )
    return fixture


def test_cli_checks_snapshot_consistency_without_authorizing_transitions(l2_verify, tmp_path):
    fixture = _snapshot(tmp_path, None)
    result = subprocess.run([l2_verify, "--snapshot", str(fixture)], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert "Snapshot consistency checks passed." in result.stdout

    result = subprocess.run(
        [l2_verify, "--snapshot", str(fixture), "--diff", "transition.json"],
        capture_output=True, text=True,
    )
    assert result.returncode != 0
    assert "transition verification is unavailable" in result.stderr


def test_cli_rejects_anchor_payload_hash_for_another_state(l2_verify, tmp_path):
    fixture = _snapshot(tmp_path, "0" * 64)
    result = subprocess.run([l2_verify, "--snapshot", str(fixture)], capture_output=True, text=True)
    assert result.returncode == 2
    assert "Anchor payload does not match the snapshot root" in result.stderr


def test_build_metadata_reports_unavailable_capabilities(l2_verify):
    build = Path(l2_verify).parent
    cache = build / "CMakeCache.txt"
    metadata_path = build / "metadata.json"
    if not cache.is_file() or not metadata_path.is_file():
        pytest.skip("Build generated metadata to run the capability assertion")
    rust_enabled = "AILEE_USE_RUST_PROVER:BOOL=ON" in cache.read_text().splitlines()
    metadata = json.loads(metadata_path.read_text())
    assert metadata["proof_ffi_provider"] == ("rust" if rust_enabled else "cpp-fallback")
    assert metadata["zk_proof_status"] == "unavailable"
    assert metadata["l2_transition_status"] == "unavailable"
    if rust_enabled:
        archive = (build / "libailee_rust_prover.a").read_bytes()
        assert metadata["rust_prover_hash"] == hashlib.sha256(archive).hexdigest()
    else:
        assert "rust_prover_hash" not in metadata
