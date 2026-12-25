"""Unit and adversarial negative tests for the open AILEE operator registry."""
from __future__ import annotations

import json
from pathlib import Path
import shutil
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify_registry as vr  # noqa: E402

from ailee_interop.crypto import generate_role_keys, raw_json  # noqa: E402
from ailee_interop.graph import build_dependency_manifest  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent


def _write_operator(
    root: Path,
    op_id: str,
    *,
    role: str = "executor",
    topology_mode: str = "external_operator",
    asn: int = 64512,
    provider: str = "provider-alpha",
    region: str = "us-east",
    pki_ca: str = "ca-alpha",
    trust_root: str = "root-alpha",
    ed_reuse_kp=None,
    pq_reuse_kp=None,
    kp=None,
    epistemic_override: dict | None = None,
) -> tuple[Path, object]:
    if kp is None:
        kp = generate_role_keys(op_id)
    ed_hex = (ed_reuse_kp or kp).ed_pub_raw.hex()
    pq_hex = (pq_reuse_kp or kp).pq_pub_raw.hex()
    spki_hex = raw_json({"op": op_id, "ed": ed_hex})[:32].hex().ljust(64, "0")
    from ailee_interop.crypto import sha256_hex
    spki_hex = sha256_hex(f"spki:{op_id}:{ed_hex}".encode("utf-8"))

    op_dir = root / op_id
    op_dir.mkdir(parents=True, exist_ok=True)
    entry = {
        "schema": "ailee-operator-entry-v1",
        "operator_id": op_id,
        "display_name": f"Operator {op_id}",
        "role": role,
        "topology_mode": topology_mode,
        "spec_version": "v1",
        "protocol_version": "ailee-vcp-wire/42b-v1",
        "ed25519_pub_hex": ed_hex,
        "mldsa65_pub_hex": pq_hex,
        "tls_spki_sha256": spki_hex,
        "dependency_manifest_file": "dependency_manifest.json",
        "epistemic_guarantees": epistemic_override or {
            "independence_proven": False,
            "private_workload_verified": False,
        },
    }
    (op_dir / "operator.json").write_bytes(raw_json(entry))
    manifest = build_dependency_manifest(
        role_id=op_id,
        role_kind=role,
        role_kp=kp,
        epoch=1,
        coarse_window_id_val=1,
        declared_operator_id=op_id,
        declared_provider=provider,
        declared_asn=asn,
        declared_region=region,
        declared_pki_ca=pki_ca,
        declared_trust_root=trust_root,
        declared_runtime_lineage=f"ailee-interop-1.0.0-{op_id}",
    )
    (op_dir / "dependency_manifest.json").write_bytes(raw_json(manifest))
    return op_dir, kp


def test_checked_in_reference_registry_valid() -> None:
    rep = vr.verify_registry(REPO_ROOT / "operators")
    assert rep["operator_count"] >= 1
    assert rep["independence_proven"] is False
    assert rep["private_workload_verified"] is False
    assert any(o["operator_id"] == "reference-ailee-node" for o in rep["operators"])


def test_two_disjoint_operators_pass_and_enforce_independence_false(tmp_path: Path) -> None:
    _write_operator(tmp_path, "operator-alpha", asn=64512, provider="provider-a", region="us-east", pki_ca="ca-a", trust_root="root-a")
    _write_operator(tmp_path, "operator-beta", asn=64513, provider="provider-b", region="eu-west", pki_ca="ca-b", trust_root="root-b")
    rep = vr.verify_registry(tmp_path)
    assert rep["operator_count"] == 2
    assert rep["overlap_analysis"]["overlap_status"] == "NO_DECLARED_OR_OBSERVED_OVERLAP_DETECTED"
    assert rep["overlap_analysis"]["independence_proven"] is False
    assert rep["independence_proven"] is False


def test_shared_asn_and_provider_emit_warnings_without_reject(tmp_path: Path) -> None:
    _write_operator(tmp_path, "operator-alpha", asn=64599, provider="shared-cloud", region="us-east", pki_ca="ca-a", trust_root="root-a")
    _write_operator(tmp_path, "operator-beta", asn=64599, provider="shared-cloud", region="eu-west", pki_ca="ca-b", trust_root="root-b")
    rep = vr.verify_registry(tmp_path)
    wcodes = set(rep["overlap_analysis"]["warning_codes"])
    assert "SHARED_DECLARED_ASN" in wcodes
    assert "SHARED_DECLARED_PROVIDER" in wcodes
    assert rep["overlap_analysis"]["overlap_status"] == "OVERLAP_WARNINGS_PRESENT"
    assert rep["independence_proven"] is False


def test_duplicate_raw_ed25519_or_mldsa65_key_across_operators_rejected(tmp_path: Path) -> None:
    _, kp_shared = _write_operator(tmp_path, "operator-alpha")
    kp_distinct = generate_role_keys("operator-beta")
    _write_operator(tmp_path, "operator-beta", kp=kp_distinct, ed_reuse_kp=kp_shared)
    with pytest.raises(ValueError, match="ERR_RAW_KEY_ROLE_COLLISION|ERR_MANIFEST_SIGNATURE_INVALID"):
        vr.verify_registry(tmp_path)

    shutil.rmtree(tmp_path / "operator-beta")
    _write_operator(tmp_path, "operator-beta", kp=kp_distinct, pq_reuse_kp=kp_shared)
    with pytest.raises(ValueError, match="ERR_RAW_KEY_ROLE_COLLISION|ERR_MANIFEST_SIGNATURE_INVALID"):
        vr.verify_registry(tmp_path)


def test_tampered_dependency_manifest_rejected_fail_closed(tmp_path: Path) -> None:
    op_dir, _ = _write_operator(tmp_path, "operator-alpha")
    mpath = op_dir / "dependency_manifest.json"
    man = json.loads(mpath.read_bytes())
    sig_pair = list(man["pair_hex"])
    ed_cose = bytearray(bytes.fromhex(sig_pair[0]))
    ed_cose[-1] ^= 0xFF
    sig_pair[0] = ed_cose.hex()
    man["pair_hex"] = sig_pair
    mpath.write_bytes(raw_json(man))
    with pytest.raises(vr.RegistryError, match="ERR_MANIFEST_SIGNATURE_INVALID"):
        vr.verify_registry(tmp_path)


def test_independence_proven_true_rejected(tmp_path: Path) -> None:
    _write_operator(
        tmp_path,
        "operator-alpha",
        epistemic_override={"independence_proven": True, "private_workload_verified": False},
    )
    with pytest.raises(vr.RegistryError, match="ERR_EPISTEMIC_VIOLATION"):
        vr.verify_registry(tmp_path)


def test_submitted_public_bundle_with_private_leakage_rejected(tmp_path: Path) -> None:
    op_dir, _ = _write_operator(tmp_path, "operator-alpha")
    op_file = op_dir / "operator.json"
    entry = json.loads(op_file.read_bytes())
    entry["public_bundle_dir"] = "public_bundle"
    op_file.write_bytes(raw_json(entry))
    pdir = op_dir / "public_bundle"
    (pdir / "private_audit_bundle").mkdir(parents=True)
    with pytest.raises(ValueError, match="ERR_PUBLIC_LEAKAGE_DETECTED"):
        vr.verify_registry(tmp_path)


def test_payload_obj_cbor_mismatch_rejected(tmp_path: Path) -> None:
    op_dir, _ = _write_operator(tmp_path, "operator-alpha")
    mpath = op_dir / "dependency_manifest.json"
    man = json.loads(mpath.read_bytes())
    man["payload_obj"]["declared_provider"] = "spoofed-display-provider"
    mpath.write_bytes(raw_json(man))
    with pytest.raises(vr.RegistryError, match="ERR_MANIFEST_BINDING"):
        vr.verify_registry(tmp_path)


def test_symlink_operator_and_bundle_rejected(tmp_path: Path) -> None:
    op_dir, _ = _write_operator(tmp_path, "operator-alpha")
    outside = tmp_path.parent / "outside-op"
    outside.mkdir(exist_ok=True)
    (tmp_path / "operator-link").symlink_to(outside, target_is_directory=True)
    with pytest.raises(vr.RegistryError, match="symlink disallowed"):
        vr.verify_registry(tmp_path)
    (tmp_path / "operator-link").unlink()

    op_file = op_dir / "operator.json"
    entry = json.loads(op_file.read_bytes())
    entry["public_bundle_dir"] = "public_bundle_link"
    op_file.write_bytes(raw_json(entry))
    (op_dir / "public_bundle_link").symlink_to(outside, target_is_directory=True)
    with pytest.raises(vr.RegistryError, match="symlink disallowed"):
        vr.verify_registry(tmp_path)
