#!/usr/bin/env python3
"""Verify the PR-driven AILEE external operator & witness registry fail-closed."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from typing import Any

from ailee_interop.cbor import decode_cbor
from ailee_interop.crypto import (
    ED25519_PUB_BYTES,
    MLDSA65_PUB_BYTES,
    assert_raw_keys_distinct,
    decode_hex,
    raw_json,
    sha256_hex,
)
from ailee_interop.graph import (
    EP_NOTICE,
    analyze_manifests,
    validate_dependency_report_epistemics,
    verify_public_bundle,
)

OPERATOR_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{2,62}$")
PUBLIC_BUNDLE_SUBDIR_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]*$")
ALLOWED_ROLES = {"issuer", "executor", "witness", "reference_node", "public_verifier"}
ALLOWED_TOPOLOGIES = {"external_operator", "witness_node", "single_operator_public_heartbeat"}
ALLOWED_PROTO_VERSIONS = {"ailee-vcp-wire/42a-v1", "ailee-vcp-wire/42b-v1", "ailee-vcp-wire/42d-v1"}
ALLOWED_ENTRY_KEYS = {
    "schema",
    "operator_id",
    "display_name",
    "role",
    "topology_mode",
    "spec_version",
    "protocol_version",
    "ed25519_pub_hex",
    "mldsa65_pub_hex",
    "tls_spki_sha256",
    "dependency_manifest_file",
    "bundle_url",
    "public_bundle_dir",
    "notes",
    "epistemic_guarantees",
}
REQUIRED_ENTRY_KEYS = {
    "schema",
    "operator_id",
    "display_name",
    "role",
    "topology_mode",
    "spec_version",
    "protocol_version",
    "ed25519_pub_hex",
    "mldsa65_pub_hex",
    "tls_spki_sha256",
    "dependency_manifest_file",
    "epistemic_guarantees",
}


class RegistryError(ValueError):
    """Fail-closed error raised on invalid registry entry, signature, or epistemic breach."""


def _validate_operator_entry(op_dir: Path) -> dict[str, Any]:
    op_file = op_dir / "operator.json"
    if not op_file.is_file():
        raise RegistryError(f"ERR_REGISTRY_SCHEMA: missing {op_file}")
    try:
        entry = json.loads(op_file.read_bytes())
    except Exception as exc:
        raise RegistryError(f"ERR_REGISTRY_SCHEMA: invalid JSON in {op_file}: {exc}") from exc

    if type(entry) is not dict:
        raise RegistryError("ERR_REGISTRY_SCHEMA: operator.json must be JSON object")
    unknown = set(entry.keys()) - ALLOWED_ENTRY_KEYS
    if unknown:
        raise RegistryError(f"ERR_REGISTRY_SCHEMA: unknown fields in {op_file.name}: {sorted(unknown)}")
    missing = REQUIRED_ENTRY_KEYS - set(entry.keys())
    if missing:
        raise RegistryError(f"ERR_REGISTRY_SCHEMA: missing required fields in {op_file.name}: {sorted(missing)}")

    if entry["schema"] != "ailee-operator-entry-v1":
        raise RegistryError("ERR_REGISTRY_SCHEMA: schema must equal ailee-operator-entry-v1")
    op_id = entry["operator_id"]
    if not isinstance(op_id, str) or not OPERATOR_ID_RE.match(op_id) or op_id != op_dir.name:
        raise RegistryError(f"ERR_REGISTRY_SCHEMA: operator_id {op_id!r} must match directory {op_dir.name!r}")

    disp = entry["display_name"]
    if not isinstance(disp, str) or not (3 <= len(disp) <= 120):
        raise RegistryError("ERR_REGISTRY_SCHEMA: display_name length invalid")
    if entry["role"] not in ALLOWED_ROLES:
        raise RegistryError(f"ERR_REGISTRY_SCHEMA: invalid role {entry['role']!r}")
    if entry["topology_mode"] not in ALLOWED_TOPOLOGIES:
        raise RegistryError(f"ERR_REGISTRY_SCHEMA: invalid topology_mode {entry['topology_mode']!r}")
    if entry["spec_version"] != "v1":
        raise RegistryError("ERR_REGISTRY_SCHEMA: spec_version must be v1")
    if entry["protocol_version"] not in ALLOWED_PROTO_VERSIONS:
        raise RegistryError(f"ERR_REGISTRY_SCHEMA: unsupported protocol_version {entry['protocol_version']!r}")

    if entry["dependency_manifest_file"] != "dependency_manifest.json":
        raise RegistryError("ERR_REGISTRY_SCHEMA: dependency_manifest_file must be dependency_manifest.json")

    decode_hex(entry["ed25519_pub_hex"], expected_bytes=ED25519_PUB_BYTES)
    decode_hex(entry["mldsa65_pub_hex"], expected_bytes=MLDSA65_PUB_BYTES)
    decode_hex(entry["tls_spki_sha256"], expected_bytes=32)

    if "bundle_url" in entry:
        burl = entry["bundle_url"]
        if not isinstance(burl, str) or not burl.startswith("https://") or any(c.isspace() for c in burl):
            raise RegistryError("ERR_REGISTRY_SCHEMA: bundle_url must be valid https:// URL")

    if "public_bundle_dir" in entry:
        subdir = entry["public_bundle_dir"]
        if not isinstance(subdir, str) or not PUBLIC_BUNDLE_SUBDIR_RE.match(subdir):
            raise RegistryError("ERR_REGISTRY_SCHEMA: unsafe public_bundle_dir name")

    eg = entry["epistemic_guarantees"]
    if (
        type(eg) is not dict
        or set(eg.keys()) != {"independence_proven", "private_workload_verified"}
        or eg.get("independence_proven") is not False
        or eg.get("private_workload_verified") is not False
    ):
        raise RegistryError("ERR_EPISTEMIC_VIOLATION: epistemic_guarantees must strictly assert both flags false")

    return entry


def verify_registry(operators_dir: str | Path, *, rust_bin: str | None = None) -> dict[str, Any]:
    root = Path(operators_dir).resolve()
    if not root.is_dir():
        raise RegistryError(f"ERR_REGISTRY_SCHEMA: operators_dir not found: {root}")

    raw_children = sorted(root.iterdir())
    for p in raw_children:
        if p.is_symlink():
            raise RegistryError(f"ERR_REGISTRY_SCHEMA: symlink disallowed in operators_dir: {p.name}")
    op_dirs = [
        p for p in raw_children
        if p.is_dir() and not p.name.startswith(".") and p.name != "__pycache__"
    ]
    if not op_dirs:
        raise RegistryError("ERR_REGISTRY_EMPTY: no operator entries found")

    entries: list[dict[str, Any]] = []
    manifests: list[dict[str, Any]] = []
    expected_roles: dict[str, dict[str, Any]] = {}
    spki_pins: set[str] = set()
    public_bundles_verified = 0
    manifest_epochs: set[int] = set()

    for op_dir in op_dirs:
        entry = _validate_operator_entry(op_dir)
        op_id = entry["operator_id"]
        spki = entry["tls_spki_sha256"]
        if spki in spki_pins:
            raise RegistryError(f"ERR_RAW_KEY_ROLE_COLLISION: duplicate tls_spki_sha256 across operators ({op_id})")
        spki_pins.add(spki)

        man_path = op_dir / entry["dependency_manifest_file"]
        if man_path.is_symlink() or not man_path.is_file():
            raise RegistryError(f"ERR_MISSING_MANIFEST: {man_path}")
            raise RegistryError(f"ERR_MISSING_MANIFEST: {man_path}")
        man = json.loads(man_path.read_bytes())
        if man.get("role_id") != op_id:
            raise RegistryError(f"ERR_MANIFEST_BINDING: manifest role_id {man.get('role_id')!r} != {op_id!r}")
        pobj = man.get("payload_obj") or {}
        try:
            decoded_cbor_obj = decode_cbor(decode_hex(man.get("payload_cbor_hex", "")), allow_tag18=False)
        except Exception as exc:
            raise RegistryError(f"ERR_MANIFEST_BINDING: invalid payload_cbor_hex on {op_id}: {exc}") from exc
        if decoded_cbor_obj != pobj:
            raise RegistryError(f"ERR_MANIFEST_BINDING: payload_obj != decoded payload_cbor_hex on {op_id}")
        if pobj.get("declared_operator_id") != op_id:
            raise RegistryError(
                f"ERR_MANIFEST_BINDING: declared_operator_id {pobj.get('declared_operator_id')!r} != {op_id!r}"
            )
        ep = int(pobj.get("epoch", 1))
        manifest_epochs.add(ep)

        sig_fmt = man.get("sig_format", "ailee_cose")
        vcp_skid = (man.get("vcp_bundle") or {}).get("signer_key_id") if sig_fmt == "vcp_hybrid_bundle" else None
        expected_roles[op_id] = {
            "ed_raw_hex": entry["ed25519_pub_hex"],
            "pq_raw_hex": entry["mldsa65_pub_hex"],
            "sig_format": sig_fmt,
            "signer_key_id": vcp_skid,
        }
        manifests.append(man)

        if "public_bundle_dir" in entry:
            bdir_raw = op_dir / entry["public_bundle_dir"]
            if bdir_raw.is_symlink():
                raise RegistryError(f"ERR_PUBLIC_BUNDLE: symlink disallowed in public_bundle_dir {bdir_raw}")
            bdir = bdir_raw.resolve()
            if not bdir.is_dir() or op_dir.resolve() not in bdir.parents:
                raise RegistryError(f"ERR_PUBLIC_BUNDLE: invalid public_bundle_dir {bdir}")
            if (bdir / "private_audit_bundle").exists() or (bdir / "private_openings.json").exists():
                raise RegistryError(f"ERR_PUBLIC_LEAKAGE_DETECTED: private files present in {bdir}")
            res = verify_public_bundle(bdir)
            if (
                res.get("public_relationships_valid") is not True
                or res.get("private_workload_verified") is not False
                or res.get("independence_proven") is not False
                or int(res.get("canary_leaks", -1)) != 0
            ):
                raise RegistryError(f"ERR_PUBLIC_BUNDLE: verification gate failed for {op_id}")
            if rust_bin:
                proc = subprocess.run(
                    [rust_bin, "verify-public-bundle", "--bundle-dir", str(bdir)],
                    capture_output=True,
                    text=True,
                )
                if proc.returncode != 0:
                    raise RegistryError(f"ERR_RUST_PUBLIC_BUNDLE: {proc.stderr.strip()}")
                r_res = json.loads(proc.stdout)
                if (
                    r_res.get("public_relationships_valid") is not True
                    or r_res.get("private_workload_verified") is not False
                    or r_res.get("independence_proven") is not False
                    or int(r_res.get("canary_leaks", -1)) != 0
                ):
                    raise RegistryError(f"ERR_RUST_PUBLIC_BUNDLE: invalid Rust verdict for {op_id}")
            public_bundles_verified += 1

        entries.append({
            **entry,
            "dependency_manifest_sha256": sha256_hex(man_path.read_bytes()),
            "declared_manifest_summary": {
                "declared_asn": pobj.get("declared_asn"),
                "declared_provider": pobj.get("declared_provider"),
                "declared_region": pobj.get("declared_region"),
                "declared_pki_ca": pobj.get("declared_pki_ca"),
                "declared_trust_root": pobj.get("declared_trust_root"),
                "declared_runtime_lineage": pobj.get("declared_runtime_lineage"),
                "epoch": ep,
            },
        })

    # Assert raw decoded Ed25519 + ML-DSA-65 public keys are pairwise distinct across ALL operators
    assert_raw_keys_distinct(entries)

    if len(manifest_epochs) != 1:
        # Analyze each operator's manifest against its own signed epoch, then run cross-operator overlap check at common epoch
        for man in manifests:
            op_id = man["role_id"]
            op_ep = int(man["payload_obj"]["epoch"])
            single_rep = analyze_manifests(
                expected_roles={op_id: expected_roles[op_id]},
                manifests=[man],
                expected_epoch=op_ep,
            )
            validate_dependency_report_epistemics(single_rep)
            if "MISSING_OR_INVALID_MANIFEST" in single_rep["warning_codes"]:
                raise RegistryError(f"ERR_MANIFEST_SIGNATURE_INVALID: invalid signature on {op_id}")
        # For cross-operator overlap comparison normalize to common baseline epoch if epochs differ
        target_epoch = min(manifest_epochs)
        overlap_report = analyze_manifests(
            expected_roles=expected_roles,
            manifests=manifests,
            expected_epoch=target_epoch,
        )
    else:
        target_epoch = next(iter(manifest_epochs))
        overlap_report = analyze_manifests(
            expected_roles=expected_roles,
            manifests=manifests,
            expected_epoch=target_epoch,
        )
        validate_dependency_report_epistemics(overlap_report)
        if "MISSING_OR_INVALID_MANIFEST" in overlap_report["warning_codes"]:
            raise RegistryError(
                f"ERR_MANIFEST_SIGNATURE_INVALID: invalid or mismatched manifest signature: {overlap_report['warnings']}"
            )

    if rust_bin:
        with tempfile.TemporaryDirectory(prefix="ailee-reg-rust-") as td:
            req_path = Path(td) / "analyze_input.json"
            req_path.write_bytes(raw_json({
                "expected_roles": expected_roles,
                "manifests": manifests,
                "epoch": target_epoch,
            }))
            proc = subprocess.run(
                [rust_bin, "analyze-manifests", str(req_path)],
                capture_output=True,
                text=True,
            )
            if proc.returncode != 0:
                raise RegistryError(f"ERR_RUST_ANALYZE_MANIFESTS: {proc.stderr.strip()}")
            rust_rep = json.loads(proc.stdout)
            if rust_rep.get("independence_proven") is not False:
                raise RegistryError("ERR_EPISTEMIC_VIOLATION: Rust report must have independence_proven=false")
            if rust_rep.get("warning_codes") != overlap_report.get("warning_codes"):
                raise RegistryError("ERR_CROSS_IMPL_PARITY: Python and Rust manifest warning_codes diverged")

    report = {
        "schema": "ailee-operator-registry-index-v1",
        "spec_version": "v1",
        "operator_count": len(entries),
        "public_bundles_verified": public_bundles_verified,
        "independence_proven": False,
        "private_workload_verified": False,
        "epistemic_notice": EP_NOTICE,
        "operators": entries,
        "overlap_analysis": overlap_report,
    }
    if report["independence_proven"] is not False or report["private_workload_verified"] is not False:
        raise RegistryError("ERR_EPISTEMIC_VIOLATION: registry index invariants breached")
    return report


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Verify AILEE open operator registry and compute overlap warnings")
    ap.add_argument("--operators-dir", default="operators")
    ap.add_argument("--rust-bin", default=None, help="Optional path to ailee-verify binary for dual Python+Rust verification")
    ap.add_argument("--output", default=None, help="Optional output path for verified operators index JSON")
    args = ap.parse_args(argv)
    try:
        report = verify_registry(args.operators_dir, rust_bin=args.rust_bin)
    except (RegistryError, ValueError) as exc:
        sys.stderr.write(f"{exc}\n")
        return 1
    out_bytes = raw_json(report)
    if args.output:
        Path(args.output).write_bytes(out_bytes)
    sys.stdout.write(out_bytes.decode("utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
