"""Operator CLI (`ailee-interop`) for keygen, wire checks, public graph audits, and conformance."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import shlex
import sys
from typing import Sequence

from ailee_interop import __version__

from ailee_interop.conformance import run_conformance_suite
from ailee_interop.crypto import decode_hex, generate_role_keys, raw_json, save_role_keys
from ailee_interop.graph import (
    analyze_manifests,
    validate_dependency_report_epistemics,
    verify_opening,
    verify_public_bundle,
)
from ailee_interop.transport import generate_mtls_identity, verify_wire_frame_message


def _cmd_keygen(args: argparse.Namespace) -> int:
    out_dir = Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    kp = generate_role_keys(args.role, deterministic_label=args.deterministic_label)
    save_role_keys(out_dir / f"{args.role}.keys.json", kp)

    ca_dir = out_dir / "certs"
    if args.ca_cert and args.ca_key:
        ca_cert_path, ca_key_path = Path(args.ca_cert), Path(args.ca_key)
    else:
        ca_info = generate_mtls_identity(ca_dir, "ca", common_name=f"ailee-ca-{args.role}", is_ca=True)
        ca_cert_path, ca_key_path = Path(ca_info["cert_path"]), Path(ca_info["key_path"])

    san_ips = tuple(args.san_ip) if args.san_ip else ("127.0.0.1",)
    tls_info = generate_mtls_identity(
        ca_dir,
        args.role,
        common_name=args.node_id,
        san_ips=san_ips,
        ca_cert_path=ca_cert_path,
        ca_key_path=ca_key_path,
        is_ca=False,
    )
    pub_meta = kp.public_metadata()
    allowlist_entry = {
        "node_id": args.node_id,
        "protocol_version": args.protocol_version,
        "profile_id": args.profile_id,
        "tls_cert_sha256": tls_info["cert_sha256"],
        "tls_spki_sha256": tls_info["spki_sha256"],
        "ed25519_pub_hex": pub_meta["ed_raw_hex"],
        "mldsa65_pub_hex": pub_meta["pq_raw_hex"],
        "ed_cose_key_hex": pub_meta["ed"],
        "pq_cose_key_hex": pub_meta["pq"],
    }
    (out_dir / f"{args.role}.allowlist-entry.json").write_bytes(raw_json(allowlist_entry))
    sys.stdout.write(
        json.dumps(
            {
                "role": args.role,
                "node_id": args.node_id,
                "keys_file": str(out_dir / f"{args.role}.keys.json"),
                "tls_cert": tls_info["cert_path"],
                "tls_key": tls_info["key_path"],
                "ca_cert": str(ca_cert_path),
                "tls_spki_sha256": tls_info["spki_sha256"],
                "allowlist_entry": allowlist_entry,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )
    return 0


def _cmd_verify_wire(args: argparse.Namespace) -> int:
    frame_bytes = decode_hex(Path(args.frame_hex_file).read_text(encoding="utf-8").strip()) if args.frame_hex_file else Path(args.frame_bin).read_bytes()
    allowlist = json.loads(Path(args.allowlist).read_bytes())
    res = verify_wire_frame_message(
        frame_bytes,
        allowlist=allowlist,
        expected_protocol_version=args.protocol_version,
        min_epoch=args.min_epoch,
    )
    out = {
        "verified": res["verified"],
        "pre_auth_reject": res["pre_auth_reject"],
        "msg_type": res.get("msg_type"),
        "protocol_version": res.get("protocol_version"),
        "profile_id": res.get("profile_id"),
        "sender_node_id": res.get("sender_node_id"),
        "epoch": res.get("epoch"),
    }
    sys.stdout.write(json.dumps(out, indent=2, sort_keys=True) + "\n")
    return 0


def _cmd_verify_public_bundle(args: argparse.Namespace) -> int:
    canaries = []
    if args.canaries_file:
        canaries = [x for x in Path(args.canaries_file).read_text(encoding="utf-8").splitlines() if x.strip()]
    res = verify_public_bundle(args.bundle_dir, forbidden_canaries=canaries or None)
    sys.stdout.write(json.dumps(res, indent=2, sort_keys=True) + "\n")
    return 0


def _cmd_verify_opening(args: argparse.Namespace) -> int:
    pub_graph = json.loads(Path(args.public_graph).read_bytes())
    pub_ctx = json.loads(Path(args.public_context).read_bytes())
    opening = json.loads(Path(args.opening).read_bytes())
    priv_ctx = json.loads(Path(args.private_keys_context).read_bytes()) if args.private_keys_context else None
    res = verify_opening(pub_graph, pub_ctx, opening, private_keys_ctx=priv_ctx)
    sys.stdout.write(json.dumps(res, indent=2, sort_keys=True) + "\n")
    return 0


def _cmd_analyze_manifests(args: argparse.Namespace) -> int:
    data = json.loads(Path(args.input).read_bytes())
    if "reports" in data:
        # Analyze multiple batches / manifests
        reports = []
        for item in data["reports"]:
            rep = analyze_manifests(
                expected_roles=item["expected_roles"],
                manifests=item["manifests"],
                expected_epoch=int(item["epoch"]),
                observed_rounds=item.get("observed_rounds"),
                observed_endpoint_prefixes=item.get("observed_endpoint_prefixes"),
            )
            validate_dependency_report_epistemics(rep)
            reports.append(rep)
        out = {
            "reports": reports,
            "independence_proven": False,
        }
    else:
        out = analyze_manifests(
            expected_roles=data["expected_roles"],
            manifests=data["manifests"],
            expected_epoch=int(data["epoch"]),
            observed_rounds=data.get("observed_rounds"),
            observed_endpoint_prefixes=data.get("observed_endpoint_prefixes"),
        )
        validate_dependency_report_epistemics(out)
    sys.stdout.write(json.dumps(out, indent=2, sort_keys=True) + "\n")
    return 0


def _cmd_conformance(args: argparse.Namespace) -> int:
    target = shlex.split(args.target_cmd) if args.target_cmd else None
    report = run_conformance_suite(args.conformance_dir, target_cmd=target)
    if args.output:
        Path(args.output).write_bytes(raw_json(report))
    summary = {k: v for k, v in report.items() if k != "results"}
    summary["layers"] = sorted({r["layer"] for r in report["results"]})
    sys.stdout.write(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="ailee-interop", description="AILEE Protocol v1 Interoperability CLI")
    ap.add_argument("--version", action="version", version=f"ailee-interop {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("history", help="Bounded v47 history interchange and operator tooling (POSIX)")

    p_kg = sub.add_parser("keygen", help="Generate isolated Ed25519 + ML-DSA-65 + mTLS 1.3 role keys")
    p_kg.add_argument("--role", required=True)
    p_kg.add_argument("--node-id", required=True)
    p_kg.add_argument("--out-dir", required=True)
    p_kg.add_argument("--protocol-version", default="ailee-vcp-wire/42b-v1")
    p_kg.add_argument("--profile-id", default="ailee-hybrid-ed25519-mldsa65-v1")
    p_kg.add_argument("--san-ip", action="append", default=[])
    p_kg.add_argument("--ca-cert", default=None)
    p_kg.add_argument("--ca-key", default=None)
    p_kg.add_argument("--deterministic-label", default=None)
    p_kg.set_defaults(func=_cmd_keygen)

    p_vw = sub.add_parser("verify-wire", help="Verify framed CBOR + dual-profile wire message")
    grp = p_vw.add_mutually_exclusive_group(required=True)
    grp.add_argument("--frame-bin")
    grp.add_argument("--frame-hex-file")
    p_vw.add_argument("--allowlist", required=True)
    p_vw.add_argument("--protocol-version", default=None)
    p_vw.add_argument("--min-epoch", type=int, default=1)
    p_vw.set_defaults(func=_cmd_verify_wire)

    p_vp = sub.add_parser("verify-public-bundle", help="Verify public evidence bundle offline")
    p_vp.add_argument("--bundle-dir", required=True)
    p_vp.add_argument("--canaries-file", default=None)
    p_vp.set_defaults(func=_cmd_verify_public_bundle)

    p_vo = sub.add_parser("verify-opening", help="Verify selective or full authorized opening")
    p_vo.add_argument("--public-graph", required=True)
    p_vo.add_argument("--public-context", required=True)
    p_vo.add_argument("--opening", required=True)
    p_vo.add_argument("--private-keys-context", default=None)
    p_vo.set_defaults(func=_cmd_verify_opening)

    p_am = sub.add_parser("analyze-manifests", help="Verify signed DependencyManifests and emit overlap warnings")
    p_am.add_argument("--input", required=True)
    p_am.set_defaults(func=_cmd_analyze_manifests)

    p_cf = sub.add_parser("conformance", help="Run frozen conformance/v1 fixture suite")
    p_cf.add_argument("--conformance-dir", required=True)
    p_cf.add_argument("--target-cmd", default=None)
    p_cf.add_argument("--output", default=None)
    p_cf.set_defaults(func=_cmd_conformance)

    return ap


def main(argv: Sequence[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    if arguments and arguments[0] == "history":
        if sys.platform == "win32":
            sys.stderr.write("History interchange requires a POSIX platform.\n")
            return 1
        from ._history_v47.interchange.cli import main as history_main
        return history_main(arguments[1:])
    parser = build_parser()
    args = parser.parse_args(arguments)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
