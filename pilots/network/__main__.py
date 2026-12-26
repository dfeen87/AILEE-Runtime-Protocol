"""Minimal local operator CLI for Phase 48B (`python3 -B -m pilots.network`).

Setup, offline validation, explicit start/stop/status (outbox-only transport
server only), and controlled immutable offline signing handoff.
No daemon, scheduler, remote-signing endpoint, or peer execution authority.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

if __name__ == "__main__":
    from ._sdk import isolated_sdk
    try:
        _runtime = isolated_sdk()
    except (OSError, ValueError, ImportError):
        print(json.dumps({"error": "ERR_OP_BINARY_HASH", "local_execution_authorized": False,
                          "operational_authority": False}), file=sys.stderr)
        sys.exit(1)

from .components import (
    BLOCKED_STATUS,
    OperatorError,
    init_producer,
    init_relying,
    init_server,
    init_witness,
    set_enabled,
    validate_component,
    validate_lab,
    verify_artifacts,
)
from .handoff import prepare_handoff, sign_handoff, verify_handoff_response
from .lifecycle import start_component, status_component, stop_component


def _parse_kv_path(items: list[str], label: str) -> dict[str, Path]:
    out: dict[str, Path] = {}
    for item in items:
        key, sep, raw_path = item.partition("=")
        if sep != "=" or not key or not raw_path or key in out:
            raise OperatorError("ERR_OP_CONFIG", f"invalid or duplicate {label} mapping")
        out[key] = Path(raw_path)
    return out


def _parse_kv_str(items: list[str], label: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in items:
        key, sep, val = item.partition("=")
        if sep != "=" or not key or not val or key in out:
            raise OperatorError("ERR_OP_CONFIG", f"invalid or duplicate {label} mapping")
        out[key] = val
    return out


def _parse_local_trusts(items: list[str]) -> list[tuple[Path, str]]:
    out: list[tuple[Path, str]] = []
    for item in items:
        raw_path, sep, pin = item.partition("=")
        if sep != "=" or not raw_path or not pin:
            raise OperatorError("ERR_OP_CONFIG", "invalid --local-trust PATH=SHA256 mapping")
        out.append((Path(raw_path), pin))
    return out


def _dispatch(args: argparse.Namespace) -> dict[str, Any]:
    cmd = args.command
    if cmd == "verify-artifacts":
        return verify_artifacts(
            interop_bin=args.interop_bin,
            interop_sha256=args.interop_sha256,
            interop_record_sha256=args.interop_record_sha256,
            verifier_bin=args.verifier_bin,
            verifier_sha256=args.verifier_sha256,
            node_bin=args.node_bin,
            node_sha256=args.node_sha256,
        )
    if cmd == "init-producer":
        return init_producer(
            directory=args.directory,
            offline_root_dir=args.offline_root_dir,
            node_id=args.node_id,
            history_id=args.history_id,
            runtime_profile=args.profile,
            interop_bin=args.interop_bin,
            interop_sha256=args.interop_sha256,
            verifier_bin=args.verifier_bin,
            verifier_sha256=args.verifier_sha256,
            node_bin=args.node_bin,
            node_sha256=args.node_sha256,
        )
    if cmd == "init-server":
        return init_server(
            directory=args.directory,
            node_id=args.node_id,
            endpoint=args.endpoint,
            server_ca=args.server_ca,
            client_ca=args.client_ca,
            server_cert=args.server_cert,
            server_key=args.server_key,
            server_ca_sha256=args.server_ca_sha256,
            client_ca_sha256=args.client_ca_sha256,
            server_spki_sha256=args.server_spki_sha256,
            client_spki_sha256=args.client_spki_sha256,
            interop_bin=args.interop_bin,
            interop_sha256=args.interop_sha256,
            bearer_token_file=args.bearer_token_file,
        )
    if cmd == "init-witness":
        return init_witness(
            directory=args.directory,
            node_id=args.node_id,
            peer_id=args.peer_id,
            trust_path=args.trust,
            trust_sha256=args.trust_sha256,
            verifier_bin=args.verifier_bin,
            verifier_sha256=args.verifier_sha256,
        )
    if cmd == "init-relying":
        trust_paths = _parse_kv_path(args.peer_trust, "--peer-trust")
        witness_keys = _parse_kv_str(args.peer_witness_key, "--peer-witness-key")
        srv_cas = _parse_kv_path(args.peer_server_ca, "--peer-server-ca")
        cli_cas = _parse_kv_path(args.peer_client_ca, "--peer-client-ca")
        cli_certs = _parse_kv_path(args.peer_client_cert, "--peer-client-cert")
        cli_keys = _parse_kv_path(args.peer_client_key, "--peer-client-key")
        bearers = _parse_kv_path(args.peer_bearer_token, "--peer-bearer-token") if args.peer_bearer_token else {}
        if not (set(srv_cas) == set(cli_cas) == set(cli_certs) == set(cli_keys)):
            raise OperatorError("ERR_OP_CONFIG", "per-peer TLS file sets must match")
        tls_inputs: dict[str, dict[str, Path]] = {}
        for pid in srv_cas:
            entry: dict[str, Path] = {
                "server_ca": srv_cas[pid],
                "client_ca": cli_cas[pid],
                "client_cert": cli_certs[pid],
                "client_key": cli_keys[pid],
            }
            if pid in bearers:
                entry["bearer_token_file"] = bearers[pid]
            tls_inputs[pid] = entry
        return init_relying(
            directory=args.directory,
            topology_path=args.topology,
            trust_paths=trust_paths,
            witness_keys=witness_keys,
            tls_inputs=tls_inputs,
            interop_bin=args.interop_bin,
            interop_sha256=args.interop_sha256,
            verifier_bin=args.verifier_bin,
            verifier_sha256=args.verifier_sha256,
            local_trusts=_parse_local_trusts(args.local_trust or []),
        )
    if cmd == "validate":
        return validate_component(
            args.directory,
            expected_role=args.role,
            check_binaries=not args.skip_binary_check,
        )
    if cmd == "validate-lab":
        return validate_lab(
            producer_a=args.producer_a,
            server_a=args.server_a,
            producer_b=args.producer_b,
            server_b=args.server_b,
            witness_a=args.witness_a,
            witness_b=args.witness_b,
            relying=args.relying,
            offline_root_a=args.offline_root_a,
            offline_root_b=args.offline_root_b,
            check_binaries=not args.skip_binary_check,
        )
    if cmd == "set-enabled":
        return set_enabled(
            args.directory,
            enabled=args.enabled == "true",
            expected_generation=args.expected_generation,
            reason=args.reason,
            expected_config_sha256=args.expected_config_sha256,
        )
    if cmd == "start":
        return start_component(
            args.directory,
            authorize_start=args.authorize_start,
            expected_generation=args.expected_generation,
        )
    if cmd == "stop":
        return stop_component(args.directory)
    if cmd == "status":
        return status_component(args.directory, check_binaries=not args.skip_binary_check)
    if cmd == "handoff-prepare":
        return prepare_handoff(args.directory, bundle_path=args.bundle, out_dir=args.out_dir)
    if cmd == "handoff-sign":
        return sign_handoff(
            args.directory,
            handoff_dir=args.handoff_dir,
            out_dir=args.out_dir,
            previous_checkpoint=args.previous_checkpoint,
            previous_digest=args.previous_digest,
        )
    if cmd == "handoff-verify-response":
        return verify_handoff_response(
            args.directory,
            handoff_dir=args.handoff_dir,
            response_dir=args.response_dir,
            expected_witness_key=args.witness_key,
        )
    raise OperatorError("ERR_OP_CONFIG", f"unsupported command: {cmd}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python3 -m pilots.network", description=__doc__, allow_abbrev=False)
    sub = parser.add_subparsers(dest="command", required=True)

    p_art = sub.add_parser("verify-artifacts", allow_abbrev=False)
    p_art.add_argument("--interop-bin")
    p_art.add_argument("--interop-sha256")
    p_art.add_argument("--interop-record-sha256")
    p_art.add_argument("--verifier-bin")
    p_art.add_argument("--verifier-sha256")
    p_art.add_argument("--node-bin")
    p_art.add_argument("--node-sha256")

    p_prod = sub.add_parser("init-producer", allow_abbrev=False)
    p_prod.add_argument("--directory", type=Path, required=True)
    p_prod.add_argument("--offline-root-dir", type=Path, required=True)
    p_prod.add_argument("--node-id", required=True)
    p_prod.add_argument("--history-id", required=True)
    p_prod.add_argument("--profile", choices=("catalog-v1", "single-add"), default="catalog-v1")
    p_prod.add_argument("--interop-bin", required=True)
    p_prod.add_argument("--interop-sha256", required=True)
    p_prod.add_argument("--verifier-bin", required=True)
    p_prod.add_argument("--verifier-sha256", required=True)
    p_prod.add_argument("--node-bin", required=True)
    p_prod.add_argument("--node-sha256", required=True)

    p_srv = sub.add_parser("init-server", allow_abbrev=False)
    p_srv.add_argument("--directory", type=Path, required=True)
    p_srv.add_argument("--node-id", required=True)
    p_srv.add_argument("--endpoint", required=True)
    p_srv.add_argument("--server-ca", type=Path, required=True)
    p_srv.add_argument("--client-ca", type=Path, required=True)
    p_srv.add_argument("--server-cert", type=Path, required=True)
    p_srv.add_argument("--server-key", type=Path, required=True)
    p_srv.add_argument("--server-ca-sha256", required=True)
    p_srv.add_argument("--client-ca-sha256", required=True)
    p_srv.add_argument("--server-spki-sha256", required=True)
    p_srv.add_argument("--client-spki-sha256", required=True)
    p_srv.add_argument("--bearer-token-file", type=Path)
    p_srv.add_argument("--interop-bin", required=True)
    p_srv.add_argument("--interop-sha256", required=True)

    p_wit = sub.add_parser("init-witness", allow_abbrev=False)
    p_wit.add_argument("--directory", type=Path, required=True)
    p_wit.add_argument("--node-id", required=True)
    p_wit.add_argument("--peer-id", required=True)
    p_wit.add_argument("--trust", type=Path, required=True)
    p_wit.add_argument("--trust-sha256", required=True)
    p_wit.add_argument("--verifier-bin", required=True)
    p_wit.add_argument("--verifier-sha256", required=True)

    p_rel = sub.add_parser("init-relying", allow_abbrev=False)
    p_rel.add_argument("--directory", type=Path, required=True)
    p_rel.add_argument("--topology", type=Path, required=True)
    p_rel.add_argument("--peer-trust", action="append", required=True, help="PEER=PATH")
    p_rel.add_argument("--peer-witness-key", action="append", required=True, help="PEER=HEX")
    p_rel.add_argument("--peer-server-ca", action="append", required=True, help="PEER=PATH")
    p_rel.add_argument("--peer-client-ca", action="append", required=True, help="PEER=PATH")
    p_rel.add_argument("--peer-client-cert", action="append", required=True, help="PEER=PATH")
    p_rel.add_argument("--peer-client-key", action="append", required=True, help="PEER=PATH")
    p_rel.add_argument("--peer-bearer-token", action="append", default=[], help="PEER=PATH")
    p_rel.add_argument("--local-trust", action="append", default=[], help="PATH=SHA256")
    p_rel.add_argument("--interop-bin", required=True)
    p_rel.add_argument("--interop-sha256", required=True)
    p_rel.add_argument("--verifier-bin", required=True)
    p_rel.add_argument("--verifier-sha256", required=True)

    p_val = sub.add_parser("validate", allow_abbrev=False)
    p_val.add_argument("--directory", type=Path, required=True)
    p_val.add_argument("--role", choices=("producer", "server", "witness", "relying"))
    p_val.add_argument("--skip-binary-check", action="store_true")

    p_lab = sub.add_parser("validate-lab", allow_abbrev=False)
    p_lab.add_argument("--producer-a", type=Path, required=True)
    p_lab.add_argument("--server-a", type=Path, required=True)
    p_lab.add_argument("--producer-b", type=Path, required=True)
    p_lab.add_argument("--server-b", type=Path, required=True)
    p_lab.add_argument("--witness-a", type=Path, required=True)
    p_lab.add_argument("--witness-b", type=Path, required=True)
    p_lab.add_argument("--relying", type=Path, required=True)
    p_lab.add_argument("--offline-root-a", type=Path)
    p_lab.add_argument("--offline-root-b", type=Path)
    p_lab.add_argument("--skip-binary-check", action="store_true")

    p_en = sub.add_parser("set-enabled", allow_abbrev=False)
    p_en.add_argument("--directory", type=Path, required=True)
    p_en.add_argument("--enabled", choices=("true", "false"), required=True)
    p_en.add_argument("--expected-generation", type=int, required=True)
    p_en.add_argument("--expected-config-sha256")
    p_en.add_argument("--reason", required=True)

    p_start = sub.add_parser("start", allow_abbrev=False)
    p_start.add_argument("--directory", type=Path, required=True)
    p_start.add_argument("--authorize-start", action="store_true")
    p_start.add_argument("--expected-generation", type=int, required=True)

    p_stop = sub.add_parser("stop", allow_abbrev=False)
    p_stop.add_argument("--directory", type=Path, required=True)

    p_stat = sub.add_parser("status", allow_abbrev=False)
    p_stat.add_argument("--directory", type=Path, required=True)
    p_stat.add_argument("--skip-binary-check", action="store_true")

    p_hp = sub.add_parser("handoff-prepare", allow_abbrev=False)
    p_hp.add_argument("--directory", type=Path, required=True)
    p_hp.add_argument("--bundle", type=Path, required=True)
    p_hp.add_argument("--out-dir", type=Path, required=True)

    p_hs = sub.add_parser("handoff-sign", allow_abbrev=False)
    p_hs.add_argument("--directory", type=Path, required=True)
    p_hs.add_argument("--handoff-dir", type=Path, required=True)
    p_hs.add_argument("--out-dir", type=Path, required=True)
    p_hs.add_argument("--previous-checkpoint", type=Path)
    p_hs.add_argument("--previous-digest")

    p_hv = sub.add_parser("handoff-verify-response", allow_abbrev=False)
    p_hv.add_argument("--directory", type=Path, required=True)
    p_hv.add_argument("--handoff-dir", type=Path, required=True)
    p_hv.add_argument("--response-dir", type=Path, required=True)
    p_hv.add_argument("--witness-key", required=True)

    args = parser.parse_args(argv)
    try:
        result = _dispatch(args)
    except (OSError, OperatorError) as exc:
        if isinstance(exc, OSError):
            exc = OperatorError("ERR_OP_IO", "operation interrupted, inspect durable state")
        print(
            json.dumps(
                {
                    "error": exc.code,
                    "detail": exc.detail,
                    **BLOCKED_STATUS,
                    "local_execution_authorized": False,
                    "operational_authority": False,
                },
                sort_keys=True,
            ),
            file=sys.stderr,
        )
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
