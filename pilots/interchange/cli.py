"""Offline CLI for Phase 47B portable execution-history export and import."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .contract import InterchangeError
from .exporter import export_package
from .importer import import_package
from .store import init_recipient, inspect_peer, pin_peer, register_local_trust


def _dispatch(args: argparse.Namespace) -> dict[str, Any]:
    cmd = args.command
    if cmd == "init-recipient":
        return init_recipient(args.directory)
    if cmd == "register-local":
        return register_local_trust(args.directory, args.trust, args.trust_sha256)
    if cmd == "pin-peer":
        return pin_peer(
            args.directory,
            args.trust,
            args.trust_sha256,
            peer_label=args.peer_label,
            witness_key=args.witness_key,
            trusted_mainnet_tip=args.trusted_mainnet_tip,
            minimum_confirmations=args.minimum_confirmations,
            require_witness=args.require_witness,
            require_bitcoin=args.require_bitcoin,
        )
    if cmd == "export":
        return export_package(
            trust_path=args.trust,
            trust_sha256=args.trust_sha256,
            out_path=args.out,
            state_path=args.state,
            bundle_path=args.bundle,
            witness_path=args.witness,
            witness_key_hex=args.witness_key,
            bitcoin_anchor_path=args.bitcoin_anchor,
        )
    if cmd == "import":
        return import_package(
            directory=args.directory,
            package_path=args.package,
            peer_trust_sha256=args.peer_trust_sha256,
            history_id=args.history_id,
            verifier_bin=args.verifier_bin,
            event_index=args.event_index,
            event_digest=args.event_digest,
        )
    if cmd == "inspect":
        return inspect_peer(args.directory, args.peer_trust_sha256, args.history_id)
    raise InterchangeError("ERR_INTERCHANGE_FIELDS", f"unsupported command: {cmd}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python3 -m pilots.interchange",
        description="Phase 47B offline portable execution-history export and import.",
        allow_abbrev=False,
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init-recipient", allow_abbrev=False)
    p_init.add_argument("--directory", type=Path, required=True)

    p_local = sub.add_parser("register-local", allow_abbrev=False)
    p_local.add_argument("--directory", type=Path, required=True)
    p_local.add_argument("--trust", type=Path, required=True)
    p_local.add_argument("--trust-sha256", required=True)

    p_pin = sub.add_parser("pin-peer", allow_abbrev=False)
    p_pin.add_argument("--directory", type=Path, required=True)
    p_pin.add_argument("--trust", type=Path, required=True)
    p_pin.add_argument("--trust-sha256", required=True)
    p_pin.add_argument("--peer-label")
    p_pin.add_argument("--witness-key")
    p_pin.add_argument("--trusted-mainnet-tip")
    p_pin.add_argument("--minimum-confirmations", type=int)
    p_pin.add_argument("--require-witness", action="store_true")
    p_pin.add_argument("--require-bitcoin", action="store_true")

    p_exp = sub.add_parser("export", allow_abbrev=False)
    p_exp.add_argument("--trust", type=Path, required=True)
    p_exp.add_argument("--trust-sha256", required=True)
    source = p_exp.add_mutually_exclusive_group(required=True)
    source.add_argument("--state", type=Path)
    source.add_argument("--bundle", type=Path)
    p_exp.add_argument("--out", type=Path, required=True)
    p_exp.add_argument("--witness", type=Path)
    p_exp.add_argument("--witness-key")
    p_exp.add_argument("--bitcoin-anchor", type=Path)

    p_imp = sub.add_parser("import", allow_abbrev=False)
    p_imp.add_argument("--directory", type=Path, required=True)
    p_imp.add_argument("--package", type=Path, required=True)
    p_imp.add_argument("--peer-trust-sha256", required=True)
    p_imp.add_argument("--history-id", required=True)
    p_imp.add_argument("--verifier-bin", type=Path)
    p_imp.add_argument("--event-index", type=int)
    p_imp.add_argument("--event-digest")

    p_ins = sub.add_parser("inspect", allow_abbrev=False)
    p_ins.add_argument("--directory", type=Path, required=True)
    p_ins.add_argument("--peer-trust-sha256", required=True)
    p_ins.add_argument("--history-id", required=True)

    args = parser.parse_args(argv)
    try:
        result = _dispatch(args)
    except InterchangeError as exc:
        print(
            json.dumps({"error": exc.code, "detail": exc.detail, "local_execution_authorized": False}),
            file=sys.stderr,
        )
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
