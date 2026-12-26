"""Offline CLI for Phase 47B/47C interchange, operator tooling, and bounded transport."""

from __future__ import annotations

import argparse
import json
import os
import re
import signal
import sqlite3
import sys
import tempfile
from pathlib import Path
from typing import Any

from ailee_interop._history_v47.execution_history import operator, producer, profile as h, witness as w_mod
from ailee_interop._history_v47.runtime_execution import catalog_operator, journal, profile as catalog

from .contract import (
    MAX_WITNESS_BYTES,
    InterchangeError,
    atomic_write_new,
    decode_strict_cbor,
    is_hex,
    load_v46_trust_bytes,
    read_regular_file,
    require,
)
from .exporter import export_package
from .importer import import_package
from .store import init_recipient, inspect_peer, pin_peer, register_local_trust
from .transport import (
    DEFAULT_MAX_CONCURRENT,
    DEFAULT_RATE_LIMIT,
    DEFAULT_RATE_WINDOW_S,
    DEFAULT_TIMEOUT_S,
    ExchangeConfig,
    ExchangeServer,
    fetch_file_package,
    fetch_https_index,
    fetch_https_package,
    stage_package,
)


def _operator_provision(directory: Path, history_id: str, runtime_profile: str) -> dict[str, Any]:
    require(is_hex(history_id, 32), "ERR_INTERCHANGE_HISTORY_MISMATCH", "history_id must be 32 lowercase hex")
    require(runtime_profile in ("catalog-v1", "single-add"), "ERR_INTERCHANGE_UNKNOWN_PROFILE", "unsupported profile")
    catalog_mode = runtime_profile == "catalog-v1"
    try:
        directory.mkdir(mode=0o700)
    except FileExistsError as exc:
        raise InterchangeError("ERR_INTERCHANGE_FILE", "operator directory already exists") from exc

    roles = directory / "roles"
    prov_mod = catalog_operator if catalog_mode else operator
    info = prov_mod.provision(roles, history_id)
    trust_path = roles / "trust.cbor"
    trust_pin = info["trust_sha256"]
    scope, pol_sig = prov_mod.load_trust(trust_path, trust_pin)
    executor = producer.Executor(scope, operator.load_key(roles / "executor.key", scope.executor))
    state_path = directory / "local_state.db"
    if catalog_mode:
        journal.initialize(state_path, scope, executor, pol_sig)
    else:
        producer.initialize_store(state_path, history_id, executor, pol_sig)

    witness_dir = directory / "witness"
    wit_info = w_mod.execute(
        argparse.Namespace(command="init", directory=witness_dir, trust=trust_path, trust_sha256=trust_pin)
    )
    peer_dir = directory / "peer_store"
    rec_info = init_recipient(peer_dir)
    register_local_trust(peer_dir, trust_path, trust_pin)
    outbox_dir = directory / "outbox"
    outbox_dir.mkdir(mode=0o700)

    return {
        "history_id": history_id,
        "history_profile": "ailee-runtime-execution/operator-v1" if catalog_mode else "ailee-execution-history/operator-v1",
        "runtime_profile": runtime_profile,
        "trust_sha256": trust_pin,
        "policy_digest": info["policy_digest"],
        "witness_key": wit_info["witness_key"],
        "recipient_seal_key_id": rec_info["recipient_seal_key_id"],
        "operational_authority": False,
        "local_convenience_only": True,
        "independence_proven": False,
    }


class _CommittedOutputError(InterchangeError):
    """Dispatch succeeded, so retries must reuse the original nonce."""


def _validate_outputs(bundle: Path | None, witness: Path | None) -> None:
    require(witness is None or bundle is not None, "ERR_INTERCHANGE_FIELDS",
            "--witness-out requires --bundle-out")
    for path in (bundle, witness):
        if path is None:
            continue
        require(not path.exists() and not path.is_symlink(), "ERR_INTERCHANGE_FILE",
                "output path already exists")
        require(path.parent.is_dir() and os.access(path.parent, os.W_OK | os.X_OK),
                "ERR_INTERCHANGE_FILE", "output directory unavailable")
        # Include the sibling temporary name used by atomic_write_new.
        limit = os.pathconf(path.parent, "PC_NAME_MAX")
        require(limit < 0 or len(os.fsencode(path.name)) + len("..tmp-") + 16 <= limit,
                "ERR_INTERCHANGE_FILE", "output name too long")
    if bundle is not None and witness is not None:
        require(not (bundle.parent.samefile(witness.parent) and bundle.name == witness.name),
                "ERR_INTERCHANGE_FIELDS", "bundle and witness outputs must differ")


def _operator_run(
    *,
    directory: Path,
    trust_sha256: str,
    nonce: str,
    input_hex: str,
    module: str,
    bundle_out: Path | None,
    witness_out: Path | None,
) -> dict[str, Any]:
    require(is_hex(nonce, 32), "ERR_INTERCHANGE_FIELDS", "nonce must be 32 lowercase hex")
    require(re.fullmatch(r"[0-9a-f]{16}", input_hex) is not None, "ERR_INTERCHANGE_FIELDS", "input_hex must be 16 lowercase hex")
    require(module in ("add", "mul"), "ERR_INTERCHANGE_ARTIFACT_MISMATCH", "module must be add or mul")
    roles = directory / "roles"
    trust_path = roles / "trust.cbor"
    trust_raw = read_regular_file(trust_path, 1024)
    scope, catalog_mode, history_profile, _, _ = load_v46_trust_bytes(trust_raw, trust_sha256)
    require(catalog_mode or module == "add", "ERR_INTERCHANGE_ARTIFACT_MISMATCH", "single-add profile permits only add")

    _validate_outputs(bundle_out, witness_out)
    witness_dir = directory / "witness"
    if witness_out is not None:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        wit_priv = read_regular_file(witness_dir / "witness.key", 32, secret=True)
        require(len(wit_priv) == 32, "ERR_INTERCHANGE_FILE", "invalid witness key length")
        wit_hex = Ed25519PrivateKey.from_private_bytes(wit_priv).public_key().public_bytes_raw().hex()

    data = bytes.fromhex(input_hex)
    try:
        executor = producer.Executor(scope, operator.load_key(roles / "executor.key", scope.executor))
        if catalog_mode:
            mod = catalog.ADD if module == "add" else catalog.MUL
            grant = catalog_operator.issue(scope, roles / "issuer.key", nonce, data, mod.digest)
            bundle_raw = journal.dispatch(directory / "local_state.db", grant, executor)
        else:
            grant = operator.issue(scope, roles / "issuer.key", nonce, data)
            bundle_raw = producer.dispatch(directory / "local_state.db", scope.history_id, grant, executor)
    except h.PilotError as exc:
        raise InterchangeError(str(exc), "local operator execution failed") from exc

    # A concurrent filesystem change or I/O failure can still occur after
    # validation. Distinguish publication failure from rejected dispatch.
    witness_digest = None
    try:
        bundle = decode_strict_cbor(
            bundle_raw, max_bytes=h.MAX_BYTES, max_array_items=h.MAX_EVENTS, max_map_entries=16
        )
        if bundle_out is not None:
            atomic_write_new(bundle_out, bundle_raw)
        if witness_out is not None:
            # Keep the frozen witness implementation intact and publish its
            # output with the same exclusive, synced writer as the bundle.
            with tempfile.TemporaryDirectory(prefix="ailee-witness-") as temp:
                signed = Path(temp) / "witness.sig"
                wit_res = w_mod.execute(
                    argparse.Namespace(
                        command="sign", directory=witness_dir, trust=trust_path,
                        trust_sha256=trust_sha256, witness_key=wit_hex,
                        bundle=bundle_out, out=signed,
                    )
                )
                atomic_write_new(witness_out, read_regular_file(signed, MAX_WITNESS_BYTES))
                witness_digest = wit_res["checkpoint_digest"]
    except (InterchangeError, h.PilotError, OSError, sqlite3.Error) as exc:
        code = "ERR_INTERCHANGE_FILE"
        if isinstance(exc, InterchangeError):
            code = exc.code
        elif isinstance(exc, h.PilotError):
            code = str(exc)
        raise _CommittedOutputError(
            code, "execution committed, check outputs and retry with the same nonce"
        ) from exc

    return {
        "history_id": scope.history_id,
        "history_profile": history_profile,
        "module": module,
        "count": len(bundle["events"]),
        "head": bundle["head"].hex(),
        "reported_output_hex": bundle["events"][-1]["receipt"]["output"].hex(),
        "witness_checkpoint_digest": witness_digest,
        "execution_verified": False,
        "operational_authority": False,
    }


def _serve_transport(args: argparse.Namespace) -> dict[str, Any]:
    config = ExchangeConfig(
        host=args.host,
        port=args.port,
        outbox_dir=args.outbox_dir,
        server_cert=args.server_cert,
        server_key=args.server_key,
        client_ca=args.client_ca,
        allowed_client_spki_sha256=tuple(args.allowed_client_spki_sha256 or ()),
        bearer_token_file=args.bearer_token_file,
        request_timeout_s=args.request_timeout,
        rate_limit_requests=args.rate_limit_requests,
        rate_limit_window_s=args.rate_limit_window,
        max_concurrent=args.max_concurrent,
        enabled=args.enable_transport,
    )
    server = ExchangeServer(config)

    def _stop(*_: Any) -> None:
        server.shutdown()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    bound_host, bound_port = server.server_address[:2]
    print(
        json.dumps(
            {"serving": True, "host": str(bound_host), "port": int(bound_port), "tls": "1.3-mtls"},
            sort_keys=True,
        ),
        flush=True,
    )
    try:
        server.serve_forever(poll_interval=0.2)
    finally:
        server.server_close()
    return {"stopped": True}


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
    if cmd == "operator-provision":
        return _operator_provision(args.directory, args.history_id, args.profile)
    if cmd == "operator-run":
        return _operator_run(
            directory=args.directory,
            trust_sha256=args.trust_sha256,
            nonce=args.nonce,
            input_hex=args.input_hex,
            module=args.module,
            bundle_out=args.bundle_out,
            witness_out=args.witness_out,
        )
    if cmd == "transport-stage":
        return stage_package(outbox_dir=args.outbox_dir, package_path=args.package)
    if cmd == "transport-fetch-file":
        return fetch_file_package(
            source_dir=args.source_dir,
            package_sha256=args.package_sha256,
            out_path=args.out,
        )
    if cmd == "transport-serve":
        return _serve_transport(args)
    if cmd == "transport-fetch-https":
        return fetch_https_package(
            endpoint=args.endpoint,
            package_sha256=args.package_sha256,
            out_path=args.out,
            ca_cert=args.ca_cert,
            client_cert=args.client_cert,
            client_key=args.client_key,
            server_spki_sha256=args.server_spki_sha256,
            bearer_token_file=args.bearer_token_file,
            connect_timeout_s=args.connect_timeout,
            read_timeout_s=args.read_timeout,
            max_retries=args.max_retries,
            retry_backoff_s=args.retry_backoff,
        )
    if cmd == "transport-index-https":
        return fetch_https_index(
            endpoint=args.endpoint,
            ca_cert=args.ca_cert,
            client_cert=args.client_cert,
            client_key=args.client_key,
            server_spki_sha256=args.server_spki_sha256,
            bearer_token_file=args.bearer_token_file,
            connect_timeout_s=args.connect_timeout,
            read_timeout_s=args.read_timeout,
            max_retries=args.max_retries,
            retry_backoff_s=args.retry_backoff,
        )
    raise InterchangeError("ERR_INTERCHANGE_FIELDS", f"unsupported command: {cmd}")


def _add_https_client_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--ca-cert", type=Path, required=True)
    parser.add_argument("--client-cert", type=Path, required=True)
    parser.add_argument("--client-key", type=Path, required=True)
    parser.add_argument("--server-spki-sha256")
    parser.add_argument("--bearer-token-file", type=Path)
    parser.add_argument("--connect-timeout", type=float, default=DEFAULT_TIMEOUT_S)
    parser.add_argument("--read-timeout", type=float, default=DEFAULT_TIMEOUT_S)
    parser.add_argument("--max-retries", type=int, default=0)
    parser.add_argument("--retry-backoff", type=float, default=0.1)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ailee-interop history",
        description="Phase 47B/47C offline interchange, operator tooling, and bounded peer transport.",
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

    p_op = sub.add_parser("operator-provision", allow_abbrev=False)
    p_op.add_argument("--directory", type=Path, required=True)
    p_op.add_argument("--history-id", required=True)
    p_op.add_argument("--profile", choices=("catalog-v1", "single-add"), default="catalog-v1")

    p_run = sub.add_parser("operator-run", allow_abbrev=False)
    p_run.add_argument("--directory", type=Path, required=True)
    p_run.add_argument("--trust-sha256", required=True)
    p_run.add_argument("--nonce", required=True)
    p_run.add_argument("--input-hex", required=True)
    p_run.add_argument("--module", choices=("add", "mul"), default="add")
    p_run.add_argument("--bundle-out", type=Path)
    p_run.add_argument("--witness-out", type=Path)

    p_stage = sub.add_parser("transport-stage", allow_abbrev=False)
    p_stage.add_argument("--outbox-dir", type=Path, required=True)
    p_stage.add_argument("--package", type=Path, required=True)

    p_ff = sub.add_parser("transport-fetch-file", allow_abbrev=False)
    p_ff.add_argument("--source-dir", type=Path, required=True)
    p_ff.add_argument("--package-sha256", required=True)
    p_ff.add_argument("--out", type=Path, required=True)

    p_srv = sub.add_parser("transport-serve", allow_abbrev=False)
    p_srv.add_argument("--enable-transport", action="store_true")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=0)
    p_srv.add_argument("--outbox-dir", type=Path, required=True)
    p_srv.add_argument("--server-cert", type=Path, required=True)
    p_srv.add_argument("--server-key", type=Path, required=True)
    p_srv.add_argument("--client-ca", type=Path, required=True)
    p_srv.add_argument("--allowed-client-spki-sha256", action="append", default=[])
    p_srv.add_argument("--bearer-token-file", type=Path)
    p_srv.add_argument("--request-timeout", type=float, default=DEFAULT_TIMEOUT_S)
    p_srv.add_argument("--rate-limit-requests", type=int, default=DEFAULT_RATE_LIMIT)
    p_srv.add_argument("--rate-limit-window", type=float, default=DEFAULT_RATE_WINDOW_S)
    p_srv.add_argument("--max-concurrent", type=int, default=DEFAULT_MAX_CONCURRENT)

    p_fh = sub.add_parser("transport-fetch-https", allow_abbrev=False)
    _add_https_client_args(p_fh)
    p_fh.add_argument("--package-sha256", required=True)
    p_fh.add_argument("--out", type=Path, required=True)

    p_idx = sub.add_parser("transport-index-https", allow_abbrev=False)
    _add_https_client_args(p_idx)

    args = parser.parse_args(argv)
    try:
        result = _dispatch(args)
    except InterchangeError as exc:
        error = {"error": exc.code, "detail": exc.detail, "local_execution_authorized": False}
        if isinstance(exc, _CommittedOutputError):
            error["execution_committed"] = True
        print(json.dumps(error), file=sys.stderr)
        return 1
    except FileNotFoundError:
        print(
            json.dumps({"error": "ERR_INTERCHANGE_FILE", "detail": "missing path", "local_execution_authorized": False}),
            file=sys.stderr,
        )
        return 1
    except (OSError, ValueError, sqlite3.Error):
        print(
            json.dumps({"error": "ERR_INTERCHANGE_FILE", "detail": "operation failed", "local_execution_authorized": False}),
            file=sys.stderr,
        )
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
