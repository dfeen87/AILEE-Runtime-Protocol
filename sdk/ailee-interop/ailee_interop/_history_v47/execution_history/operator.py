"""Explicit offline operator commands for the synthetic Wasm pilot."""

from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
import stat
import sys
from pathlib import Path

from ailee_interop.cbor import encode_cbor
from ailee_interop.crypto import sha256_bytes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import producer
from .profile import (
    MAX_BYTES,
    PilotError,
    Scope,
    canonical,
    digest,
    fields,
    identifier,
    message,
    policy,
    request,
    require,
    verify,
)

TRUST_VERSION = "ailee-operator-trust/1"


def write_new(path: Path, raw: bytes) -> None:
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def read_file(path: Path, limit: int, *, secret: bool = False) -> bytes:
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
    with os.fdopen(os.open(path, flags), "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_size <= limit, "INVALID_FILE")
        if secret:
            require(
                info.st_uid == os.getuid() and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600,
                "UNSAFE_KEY_FILE",
            )
        raw = stream.read(limit + 1)
        require(len(raw) == info.st_size, "INVALID_FILE")
        return raw


def load_key(path: Path, pin: bytes) -> Ed25519PrivateKey:
    raw = read_file(path, 32, secret=True)
    require(len(raw) == 32, "INVALID_KEY")
    key = Ed25519PrivateKey.from_private_bytes(raw)
    require(key.public_key().public_bytes_raw() == pin, "ROLE_KEY_MISMATCH")
    return key


def generate_key(directory: Path, role: str) -> Ed25519PrivateKey:
    key = Ed25519PrivateKey.generate()
    write_new(directory / f"{role}.key", key.private_bytes_raw())
    return key


def provision(directory: Path, history_id: str) -> dict:
    identifier(history_id)
    directory.mkdir(mode=0o700)
    root, issuer, executor = (generate_key(directory, name) for name in ("root", "issuer", "executor"))
    scope = Scope(
        root.public_key().public_bytes_raw(),
        issuer.public_key().public_bytes_raw(),
        executor.public_key().public_bytes_raw(),
        history_id,
    )
    body = policy(scope)
    pins = {
        "version": TRUST_VERSION,
        "history_id": history_id,
        "root": scope.root,
        "issuer": scope.issuer,
        "executor": scope.executor,
        "policy_digest": digest("policy", body),
        "policy_signature": root.sign(message("policy", body)),
    }
    raw = encode_cbor(pins)
    write_new(directory / "trust.cbor", raw)
    return {
        "history_id": history_id,
        "trust_sha256": sha256_bytes(raw).hex(),
        "policy_digest": pins["policy_digest"].hex(),
    }


def verify_trust_pins(pins: dict, expected_version: str, policy_fn) -> tuple[Scope, bytes]:
    fields(pins, "version", "history_id", "root", "issuer", "executor", "policy_digest", "policy_signature")
    require(pins["version"] == expected_version, "UNTRUSTED_POLICY")
    scope = Scope(pins["root"], pins["issuer"], pins["executor"], identifier(pins["history_id"]))
    body = policy_fn(scope)
    require(pins["policy_digest"] == digest("policy", body), "UNTRUSTED_POLICY")
    verify(scope.root, "policy", body, pins["policy_signature"])
    return scope, pins["policy_signature"]


def load_trust(path: Path, expected_hash: str) -> tuple[Scope, bytes]:
    raw = read_file(path, 1024)
    require(sha256_bytes(raw).hex() == expected_hash, "TRUST_PIN_MISMATCH")
    return verify_trust_pins(canonical(raw), TRUST_VERSION, policy)


def issue(scope: Scope, issuer_path: Path, nonce: str, data: bytes) -> bytes:
    require(scope.history_id is not None, "OPERATOR_REQUIRED")
    issuer = load_key(issuer_path, scope.issuer)
    req = request(scope.history_id, nonce, data, scope)
    return encode_cbor({"request": req, "signature": issuer.sign(message("request", req))})


def execute(args: argparse.Namespace) -> dict:
    if args.command == "provision":
        return provision(args.directory, args.history_id)
    scope, signature = load_trust(args.trust, args.trust_sha256)
    if args.command == "issue":
        require(re.fullmatch("[0-9a-f]{16}", args.input_hex) is not None, "INVALID_INPUT")
        grant = issue(scope, args.issuer_key, args.nonce, bytes.fromhex(args.input_hex))
        write_new(args.out, grant)
        return {"grant_sha256": sha256_bytes(grant).hex()}

    if args.command == "status":
        with producer._transaction(args.state) as db:
            _, history, pending = producer._load(db, scope.history_id, scope)
        return {
            "scope": "local_snapshot_only",
            "count": len(history["events"]),
            "head": history["head"].hex(),
            "reservation": "unresolved_hold" if pending is not None else "no_pending_in_snapshot",
        }

    executor = producer.Executor(scope, load_key(args.executor_key, scope.executor))
    if args.command == "init":
        producer.initialize_store(args.state, scope.history_id, executor, signature)
        return {"initialized": True}

    require(args.command == "run", "UNSUPPORTED_COMMAND")
    require(not args.out.exists() and not args.out.is_symlink(), "OUTPUT_EXISTS")
    result = producer.dispatch(args.state, scope.history_id, read_file(args.grant, MAX_BYTES), executor)
    write_new(args.out, result)
    bundle = canonical(result)
    return {
        "count": len(bundle["events"]),
        "head": bundle["head"].hex(),
        "reported_output_hex": bundle["events"][-1]["receipt"]["output"].hex(),
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="python3 -m pilots.execution_history.operator", description=__doc__, allow_abbrev=False
    )
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("provision", allow_abbrev=False)
    create.add_argument("--directory", type=Path, required=True, help="new private directory")
    create.add_argument("--history-id", required=True)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--trust", type=Path, required=True)
    common.add_argument("--trust-sha256", required=True)
    grant = commands.add_parser("issue", parents=[common], allow_abbrev=False)
    grant.add_argument("--issuer-key", type=Path, required=True)
    grant.add_argument("--nonce", required=True)
    grant.add_argument("--input-hex", required=True)
    grant.add_argument("--out", type=Path, required=True)
    status = commands.add_parser("status", parents=[common], allow_abbrev=False)
    status.add_argument("--state", type=Path, required=True)
    executor = argparse.ArgumentParser(parents=[common], add_help=False)
    executor.add_argument("--executor-key", type=Path, required=True)
    executor.add_argument("--state", type=Path, required=True)
    commands.add_parser("init", parents=[executor], allow_abbrev=False)
    run = commands.add_parser("run", parents=[executor], allow_abbrev=False)
    run.add_argument("--grant", type=Path, required=True)
    run.add_argument("--out", type=Path, required=True)
    return run_cli(execute, parser.parse_args())


def run_cli(handler, args: argparse.Namespace) -> int:
    try:
        result = handler(args)
        print(
            json.dumps(
                {**result, "mode": "offline_operator", "execution_verified": False, "operational_authority": False}
            )
        )
        return 0
    except PilotError as exc:
        code = str(exc)
    except FileNotFoundError:
        code = "MISSING_PATH"
    except FileExistsError:
        code = "ALREADY_EXISTS"
    except (OSError, ValueError, sqlite3.Error):
        code = "INVALID_STATE_OR_IO"
    print(json.dumps({"error": code, "execution_verified": False}), file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
