"""Witness one bounded operator history. No execution, clock or network access."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from ailee_interop.cbor import encode_cbor

from . import operator, producer
from .profile import (
    EXECUTOR,
    GENESIS,
    ISSUER,
    MAX_BYTES,
    MAX_EVENTS,
    ROOT,
    Scope,
    canonical,
    check_history,
    digest,
    fields,
    message,
    policy,
    require,
    verify,
)


def checkpoint(scope: Scope, count: int, head: bytes) -> dict:
    require(scope.history_id is not None, "OPERATOR_REQUIRED")
    return {
        "version": "ailee-history-checkpoint/1",
        "history_id": scope.history_id,
        "policy_digest": digest("policy", policy(scope)),
        "count": count,
        "head": head,
    }


def signed(key, body: dict) -> bytes:
    return encode_cbor({"checkpoint": body, "signature": key.sign(message("witness", body))})


def check_key(scope: Scope, public: bytes) -> None:
    require(
        len(public) == 32 and public not in (scope.root, scope.issuer, scope.executor, ROOT, ISSUER, EXECUTOR),
        "INVALID_WITNESS_ROLE",
    )


def check_extension(raw: bytes, public: bytes, scope: Scope, events: list) -> None:
    saved = canonical(raw)
    fields(saved, "checkpoint", "signature")
    prior = saved["checkpoint"]
    fields(prior, "version", "history_id", "policy_digest", "count", "head")
    verify(public, "witness", prior, saved["signature"])
    count = prior["count"]
    require(type(count) is int and 0 <= count <= MAX_EVENTS, "INVALID_WITNESS_COUNT")
    require(prior == checkpoint(scope, count, prior["head"]), "WITNESS_SCOPE")
    require(len(events) >= count, "WITNESS_ROLLBACK")
    expected = digest("event", events[count - 1]) if count else GENESIS
    require(prior["head"] == expected, "WITNESS_FORK")


def execute(args: argparse.Namespace) -> dict:
    scope, _ = operator.load_trust(args.trust, args.trust_sha256)
    db_path = args.directory / "witness.db"
    if args.command == "init":
        args.directory.mkdir(mode=0o700)
        key = operator.generate_key(args.directory, "witness")
        public = key.public_key().public_bytes_raw()
        check_key(scope, public)
        # The internal empty state is never published as evidence.
        producer._create_journal(db_path, signed(key, checkpoint(scope, 0, GENESIS)))
        return {"witness_key": public.hex(), "history_id": scope.history_id}

    require(args.command == "sign", "UNSUPPORTED_COMMAND")
    require(not args.out.exists() and not args.out.is_symlink(), "OUTPUT_EXISTS")
    require(len(args.witness_key) == 64, "INVALID_WITNESS_ROLE")
    public = bytes.fromhex(args.witness_key)
    require(public.hex() == args.witness_key, "INVALID_WITNESS_ROLE")
    check_key(scope, public)
    key = operator.load_key(args.directory / "witness.key", public)
    history = canonical(operator.read_file(args.bundle, MAX_BYTES))
    check_history(history, scope.history_id, scope=scope)
    events = history["events"]
    body = checkpoint(scope, len(events), history["head"])
    with producer._transaction(db_path) as db:
        stored = producer._snapshot(db)
        check_extension(stored, public, scope, events)
        result = signed(key, body)
        producer._replace(db, stored, result)
    # Publish only after the durable transaction commits. A retry at the
    # same head is deterministic even after losing the first response.
    operator.write_new(args.out, result)
    return {
        "checkpoint_digest": digest("checkpoint", body).hex(),
        "count": len(events),
        "witness_key": public.hex(),
        "replay_performed": False,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="python3 -m pilots.execution_history.witness", description=__doc__, allow_abbrev=False
    )
    commands = parser.add_subparsers(dest="command", required=True)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--directory", type=Path, required=True)
    common.add_argument("--trust", type=Path, required=True)
    common.add_argument("--trust-sha256", required=True)
    commands.add_parser("init", parents=[common], allow_abbrev=False)
    sign = commands.add_parser("sign", parents=[common], allow_abbrev=False)
    sign.add_argument("--witness-key", required=True, help="independently retained public key in lowercase hex")
    sign.add_argument("--bundle", type=Path, required=True)
    sign.add_argument("--out", type=Path, required=True)
    return operator.run_cli(execute, parser.parse_args())


if __name__ == "__main__":
    sys.exit(main())
