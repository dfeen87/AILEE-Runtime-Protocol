"""Qualification-only issuer and single-store executor. Public test keys only."""

from __future__ import annotations

import os
import shutil
import sqlite3
import stat
import subprocess
from contextlib import closing, contextmanager
from pathlib import Path

from ailee_interop.cbor import encode_cbor
from ailee_interop.crypto import sha256_bytes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .profile import (
    ARTIFACT,
    EXECUTOR,
    GENESIS,
    MAX_BYTES,
    MAX_EVENTS,
    TIMEOUT_MS,
    PilotError,
    canonical,
    check_grant,
    check_history,
    digest,
    fields,
    identifier,
    message,
    policy,
    receipt,
    request,
    require,
    verify,
)

# One bounded, sealed snapshot. No secondary replay index to lose or rebuild.
_SCHEMA = "CREATE TABLE journal (id INTEGER PRIMARY KEY CHECK (id=1), snapshot BLOB NOT NULL)"


def _sign(role: str, kind: str, obj: dict) -> bytes:
    seed = sha256_bytes(b"ailee-history-1-public-test-only/" + role.encode("ascii"))
    return Ed25519PrivateKey.from_private_bytes(seed).sign(message(kind, obj))


def issue(history_id: str, nonce: str, data: bytes, *, qualification: bool = False) -> bytes:
    require(qualification is True, "QUALIFICATION_REQUIRED")
    req = request(history_id, nonce, data)
    return encode_cbor({"request": req, "signature": _sign("issuer", "request", req)})


@contextmanager
def _transaction(path: Path):
    info = path.lstat()
    require(
        stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= 1024 * 1024,
        "INVALID_STORE",
    )
    # mode=rw is essential. Only explicit exclusive initialization creates a file.
    uri = path.absolute().as_uri() + "?mode=rw"
    with closing(sqlite3.connect(uri, uri=True, isolation_level=None, timeout=3)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        require(db.execute("PRAGMA journal_mode").fetchone() == ("delete",), "UNSAFE_JOURNAL")
        db.execute("PRAGMA synchronous=EXTRA")
        db.execute("PRAGMA fullfsync=ON")
        require(db.execute("PRAGMA synchronous").fetchone() == (3,), "UNSAFE_SYNC")
        with db:
            db.execute("BEGIN IMMEDIATE")
            yield db


def _seal(history: dict, pending: dict | None) -> bytes:
    body = {"history": history, "pending": pending}
    sealed = encode_cbor({"body": body, "signature": _sign("executor", "state", body)})
    require(len(sealed) <= MAX_BYTES, "STATE_TOO_LARGE")
    return sealed


def _load(db: sqlite3.Connection, history_id: str) -> tuple[bytes, dict, dict | None]:
    require(db.execute("PRAGMA quick_check(1)").fetchall() == [("ok",)], "CORRUPT_STORE")
    require(db.execute("SELECT sql FROM sqlite_schema LIMIT 2").fetchall() == [(_SCHEMA,)], "INVALID_STORE")
    rows = db.execute("SELECT id, snapshot FROM journal LIMIT 2").fetchall()
    require(len(rows) == 1 and rows[0][0] == 1, "INVALID_STORE")
    raw = rows[0][1]
    obj = canonical(raw)
    fields(obj, "body", "signature")
    body = obj["body"]
    fields(body, "history", "pending")
    verify(EXECUTOR, "state", body, obj["signature"])
    history, pending = body["history"], body["pending"]
    check_history(history, history_id, allow_empty=True)
    if pending is not None:
        check_grant(pending, history_id)
        require(len(history["events"]) < MAX_EVENTS, "INVALID_PENDING")
        require(
            all(e["grant"]["request"]["nonce"] != pending["request"]["nonce"] for e in history["events"]),
            "INVALID_PENDING",
        )
    return raw, history, pending


def _replace(db: sqlite3.Connection, old: bytes, new: bytes) -> None:
    updated = db.execute("UPDATE journal SET snapshot=? WHERE id=1 AND snapshot=?", (new, old))
    require(updated.rowcount == 1, "STATE_CHANGED")


def initialize(path: Path, history_id: str, *, qualification: bool = False) -> None:
    require(qualification is True, "QUALIFICATION_REQUIRED")
    body = policy()
    history = {
        "history_id": identifier(history_id),
        "policy": body,
        "policy_signature": _sign("root", "policy", body),
        "artifact": ARTIFACT,
        "events": [],
        "head": GENESIS,
    }
    check_history(history, history_id, allow_empty=True)
    os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    with _transaction(path) as db:
        db.execute(_SCHEMA)
        db.execute("INSERT INTO journal VALUES (1, ?)", (_seal(history, None),))


def _execute(artifact: bytes, data: bytes) -> tuple[str, bytes]:
    require(artifact == ARTIFACT and len(data) == 8, "UNSUPPORTED_WORKLOAD")
    node = shutil.which("node")
    require(node is not None, "ENGINE_UNAVAILABLE")
    try:
        child = subprocess.run(
            [node, "--no-addons", str(Path(__file__).with_name("worker.cjs")), artifact.hex(), data.hex()],
            env={},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=TIMEOUT_MS / 1000,
            check=True,
        )
        require(10 <= len(child.stdout) <= 14, "INVALID_WORKER_RESPONSE")
        return child.stdout[4:].decode("ascii"), child.stdout[:4]
    except (OSError, UnicodeError, subprocess.SubprocessError) as exc:
        raise PilotError("WORKER_FAILED") from exc


def submit(path: Path, history_id: str, signed_grant: bytes, *, qualification: bool = False) -> bytes:
    """At most one dispatch per scoped nonce. Any ambiguous reservation remains held."""
    require(qualification is True, "QUALIFICATION_REQUIRED")
    grant = canonical(signed_grant)
    check_grant(grant, history_id)
    nonce = grant["request"]["nonce"]
    with _transaction(path) as db:
        raw, history, pending = _load(db, history_id)
        events = history["events"]
        for i, event in enumerate(events, 1):
            if event["grant"]["request"]["nonce"] == nonce:
                require(event["grant"] == grant, "IDEMPOTENCY_CONFLICT")
                # Deterministic CBOR reconstructs the original exact prefix even after growth.
                return encode_cbor({**history, "events": events[:i], "head": digest("event", event)})
        if pending is not None:
            if pending["request"]["nonce"] == nonce and pending != grant:
                raise PilotError("IDEMPOTENCY_CONFLICT")
            raise PilotError("UNRESOLVED_HOLD")
        require(len(events) < MAX_EVENTS, "HISTORY_FULL")
        reservation = _seal(history, grant)
        _replace(db, raw, reservation)

    # No dispatch until the reservation commit has returned. Never auto-retry on error.
    version, output = _execute(history["artifact"], grant["request"]["input"])
    with _transaction(path) as db:
        raw, history, pending = _load(db, history_id)
        require(raw == reservation and pending == grant, "RESERVATION_CHANGED")
        body = receipt(grant, len(history["events"]) + 1, history["head"], version, output)
        event = {"grant": grant, "receipt": body, "signature": _sign("executor", "receipt", body)}
        history["events"].append(event)
        history["head"] = digest("event", event)
        check_history(history, history_id)
        _replace(db, reservation, _seal(history, None))
    return encode_cbor(history)
