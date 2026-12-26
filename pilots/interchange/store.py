"""Recipient-owned durable peer trust and checkpoint store (Phase 47B).

Kept strictly separate from local runtime execution journals. Every row is
Ed25519-sealed by the recipient's private store.key, store_meta commits to the
exact enrolled pin set (detecting row deletion/insertion), and accepted peer
checkpoints advance only via atomic SQLite compare-and-swap.
"""

from __future__ import annotations

import json
import os
import sqlite3
import stat
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ailee_interop.crypto import sha256_bytes
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from pilots.execution_history import profile as h

from .contract import (
    EXPECTED_EPOCH,
    MAX_CHECKPOINT_BYTES,
    MAX_ENROLLED_PEERS,
    MAX_PEER_STORE_BYTES,
    MAX_TRUST_BYTES,
    InterchangeError,
    decision_digest,
    decode_strict_cbor,
    encode_strict_cbor,
    is_bstr32,
    is_hex,
    is_strict_int,
    load_v46_trust_bytes,
    local_policy_sha256,
    make_checkpoint,
    read_regular_file,
    require,
    validate_peer_label,
)

STORE_VERSION = "ailee-peer-store/1"
STORE_KEY_NAME = "store.key"
STORE_DB_NAME = "peer_store.db"

_META_SCHEMA = "CREATE TABLE store_meta (id INTEGER PRIMARY KEY CHECK (id=1), snapshot BLOB NOT NULL, signature BLOB NOT NULL)"
_PINS_SCHEMA = "CREATE TABLE peer_pins (pin_key TEXT PRIMARY KEY, record BLOB NOT NULL, signature BLOB NOT NULL)"
_STATES_SCHEMA = (
    "CREATE TABLE peer_states (pin_key TEXT PRIMARY KEY, row_version INTEGER NOT NULL, "
    "snapshot BLOB NOT NULL, signature BLOB NOT NULL)"
)
_EXPECTED_SCHEMAS = {_META_SCHEMA, _PINS_SCHEMA, _STATES_SCHEMA}

_META_DOMAIN = b"ailee-interchange-1/store-meta\x00"
_PIN_DOMAIN = b"ailee-interchange-1/peer-pin\x00"
_STATE_DOMAIN = b"ailee-interchange-1/peer-state\x00"
_FIXTURE_KEYS = frozenset((h.ROOT, h.ISSUER, h.EXECUTOR))
_U64_MAX = (1 << 64) - 1


def make_pin_key(trust_sha256: str, history_id: str, policy_digest: bytes) -> str:
    require(is_hex(trust_sha256, 64) and is_hex(history_id, 32) and is_bstr32(policy_digest), "ERR_INTERCHANGE_FIELDS")
    return f"{trust_sha256}:{history_id}:{policy_digest.hex()}"


def _sign(key: Ed25519PrivateKey, domain: bytes, obj: dict[str, Any], *, max_bytes: int, max_array_items: int) -> tuple[bytes, bytes]:
    raw = encode_strict_cbor(obj, max_bytes=max_bytes, max_array_items=max_array_items, max_map_entries=32)
    sig = key.sign(domain + raw)
    return raw, sig


def _verify_and_decode(
    pub: bytes, domain: bytes, raw: bytes, sig: bytes, *, max_bytes: int, max_array_items: int
) -> dict[str, Any]:
    require(type(raw) is bytes and type(sig) is bytes and len(sig) == 64, "ERR_INTERCHANGE_STATE_CORRUPT", "bad seal bytes")
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, domain + raw)
    except (InvalidSignature, ValueError) as exc:
        raise InterchangeError("ERR_INTERCHANGE_STATE_CORRUPT", "store seal signature invalid") from exc
    try:
        obj = decode_strict_cbor(raw, max_bytes=max_bytes, max_array_items=max_array_items, max_map_entries=32)
    except InterchangeError as exc:
        raise InterchangeError("ERR_INTERCHANGE_STATE_CORRUPT", f"corrupt store record: {exc.detail}") from exc
    require(type(obj) is dict, "ERR_INTERCHANGE_STATE_CORRUPT", "store record must be map")
    return obj


def _check_store_dir(directory: Path) -> None:
    try:
        info = directory.lstat()
    except FileNotFoundError as exc:
        raise InterchangeError("ERR_INTERCHANGE_STATE_MISSING", "recipient store directory missing") from exc
    except OSError as exc:
        raise InterchangeError("ERR_INTERCHANGE_STATE_CORRUPT", f"cannot stat store directory: {exc}") from exc
    require(
        stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700,
        "ERR_INTERCHANGE_STATE_CORRUPT",
        "recipient store directory must be 0700 and owned by current user",
    )


def _load_seal_key(directory: Path) -> tuple[Ed25519PrivateKey, bytes]:
    path = directory / STORE_KEY_NAME
    try:
        raw = read_regular_file(path, 32, secret=True)
    except InterchangeError as exc:
        if "missing file" in exc.detail:
            raise InterchangeError("ERR_INTERCHANGE_STATE_MISSING", "store.key missing") from exc
        raise InterchangeError("ERR_INTERCHANGE_STATE_CORRUPT", f"unsafe or invalid store.key: {exc.detail}") from exc
    require(len(raw) == 32, "ERR_INTERCHANGE_STATE_CORRUPT", "store.key must be 32 bytes")
    key = Ed25519PrivateKey.from_private_bytes(raw)
    pub = key.public_key().public_bytes_raw()
    require(pub not in _FIXTURE_KEYS, "ERR_INTERCHANGE_ROLE_OVERLAP", "store key overlaps fixture key")
    return key, pub


@contextmanager
def _transaction(directory: Path):
    _check_store_dir(directory)
    db_path = directory / STORE_DB_NAME
    try:
        info = db_path.lstat()
    except FileNotFoundError as exc:
        raise InterchangeError("ERR_INTERCHANGE_STATE_MISSING", "peer_store.db missing") from exc
    except OSError as exc:
        raise InterchangeError("ERR_INTERCHANGE_STATE_CORRUPT", f"cannot stat peer_store.db: {exc}") from exc
    require(
        stat.S_ISREG(info.st_mode)
        and info.st_uid == os.geteuid()
        and info.st_nlink == 1
        and stat.S_IMODE(info.st_mode) == 0o600
        and info.st_size <= MAX_PEER_STORE_BYTES,
        "ERR_INTERCHANGE_STATE_CORRUPT",
        "unsafe or oversized peer_store.db",
    )
    # Verify inode identity with O_NOFOLLOW right before SQLite opens the path.
    try:
        fd = os.open(db_path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    except FileNotFoundError as exc:
        raise InterchangeError("ERR_INTERCHANGE_STATE_MISSING", "peer_store.db missing") from exc
    except OSError as exc:
        raise InterchangeError("ERR_INTERCHANGE_STATE_CORRUPT", "cannot open peer_store.db") from exc
    try:
        finfo = os.fstat(fd)
    finally:
        os.close(fd)
    require(
        (finfo.st_dev, finfo.st_ino) == (info.st_dev, info.st_ino) and stat.S_ISREG(finfo.st_mode),
        "ERR_INTERCHANGE_STATE_CORRUPT",
        "peer_store.db changed during open",
    )
    # mode=rw refuses to auto-create a missing database.
    uri = db_path.absolute().as_uri() + "?mode=rw"
    try:
        with closing(sqlite3.connect(uri, uri=True, isolation_level=None, timeout=5)) as db:
            db.execute("PRAGMA trusted_schema=OFF")
            require(db.execute("PRAGMA journal_mode").fetchone() == ("delete",), "ERR_INTERCHANGE_STATE_CORRUPT", "unsafe journal mode")
            db.execute("PRAGMA synchronous=EXTRA")
            db.execute("PRAGMA fullfsync=ON")
            require(db.execute("PRAGMA synchronous").fetchone() == (3,), "ERR_INTERCHANGE_STATE_CORRUPT", "unsafe sync mode")
            with db:
                db.execute("BEGIN IMMEDIATE")
                yield db
    except InterchangeError:
        raise
    except sqlite3.Error as exc:
        raise InterchangeError("ERR_INTERCHANGE_STATE_CORRUPT", f"sqlite error: {exc}") from exc


def _check_schema(db: sqlite3.Connection) -> None:
    require(db.execute("PRAGMA quick_check(1)").fetchall() == [("ok",)], "ERR_INTERCHANGE_STATE_CORRUPT", "quick_check failed")
    rows = db.execute("SELECT sql FROM sqlite_schema WHERE sql IS NOT NULL").fetchall()
    require({r[0] for r in rows} == _EXPECTED_SCHEMAS and len(rows) == 3, "ERR_INTERCHANGE_STATE_CORRUPT", "unexpected schema")


def _load_meta(db: sqlite3.Connection, seal_pub: bytes) -> tuple[bytes, bytes, dict[str, Any]]:
    rows = db.execute("SELECT id, snapshot, signature FROM store_meta LIMIT 2").fetchall()
    require(len(rows) == 1 and rows[0][0] == 1, "ERR_INTERCHANGE_STATE_CORRUPT", "missing or duplicate store_meta")
    _, raw, sig = rows[0]
    meta = _verify_and_decode(seal_pub, _META_DOMAIN, raw, sig, max_bytes=131_072, max_array_items=1024)
    expected_keys = {"version", "recipient_seal_pub", "local_trust_sha256s", "local_role_keys", "enrolled_pins"}
    require(set(meta.keys()) == expected_keys, "ERR_INTERCHANGE_STATE_CORRUPT", "bad store_meta fields")
    require(meta["version"] == STORE_VERSION, "ERR_INTERCHANGE_STATE_CORRUPT", "bad store_meta version")
    require(meta["recipient_seal_pub"] == seal_pub, "ERR_INTERCHANGE_STATE_CORRUPT", "store key mismatch")
    for field_name in ("local_trust_sha256s", "local_role_keys"):
        items = meta[field_name]
        require(
            type(items) is list and all(is_bstr32(x) for x in items) and items == sorted(set(items)),
            "ERR_INTERCHANGE_STATE_CORRUPT",
            f"invalid {field_name}",
        )
    enrolled = meta["enrolled_pins"]
    require(
        type(enrolled) is list
        and len(enrolled) <= MAX_ENROLLED_PEERS
        and all(type(x) is str for x in enrolled)
        and enrolled == sorted(set(enrolled)),
        "ERR_INTERCHANGE_STATE_CORRUPT",
        "invalid enrolled_pins",
    )
    return raw, sig, meta


def _load_pin_row(db: sqlite3.Connection, seal_pub: bytes, pin_key: str) -> dict[str, Any]:
    row = db.execute("SELECT record, signature FROM peer_pins WHERE pin_key=?", (pin_key,)).fetchone()
    require(row is not None, "ERR_INTERCHANGE_STATE_CORRUPT", "enrolled peer_pin missing")
    rec = _verify_and_decode(seal_pub, _PIN_DOMAIN, row[0], row[1], max_bytes=4096, max_array_items=0)
    expected_keys = {
        "pin_key",
        "trust_cbor",
        "trust_sha256",
        "history_id",
        "history_profile",
        "trust_version",
        "epoch",
        "policy_digest",
        "root",
        "issuer",
        "executor",
        "peer_label",
        "witness_key_hex",
        "trusted_mainnet_tip",
        "minimum_confirmations",
        "require_witness",
        "require_bitcoin",
    }
    require(set(rec.keys()) == expected_keys and rec["pin_key"] == pin_key, "ERR_INTERCHANGE_STATE_CORRUPT", "bad peer_pin")
    require(
        make_pin_key(rec["trust_sha256"], rec["history_id"], rec["policy_digest"]) == pin_key,
        "ERR_INTERCHANGE_STATE_CORRUPT",
        "peer_pin key mismatch",
    )
    try:
        scope, _, profile, version, p_digest = load_v46_trust_bytes(rec["trust_cbor"], rec["trust_sha256"])
    except InterchangeError as exc:
        raise InterchangeError("ERR_INTERCHANGE_STATE_CORRUPT", f"pinned trust invalid: {exc.detail}") from exc
    require(
        scope.history_id == rec["history_id"]
        and profile == rec["history_profile"]
        and version == rec["trust_version"]
        and p_digest == rec["policy_digest"]
        and scope.root == rec["root"]
        and scope.issuer == rec["issuer"]
        and scope.executor == rec["executor"],
        "ERR_INTERCHANGE_STATE_CORRUPT",
        "peer_pin differs from pinned trust.cbor",
    )
    require(is_strict_int(rec["epoch"], EXPECTED_EPOCH, EXPECTED_EPOCH), "ERR_INTERCHANGE_STATE_CORRUPT", "bad pin epoch")
    try:
        validate_peer_label(rec["peer_label"])
    except InterchangeError as exc:
        raise InterchangeError("ERR_INTERCHANGE_STATE_CORRUPT", f"bad pin peer_label: {exc.detail}") from exc
    require(
        type(rec["require_witness"]) is bool and type(rec["require_bitcoin"]) is bool,
        "ERR_INTERCHANGE_STATE_CORRUPT",
        "bad pin policy flags",
    )
    w_hex = rec["witness_key_hex"]
    if w_hex is not None:
        require(is_hex(w_hex, 64), "ERR_INTERCHANGE_STATE_CORRUPT", "bad pin witness_key_hex")
        w_pub = bytes.fromhex(w_hex)
        require(
            w_pub not in _FIXTURE_KEYS and w_pub not in (scope.root, scope.issuer, scope.executor, seal_pub),
            "ERR_INTERCHANGE_STATE_CORRUPT",
            "pin witness_key overlaps role or store key",
        )
    require(
        not rec["require_witness"] or w_hex is not None,
        "ERR_INTERCHANGE_STATE_CORRUPT",
        "pin require_witness missing witness_key_hex",
    )
    tip = rec["trusted_mainnet_tip"]
    min_conf = rec["minimum_confirmations"]
    if tip is None:
        require(min_conf is None and not rec["require_bitcoin"], "ERR_INTERCHANGE_STATE_CORRUPT", "bad pin bitcoin fields")
    else:
        require(
            is_hex(tip, 64) and is_strict_int(min_conf, 1, _U64_MAX),
            "ERR_INTERCHANGE_STATE_CORRUPT",
            "bad pin bitcoin tip or confirmations",
        )
    return rec


def _load_state_row(db: sqlite3.Connection, seal_pub: bytes, pin_key: str) -> tuple[int, bytes, bytes, dict[str, Any]]:
    row = db.execute(
        "SELECT row_version, snapshot, signature FROM peer_states WHERE pin_key=?", (pin_key,)
    ).fetchone()
    require(row is not None, "ERR_INTERCHANGE_STATE_CORRUPT", "enrolled peer_state missing")
    row_version, raw, sig = row
    require(is_strict_int(row_version, 0, _U64_MAX), "ERR_INTERCHANGE_STATE_CORRUPT", "invalid row_version")
    state = _verify_and_decode(seal_pub, _STATE_DOMAIN, raw, sig, max_bytes=65_536, max_array_items=32)
    expected_keys = {
        "pin_key",
        "row_version",
        "count",
        "head",
        "package_sha256",
        "checkpoint_cbor",
        "checkpoint_digest",
        "local_policy_sha256",
        "decision_sha256",
        "recorded_verdict_json",
    }
    require(
        set(state.keys()) == expected_keys
        and state["pin_key"] == pin_key
        and is_strict_int(state["row_version"], 0, _U64_MAX)
        and state["row_version"] == row_version,
        "ERR_INTERCHANGE_STATE_CORRUPT",
        "peer_state row binding invalid",
    )
    count = state["count"]
    require(is_strict_int(count, 0, h.MAX_EVENTS), "ERR_INTERCHANGE_STATE_CORRUPT", "peer_state count invalid")
    if count == 0:
        require(
            state["head"] == h.GENESIS
            and state["package_sha256"] is None
            and state["checkpoint_cbor"] is None
            and state["checkpoint_digest"] is None
            and state["local_policy_sha256"] is None
            and state["decision_sha256"] is None
            and state["recorded_verdict_json"] is None,
            "ERR_INTERCHANGE_STATE_CORRUPT",
            "empty peer_state has unexpected data",
        )
    else:
        require(
            is_bstr32(state["head"])
            and is_hex(state["package_sha256"], 64)
            and type(state["checkpoint_cbor"]) is bytes
            and 1 <= len(state["checkpoint_cbor"]) <= MAX_CHECKPOINT_BYTES
            and is_hex(state["checkpoint_digest"], 64)
            and is_bstr32(state["local_policy_sha256"])
            and is_hex(state["decision_sha256"], 64)
            and type(state["recorded_verdict_json"]) is bytes,
            "ERR_INTERCHANGE_STATE_CORRUPT",
            "populated peer_state fields invalid",
        )
        # Validate sealed checkpoint and recorded verdict integrity (defense-in-depth).
        try:
            cp = decode_strict_cbor(
                state["checkpoint_cbor"], max_bytes=MAX_CHECKPOINT_BYTES, max_array_items=0, max_map_entries=16
            )
            require(type(cp) is dict and set(cp.keys()) == {"version", "history_id", "policy_digest", "count", "head"}, "ERR_INTERCHANGE_STATE_CORRUPT", "bad stored checkpoint")
            _, want_cp_raw, want_cp_digest = make_checkpoint(cp["history_id"], cp["policy_digest"], count, state["head"])
            require(
                state["checkpoint_cbor"] == want_cp_raw and want_cp_digest.hex() == state["checkpoint_digest"],
                "ERR_INTERCHANGE_STATE_CORRUPT",
                "stored checkpoint mismatch",
            )
        except InterchangeError as exc:
            raise InterchangeError("ERR_INTERCHANGE_STATE_CORRUPT", f"corrupt stored checkpoint: {exc.detail}") from exc

        def _no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
            out: dict[str, Any] = {}
            for k, v in pairs:
                if k in out:
                    raise InterchangeError("ERR_INTERCHANGE_STATE_CORRUPT", "duplicate key in stored verdict")
                out[k] = v
            return out

        try:
            verdict = json.loads(state["recorded_verdict_json"].decode("utf-8", errors="strict"), object_pairs_hook=_no_dups)
        except InterchangeError:
            raise
        except (UnicodeDecodeError, ValueError, RecursionError) as exc:
            raise InterchangeError("ERR_INTERCHANGE_STATE_CORRUPT", "corrupt stored verdict JSON") from exc
        require(
            type(verdict) is dict
            and "verified" not in verdict
            and verdict.get("local_execution_authorized") is False
            and verdict.get("package_sha256") == state["package_sha256"]
            and verdict.get("checkpoint_digest") == state["checkpoint_digest"]
            and verdict.get("count") == count
            and verdict.get("head") == state["head"].hex()
            and verdict.get("local_policy_sha256") == state["local_policy_sha256"].hex()
            and decision_digest(verdict) == state["decision_sha256"],
            "ERR_INTERCHANGE_STATE_CORRUPT",
            "stored verdict failed consistency checks",
        )
    return row_version, raw, sig, state


def _verify_all_rows(db: sqlite3.Connection, seal_pub: bytes, meta: dict[str, Any]) -> tuple[dict[str, dict[str, Any]], dict[str, tuple[int, bytes, bytes, dict[str, Any]]]]:
    expected = set(meta["enrolled_pins"])
    pin_keys = {r[0] for r in db.execute("SELECT pin_key FROM peer_pins").fetchall()}
    state_keys = {r[0] for r in db.execute("SELECT pin_key FROM peer_states").fetchall()}
    require(pin_keys == expected and state_keys == expected, "ERR_INTERCHANGE_STATE_CORRUPT", "enrolled pin set mismatch")
    pins: dict[str, dict[str, Any]] = {}
    states: dict[str, tuple[int, bytes, bytes, dict[str, Any]]] = {}
    local_trust_set = set(meta["local_trust_sha256s"])
    local_role_set = set(meta["local_role_keys"])
    require(seal_pub not in local_role_set, "ERR_INTERCHANGE_STATE_CORRUPT", "store key overlaps local role")
    for pk in meta["enrolled_pins"]:
        pin = _load_pin_row(db, seal_pub, pk)
        peer_keys = {pin["root"], pin["issuer"], pin["executor"]}
        if pin["witness_key_hex"] is not None:
            peer_keys.add(bytes.fromhex(pin["witness_key_hex"]))
        require(
            bytes.fromhex(pin["trust_sha256"]) not in local_trust_set and local_role_set.isdisjoint(peer_keys),
            "ERR_INTERCHANGE_STATE_CORRUPT",
            "enrolled peer overlaps registered local trust",
        )
        pins[pk] = pin
        states[pk] = _load_state_row(db, seal_pub, pk)
    return pins, states


def init_recipient(directory: Path) -> dict[str, Any]:
    """Create a fresh private recipient peer store directory (never overwrites)."""
    try:
        directory.mkdir(mode=0o700)
    except FileExistsError as exc:
        raise InterchangeError("ERR_INTERCHANGE_STATE_CORRUPT", "recipient directory already exists") from exc
    key = Ed25519PrivateKey.generate()
    pub = key.public_key().public_bytes_raw()
    require(pub not in _FIXTURE_KEYS, "ERR_INTERCHANGE_ROLE_OVERLAP", "generated store key overlaps fixture")
    key_path = directory / STORE_KEY_NAME
    with os.fdopen(os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb") as stream:
        stream.write(key.private_bytes_raw())
        stream.flush()
        os.fsync(stream.fileno())
    db_path = directory / STORE_DB_NAME
    os.close(os.open(db_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600))
    meta = {
        "version": STORE_VERSION,
        "recipient_seal_pub": pub,
        "local_trust_sha256s": [],
        "local_role_keys": [],
        "enrolled_pins": [],
    }
    meta_raw, meta_sig = _sign(key, _META_DOMAIN, meta, max_bytes=131_072, max_array_items=1024)
    try:
        uri = db_path.absolute().as_uri() + "?mode=rw"
        with closing(sqlite3.connect(uri, uri=True, isolation_level=None, timeout=5)) as db:
            db.execute("PRAGMA trusted_schema=OFF")
            require(db.execute("PRAGMA journal_mode").fetchone() == ("delete",), "ERR_INTERCHANGE_STATE_CORRUPT", "unsafe journal mode")
            db.execute("PRAGMA synchronous=EXTRA")
            db.execute("PRAGMA fullfsync=ON")
            with db:
                db.execute("BEGIN IMMEDIATE")
                db.execute(_META_SCHEMA)
                db.execute(_PINS_SCHEMA)
                db.execute(_STATES_SCHEMA)
                db.execute("INSERT INTO store_meta VALUES (1, ?, ?)", (meta_raw, meta_sig))
    except InterchangeError:
        raise
    except (OSError, sqlite3.Error) as exc:
        raise InterchangeError("ERR_INTERCHANGE_STATE_CORRUPT", "failed to initialize peer store") from exc
    try:
        dir_fd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError:
        pass
    return {"initialized": True, "recipient_seal_key_id": sha256_bytes(pub).hex(), "store_version": STORE_VERSION}


def register_local_trust(directory: Path, trust_path: Path, trust_sha256: str) -> dict[str, Any]:
    """Record the recipient's own local runtime trust so peer pins can never overlap it."""
    trust_raw = read_regular_file(trust_path, MAX_TRUST_BYTES)
    scope, _, profile, _, _ = load_v46_trust_bytes(trust_raw, trust_sha256)
    key, seal_pub = _load_seal_key(directory)
    local_digest = bytes.fromhex(trust_sha256)
    local_keys = {scope.root, scope.issuer, scope.executor}
    require(seal_pub not in local_keys, "ERR_INTERCHANGE_ROLE_OVERLAP", "store key overlaps local operator role")
    with _transaction(directory) as db:
        _check_schema(db)
        old_raw, old_sig, meta = _load_meta(db, seal_pub)
        pins, _ = _verify_all_rows(db, seal_pub, meta)
        for pin in pins.values():
            require(pin["trust_sha256"] != trust_sha256, "ERR_INTERCHANGE_LOCAL_KEY_OVERLAP", "matches enrolled peer trust")
            peer_keys = {pin["root"], pin["issuer"], pin["executor"]}
            if pin["witness_key_hex"] is not None:
                peer_keys.add(bytes.fromhex(pin["witness_key_hex"]))
            require(local_keys.isdisjoint(peer_keys), "ERR_INTERCHANGE_LOCAL_KEY_OVERLAP", "local key overlaps enrolled peer")
        new_trusts = sorted(set(meta["local_trust_sha256s"]) | {local_digest})
        new_roles = sorted(set(meta["local_role_keys"]) | local_keys)
        new_meta = {**meta, "local_trust_sha256s": new_trusts, "local_role_keys": new_roles}
        new_raw, new_sig = _sign(key, _META_DOMAIN, new_meta, max_bytes=131_072, max_array_items=1024)
        cur = db.execute(
            "UPDATE store_meta SET snapshot=?, signature=? WHERE id=1 AND snapshot=? AND signature=?",
            (new_raw, new_sig, old_raw, old_sig),
        )
        require(cur.rowcount == 1, "ERR_INTERCHANGE_CONCURRENT_CONFLICT", "store_meta changed concurrently")
    return {"registered_local_trust_sha256": trust_sha256, "history_profile": profile}


def pin_peer(
    directory: Path,
    trust_path: Path,
    trust_sha256: str,
    *,
    peer_label: str | None = None,
    witness_key: str | None = None,
    trusted_mainnet_tip: str | None = None,
    minimum_confirmations: int | None = None,
    require_witness: bool = False,
    require_bitcoin: bool = False,
) -> dict[str, Any]:
    """Enroll an independently obtained peer trust pin (no implicit replacement)."""
    label = validate_peer_label(peer_label)
    trust_raw = read_regular_file(trust_path, MAX_TRUST_BYTES)
    scope, _, profile, version, p_digest = load_v46_trust_bytes(trust_raw, trust_sha256)
    require(type(require_witness) is bool and type(require_bitcoin) is bool, "ERR_INTERCHANGE_FIELDS")
    if witness_key is not None:
        require(is_hex(witness_key, 64), "ERR_INTERCHANGE_ROLE_OVERLAP", "witness_key must be 64 lowercase hex")
        w_pub = bytes.fromhex(witness_key)
        require(
            w_pub not in _FIXTURE_KEYS and w_pub not in (scope.root, scope.issuer, scope.executor),
            "ERR_INTERCHANGE_ROLE_OVERLAP",
            "witness key overlaps role or fixture key",
        )
    else:
        w_pub = None
    if require_witness:
        require(witness_key is not None, "ERR_INTERCHANGE_WITNESS_PIN_MISSING", "require_witness needs witness_key")
    if trusted_mainnet_tip is not None:
        require(is_hex(trusted_mainnet_tip, 64), "ERR_BTC_TRUST", "invalid trusted_mainnet_tip hex")
        min_conf = 1 if minimum_confirmations is None else minimum_confirmations
        require(is_strict_int(min_conf, 1, _U64_MAX), "ERR_INTERCHANGE_FIELDS", "invalid minimum_confirmations")
    else:
        require(
            minimum_confirmations is None,
            "ERR_INTERCHANGE_BITCOIN_TIP_MISSING",
            "minimum_confirmations requires trusted_mainnet_tip",
        )
        min_conf = None
    if require_bitcoin:
        require(
            trusted_mainnet_tip is not None,
            "ERR_INTERCHANGE_BITCOIN_TIP_MISSING",
            "require_bitcoin needs trusted_mainnet_tip",
        )

    key, seal_pub = _load_seal_key(directory)
    peer_roles = {scope.root, scope.issuer, scope.executor}
    require(seal_pub not in peer_roles and (w_pub is None or w_pub != seal_pub), "ERR_INTERCHANGE_ROLE_OVERLAP", "store key overlaps peer key")
    pin_key = make_pin_key(trust_sha256, scope.history_id, p_digest)

    with _transaction(directory) as db:
        _check_schema(db)
        old_raw, old_sig, meta = _load_meta(db, seal_pub)
        pins, _ = _verify_all_rows(db, seal_pub, meta)
        require(
            bytes.fromhex(trust_sha256) not in meta["local_trust_sha256s"]
            and peer_roles.isdisjoint(meta["local_role_keys"])
            and (w_pub is None or w_pub not in meta["local_role_keys"]),
            "ERR_INTERCHANGE_LOCAL_KEY_OVERLAP",
            "peer pin overlaps recipient's local operator trust or role key",
        )
        require(len(meta["enrolled_pins"]) < MAX_ENROLLED_PEERS, "ERR_INTERCHANGE_SIZE", "enrolled peer cap reached")
        for existing in pins.values():
            if existing["trust_sha256"] == trust_sha256 and existing["history_id"] == scope.history_id:
                raise InterchangeError("ERR_INTERCHANGE_PIN_EXISTS", "peer trust/history already pinned")

        record = {
            "pin_key": pin_key,
            "trust_cbor": trust_raw,
            "trust_sha256": trust_sha256,
            "history_id": scope.history_id,
            "history_profile": profile,
            "trust_version": version,
            "epoch": 1,
            "policy_digest": p_digest,
            "root": scope.root,
            "issuer": scope.issuer,
            "executor": scope.executor,
            "peer_label": label,
            "witness_key_hex": witness_key,
            "trusted_mainnet_tip": trusted_mainnet_tip,
            "minimum_confirmations": min_conf,
            "require_witness": require_witness,
            "require_bitcoin": require_bitcoin,
        }
        rec_raw, rec_sig = _sign(key, _PIN_DOMAIN, record, max_bytes=4096, max_array_items=0)
        init_state = {
            "pin_key": pin_key,
            "row_version": 0,
            "count": 0,
            "head": h.GENESIS,
            "package_sha256": None,
            "checkpoint_cbor": None,
            "checkpoint_digest": None,
            "local_policy_sha256": None,
            "decision_sha256": None,
            "recorded_verdict_json": None,
        }
        st_raw, st_sig = _sign(key, _STATE_DOMAIN, init_state, max_bytes=65_536, max_array_items=32)
        new_meta = {**meta, "enrolled_pins": sorted(meta["enrolled_pins"] + [pin_key])}
        meta_raw, meta_sig = _sign(key, _META_DOMAIN, new_meta, max_bytes=131_072, max_array_items=1024)
        db.execute("INSERT INTO peer_pins VALUES (?, ?, ?)", (pin_key, rec_raw, rec_sig))
        db.execute("INSERT INTO peer_states VALUES (?, 0, ?, ?)", (pin_key, st_raw, st_sig))
        cur = db.execute(
            "UPDATE store_meta SET snapshot=?, signature=? WHERE id=1 AND snapshot=? AND signature=?",
            (meta_raw, meta_sig, old_raw, old_sig),
        )
        require(cur.rowcount == 1, "ERR_INTERCHANGE_CONCURRENT_CONFLICT", "store_meta changed concurrently")

    policy_sha = local_policy_sha256(
        trust_sha256=trust_sha256,
        history_id=scope.history_id,
        policy_digest=p_digest,
        witness_key_hex=witness_key,
        trusted_mainnet_tip=trusted_mainnet_tip,
        minimum_confirmations=min_conf,
        require_witness=require_witness,
        require_bitcoin=require_bitcoin,
    )
    return {
        "pin_key": pin_key,
        "trust_sha256": trust_sha256,
        "history_id": scope.history_id,
        "history_profile": profile,
        "epoch": 1,
        "policy_digest": p_digest.hex(),
        "local_policy_sha256": policy_sha.hex(),
        "peer_label": label,
        "peer_label_is_informational_only": True,
        "local_execution_authorized": False,
    }


@dataclass(frozen=True)
class PeerSnapshot:
    pin_key: str
    pin: dict[str, Any]
    local_policy_sha256: bytes
    row_version: int
    raw_state: bytes
    sig_state: bytes
    state: dict[str, Any]


def read_peer_snapshot(directory: Path, trust_sha256: str, history_id: str) -> PeerSnapshot:
    """Verify full store integrity and return the pinned peer record + retained checkpoint."""
    require(is_hex(trust_sha256, 64), "ERR_INTERCHANGE_TRUST_MISMATCH", "invalid trust_sha256")
    require(is_hex(history_id, 32), "ERR_INTERCHANGE_HISTORY_MISMATCH", "invalid history_id")
    _, seal_pub = _load_seal_key(directory)
    with _transaction(directory) as db:
        _check_schema(db)
        _, _, meta = _load_meta(db, seal_pub)
        pins, states = _verify_all_rows(db, seal_pub, meta)
    matches = [pk for pk, pin in pins.items() if pin["trust_sha256"] == trust_sha256 and pin["history_id"] == history_id]
    require(len(matches) <= 1, "ERR_INTERCHANGE_STATE_CORRUPT", "duplicate pin entries for trust/history")
    require(len(matches) == 1, "ERR_INTERCHANGE_UNKNOWN_PEER", "peer trust_sha256 and history_id are not pinned")
    pk = matches[0]
    pin = pins[pk]
    row_version, raw_state, sig_state, state = states[pk]
    pol_sha = local_policy_sha256(
        trust_sha256=pin["trust_sha256"],
        history_id=pin["history_id"],
        policy_digest=pin["policy_digest"],
        witness_key_hex=pin["witness_key_hex"],
        trusted_mainnet_tip=pin["trusted_mainnet_tip"],
        minimum_confirmations=pin["minimum_confirmations"],
        require_witness=pin["require_witness"],
        require_bitcoin=pin["require_bitcoin"],
    )
    return PeerSnapshot(
        pin_key=pk,
        pin=pin,
        local_policy_sha256=pol_sha,
        row_version=row_version,
        raw_state=raw_state,
        sig_state=sig_state,
        state=state,
    )


def _replace_state(
    db: sqlite3.Connection,
    pin_key: str,
    prior_version: int,
    prior_raw: bytes,
    prior_sig: bytes,
    new_version: int,
    new_raw: bytes,
    new_sig: bytes,
) -> bool:
    cur = db.execute(
        "UPDATE peer_states SET row_version=?, snapshot=?, signature=? "
        "WHERE pin_key=? AND row_version=? AND snapshot=? AND signature=?",
        (new_version, new_raw, new_sig, pin_key, prior_version, prior_raw, prior_sig),
    )
    return cur.rowcount == 1


def cas_advance_peer_state(
    directory: Path,
    prior: PeerSnapshot,
    *,
    count: int,
    head: bytes,
    package_sha256: str,
    checkpoint_cbor: bytes,
    checkpoint_digest: str,
    decision_sha256: str,
    verdict: dict[str, Any],
) -> tuple[bool, int]:
    """Atomically advance retained peer checkpoint via compare-and-swap.

    Returns (True, new_version) if committed, or (False, current_version) if
    another writer updated the peer state concurrently.
    """
    key, seal_pub = _load_seal_key(directory)
    require(prior.row_version < _U64_MAX, "ERR_INTERCHANGE_SIZE", "row_version exhausted")
    require(is_strict_int(count, 1, h.MAX_EVENTS) and count > prior.state["count"], "ERR_HISTORY_ROLLBACK", "CAS count must strictly advance")
    new_version = prior.row_version + 1
    verdict_bytes = json.dumps(verdict, sort_keys=True, separators=(",", ":")).encode("utf-8")
    new_state = {
        "pin_key": prior.pin_key,
        "row_version": new_version,
        "count": count,
        "head": head,
        "package_sha256": package_sha256,
        "checkpoint_cbor": checkpoint_cbor,
        "checkpoint_digest": checkpoint_digest,
        "local_policy_sha256": prior.local_policy_sha256,
        "decision_sha256": decision_sha256,
        "recorded_verdict_json": verdict_bytes,
    }
    new_raw, new_sig = _sign(key, _STATE_DOMAIN, new_state, max_bytes=65_536, max_array_items=32)
    with _transaction(directory) as db:
        _check_schema(db)
        _, _, meta = _load_meta(db, seal_pub)
        require(prior.pin_key in meta["enrolled_pins"], "ERR_INTERCHANGE_STATE_CORRUPT", "pin disappeared")
        _load_pin_row(db, seal_pub, prior.pin_key)
        cur_version, _, _, _ = _load_state_row(db, seal_pub, prior.pin_key)
        updated = _replace_state(
            db,
            prior.pin_key,
            prior.row_version,
            prior.raw_state,
            prior.sig_state,
            new_version,
            new_raw,
            new_sig,
        )
        if not updated:
            return False, cur_version
    return True, new_version


def inspect_peer(directory: Path, trust_sha256: str, history_id: str) -> dict[str, Any]:
    snap = read_peer_snapshot(directory, trust_sha256, history_id)
    st = snap.state
    verdict = None
    if st["recorded_verdict_json"] is not None:
        verdict = json.loads(st["recorded_verdict_json"].decode("utf-8"))
    return {
        "pin_key": snap.pin_key,
        "trust_sha256": snap.pin["trust_sha256"],
        "history_id": snap.pin["history_id"],
        "history_profile": snap.pin["history_profile"],
        "epoch": snap.pin["epoch"],
        "policy_digest": snap.pin["policy_digest"].hex(),
        "local_policy_sha256": snap.local_policy_sha256.hex(),
        "peer_label": snap.pin["peer_label"],
        "peer_label_is_informational_only": True,
        "row_version": snap.row_version,
        "retained_count": st["count"],
        "retained_head": st["head"].hex(),
        "retained_checkpoint_digest": st["checkpoint_digest"],
        "accepted_package_sha256": st["package_sha256"],
        "decision_sha256": st["decision_sha256"],
        "recorded_verdict": verdict,
        "local_execution_authorized": False,
    }
