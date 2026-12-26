"""Phase 48D authenticated external continuity custodian protocol and local journal.

Separately versioned (`ailee-continuity-custodian/1`) durable continuity
reference with its own Ed25519 signing key, ordered hash-chained SQLite
journal, explicit scope enrollment, expected-head CAS, idempotent request IDs,
and challenge-verified fresh reads.

The custodian is NOT a producer, executor, witness substitute, or owner of W's
pin policy. A single-host local custodian proves the mechanism only; it does
NOT prove independent administration, physical separation, rollback resistance
against joint compromise, global non-equivocation, or Bitcoin finality.

Cross-host private mTLS transport (`RemoteCustodianSpec`) is specified as an
interface only and is unimplemented/unqualified in 48D. No listener, daemon,
remote-signing endpoint, or Bitcoin operation is added here.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import shutil
import sqlite3
import sys
import tempfile
import time
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Protocol

from ailee_interop.cbor import encode_cbor
from ailee_interop.crypto import sha256_bytes
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from pilots.execution_history import operator, producer, profile as h
from pilots.interchange import contract
from pilots.network import components as c, topology
from pilots.network.components import OperatorError, require

PROTOCOL_VERSION = "ailee-continuity-custodian/1"
RECORD_VERSION = "ailee-continuity-record/1"
RECEIPT_VERSION = "ailee-continuity-receipt/1"
READ_RESPONSE_VERSION = "ailee-continuity-read/1"
EXTENDED_READ_VERSION = "ailee-continuity-read/2"
LOOKUP_VERSION = "ailee-continuity-lookup/1"
CLIENT_STATE_VERSION = "ailee-custodian-client-state/1"
CUSTODIAN_PIN_VERSION = "ailee-custodian-pin/1"

_META_DOMAIN = b"ailee-continuity-1/meta\x00"
_ENROLL_DOMAIN = b"ailee-continuity-1/enrollment\x00"
_RECORD_DOMAIN = b"ailee-continuity-1/record\x00"
_RECEIPT_DOMAIN = b"ailee-continuity-1/receipt\x00"
_READ_DOMAIN = b"ailee-continuity-1/read\x00"
_READ_V2_DOMAIN = b"ailee-continuity-1/read-v2\x00"
_LOOKUP_DOMAIN = b"ailee-continuity-1/lookup\x00"
_REQUEST_DOMAIN = b"ailee-continuity-1/request\x00"
_INTENT_DOMAIN = b"ailee-continuity-1/intent\x00"
_REASON_DOMAIN = b"ailee-continuity-1/reason\x00"

ZERO32 = "0" * 64
MAX_RECORD_BYTES = 16_384
MAX_RECEIPT_BYTES = 20_480
MAX_READ_BYTES = 32_768
MAX_PROOF_STEP = 64
MAX_EXTENDED_READ_BYTES = MAX_PROOF_STEP * MAX_RECEIPT_BYTES + 32_768
MAX_LOOKUP_BYTES = MAX_RECEIPT_BYTES + 8_192
MAX_CLIENT_STATE_BYTES = 128 * 1024
MAX_PENDING_REQUESTS_PER_PEER = 64
MAX_ENROLLMENT_BYTES = 32_768
MAX_STATE_BYTES = 256 * 1024
MAX_DB_BYTES = 16 * 1024 * 1024
MAX_CONFIG_BYTES = 8_192
MAX_CHAIN_SEQ = 10_000
MAX_ROUNDS = 128
MAX_ATTEMPTS_PER_ROUND = 8
MAX_ROUND_DEADLINE_S = 150
MAX_SLOT_QUOTA_BYTES = 16 << 20

_CUSTODIAN_CONFIG_FIELDS = frozenset({
    "version", "role", "custodian_id", "custodian_pub_hex",
    "enabled", "generation", "verifier_bin", "verifier_sha256",
})
_TRANSITIONS = frozenset({
    "enroll", "witness_signed", "reserve_attempt", "intent",
    "commit_complete", "state_sync", "disable", "reenable",
})
_WITNESS_HEAD_FIELDS = frozenset({"count", "head", "checkpoint_digest", "envelope_sha256"})
_ACCEPTED_HEAD_FIELDS = frozenset({
    "version", "count", "head", "checkpoint_digest",
    "package_sha256", "decision_sha256", "policy",
})
_LIMITS_FIELDS = frozenset({
    "max_rounds", "max_attempts_per_round", "round_deadline_s", "slot_quota_bytes",
})
_RECORD_FIELDS = frozenset({
    "version", "custodian_id", "custodian_pub_hex", "run_id", "peer_id",
    "history_id", "trust_sha256", "policy_digest", "enrollment_digest",
    "config_sha256", "config_generation", "peer_generation",
    "seq", "predecessor_digest", "transition",
    "request_id", "request_digest",
    "prior_state_sha256", "new_state_sha256",
    "prior_witness_head", "new_witness_head",
    "prior_accepted_head", "new_accepted_head",
    "round", "attempts_consumed",
    "pending_intent_digest", "package_sha256", "decision_sha256", "reason_sha256",
})
_RECEIPT_FIELDS = frozenset({"version", "record", "record_digest", "signature"})
_READ_FIELDS = frozenset({
    "version", "challenge", "custodian_id", "custodian_pub_hex",
    "run_id", "peer_id", "enrollment_digest",
    "head_seq", "head_record_digest", "head_receipt", "signature",
})
_READ_V2_FIELDS = frozenset({
    "version", "challenge", "custodian_id", "custodian_pub_hex",
    "run_id", "peer_id", "enrollment_digest",
    "from_seq", "from_record_digest",
    "head_seq", "head_record_digest", "head_receipt",
    "extension_receipts", "signature",
})
_LOOKUP_FIELDS = frozenset({
    "version", "challenge", "custodian_id", "custodian_pub_hex",
    "run_id", "peer_id", "enrollment_digest",
    "request_id", "found", "receipt", "signature",
})
_CLIENT_STATE_FIELDS = frozenset({
    "version", "pin_sha256", "custodian_id", "custodian_pub_hex",
    "run_id", "enrollment_digest", "retained", "pending",
})
_SYNC_STATE_BASE_FIELDS = frozenset({
    "version", "peer", "run_id", "approval", "config_sha256", "config_generation",
    "generation", "enabled", "revision", "round", "selected", "cursor", "phase",
    "intent", "attempts", "remaining", "exhausted", "hold", "accepted",
    "signed", "signed_count", "signed_digest", "retained", "audit", "controls",
    "eligible_ns", "deadline_ns",
})
_SYNC_STATE_WITH_ERRORS_FIELDS = _SYNC_STATE_BASE_FIELDS | {"errors"}
_TRANSIENT_HOLDS = frozenset(("ERR_TRANSPORT_UNAVAILABLE", "ERR_TRANSPORT_RATE_LIMITED"))
_PIN_FIELDS = frozenset({
    "version", "custodian_id", "custodian_pub_hex", "run_id",
    "enrollment_digest", "approval_sha256", "config_sha256", "config_generation",
    "peer_ids", "history_ids", "trust_sha256s", "policy_digests", "witness_keys",
    "initial_receipts",
})
_FORBIDDEN_ENTRIES = frozenset({
    "roles", "root.key", "issuer.key", "executor.key", "local_state.db",
    "witness", "witness.key", "witness.db", "store", "store.key", "peer_store.db",
    "tls", "server.key", "client.key", "server.pem", "client.pem", "outbox", "bearer.token",
})

_META_SCHEMA = "CREATE TABLE custodian_meta (id INTEGER PRIMARY KEY CHECK (id=1), snapshot BLOB NOT NULL, signature BLOB NOT NULL)"
_ENROLL_SCHEMA = "CREATE TABLE enrollments (run_id TEXT PRIMARY KEY, enrollment_digest TEXT NOT NULL, record BLOB NOT NULL, signature BLOB NOT NULL)"
_HEADS_SCHEMA = (
    "CREATE TABLE slot_heads (run_id TEXT NOT NULL, peer_id TEXT NOT NULL, seq INTEGER NOT NULL, "
    "record_digest TEXT NOT NULL, peer_generation INTEGER NOT NULL, enabled INTEGER NOT NULL, "
    "state_sha256 TEXT NOT NULL, state_blob BLOB, signed_envelope BLOB NOT NULL, signed_checkpoint BLOB NOT NULL, "
    "accepted_json BLOB NOT NULL, pending_intent_digest TEXT, rounds INTEGER NOT NULL, attempts INTEGER NOT NULL, "
    "exhausted INTEGER NOT NULL, PRIMARY KEY (run_id, peer_id))"
)
_RECORDS_SCHEMA = (
    "CREATE TABLE journal_records (run_id TEXT NOT NULL, peer_id TEXT NOT NULL, seq INTEGER NOT NULL, "
    "record_digest TEXT NOT NULL UNIQUE, request_id TEXT NOT NULL, request_digest TEXT NOT NULL, "
    "receipt_json BLOB NOT NULL, PRIMARY KEY (run_id, peer_id, seq), "
    "UNIQUE (run_id, peer_id, request_id))"
)
_EXPECTED_SCHEMAS = frozenset((_META_SCHEMA, _ENROLL_SCHEMA, _HEADS_SCHEMA, _RECORDS_SCHEMA))
_FIXTURE_KEYS = frozenset((h.ROOT, h.ISSUER, h.EXECUTOR))

LISTENER_STATE_VERSION = "ailee-custodian-listener-state/1"
LISTENER_STATE_FILE = "rpc-listener.json"
LISTENER_LOCK_FILE = ".rpc-listener.lock"
LISTENER_LOCK_MARKER = b"ailee-custodian-rpc-lease/1\n"
MAX_LISTENER_STATE_BYTES = 4_096
_LISTENER_STATE_FIELDS = frozenset({
    "version", "custodian_id", "custodian_pub_hex", "active",
    "owner_epoch", "owner_id", "config_sha256", "config_generation",
    "endpoint", "listener_config_sha256",
})

# Error codes
ERR_MISSING = "ERR_CUSTODY_STATE_MISSING"
ERR_CORRUPT = "ERR_CUSTODY_STATE_CORRUPT"
ERR_DISABLED = "ERR_CUSTODY_DISABLED"
ERR_AUTH = "ERR_CUSTODY_AUTH"
ERR_SCOPE = "ERR_CUSTODY_SCOPE"
ERR_CAS = "ERR_CUSTODY_CAS_CONFLICT"
ERR_CONFLICT = "ERR_CUSTODY_CONFLICT"
ERR_CHAIN = "ERR_CUSTODY_CHAIN"
ERR_CONTINUITY = "ERR_CUSTODY_CONTINUITY"
ERR_STALE = "ERR_CUSTODY_STALE_READ"
ERR_PROOF = "ERR_CUSTODY_PROOF_REQUIRED"
ERR_RECEIPT = "ERR_CUSTODY_RECEIPT_INVALID"
ERR_QUOTA = "ERR_CUSTODY_QUOTA"
ERR_SPLIT = "ERR_CUSTODY_SPLIT_WRITE"
ERR_ROLLBACK = "ERR_CUSTODY_ROLLBACK"
ERR_CLIENT_MISSING = "ERR_CUSTODY_CLIENT_STATE_MISSING"
ERR_CLIENT_CORRUPT = "ERR_CUSTODY_CLIENT_STATE_CORRUPT"
ERR_UNIMPLEMENTED = "ERR_CUSTODY_UNIMPLEMENTED_TRANSPORT"
ERR_REQUIRED = "ERR_SYNC_CUSTODY_REQUIRED"
ERR_RPC_TIMEOUT = "ERR_CUSTODY_RPC_TIMEOUT"
ERR_RPC_UNAVAILABLE = "ERR_CUSTODY_RPC_UNAVAILABLE"


@dataclass(frozen=True)
class RpcGuard:
    """Linearizable listener-epoch, config, and liveness guard checked at commit admission."""

    expected_generation: int
    config_sha256: str
    owner_epoch: int
    owner_id: str
    listener_config_sha256: str
    is_live: Callable[[], bool]
    verify_integrity: Callable[[], None]
    on_revoke: Callable[[], None] | None = None


def _remaining_deadline(deadline: float | None) -> float | None:
    if deadline is None:
        return None
    left = deadline - time.monotonic()
    if left <= 0.0:
        raise OperatorError(ERR_RPC_TIMEOUT, "RPC monotonic deadline exceeded")
    return left


def _validate_listener_state_doc(doc: Any) -> dict[str, Any]:
    require(type(doc) is dict and doc.keys() == _LISTENER_STATE_FIELDS, ERR_CORRUPT, "invalid rpc-listener.json fields")
    require(doc["version"] == LISTENER_STATE_VERSION, ERR_CORRUPT, "unsupported rpc-listener.json version")
    c._check_node_id(doc["custodian_id"], "custodian_id")
    _check_hex64(doc["custodian_pub_hex"], "custodian_pub_hex")
    require(type(doc["active"]) is bool, ERR_CORRUPT, "invalid listener active flag")
    require(contract.is_strict_int(doc["owner_epoch"], 1, (1 << 63) - 1), ERR_CORRUPT, "invalid listener owner_epoch")
    _check_hex64(doc["owner_id"], "owner_id")
    _check_hex64(doc["config_sha256"], "config_sha256")
    require(contract.is_strict_int(doc["config_generation"], 1, c.MAX_GENERATION), ERR_CORRUPT, "invalid config_generation")
    require(type(doc["endpoint"]) is str and 8 <= len(doc["endpoint"]) <= 128, ERR_CORRUPT, "invalid listener endpoint")
    _check_hex64(doc["listener_config_sha256"], "listener_config_sha256")
    return doc


def _load_listener_state_locked(directory: Path) -> dict[str, Any] | None:
    path = directory / LISTENER_STATE_FILE
    if not path.exists() and not path.is_symlink():
        return None
    raw, _ = c.read_checked_file(path, MAX_LISTENER_STATE_BYTES, secret=True, code=ERR_CORRUPT)
    doc = c.parse_strict_json(raw, max_bytes=MAX_LISTENER_STATE_BYTES, code=ERR_CORRUPT)
    require(raw == _canon(doc), ERR_CORRUPT, "non-canonical rpc-listener.json encoding")
    return _validate_listener_state_doc(doc)


def _canon(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")


def _dom_sha(domain: bytes, obj: Any) -> str:
    return sha256_bytes(domain + _canon(obj)).hex()


def _is_hex64(value: Any) -> bool:
    return contract.is_hex(value, 64)


def _is_hex64_nz(value: Any) -> bool:
    return contract.is_hex(value, 64) and value != ZERO32


def _check_hex64(value: Any, label: str, *, allow_zero: bool = False) -> str:
    ok = _is_hex64(value) if allow_zero else _is_hex64_nz(value)
    require(ok, ERR_SCOPE, f"invalid {label}")
    return value


def _epistemics() -> dict[str, Any]:
    return {
        **c._base_epistemics(),
        "custody_protocol": PROTOCOL_VERSION,
        "custody_independence_proven": False,
        "cross_host_custody": "blocked_48e",
        "rollback_against_joint_compromise": False,
    }


def reason_digest(reason: str) -> str:
    c._check_reason(reason)
    return sha256_bytes(_REASON_DOMAIN + reason.encode("utf-8")).hex()


def intent_digest(intent: dict[str, Any] | None) -> str | None:
    if intent is None:
        return None
    require(type(intent) is dict and intent.keys() == {"digest", "target"}, ERR_SCOPE, "invalid intent shape")
    _check_hex64(intent["digest"], "intent digest")
    _validate_accepted_head(_accepted_from_row(intent["target"]))
    return _dom_sha(_INTENT_DOMAIN, intent)


def make_request_id(run_id: str, peer_id: str, transition: str, revision: int, state_sha256: str) -> str:
    return _dom_sha(_REQUEST_DOMAIN, {
        "run_id": run_id, "peer_id": peer_id, "transition": transition,
        "revision": revision, "state_sha256": state_sha256,
    })


def _accepted_from_row(row: dict[str, Any]) -> dict[str, Any]:
    require(type(row) is dict and row.keys() == {
        "version", "count", "head", "checkpoint", "checkpoint_digest",
        "policy", "package", "decision",
    }, ERR_SCOPE, "invalid accepted row shape")
    return {
        "version": row["version"],
        "count": row["count"],
        "head": row["head"],
        "checkpoint_digest": row["checkpoint_digest"],
        "package_sha256": row["package"],
        "decision_sha256": row["decision"],
        "policy": row["policy"],
    }


def _witness_head(raw: bytes, cp: dict[str, Any]) -> dict[str, Any]:
    return {
        "count": cp["count"],
        "head": cp["head"].hex(),
        "checkpoint_digest": h.digest("checkpoint", cp).hex(),
        "envelope_sha256": sha256_bytes(raw).hex(),
    }


def _validate_witness_head(obj: Any) -> dict[str, Any]:
    require(type(obj) is dict and obj.keys() == _WITNESS_HEAD_FIELDS, ERR_RECEIPT, "invalid witness head fields")
    require(contract.is_strict_int(obj["count"], 0, h.MAX_EVENTS), ERR_RECEIPT, "invalid witness head count")
    _check_hex64(obj["head"], "witness head", allow_zero=True)
    _check_hex64(obj["checkpoint_digest"], "witness checkpoint_digest")
    _check_hex64(obj["envelope_sha256"], "witness envelope_sha256")
    if obj["count"] == 0:
        require(obj["head"] == ZERO32, ERR_RECEIPT, "genesis witness head must be zero")
    return obj


def _validate_accepted_head(obj: Any) -> dict[str, Any]:
    require(type(obj) is dict and obj.keys() == _ACCEPTED_HEAD_FIELDS, ERR_RECEIPT, "invalid accepted head fields")
    require(contract.is_strict_int(obj["version"], 0, (1 << 63) - 1), ERR_RECEIPT, "invalid accepted version")
    require(contract.is_strict_int(obj["count"], 0, h.MAX_EVENTS), ERR_RECEIPT, "invalid accepted count")
    _check_hex64(obj["head"], "accepted head", allow_zero=True)
    _check_hex64(obj["policy"], "accepted policy")
    if obj["count"] == 0:
        require(
            obj["version"] == 0 and obj["head"] == ZERO32
            and obj["checkpoint_digest"] is None
            and obj["package_sha256"] is None
            and obj["decision_sha256"] is None,
            ERR_RECEIPT, "empty accepted head must be genesis",
        )
    else:
        require(obj["version"] >= 1, ERR_RECEIPT, "populated accepted head requires version >= 1")
        _check_hex64(obj["checkpoint_digest"], "accepted checkpoint_digest")
        _check_hex64(obj["package_sha256"], "accepted package_sha256")
        _check_hex64(obj["decision_sha256"], "accepted decision_sha256")
    return obj


def _record_digest(record: dict[str, Any]) -> str:
    return _dom_sha(_RECORD_DOMAIN, record)


def _sign_ed(key: Ed25519PrivateKey, domain: bytes, obj: dict[str, Any]) -> str:
    return key.sign(domain + _canon(obj)).hex()


def _verify_ed(pub_hex: str, domain: bytes, obj: dict[str, Any], sig_hex: Any) -> None:
    _check_hex64(pub_hex, "public key")
    require(contract.is_even_lower_hex(sig_hex) and len(sig_hex) == 128, ERR_AUTH, "invalid signature encoding")
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex)).verify(
            bytes.fromhex(sig_hex), domain + _canon(obj)
        )
    except (InvalidSignature, ValueError) as exc:
        raise OperatorError(ERR_AUTH, "signature verification failed") from exc


def _validate_record_shape(record: Any) -> dict[str, Any]:
    require(type(record) is dict and record.keys() == _RECORD_FIELDS, ERR_RECEIPT, "invalid record fields")
    require(len(_canon(record)) <= MAX_RECORD_BYTES, ERR_RECEIPT, "record exceeds size bound")
    require(record["version"] == RECORD_VERSION, ERR_RECEIPT, "unsupported record version")
    c._check_node_id(record["custodian_id"], "custodian_id")
    c._check_node_id(record["peer_id"], "peer_id")
    _check_hex64(record["custodian_pub_hex"], "custodian_pub_hex")
    _check_hex64(record["run_id"], "run_id")
    require(contract.is_hex(record["history_id"], 32), ERR_RECEIPT, "invalid history_id")
    for k in ("trust_sha256", "policy_digest", "enrollment_digest", "config_sha256", "request_id", "request_digest"):
        _check_hex64(record[k], k)
    for k in ("predecessor_digest", "prior_state_sha256", "new_state_sha256"):
        _check_hex64(record[k], k, allow_zero=True)
    for k in ("pending_intent_digest", "package_sha256", "decision_sha256", "reason_sha256"):
        if record[k] is not None:
            _check_hex64(record[k], k)
    require(record["transition"] in _TRANSITIONS, ERR_RECEIPT, "invalid transition")
    require(contract.is_strict_int(record["config_generation"], 1, c.MAX_GENERATION), ERR_RECEIPT, "invalid config_generation")
    require(contract.is_strict_int(record["peer_generation"], 1, c.MAX_GENERATION), ERR_RECEIPT, "invalid peer_generation")
    require(contract.is_strict_int(record["seq"], 1, MAX_CHAIN_SEQ), ERR_RECEIPT, "invalid seq")
    if record["seq"] == 1:
        require(record["transition"] == "enroll" and record["predecessor_digest"] == ZERO32, ERR_RECEIPT, "invalid genesis record")
    else:
        require(record["transition"] != "enroll" and record["predecessor_digest"] != ZERO32, ERR_RECEIPT, "invalid non-genesis record")
    require(contract.is_strict_int(record["round"], 0, MAX_ROUNDS), ERR_RECEIPT, "invalid round")
    require(contract.is_strict_int(record["attempts_consumed"], 0, MAX_ATTEMPTS_PER_ROUND * MAX_ROUNDS), ERR_RECEIPT, "invalid attempts")
    _validate_witness_head(record["prior_witness_head"])
    _validate_witness_head(record["new_witness_head"])
    _validate_accepted_head(record["prior_accepted_head"])
    _validate_accepted_head(record["new_accepted_head"])
    return record


def verify_receipt(receipt: Any, *, expected_pub_hex: str) -> dict[str, Any]:
    """Cryptographically verify a signed continuity receipt against an enrolled public key."""
    require(type(receipt) is dict and receipt.keys() == _RECEIPT_FIELDS, ERR_RECEIPT, "invalid receipt fields")
    require(len(_canon(receipt)) <= MAX_RECEIPT_BYTES, ERR_RECEIPT, "receipt exceeds size bound")
    require(receipt["version"] == RECEIPT_VERSION, ERR_RECEIPT, "unsupported receipt version")
    record = _validate_record_shape(receipt["record"])
    _check_hex64(expected_pub_hex, "expected_pub_hex")
    require(record["custodian_pub_hex"] == expected_pub_hex, ERR_AUTH, "receipt custodian key mismatch")
    digest = _record_digest(record)
    require(receipt["record_digest"] == digest, ERR_RECEIPT, "record_digest mismatch")
    body = {"version": RECEIPT_VERSION, "record_digest": digest, "record": record}
    _verify_ed(expected_pub_hex, _RECEIPT_DOMAIN, body, receipt["signature"])
    return record


def verify_fresh_read(
    response: Any,
    *,
    expected_pub_hex: str,
    expected_run_id: str,
    expected_peer_id: str,
    expected_enrollment_digest: str,
    expected_challenge: str,
    min_seq: int = 0,
    retained_seq: int | None = None,
    retained_record_digest: str | None = None,
    allow_unproven_advance: bool = False,
) -> dict[str, Any]:
    """Verify a challenge-bound /1 fresh read.

    A signed /1 response alone does NOT prove ancestry from a retained digest.
    When `head_seq > retained_seq`, fails closed with ERR_CUSTODY_PROOF_REQUIRED
    unless a caller explicitly opts out (never done by LocalCustodianClient).
    """
    require(type(response) is dict and response.keys() == _READ_FIELDS, ERR_RECEIPT, "invalid read response fields")
    require(len(_canon(response)) <= MAX_READ_BYTES, ERR_RECEIPT, "read response exceeds size bound")
    require(response["version"] == READ_RESPONSE_VERSION, ERR_RECEIPT, "unsupported read version")
    _check_hex64(expected_challenge, "expected_challenge")
    require(response["challenge"] == expected_challenge, ERR_STALE, "read challenge mismatch (replayed or stale response)")
    require(response["custodian_pub_hex"] == expected_pub_hex, ERR_AUTH, "read custodian key mismatch")
    require(response["run_id"] == expected_run_id, ERR_SCOPE, "read run_id mismatch")
    require(response["peer_id"] == expected_peer_id, ERR_SCOPE, "read peer_id mismatch")
    require(response["enrollment_digest"] == expected_enrollment_digest, ERR_SCOPE, "read enrollment_digest mismatch")
    body = {k: v for k, v in response.items() if k != "signature"}
    _verify_ed(expected_pub_hex, _READ_DOMAIN, body, response["signature"])
    record = verify_receipt(response["head_receipt"], expected_pub_hex=expected_pub_hex)
    require(
        record["run_id"] == expected_run_id
        and record["peer_id"] == expected_peer_id
        and record["enrollment_digest"] == expected_enrollment_digest
        and record["custodian_id"] == response["custodian_id"]
        and record["seq"] == response["head_seq"]
        and response["head_receipt"]["record_digest"] == response["head_record_digest"],
        ERR_RECEIPT, "read response disagrees with embedded head receipt",
    )
    seq = response["head_seq"]
    require(contract.is_strict_int(min_seq, 0, MAX_CHAIN_SEQ) and seq >= min_seq, ERR_STALE, "read head behind minimum seq")
    if retained_seq is not None:
        require(contract.is_strict_int(retained_seq, 0, MAX_CHAIN_SEQ), ERR_SCOPE, "invalid retained_seq")
        if seq < retained_seq:
            raise OperatorError(ERR_STALE, "custodian head behind retained reference pin")
        if seq == retained_seq and retained_record_digest is not None:
            require(response["head_record_digest"] == retained_record_digest, ERR_CHAIN, "conflicting receipt at retained seq")
        if seq > retained_seq and not allow_unproven_advance:
            raise OperatorError(ERR_PROOF, "higher-sequence /1 read lacks contiguous extension proof")
    return record


def _check_step_monotonic(prior_rec: dict[str, Any], next_rec: dict[str, Any]) -> None:
    require(next_rec["seq"] == prior_rec["seq"] + 1, ERR_CHAIN, "non-contiguous extension seq")
    require(next_rec["predecessor_digest"] == _record_digest(prior_rec), ERR_CHAIN, "broken predecessor_digest link")
    require(
        next_rec["custodian_id"] == prior_rec["custodian_id"]
        and next_rec["custodian_pub_hex"] == prior_rec["custodian_pub_hex"]
        and next_rec["run_id"] == prior_rec["run_id"]
        and next_rec["peer_id"] == prior_rec["peer_id"]
        and next_rec["enrollment_digest"] == prior_rec["enrollment_digest"]
        and next_rec["history_id"] == prior_rec["history_id"]
        and next_rec["trust_sha256"] == prior_rec["trust_sha256"]
        and next_rec["policy_digest"] == prior_rec["policy_digest"]
        and next_rec["config_sha256"] == prior_rec["config_sha256"]
        and next_rec["config_generation"] == prior_rec["config_generation"],
        ERR_CHAIN, "extension record scope changed",
    )
    require(
        next_rec["peer_generation"] >= prior_rec["peer_generation"]
        and next_rec["round"] >= prior_rec["round"]
        and next_rec["attempts_consumed"] >= prior_rec["attempts_consumed"]
        and next_rec["new_witness_head"]["count"] >= prior_rec["new_witness_head"]["count"]
        and next_rec["new_accepted_head"]["version"] >= prior_rec["new_accepted_head"]["version"]
        and next_rec["new_accepted_head"]["count"] >= prior_rec["new_accepted_head"]["count"]
        and next_rec["prior_witness_head"] == prior_rec["new_witness_head"]
        and next_rec["prior_accepted_head"] == prior_rec["new_accepted_head"]
        and next_rec["prior_state_sha256"] == prior_rec["new_state_sha256"],
        ERR_CHAIN, "extension record continuity regression",
    )


def verify_extended_read(
    response: Any,
    *,
    expected_pub_hex: str,
    expected_run_id: str,
    expected_peer_id: str,
    expected_enrollment_digest: str,
    expected_challenge: str,
    from_seq: int,
    from_record_digest: str,
    max_steps: int = MAX_PROOF_STEP,
) -> dict[str, Any]:
    """Verify a challenge-bound /2 read carrying a contiguous extension proof.

    Proves every single link from `(from_seq, from_record_digest)` through
    `(head_seq, head_record_digest)`. Rejects missing, gapped, reordered,
    duplicated, substituted, wrong-scope, wrong-key, stale, and oversized proofs.
    """
    require(type(response) is dict and response.keys() == _READ_V2_FIELDS, ERR_RECEIPT, "invalid /2 read fields")
    require(len(_canon(response)) <= MAX_EXTENDED_READ_BYTES, ERR_RECEIPT, "/2 read exceeds byte bound")
    require(response["version"] == EXTENDED_READ_VERSION, ERR_RECEIPT, "unsupported /2 read version")
    require(contract.is_strict_int(from_seq, 1, MAX_CHAIN_SEQ), ERR_SCOPE, "invalid from_seq")
    _check_hex64(from_record_digest, "from_record_digest")
    _check_hex64(expected_challenge, "expected_challenge")
    require(contract.is_strict_int(max_steps, 0, MAX_PROOF_STEP), ERR_SCOPE, "invalid max_steps")
    require(response["challenge"] == expected_challenge, ERR_STALE, "/2 read challenge mismatch")
    require(response["custodian_pub_hex"] == expected_pub_hex, ERR_AUTH, "/2 read custodian key mismatch")
    require(response["run_id"] == expected_run_id, ERR_SCOPE, "/2 read run_id mismatch")
    require(response["peer_id"] == expected_peer_id, ERR_SCOPE, "/2 read peer_id mismatch")
    require(response["enrollment_digest"] == expected_enrollment_digest, ERR_SCOPE, "/2 read enrollment_digest mismatch")
    require(response["from_seq"] == from_seq and response["from_record_digest"] == from_record_digest,
            ERR_CHAIN, "/2 read anchor mismatch")
    body = {k: v for k, v in response.items() if k != "signature"}
    _verify_ed(expected_pub_hex, _READ_V2_DOMAIN, body, response["signature"])

    head_seq = response["head_seq"]
    head_digest = response["head_record_digest"]
    require(contract.is_strict_int(head_seq, 1, MAX_CHAIN_SEQ), ERR_RECEIPT, "invalid head_seq")
    _check_hex64(head_digest, "head_record_digest")
    if head_seq < from_seq:
        raise OperatorError(ERR_STALE, "custodian head behind retained anchor")
    ext = response["extension_receipts"]
    require(type(ext) is list and len(ext) <= max_steps, ERR_RECEIPT, "extension proof missing or oversized")
    head_rec = verify_receipt(response["head_receipt"], expected_pub_hex=expected_pub_hex)
    require(
        head_rec["run_id"] == expected_run_id
        and head_rec["peer_id"] == expected_peer_id
        and head_rec["enrollment_digest"] == expected_enrollment_digest
        and head_rec["custodian_id"] == response["custodian_id"]
        and head_rec["seq"] == head_seq
        and response["head_receipt"]["record_digest"] == head_digest,
        ERR_RECEIPT, "/2 read disagrees with head receipt",
    )
    if head_seq == from_seq:
        require(head_digest == from_record_digest, ERR_CHAIN, "conflicting receipt at retained seq")
        require(len(ext) == 0, ERR_CHAIN, "unexpected extension receipts at equal seq")
        return head_rec

    expected_len = head_seq - from_seq
    require(len(ext) == expected_len, ERR_CHAIN, "extension proof length disagrees with seq span")
    prev_digest = from_record_digest
    prev_rec: dict[str, Any] | None = None
    for idx, step_receipt in enumerate(ext, 1):
        step_rec = verify_receipt(step_receipt, expected_pub_hex=expected_pub_hex)
        require(
            step_rec["run_id"] == expected_run_id
            and step_rec["peer_id"] == expected_peer_id
            and step_rec["enrollment_digest"] == expected_enrollment_digest
            and step_rec["custodian_id"] == response["custodian_id"]
            and step_rec["seq"] == from_seq + idx
            and step_rec["predecessor_digest"] == prev_digest,
            ERR_CHAIN, "extension proof broken, gapped, reordered, or substituted",
        )
        if prev_rec is not None:
            _check_step_monotonic(prev_rec, step_rec)
        prev_digest = step_receipt["record_digest"]
        prev_rec = step_rec
    require(
        ext[-1] == response["head_receipt"] and prev_digest == head_digest,
        ERR_CHAIN, "extension proof tip disagrees with head receipt",
    )
    return head_rec


def verify_lookup_response(
    response: Any,
    *,
    expected_pub_hex: str,
    expected_run_id: str,
    expected_peer_id: str,
    expected_enrollment_digest: str,
    expected_request_id: str,
    expected_challenge: str,
) -> dict[str, Any] | None:
    """Verify a challenge-bound lookup response for an idempotent request ID."""
    require(type(response) is dict and response.keys() == _LOOKUP_FIELDS, ERR_RECEIPT, "invalid lookup fields")
    require(len(_canon(response)) <= MAX_LOOKUP_BYTES, ERR_RECEIPT, "lookup response exceeds size bound")
    require(response["version"] == LOOKUP_VERSION, ERR_RECEIPT, "unsupported lookup version")
    _check_hex64(expected_challenge, "expected_challenge")
    _check_hex64(expected_request_id, "expected_request_id")
    require(response["challenge"] == expected_challenge, ERR_STALE, "lookup challenge mismatch")
    require(response["custodian_pub_hex"] == expected_pub_hex, ERR_AUTH, "lookup key mismatch")
    require(response["run_id"] == expected_run_id, ERR_SCOPE, "lookup run_id mismatch")
    require(response["peer_id"] == expected_peer_id, ERR_SCOPE, "lookup peer_id mismatch")
    require(response["enrollment_digest"] == expected_enrollment_digest, ERR_SCOPE, "lookup enrollment_digest mismatch")
    require(response["request_id"] == expected_request_id, ERR_SCOPE, "lookup request_id mismatch")
    require(type(response["found"]) is bool, ERR_RECEIPT, "lookup found must be boolean")
    body = {k: v for k, v in response.items() if k != "signature"}
    _verify_ed(expected_pub_hex, _LOOKUP_DOMAIN, body, response["signature"])
    if not response["found"]:
        require(response["receipt"] is None, ERR_RECEIPT, "not-found lookup must omit receipt")
        return None
    receipt = response["receipt"]
    rec = verify_receipt(receipt, expected_pub_hex=expected_pub_hex)
    require(
        rec["custodian_id"] == response["custodian_id"]
        and rec["run_id"] == expected_run_id
        and rec["peer_id"] == expected_peer_id
        and rec["enrollment_digest"] == expected_enrollment_digest
        and rec["request_id"] == expected_request_id,
        ERR_RECEIPT, "lookup receipt binding mismatch",
    )
    return receipt


def _witness_request_digest(
    *, expected_seq: int, expected_record_digest: str, witness_sha256: str, bundle_sha256: str
) -> str:
    return _dom_sha(_REQUEST_DOMAIN, {
        "transition": "witness_signed",
        "expected_seq": expected_seq,
        "expected_record_digest": expected_record_digest,
        "witness_sha256": witness_sha256,
        "bundle_sha256": bundle_sha256,
    })


def _state_request_digest(
    *,
    transition: str,
    expected_seq: int,
    expected_record_digest: str,
    old_state_sha256: str,
    new_state_sha256: str,
    package_sha256: str | None,
    decision_sha256: str | None,
    reason_sha256: str | None,
) -> str:
    return _dom_sha(_REQUEST_DOMAIN, {
        "transition": transition,
        "expected_seq": expected_seq,
        "expected_record_digest": expected_record_digest,
        "old_state_sha256": old_state_sha256,
        "new_state_sha256": new_state_sha256,
        "package_sha256": package_sha256,
        "decision_sha256": decision_sha256,
        "reason_sha256": reason_sha256,
    })


def _verify_witness_envelope(peer: dict[str, Any], raw: bytes) -> dict[str, Any]:
    try:
        require(type(raw) is bytes and 0 < len(raw) <= contract.MAX_WITNESS_BYTES, ERR_SCOPE, "invalid witness envelope size")
        doc = h.canonical(raw)
        h.fields(doc, "checkpoint", "signature")
        cp = doc["checkpoint"]
        h.fields(cp, "version", "history_id", "policy_digest", "count", "head")
        require(
            cp["version"] == "ailee-history-checkpoint/1"
            and cp["history_id"] == peer["history_id"]
            and cp["policy_digest"] == bytes.fromhex(peer["policy_digest"])
            and contract.is_strict_int(cp["count"], 0, h.MAX_EVENTS)
            and contract.is_bstr32(cp["head"])
            and (cp["count"] > 0 or cp["head"] == h.GENESIS),
            ERR_SCOPE, "witness checkpoint scope mismatch",
        )
        h.verify(bytes.fromhex(peer["witness_key"]), "witness", cp, doc["signature"])
        return cp
    except (KeyError, TypeError, ValueError, h.PilotError) as exc:
        raise OperatorError(ERR_AUTH, "witness envelope verification failed") from exc


def _verify_bundle_extension(
    *,
    verifier_bin: str,
    verifier_sha256: str,
    trust_raw: bytes,
    trust_sha256: str,
    history_id: str,
    bundle_raw: bytes,
    prior_cp_raw: bytes | None,
    prior_cp_digest: str | None,
    timeout_s: float = 15.0,
) -> tuple[dict[str, Any], bytes]:
    require(type(bundle_raw) is bytes and 1 <= len(bundle_raw) <= contract.MAX_BUNDLE_BYTES, ERR_SCOPE, "invalid bundle size")
    require(timeout_s > 0, "ERR_CUSTODY_RPC_TIMEOUT", "verifier deadline exhausted")
    with tempfile.TemporaryDirectory(prefix="ailee-cust-verify-") as tmp_name:
        tmp = Path(tmp_name)
        os.chmod(tmp, 0o700)
        trust_f = tmp / "trust.cbor"
        bundle_f = tmp / "bundle.cbor"
        cp_out = tmp / "checkpoint.cbor"
        c.atomic_write_new_mode(trust_f, trust_raw, 0o600)
        c.atomic_write_new_mode(bundle_f, bundle_raw, 0o600)
        cmd = [
            "verify-operator-history",
            "--bundle", str(bundle_f),
            "--history-id", history_id,
            "--trust", str(trust_f),
            "--trust-sha256", trust_sha256,
            "--checkpoint-out", str(cp_out),
        ]
        if prior_cp_raw is not None:
            _check_hex64(prior_cp_digest, "prior_cp_digest")
            prev_f = tmp / "previous.cbor"
            c.atomic_write_new_mode(prev_f, prior_cp_raw, 0o600)
            cmd.extend(["--previous", str(prev_f), "--previous-digest", prior_cp_digest])  # type: ignore[list-item]
        with c.executable_snapshot(verifier_bin, verifier_sha256, kind="verifier") as (prefix, _):
            try:
                rc, stdout, stderr = c.run_scrubbed([*prefix, *cmd], cwd=tmp, env={"PATH": ""}, timeout_s=min(15.0, timeout_s))
            except OperatorError as exc:
                if exc.code == "ERR_OP_BINARY" and exc.detail == "subprocess timed out":
                    raise OperatorError(ERR_RPC_TIMEOUT, "verifier deadline exhausted") from exc
                raise
        if rc != 0:
            line = stderr.decode("utf-8", errors="replace").strip().splitlines()[:1]
            code = line[0].split(":", 1)[0].strip() if line else "ERR_VERIFIER_FAILED"
            raise OperatorError(code, "native verifier rejected witness bundle extension")
        report = c.parse_strict_json(stdout, max_bytes=contract.MAX_VERIFIER_STDOUT_BYTES, code="ERR_OP_VERIFIER_MISMATCH")
        cp_raw, _ = c.read_checked_file(cp_out, contract.MAX_CHECKPOINT_BYTES, secret=True, code="ERR_OP_VERIFIER_MISMATCH")
    require(
        "verified" not in report
        and report.get("mode") == "offline_operator"
        and report.get("history_id") == history_id
        and report.get("trust_sha256") == trust_sha256
        and report.get("replay") == "matched"
        and report.get("replay_verified") is True
        and report.get("prefix_linked") is True
        and report.get("execution_verified") is False
        and report.get("historical_execution_verified") is False
        and report.get("operational_authority") is False
        and report.get("independence_proven") is False,
        "ERR_OP_VERIFIER_MISMATCH", "custodian verifier report failed epistemic/binding checks",
    )
    return report, cp_raw


def _scan_custodian_dir(directory: Path) -> None:
    stack = [directory]
    seen = 0
    while stack:
        cur = stack.pop()
        with os.scandir(cur) as it:
            for entry in it:
                seen += 1
                require(seen <= 256, ERR_CORRUPT, "custodian directory entry bound exceeded")
                if entry.is_symlink():
                    raise OperatorError("ERR_OP_UNSAFE_FILE", f"symlink forbidden in custodian dir: {entry.name}")
                if entry.name in _FORBIDDEN_ENTRIES:
                    raise OperatorError("ERR_OP_SEPARATION", f"forbidden entry in custodian dir: {entry.name}")
                if entry.is_dir(follow_symlinks=False):
                    raise OperatorError("ERR_OP_UNSAFE_FILE", f"unexpected subdirectory in custodian dir: {entry.name}")


@dataclass(frozen=True)
class CustodianPin:
    """W-held independently enrolled public pin for continuity custodian C."""

    custodian_id: str
    custodian_pub_hex: str
    run_id: str
    enrollment_digest: str
    approval_sha256: str
    config_sha256: str
    config_generation: int
    peer_ids: tuple[str, str]
    history_ids: dict[str, str]
    trust_sha256s: dict[str, str]
    policy_digests: dict[str, str]
    witness_keys: dict[str, str]
    initial_receipts: dict[str, dict[str, Any]]

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": CUSTODIAN_PIN_VERSION,
            "custodian_id": self.custodian_id,
            "custodian_pub_hex": self.custodian_pub_hex,
            "run_id": self.run_id,
            "enrollment_digest": self.enrollment_digest,
            "approval_sha256": self.approval_sha256,
            "config_sha256": self.config_sha256,
            "config_generation": self.config_generation,
            "peer_ids": list(self.peer_ids),
            "history_ids": dict(self.history_ids),
            "trust_sha256s": dict(self.trust_sha256s),
            "policy_digests": dict(self.policy_digests),
            "witness_keys": dict(self.witness_keys),
            "initial_receipts": dict(self.initial_receipts),
        }

    @classmethod
    def from_dict(cls, doc: Any) -> CustodianPin:
        require(type(doc) is dict and doc.keys() == _PIN_FIELDS, ERR_SCOPE, "invalid custodian pin fields")
        require(doc["version"] == CUSTODIAN_PIN_VERSION, ERR_SCOPE, "unsupported custodian pin version")
        c._check_node_id(doc["custodian_id"], "custodian_id")
        _check_hex64(doc["custodian_pub_hex"], "custodian_pub_hex")
        for k in ("run_id", "enrollment_digest", "approval_sha256", "config_sha256"):
            _check_hex64(doc[k], k)
        require(contract.is_strict_int(doc["config_generation"], 1, c.MAX_GENERATION), ERR_SCOPE, "invalid config_generation")
        pids = doc["peer_ids"]
        require(type(pids) is list and len(pids) == 2 and pids == sorted(set(pids)), ERR_SCOPE, "invalid peer_ids")
        for pid in pids:
            c._check_node_id(pid, "peer_id")
        for map_key in ("history_ids", "trust_sha256s", "policy_digests", "witness_keys", "initial_receipts"):
            require(type(doc[map_key]) is dict and set(doc[map_key].keys()) == set(pids), ERR_SCOPE, f"invalid {map_key}")
        for pid in pids:
            require(contract.is_hex(doc["history_ids"][pid], 32), ERR_SCOPE, "invalid history_id")
            _check_hex64(doc["trust_sha256s"][pid], "trust_sha256")
            _check_hex64(doc["policy_digests"][pid], "policy_digest")
            _check_hex64(doc["witness_keys"][pid], "witness_key")
            rec = verify_receipt(doc["initial_receipts"][pid], expected_pub_hex=doc["custodian_pub_hex"])
            require(
                rec["seq"] == 1 and rec["transition"] == "enroll"
                and rec["run_id"] == doc["run_id"]
                and rec["peer_id"] == pid
                and rec["enrollment_digest"] == doc["enrollment_digest"]
                and rec["history_id"] == doc["history_ids"][pid]
                and rec["trust_sha256"] == doc["trust_sha256s"][pid]
                and rec["policy_digest"] == doc["policy_digests"][pid]
                and rec["config_sha256"] == doc["config_sha256"]
                and rec["config_generation"] == doc["config_generation"],
                ERR_SCOPE, f"initial receipt mismatch for peer {pid}",
            )
        return cls(
            custodian_id=doc["custodian_id"],
            custodian_pub_hex=doc["custodian_pub_hex"],
            run_id=doc["run_id"],
            enrollment_digest=doc["enrollment_digest"],
            approval_sha256=doc["approval_sha256"],
            config_sha256=doc["config_sha256"],
            config_generation=doc["config_generation"],
            peer_ids=(pids[0], pids[1]),
            history_ids=dict(doc["history_ids"]),
            trust_sha256s=dict(doc["trust_sha256s"]),
            policy_digests=dict(doc["policy_digests"]),
            witness_keys=dict(doc["witness_keys"]),
            initial_receipts=dict(doc["initial_receipts"]),
        )

    def save(self, path: Path) -> None:
        c.atomic_write_new_mode(path, c.encode_canonical_json(self.to_dict()), 0o600)

    @classmethod
    def load(cls, path: Path) -> CustodianPin:
        raw, _ = c.read_checked_file(path, MAX_ENROLLMENT_BYTES, secret=True, code=ERR_SCOPE)
        return cls.from_dict(c.parse_strict_json(raw, max_bytes=MAX_ENROLLMENT_BYTES, code=ERR_SCOPE))


class ContinuityReference(Protocol):
    """Protocol implemented by local custodian clients and future cross-host adapters."""

    is_disposable: bool
    mode: str

    def check(self, inventory: dict[str, Any], run_id: str) -> None: ...
    def signed(self, peer: dict[str, Any]) -> tuple[bytes, dict[str, Any]]: ...
    def compare(self, pid: str, raw: bytes) -> None: ...
    def replace(self, pid: str, old: bytes | None, new: bytes, **kwargs: Any) -> dict[str, Any] | None: ...


class CustodianBackend(Protocol):
    """Typed backend interface shared by LocalCustodianClient and RemoteCustodianClient."""

    def fresh_read_extended(
        self,
        *,
        run_id: str,
        peer_id: str,
        challenge: str,
        from_seq: int,
        from_record_digest: str,
        max_steps: int = MAX_PROOF_STEP,
        _deadline: float | None = None,
    ) -> dict[str, Any]: ...

    def lookup_request(
        self,
        *,
        run_id: str,
        peer_id: str,
        request_id: str,
        challenge: str,
        _deadline: float | None = None,
    ) -> dict[str, Any]: ...

    def check_enrollment(self, *, run_id: str, inventory: dict[str, Any], _deadline: float | None = None) -> str: ...

    def get_slot_state(self, *, run_id: str, peer_id: str, _deadline: float | None = None) -> tuple[bytes, bytes | None, int, str]: ...

    def record_witness_signed(
        self,
        *,
        run_id: str,
        peer_id: str,
        witness_envelope: bytes,
        bundle_raw: bytes,
        expected_seq: int,
        expected_record_digest: str,
        request_id: str,
        _deadline: float | None = None,
    ) -> dict[str, Any]: ...

    def commit_state_transition(
        self,
        *,
        run_id: str,
        peer_id: str,
        transition: str,
        expected_seq: int,
        expected_record_digest: str,
        request_id: str,
        old_state_raw: bytes | None,
        new_state_raw: bytes,
        package_sha256: str | None = None,
        decision_sha256: str | None = None,
        reason: str | None = None,
        _deadline: float | None = None,
    ) -> dict[str, Any]: ...


@dataclass(frozen=True)
class RemoteCustodianSpec:
    """Backward-compatible 48D interface specification stub.

    Superseded in Phase 48E.1 by `RemoteCustodianConfig` and
    `RemoteCustodianClient` in `pilots.network.custodian_transport`. Calling
    `open_client()` without explicit transport credentials continues to fail
    closed with `ERR_CUSTODY_UNIMPLEMENTED_TRANSPORT`.
    """

    endpoint: str
    server_ca_sha256: str
    client_ca_sha256: str
    server_spki_sha256: str
    client_spki_sha256: str
    custodian_pub_hex: str
    connect_timeout_s: float = 5.0
    read_timeout_s: float = 5.0
    max_retries: int = 0

    def validate_spec(self) -> dict[str, Any]:
        host, port = c._check_private_endpoint(self.endpoint)
        pins = (self.server_ca_sha256, self.client_ca_sha256, self.server_spki_sha256, self.client_spki_sha256)
        for p in pins:
            _check_hex64(p, "remote TLS pin")
        require(len(set(pins)) == 4, ERR_SCOPE, "remote custodian TLS pins must be distinct")
        _check_hex64(self.custodian_pub_hex, "custodian_pub_hex")
        require(self.max_retries == 0, ERR_SCOPE, "transport retries owned exclusively by caller")
        return {"endpoint": f"https://{host}:{port}", "qualified": False, "implemented": False}

    def open_client(self, *_args: Any, **_kwargs: Any) -> None:
        self.validate_spec()
        raise OperatorError(
            ERR_UNIMPLEMENTED,
            "unconfigured spec-only RemoteCustodianSpec; use RemoteCustodianConfig and RemoteCustodianClient",
        )


def _check_schema(db: sqlite3.Connection) -> None:
    require(db.execute("PRAGMA quick_check(1)").fetchall() == [("ok",)], ERR_CORRUPT, "custodian quick_check failed")
    rows = db.execute("SELECT sql FROM sqlite_schema WHERE sql IS NOT NULL").fetchall()
    require({r[0] for r in rows} == _EXPECTED_SCHEMAS and len(rows) == 4, ERR_CORRUPT, "unexpected custodian schema")


def _load_meta(db: sqlite3.Connection, pub_hex: str) -> dict[str, Any]:
    rows = db.execute("SELECT id, snapshot, signature FROM custodian_meta LIMIT 2").fetchall()
    require(len(rows) == 1 and rows[0][0] == 1, ERR_CORRUPT, "missing or duplicate custodian_meta")
    _, raw, sig = rows[0]
    meta = c.parse_strict_json(raw, max_bytes=4096, code=ERR_CORRUPT)
    require(
        meta.keys() == {"version", "custodian_id", "custodian_pub_hex"}
        and meta["version"] == PROTOCOL_VERSION
        and meta["custodian_pub_hex"] == pub_hex,
        ERR_CORRUPT, "custodian_meta binding mismatch",
    )
    _verify_ed(pub_hex, _META_DOMAIN, meta, sig.decode("ascii") if type(sig) is bytes else sig)
    return meta


def _load_enrollment(db: sqlite3.Connection, pub_hex: str, run_id: str) -> tuple[str, dict[str, Any]]:
    row = db.execute(
        "SELECT enrollment_digest, record, signature FROM enrollments WHERE run_id=?", (run_id,)
    ).fetchone()
    require(row is not None, ERR_SCOPE, f"run not enrolled: {run_id}")
    enr_digest, raw, sig = row
    doc = c.parse_strict_json(raw, max_bytes=MAX_ENROLLMENT_BYTES, code=ERR_CORRUPT)
    require(_dom_sha(_ENROLL_DOMAIN, doc) == enr_digest, ERR_CORRUPT, "enrollment digest mismatch")
    _verify_ed(pub_hex, _ENROLL_DOMAIN, doc, sig.decode("ascii") if type(sig) is bytes else sig)
    require(doc.get("run_id") == run_id and doc.get("custodian_pub_hex") == pub_hex, ERR_CORRUPT, "enrollment binding mismatch")
    return enr_digest, doc


def _verify_chain_locked(
    db: sqlite3.Connection,
    pub_hex: str,
    run_id: str,
    peer_id: str,
    enr_digest: str,
    *,
    deadline: float | None = None,
) -> tuple[int, str, dict[str, Any]]:
    _remaining_deadline(deadline)
    rows = db.execute(
        "SELECT seq, record_digest, request_id, request_digest, receipt_json "
        "FROM journal_records WHERE run_id=? AND peer_id=? ORDER BY seq ASC",
        (run_id, peer_id),
    ).fetchall()
    require(len(rows) >= 1, ERR_CHAIN, "missing genesis record")
    prev_digest = ZERO32
    last_record: dict[str, Any] = {}
    for expected_seq, (seq, rec_digest, req_id, req_digest, rec_json) in enumerate(rows, 1):
        _remaining_deadline(deadline)
        require(seq == expected_seq, ERR_CHAIN, "non-contiguous custodian sequence")
        receipt = c.parse_strict_json(rec_json, max_bytes=MAX_RECEIPT_BYTES, code=ERR_CORRUPT)
        record = verify_receipt(receipt, expected_pub_hex=pub_hex)
        require(
            receipt["record_digest"] == rec_digest
            and record["seq"] == seq
            and record["predecessor_digest"] == prev_digest
            and record["run_id"] == run_id
            and record["peer_id"] == peer_id
            and record["enrollment_digest"] == enr_digest
            and record["request_id"] == req_id
            and record["request_digest"] == req_digest,
            ERR_CHAIN, "custodian hash-chain verification failed",
        )
        prev_digest = rec_digest
        last_record = record
    return len(rows), prev_digest, last_record


class Custodian:
    """Isolated durable continuity custodian operating on its own private directory."""

    def __init__(self, directory: Path) -> None:
        self.directory = directory

    def _load_config(self) -> tuple[dict[str, Any], str]:
        c.require_non_root()
        try:
            c.check_private_dir(self.directory, code=ERR_CORRUPT)
        except OperatorError as exc:
            if exc.code == "ERR_OP_STATE_MISSING":
                raise OperatorError(ERR_MISSING, "custodian directory missing") from exc
            raise OperatorError(ERR_CORRUPT, exc.detail) from exc
        _scan_custodian_dir(self.directory)
        cfg_path = self.directory / "config.json"
        if not cfg_path.exists() and not cfg_path.is_symlink():
            raise OperatorError(ERR_MISSING, "custodian config.json missing")
        raw, _ = c.read_checked_file(cfg_path, MAX_CONFIG_BYTES, secret=True, code=ERR_CORRUPT)
        cfg = c.parse_strict_json(raw, max_bytes=MAX_CONFIG_BYTES, code=ERR_CORRUPT)
        require(cfg.keys() == _CUSTODIAN_CONFIG_FIELDS, ERR_CORRUPT, "invalid custodian config fields")
        require(cfg["version"] == PROTOCOL_VERSION and cfg["role"] == "custodian", ERR_CORRUPT, "invalid custodian version/role")
        c._check_node_id(cfg["custodian_id"], "custodian_id")
        _check_hex64(cfg["custodian_pub_hex"], "custodian_pub_hex")
        require(type(cfg["enabled"]) is bool, ERR_CORRUPT, "invalid enabled flag")
        require(contract.is_strict_int(cfg["generation"], 1, c.MAX_GENERATION), ERR_CORRUPT, "invalid generation")
        vbin = cfg["verifier_bin"]
        require(
            type(vbin) is str and 1 <= len(vbin) <= 4096
            and vbin.startswith("/") and vbin.isprintable()
            and Path(vbin).is_absolute() and ".." not in Path(vbin).parts,
            ERR_CORRUPT, "invalid verifier_bin",
        )
        _check_hex64(cfg["verifier_sha256"], "verifier_sha256")
        return cfg, sha256_bytes(raw).hex()

    def _check_rpc_guard(
        self,
        cfg: dict[str, Any],
        cfg_sha: str,
        rpc_guard: RpcGuard | None,
    ) -> None:
        if rpc_guard is None:
            return
        require(type(rpc_guard) is RpcGuard, ERR_SCOPE, "valid RpcGuard required")

        def _revoke() -> None:
            if rpc_guard.on_revoke is not None:
                rpc_guard.on_revoke()

        if cfg["enabled"] is not True:
            _revoke()
            raise OperatorError(ERR_DISABLED, "custodian is disabled")
        if cfg["generation"] != rpc_guard.expected_generation or cfg_sha != rpc_guard.config_sha256:
            _revoke()
            raise OperatorError(ERR_CAS, "custodian config generation or digest changed")
        require(rpc_guard.is_live() is True, ERR_RPC_UNAVAILABLE, "listener lifecycle is not admitting")
        owner = _load_listener_state_locked(self.directory)
        if owner is None:
            _revoke()
            raise OperatorError(ERR_RPC_UNAVAILABLE, "missing custodian listener ownership state")
        if (
            owner["custodian_id"] != cfg["custodian_id"]
            or owner["custodian_pub_hex"] != cfg["custodian_pub_hex"]
        ):
            _revoke()
            raise OperatorError(ERR_CORRUPT, "listener ownership state identity mismatch")
        if (
            owner["active"] is not True
            or owner["owner_epoch"] != rpc_guard.owner_epoch
            or owner["owner_id"] != rpc_guard.owner_id
        ):
            _revoke()
            raise OperatorError(ERR_RPC_UNAVAILABLE, "listener ownership epoch revoked")
        if (
            owner["config_sha256"] != cfg_sha
            or owner["config_generation"] != cfg["generation"]
            or owner["listener_config_sha256"] != rpc_guard.listener_config_sha256
        ):
            _revoke()
            raise OperatorError(ERR_CAS, "listener or custodian configuration changed")
        try:
            rpc_guard.verify_integrity()
        except OperatorError:
            _revoke()
            raise

    def _commit_admission_gate(
        self,
        db: sqlite3.Connection,
        *,
        rpc_guard: RpcGuard | None,
        deadline: float | None,
        tx_control: dict[str, bool],
    ) -> None:
        _remaining_deadline(deadline)
        if rpc_guard is not None:
            cfg_now, cfg_sha_now = self._load_config()
            self._check_rpc_guard(cfg_now, cfg_sha_now, rpc_guard)
        _remaining_deadline(deadline)
        tx_control["admitted"] = True
        if deadline is not None:
            db.set_progress_handler(None, 0)

    def _load_key(self, expected_pub_hex: str) -> Ed25519PrivateKey:
        key_path = self.directory / "custodian.key"
        if not key_path.exists() and not key_path.is_symlink():
            raise OperatorError(ERR_MISSING, "custodian.key missing")
        raw, _ = c.read_checked_file(key_path, 32, secret=True, code=ERR_CORRUPT)
        require(len(raw) == 32, ERR_CORRUPT, "custodian.key must be 32 bytes")
        key = Ed25519PrivateKey.from_private_bytes(raw)
        pub = key.public_key().public_bytes_raw()
        require(pub not in _FIXTURE_KEYS, ERR_AUTH, "custodian key overlaps fixture key")
        require(pub.hex() == expected_pub_hex, ERR_AUTH, "custodian.key does not match config public key")
        return key

    @contextmanager
    def _db_tx(self, *, deadline: float | None = None, tx_control: dict[str, bool] | None = None):
        db_path = self.directory / "custodian.db"
        if not db_path.exists() and not db_path.is_symlink():
            raise OperatorError(ERR_MISSING, "custodian.db missing")
        if deadline is None:
            try:
                with c.journal_transaction(db_path) as db:
                    yield db
            except OperatorError as exc:
                if exc.code == "ERR_OP_STATE_MISSING":
                    raise OperatorError(ERR_MISSING, "custodian.db missing") from exc
                if exc.code in ("ERR_OP_STATE_CORRUPT", "ERR_OP_UNSAFE_FILE"):
                    raise OperatorError(ERR_CORRUPT, exc.detail) from exc
                raise
            return

        left = _remaining_deadline(deadline)
        limit = 1024 * 1024
        try:
            info = c._check_sqlite_file(db_path, max_bytes=limit)
        except OperatorError as exc:
            if exc.code == "ERR_OP_STATE_MISSING":
                raise OperatorError(ERR_MISSING, "custodian.db missing") from exc
            if exc.code in ("ERR_OP_STATE_CORRUPT", "ERR_OP_UNSAFE_FILE"):
                raise OperatorError(ERR_CORRUPT, exc.detail) from exc
            raise
        uri = db_path.absolute().as_uri() + "?mode=rw"
        wait_s = min(3.0, left)
        busy_ms = max(0, int(wait_s * 1000))
        try:
            with closing(sqlite3.connect(uri, uri=True, isolation_level=None, timeout=wait_s)) as db:
                db.execute(f"PRAGMA busy_timeout={busy_ms}")
                db.set_progress_handler(lambda: 1 if time.monotonic() >= deadline else 0, 100)
                db.execute("PRAGMA trusted_schema=OFF")
                require(db.execute("PRAGMA journal_mode").fetchone() == ("delete",), ERR_CORRUPT, "unsafe journal mode")
                db.execute("PRAGMA synchronous=EXTRA")
                db.execute("PRAGMA fullfsync=ON")
                require(db.execute("PRAGMA synchronous").fetchone() == (3,), ERR_CORRUPT, "unsafe sync mode")
                _remaining_deadline(deadline)
                with db:
                    db.execute("BEGIN IMMEDIATE")
                    _remaining_deadline(deadline)
                    c._same_database(db_path, info, limit)
                    yield db
                    c._same_database(db_path, info, limit)
            c._same_database(db_path, info, limit)
        except sqlite3.OperationalError as exc:
            if tx_control is not None and tx_control.get("admitted"):
                raise OperatorError(ERR_RPC_UNAVAILABLE, "durable commit outcome uncertain") from exc
            msg = str(exc).lower()
            if time.monotonic() >= deadline or "locked" in msg or "busy" in msg or "interrupted" in msg:
                raise OperatorError(ERR_RPC_TIMEOUT, "database lock or query deadline exceeded") from exc
            raise OperatorError(ERR_CORRUPT, "custodian database error") from exc
        except sqlite3.Error as exc:
            if tx_control is not None and tx_control.get("admitted"):
                raise OperatorError(ERR_RPC_UNAVAILABLE, "durable commit outcome uncertain") from exc
            raise OperatorError(ERR_CORRUPT, "custodian database error") from exc
        except OperatorError as exc:
            if tx_control is not None and tx_control.get("admitted"):
                raise OperatorError(ERR_RPC_UNAVAILABLE, "durable commit outcome uncertain") from exc
            if exc.code == "ERR_OP_STATE_MISSING":
                raise OperatorError(ERR_MISSING, "custodian.db missing") from exc
            if exc.code in ("ERR_OP_STATE_CORRUPT", "ERR_OP_UNSAFE_FILE"):
                raise OperatorError(ERR_CORRUPT, exc.detail) from exc
            raise

    @classmethod
    def init(
        cls,
        directory: Path,
        *,
        custodian_id: str,
        verifier_bin: str,
        verifier_sha256: str,
    ) -> dict[str, Any]:
        """Explicitly initialize a fresh custodian directory (disabled by default)."""
        c.require_non_root()
        c._check_node_id(custodian_id, "custodian_id")
        require(not directory.exists() and not directory.is_symlink(), "ERR_OP_EXISTS", "custodian directory already exists")
        verifier = c.check_pinned_binary(verifier_bin, verifier_sha256, kind="verifier")
        key = Ed25519PrivateKey.generate()
        pub = key.public_key().public_bytes_raw()
        require(pub not in _FIXTURE_KEYS, ERR_AUTH, "generated key collided with fixture key")
        pub_hex = pub.hex()

        directory.mkdir(mode=0o700)
        try:
            c.atomic_write_new_mode(directory / "custodian.key", key.private_bytes_raw(), 0o600)
            db_path = directory / "custodian.db"
            os.close(os.open(db_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600))
            meta = {"version": PROTOCOL_VERSION, "custodian_id": custodian_id, "custodian_pub_hex": pub_hex}
            meta_sig = _sign_ed(key, _META_DOMAIN, meta).encode("ascii")
            uri = db_path.absolute().as_uri() + "?mode=rw"
            db = sqlite3.connect(uri, uri=True, isolation_level=None, timeout=5)
            try:
                db.execute("PRAGMA trusted_schema=OFF")
                require(db.execute("PRAGMA journal_mode").fetchone() == ("delete",), ERR_CORRUPT, "unsafe journal mode")
                db.execute("PRAGMA synchronous=EXTRA")
                db.execute("PRAGMA fullfsync=ON")
                with db:
                    db.execute("BEGIN IMMEDIATE")
                    db.execute(_META_SCHEMA)
                    db.execute(_ENROLL_SCHEMA)
                    db.execute(_HEADS_SCHEMA)
                    db.execute(_RECORDS_SCHEMA)
                    db.execute("INSERT INTO custodian_meta VALUES (1, ?, ?)", (_canon(meta), meta_sig))
            finally:
                db.close()
            cfg = {
                "version": PROTOCOL_VERSION,
                "role": "custodian",
                "custodian_id": custodian_id,
                "custodian_pub_hex": pub_hex,
                "enabled": False,
                "generation": 1,
                "verifier_bin": verifier["path"],
                "verifier_sha256": verifier["sha256"],
            }
            cfg_raw = c.encode_canonical_json(cfg)
            c.atomic_write_new_mode(directory / "config.json", cfg_raw, 0o600)
            c.sync_directory(directory)
            c.sync_directory(directory.parent)
        except BaseException:
            shutil.rmtree(directory, ignore_errors=True)
            raise
        return {
            "initialized": True,
            "role": "custodian",
            "custodian_id": custodian_id,
            "custodian_pub_hex": pub_hex,
            "enabled": False,
            "generation": 1,
            "config_sha256": sha256_bytes(cfg_raw).hex(),
            "remote_listener": False,
            **_epistemics(),
        }

    def set_enabled(self, *, enabled: bool, expected_generation: int, reason: str) -> dict[str, Any]:
        c._check_reason(reason)
        require(type(enabled) is bool, ERR_SCOPE, "enabled must be boolean")
        require(contract.is_strict_int(expected_generation, 1, c.MAX_GENERATION - 1), ERR_SCOPE, "invalid generation")
        with c.directory_lock(self.directory):
            cfg, _ = self._load_config()
            require(cfg["generation"] == expected_generation, ERR_CAS, "expected_generation mismatch")
            if enabled:
                c.check_pinned_binary(cfg["verifier_bin"], cfg["verifier_sha256"], kind="verifier")
                self._load_key(cfg["custodian_pub_hex"])
                with self._db_tx() as db:
                    _check_schema(db)
                    _load_meta(db, cfg["custodian_pub_hex"])
            updated = {**cfg, "enabled": enabled, "generation": expected_generation + 1}
            raw = c.encode_canonical_json(updated)
            c.atomic_replace_private(self.directory / "config.json", raw)
        return {
            "role": "custodian",
            "custodian_id": updated["custodian_id"],
            "enabled": updated["enabled"],
            "previous_generation": expected_generation,
            "generation": updated["generation"],
            "reason_sha256": reason_digest(reason),
            "config_sha256": sha256_bytes(raw).hex(),
            **_epistemics(),
        }

    def status(self, *, check_binaries: bool = True) -> dict[str, Any]:
        cfg, cfg_sha = self._load_config()
        valid = True
        error: str | None = None
        runs: list[str] = []
        try:
            if check_binaries:
                c.check_pinned_binary(cfg["verifier_bin"], cfg["verifier_sha256"], kind="verifier")
            self._load_key(cfg["custodian_pub_hex"])
            with self._db_tx() as db:
                _check_schema(db)
                _load_meta(db, cfg["custodian_pub_hex"])
                runs = [r[0] for r in db.execute("SELECT run_id FROM enrollments ORDER BY run_id").fetchall()]
        except OperatorError as exc:
            valid = False
            error = exc.code
        return {
            "role": "custodian",
            "custodian_id": cfg["custodian_id"],
            "custodian_pub_hex": cfg["custodian_pub_hex"],
            "enabled": cfg["enabled"],
            "generation": cfg["generation"],
            "config_sha256": cfg_sha,
            "validation_ok": valid,
            "validation_error": error,
            "enrolled_runs": len(runs),
            "remote_listener": False,
            **_epistemics(),
        }

    def _emit_receipt_locked(
        self,
        db: sqlite3.Connection,
        key: Ed25519PrivateKey,
        record: dict[str, Any],
    ) -> dict[str, Any]:
        _validate_record_shape(record)
        digest = _record_digest(record)
        body = {"version": RECEIPT_VERSION, "record_digest": digest, "record": record}
        receipt = {
            "version": RECEIPT_VERSION,
            "record": record,
            "record_digest": digest,
            "signature": _sign_ed(key, _RECEIPT_DOMAIN, body),
        }
        rec_bytes = _canon(receipt)
        require(len(rec_bytes) <= MAX_RECEIPT_BYTES, ERR_QUOTA, "receipt exceeded size bound")
        db.execute(
            "INSERT INTO journal_records VALUES (?, ?, ?, ?, ?, ?, ?)",
            (record["run_id"], record["peer_id"], record["seq"], digest,
             record["request_id"], record["request_digest"], rec_bytes),
        )
        return receipt

    def enroll(
        self,
        *,
        inventory: dict[str, Any],
        trust_files: dict[str, bytes],
        run_id: str,
        signed: dict[str, bytes],
        limits: dict[str, int] | None = None,
    ) -> CustodianPin:
        """Explicitly enroll one run scope and initial signed checkpoints; returns W's pin."""
        _check_hex64(run_id, "run_id")
        lim = limits or {
            "max_rounds": MAX_ROUNDS,
            "max_attempts_per_round": MAX_ATTEMPTS_PER_ROUND,
            "round_deadline_s": MAX_ROUND_DEADLINE_S,
            "slot_quota_bytes": MAX_SLOT_QUOTA_BYTES,
        }
        require(
            type(lim) is dict and lim.keys() == _LIMITS_FIELDS
            and contract.is_strict_int(lim["max_rounds"], 1, MAX_ROUNDS)
            and contract.is_strict_int(lim["max_attempts_per_round"], 1, MAX_ATTEMPTS_PER_ROUND)
            and contract.is_strict_int(lim["round_deadline_s"], 1, MAX_ROUND_DEADLINE_S)
            and contract.is_strict_int(lim["slot_quota_bytes"], 4096, MAX_SLOT_QUOTA_BYTES),
            ERR_SCOPE, "invalid run limits",
        )
        with c.directory_lock(self.directory):
            cfg, _ = self._load_config()
            require(cfg["enabled"] is True, ERR_DISABLED, "custodian is disabled by default")
            key = self._load_key(cfg["custodian_pub_hex"])
            pub_hex = cfg["custodian_pub_hex"]
            pub_raw = bytes.fromhex(pub_hex)
            require(type(inventory) is dict and inventory.keys() == {
                "config_sha256", "generation", "topology", "seal", "store_meta", "routes",
            }, ERR_SCOPE, "invalid inventory fields")
            topo = inventory["topology"]
            topo_raw = c.encode_canonical_json(topo)
            peers = topo.get("peers")
            require(type(peers) is list and len(peers) == 2, ERR_SCOPE, "expected two peers")
            peer_ids = sorted(p["peer_id"] for p in peers if type(p) is dict and type(p.get("peer_id")) is str)
            require(
                len(peer_ids) == 2 and set(trust_files.keys()) == set(peer_ids) and set(signed.keys()) == set(peer_ids),
                ERR_SCOPE, "supply trust_files and signed envelopes for exact two peers",
            )
            witness_keys = {p["peer_id"]: p["witness_key"] for p in peers}
            try:
                topology.validate_topology(topo_raw, trust_files=trust_files, witness_keys=witness_keys)
            except ValueError as exc:
                raise OperatorError(ERR_SCOPE, str(exc)) from exc
            # Enforce key separation between custodian and all evidence + seal keys.
            _check_hex64(inventory["seal"], "seal")
            require(pub_raw != bytes.fromhex(inventory["seal"]), ERR_AUTH, "custodian key overlaps W store seal key")
            for pid in peer_ids:
                peer = next(p for p in peers if p["peer_id"] == pid)
                scope, _, _, _, _ = contract.load_v46_trust_bytes(trust_files[pid], peer["trust_sha256"])
                require(
                    pub_raw not in (scope.root, scope.issuer, scope.executor, bytes.fromhex(peer["witness_key"])),
                    ERR_AUTH, "custodian key overlaps peer or witness key",
                )
            initial_cps = {p["peer_id"]: _verify_witness_envelope(p, signed[p["peer_id"]]) for p in peers}
            enr_doc = {
                "version": PROTOCOL_VERSION,
                "custodian_id": cfg["custodian_id"],
                "custodian_pub_hex": pub_hex,
                "run_id": run_id,
                "inventory": inventory,
                "approval_sha256": sha256_bytes(c.encode_canonical_json(inventory)).hex(),
                "trust_files_hex": {pid: trust_files[pid].hex() for pid in peer_ids},
                "limits": lim,
                "verifier_sha256": cfg["verifier_sha256"],
            }
            enr_raw = _canon(enr_doc)
            require(len(enr_raw) <= MAX_ENROLLMENT_BYTES, ERR_QUOTA, "enrollment exceeded size bound")
            enr_digest = _dom_sha(_ENROLL_DOMAIN, enr_doc)
            enr_sig = _sign_ed(key, _ENROLL_DOMAIN, enr_doc).encode("ascii")

            initial_receipts: dict[str, dict[str, Any]] = {}
            empty_accepted = {
                "version": 0, "count": 0, "head": ZERO32,
                "checkpoint_digest": None, "package_sha256": None,
                "decision_sha256": None, "policy": "",
            }
            with self._db_tx() as db:
                _check_schema(db)
                _load_meta(db, pub_hex)
                existing = db.execute("SELECT 1 FROM enrollments WHERE run_id=?", (run_id,)).fetchone()
                require(existing is None, ERR_CONFLICT, "run_id already enrolled (never overwrite)")
                db.execute("INSERT INTO enrollments VALUES (?, ?, ?, ?)", (run_id, enr_digest, enr_raw, enr_sig))
                for peer in peers:
                    pid = peer["peer_id"]
                    raw_sig = signed[pid]
                    cp = initial_cps[pid]
                    cp_bytes = encode_cbor(cp)
                    w_head = _witness_head(raw_sig, cp)
                    # Build policy hash deterministically matching v47 local policy.
                    pol = c._expected_local_policy_sha(peer)
                    acc = {**empty_accepted, "policy": pol}
                    req_id = make_request_id(run_id, pid, "enroll", 0, ZERO32)
                    req_digest = _dom_sha(_REQUEST_DOMAIN, {"enrollment_digest": enr_digest, "peer_id": pid, "w_head": w_head})
                    rec = {
                        "version": RECORD_VERSION,
                        "custodian_id": cfg["custodian_id"],
                        "custodian_pub_hex": pub_hex,
                        "run_id": run_id,
                        "peer_id": pid,
                        "history_id": peer["history_id"],
                        "trust_sha256": peer["trust_sha256"],
                        "policy_digest": peer["policy_digest"],
                        "enrollment_digest": enr_digest,
                        "config_sha256": inventory["config_sha256"],
                        "config_generation": inventory["generation"],
                        "peer_generation": peer["generation"],
                        "seq": 1,
                        "predecessor_digest": ZERO32,
                        "transition": "enroll",
                        "request_id": req_id,
                        "request_digest": req_digest,
                        "prior_state_sha256": ZERO32,
                        "new_state_sha256": ZERO32,
                        "prior_witness_head": w_head,
                        "new_witness_head": w_head,
                        "prior_accepted_head": acc,
                        "new_accepted_head": acc,
                        "round": 0,
                        "attempts_consumed": 0,
                        "pending_intent_digest": None,
                        "package_sha256": None,
                        "decision_sha256": None,
                        "reason_sha256": None,
                    }
                    receipt = self._emit_receipt_locked(db, key, rec)
                    initial_receipts[pid] = receipt
                    acc_row = {
                        "version": 0, "count": 0, "head": ZERO32,
                        "checkpoint": "", "checkpoint_digest": None,
                        "policy": pol, "package": None, "decision": None,
                    }
                    db.execute(
                        "INSERT INTO slot_heads VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (run_id, pid, 1, receipt["record_digest"], peer["generation"],
                         int(peer["enabled"]), ZERO32, None, raw_sig, cp_bytes,
                         _canon(acc_row), None, 0, 0, 0),
                    )
        return CustodianPin.from_dict({
            "version": CUSTODIAN_PIN_VERSION,
            "custodian_id": cfg["custodian_id"],
            "custodian_pub_hex": pub_hex,
            "run_id": run_id,
            "enrollment_digest": enr_digest,
            "approval_sha256": enr_doc["approval_sha256"],
            "config_sha256": inventory["config_sha256"],
            "config_generation": inventory["generation"],
            "peer_ids": peer_ids,
            "history_ids": {p["peer_id"]: p["history_id"] for p in peers},
            "trust_sha256s": {p["peer_id"]: p["trust_sha256"] for p in peers},
            "policy_digests": {p["peer_id"]: p["policy_digest"] for p in peers},
            "witness_keys": {p["peer_id"]: p["witness_key"] for p in peers},
            "initial_receipts": initial_receipts,
        })

    def _check_inventory_matches(self, enr: dict[str, Any], inventory: dict[str, Any], run_id: str) -> None:
        require(enr["run_id"] == run_id and enr["inventory"] == inventory, ERR_SCOPE, "inventory disagrees with enrollment")

    def _get_head_locked(self, db: sqlite3.Connection, run_id: str, peer_id: str) -> tuple:
        row = db.execute(
            "SELECT seq, record_digest, peer_generation, enabled, state_sha256, state_blob, "
            "signed_envelope, signed_checkpoint, accepted_json, pending_intent_digest, rounds, attempts, exhausted "
            "FROM slot_heads WHERE run_id=? AND peer_id=?",
            (run_id, peer_id),
        ).fetchone()
        require(row is not None, ERR_SCOPE, f"peer slot not enrolled: {peer_id}")
        return row

    def _lookup_idempotent_locked(
        self, db: sqlite3.Connection, run_id: str, peer_id: str, request_id: str, request_digest: str
    ) -> dict[str, Any] | None:
        row = db.execute(
            "SELECT request_digest, receipt_json FROM journal_records WHERE run_id=? AND peer_id=? AND request_id=?",
            (run_id, peer_id, request_id),
        ).fetchone()
        if row is None:
            return None
        stored_digest, rec_json = row
        require(stored_digest == request_digest, ERR_CONFLICT, "request_id reused with conflicting payload bytes")
        return c.parse_strict_json(rec_json, max_bytes=MAX_RECEIPT_BYTES, code=ERR_CORRUPT)

    def fresh_read(self, *, run_id: str, peer_id: str, challenge: str) -> dict[str, Any]:
        """Return a challenge-bound signed read of the current committed head."""
        _check_hex64(run_id, "run_id")
        c._check_node_id(peer_id, "peer_id")
        _check_hex64(challenge, "challenge")
        with c.directory_lock(self.directory, shared=True):
            cfg, _ = self._load_config()
            key = self._load_key(cfg["custodian_pub_hex"])
            pub_hex = cfg["custodian_pub_hex"]
            with self._db_tx() as db:
                _check_schema(db)
                _load_meta(db, pub_hex)
                enr_digest, _ = _load_enrollment(db, pub_hex, run_id)
                head_seq, head_digest, _ = _verify_chain_locked(db, pub_hex, run_id, peer_id, enr_digest)
                row = db.execute(
                    "SELECT receipt_json FROM journal_records WHERE run_id=? AND peer_id=? AND seq=?",
                    (run_id, peer_id, head_seq),
                ).fetchone()
                require(row is not None, ERR_CORRUPT, "head receipt missing")
                head_receipt = c.parse_strict_json(row[0], max_bytes=MAX_RECEIPT_BYTES, code=ERR_CORRUPT)
                slot = self._get_head_locked(db, run_id, peer_id)
                require(slot[0] == head_seq and slot[1] == head_digest, ERR_CHAIN, "slot_heads disagrees with journal")
        body = {
            "version": READ_RESPONSE_VERSION,
            "challenge": challenge,
            "custodian_id": cfg["custodian_id"],
            "custodian_pub_hex": pub_hex,
            "run_id": run_id,
            "peer_id": peer_id,
            "enrollment_digest": enr_digest,
            "head_seq": head_seq,
            "head_record_digest": head_digest,
            "head_receipt": head_receipt,
        }
        return {**body, "signature": _sign_ed(key, _READ_DOMAIN, body)}

    def fresh_read_extended(
        self,
        *,
        run_id: str,
        peer_id: str,
        challenge: str,
        from_seq: int,
        from_record_digest: str,
        max_steps: int = MAX_PROOF_STEP,
        _rpc_guard: RpcGuard | None = None,
        _deadline: float | None = None,
    ) -> dict[str, Any]:
        """Return a challenge-bound /2 read with contiguous extension proof from anchor."""
        _check_hex64(run_id, "run_id")
        c._check_node_id(peer_id, "peer_id")
        _check_hex64(challenge, "challenge")
        _check_hex64(from_record_digest, "from_record_digest")
        require(contract.is_strict_int(from_seq, 1, MAX_CHAIN_SEQ), ERR_SCOPE, "invalid from_seq")
        require(contract.is_strict_int(max_steps, 0, MAX_PROOF_STEP), ERR_SCOPE, "invalid max_steps")
        _remaining_deadline(_deadline)
        with c.directory_lock(self.directory, shared=True, deadline=_deadline, timeout_code=ERR_RPC_TIMEOUT):
            cfg, cfg_sha = self._load_config()
            self._check_rpc_guard(cfg, cfg_sha, _rpc_guard)
            _remaining_deadline(_deadline)
            key = self._load_key(cfg["custodian_pub_hex"])
            pub_hex = cfg["custodian_pub_hex"]
            with self._db_tx(deadline=_deadline) as db:
                _check_schema(db)
                _load_meta(db, pub_hex)
                enr_digest, _ = _load_enrollment(db, pub_hex, run_id)
                chain_seq, chain_digest, _ = _verify_chain_locked(db, pub_hex, run_id, peer_id, enr_digest, deadline=_deadline)
                slot = self._get_head_locked(db, run_id, peer_id)
                require(slot[0] == chain_seq and slot[1] == chain_digest, ERR_CHAIN, "slot_heads disagrees with journal")
                if chain_seq < from_seq:
                    # Return signed lower head honestly so client can classify ERR_CUSTODY_STALE_READ.
                    target_seq = chain_seq
                    ext_receipts: list[dict[str, Any]] = []
                    head_row = db.execute(
                        "SELECT record_digest, receipt_json FROM journal_records WHERE run_id=? AND peer_id=? AND seq=?",
                        (run_id, peer_id, target_seq),
                    ).fetchone()
                    require(head_row is not None, ERR_CORRUPT, "head receipt missing")
                    head_digest = str(head_row[0])
                    head_receipt = c.parse_strict_json(head_row[1], max_bytes=MAX_RECEIPT_BYTES, code=ERR_CORRUPT)
                else:
                    anchor_row = db.execute(
                        "SELECT record_digest FROM journal_records WHERE run_id=? AND peer_id=? AND seq=?",
                        (run_id, peer_id, from_seq),
                    ).fetchone()
                    require(anchor_row is not None and str(anchor_row[0]) == from_record_digest,
                            ERR_CHAIN, "custodian history diverged from retained anchor")
                    target_seq = min(chain_seq, from_seq + max_steps)
                    rows = db.execute(
                        "SELECT seq, record_digest, receipt_json FROM journal_records "
                        "WHERE run_id=? AND peer_id=? AND seq>? AND seq<=? ORDER BY seq ASC",
                        (run_id, peer_id, from_seq, target_seq),
                    ).fetchall()
                    ext_receipts = []
                    for r in rows:
                        _remaining_deadline(_deadline)
                        ext_receipts.append(c.parse_strict_json(r[2], max_bytes=MAX_RECEIPT_BYTES, code=ERR_CORRUPT))
                    if target_seq == from_seq:
                        head_digest = from_record_digest
                        h_row = db.execute(
                            "SELECT receipt_json FROM journal_records WHERE run_id=? AND peer_id=? AND seq=?",
                            (run_id, peer_id, from_seq),
                        ).fetchone()
                        require(h_row is not None, ERR_CORRUPT, "anchor receipt missing")
                        head_receipt = c.parse_strict_json(h_row[0], max_bytes=MAX_RECEIPT_BYTES, code=ERR_CORRUPT)
                    else:
                        head_digest = str(rows[-1][1])
                        head_receipt = ext_receipts[-1]
        _remaining_deadline(_deadline)
        body = {
            "version": EXTENDED_READ_VERSION,
            "challenge": challenge,
            "custodian_id": cfg["custodian_id"],
            "custodian_pub_hex": pub_hex,
            "run_id": run_id,
            "peer_id": peer_id,
            "enrollment_digest": enr_digest,
            "from_seq": from_seq,
            "from_record_digest": from_record_digest,
            "head_seq": target_seq,
            "head_record_digest": head_digest,
            "head_receipt": head_receipt,
            "extension_receipts": ext_receipts,
        }
        require(len(_canon(body)) + 256 <= MAX_EXTENDED_READ_BYTES, ERR_QUOTA, "/2 read exceeds size bound")
        return {**body, "signature": _sign_ed(key, _READ_V2_DOMAIN, body)}

    def lookup_request(
        self,
        *,
        run_id: str,
        peer_id: str,
        request_id: str,
        challenge: str,
        _rpc_guard: RpcGuard | None = None,
        _deadline: float | None = None,
    ) -> dict[str, Any]:
        """Challenge-bound authenticated lookup for an already committed request ID."""
        _check_hex64(run_id, "run_id")
        c._check_node_id(peer_id, "peer_id")
        _check_hex64(request_id, "request_id")
        _check_hex64(challenge, "challenge")
        _remaining_deadline(_deadline)
        with c.directory_lock(self.directory, shared=True, deadline=_deadline, timeout_code=ERR_RPC_TIMEOUT):
            cfg, cfg_sha = self._load_config()
            self._check_rpc_guard(cfg, cfg_sha, _rpc_guard)
            _remaining_deadline(_deadline)
            key = self._load_key(cfg["custodian_pub_hex"])
            pub_hex = cfg["custodian_pub_hex"]
            with self._db_tx(deadline=_deadline) as db:
                _check_schema(db)
                _load_meta(db, pub_hex)
                enr_digest, _ = _load_enrollment(db, pub_hex, run_id)
                chain_seq, chain_digest, _ = _verify_chain_locked(db, pub_hex, run_id, peer_id, enr_digest, deadline=_deadline)
                slot = self._get_head_locked(db, run_id, peer_id)
                require(slot[0] == chain_seq and slot[1] == chain_digest, ERR_CHAIN, "slot_heads disagrees with journal")
                row = db.execute(
                    "SELECT receipt_json FROM journal_records WHERE run_id=? AND peer_id=? AND request_id=?",
                    (run_id, peer_id, request_id),
                ).fetchone()
                receipt = c.parse_strict_json(row[0], max_bytes=MAX_RECEIPT_BYTES, code=ERR_CORRUPT) if row else None
        _remaining_deadline(_deadline)
        body = {
            "version": LOOKUP_VERSION,
            "challenge": challenge,
            "custodian_id": cfg["custodian_id"],
            "custodian_pub_hex": pub_hex,
            "run_id": run_id,
            "peer_id": peer_id,
            "enrollment_digest": enr_digest,
            "request_id": request_id,
            "found": receipt is not None,
            "receipt": receipt,
        }
        return {**body, "signature": _sign_ed(key, _LOOKUP_DOMAIN, body)}

    def verify_chain(self, *, run_id: str, peer_id: str) -> dict[str, Any]:
        _check_hex64(run_id, "run_id")
        c._check_node_id(peer_id, "peer_id")
        with c.directory_lock(self.directory, shared=True):
            cfg, _ = self._load_config()
            pub_hex = cfg["custodian_pub_hex"]
            with self._db_tx() as db:
                _check_schema(db)
                _load_meta(db, pub_hex)
                enr_digest, _ = _load_enrollment(db, pub_hex, run_id)
                head_seq, head_digest, last_rec = _verify_chain_locked(db, pub_hex, run_id, peer_id, enr_digest)
                slot = self._get_head_locked(db, run_id, peer_id)
                require(slot[0] == head_seq and slot[1] == head_digest, ERR_CHAIN, "slot_heads disagrees with journal")
        return {
            "chain_valid": True,
            "run_id": run_id,
            "peer_id": peer_id,
            "enrollment_digest": enr_digest,
            "head_seq": head_seq,
            "head_record_digest": head_digest,
            "last_transition": last_rec["transition"],
            "round": last_rec["round"],
            "attempts_consumed": last_rec["attempts_consumed"],
            "signed_count": last_rec["new_witness_head"]["count"],
            "accepted_count": last_rec["new_accepted_head"]["count"],
            **_epistemics(),
        }

    def check_enrollment(
        self,
        *,
        run_id: str,
        inventory: dict[str, Any],
        _rpc_guard: RpcGuard | None = None,
        _deadline: float | None = None,
    ) -> str:
        _check_hex64(run_id, "run_id")
        _remaining_deadline(_deadline)
        with c.directory_lock(self.directory, shared=True, deadline=_deadline, timeout_code=ERR_RPC_TIMEOUT):
            cfg, cfg_sha = self._load_config()
            self._check_rpc_guard(cfg, cfg_sha, _rpc_guard)
            require(cfg["enabled"] is True, ERR_DISABLED, "custodian is disabled")
            _remaining_deadline(_deadline)
            pub_hex = cfg["custodian_pub_hex"]
            with self._db_tx(deadline=_deadline) as db:
                _check_schema(db)
                _load_meta(db, pub_hex)
                enr_digest, enr = _load_enrollment(db, pub_hex, run_id)
                self._check_inventory_matches(enr, inventory, run_id)
                _remaining_deadline(_deadline)
                return enr_digest

    def get_slot_state(
        self,
        *,
        run_id: str,
        peer_id: str,
        _rpc_guard: RpcGuard | None = None,
        _deadline: float | None = None,
    ) -> tuple[bytes, bytes | None, int, str]:
        """Return (signed_envelope, state_blob, seq, record_digest) under shared lock."""
        _check_hex64(run_id, "run_id")
        c._check_node_id(peer_id, "peer_id")
        _remaining_deadline(_deadline)
        with c.directory_lock(self.directory, shared=True, deadline=_deadline, timeout_code=ERR_RPC_TIMEOUT):
            cfg, cfg_sha = self._load_config()
            self._check_rpc_guard(cfg, cfg_sha, _rpc_guard)
            _remaining_deadline(_deadline)
            pub_hex = cfg["custodian_pub_hex"]
            with self._db_tx(deadline=_deadline) as db:
                _check_schema(db)
                _load_meta(db, pub_hex)
                _load_enrollment(db, pub_hex, run_id)
                slot = self._get_head_locked(db, run_id, peer_id)
                _remaining_deadline(_deadline)
                return bytes(slot[6]), (bytes(slot[5]) if slot[5] is not None else None), int(slot[0]), str(slot[1])

    def record_witness_signed(
        self,
        *,
        run_id: str,
        peer_id: str,
        witness_envelope: bytes,
        bundle_raw: bytes,
        expected_seq: int,
        expected_record_digest: str,
        request_id: str,
        _rpc_guard: RpcGuard | None = None,
        _deadline: float | None = None,
    ) -> dict[str, Any]:
        """Advance C's witness-signed head ONLY after native replay + prefix verification."""
        _check_hex64(run_id, "run_id")
        c._check_node_id(peer_id, "peer_id")
        _check_hex64(expected_record_digest, "expected_record_digest")
        _check_hex64(request_id, "request_id")
        require(contract.is_strict_int(expected_seq, 1, MAX_CHAIN_SEQ - 1), ERR_CAS, "invalid expected_seq")
        require(type(bundle_raw) is bytes and 1 <= len(bundle_raw) <= contract.MAX_BUNDLE_BYTES, ERR_SCOPE, "invalid bundle_raw")

        req_digest = _witness_request_digest(
            expected_seq=expected_seq,
            expected_record_digest=expected_record_digest,
            witness_sha256=sha256_bytes(witness_envelope).hex(),
            bundle_sha256=sha256_bytes(bundle_raw).hex(),
        )
        _remaining_deadline(_deadline)
        tx_ctl = {"admitted": False}
        with c.directory_lock(self.directory, deadline=_deadline, timeout_code=ERR_RPC_TIMEOUT):
            cfg, cfg_sha = self._load_config()
            self._check_rpc_guard(cfg, cfg_sha, _rpc_guard)
            require(cfg["enabled"] is True, ERR_DISABLED, "custodian is disabled")
            _remaining_deadline(_deadline)
            key = self._load_key(cfg["custodian_pub_hex"])
            pub_hex = cfg["custodian_pub_hex"]
            with self._db_tx(deadline=_deadline, tx_control=tx_ctl) as db:
                _check_schema(db)
                _load_meta(db, pub_hex)
                enr_digest, enr = _load_enrollment(db, pub_hex, run_id)
                replay = self._lookup_idempotent_locked(db, run_id, peer_id, request_id, req_digest)
                if replay is not None:
                    _remaining_deadline(_deadline)
                    if _rpc_guard is not None:
                        cfg_r, cfg_sha_r = self._load_config()
                        self._check_rpc_guard(cfg_r, cfg_sha_r, _rpc_guard)
                    return replay
                head_seq, head_digest, last_rec = _verify_chain_locked(db, pub_hex, run_id, peer_id, enr_digest, deadline=_deadline)
                slot = self._get_head_locked(db, run_id, peer_id)
                require(slot[0] == head_seq and slot[1] == head_digest, ERR_CHAIN, "slot head mismatch")
                require(head_seq == expected_seq and head_digest == expected_record_digest, ERR_CAS, "expected-head CAS conflict")

                peer = next(p for p in enr["inventory"]["topology"]["peers"] if p["peer_id"] == peer_id)
                trust_raw = bytes.fromhex(enr["trust_files_hex"][peer_id])
                prior_env = bytes(slot[6])
                prior_cp_raw = bytes(slot[7])
                prior_cp = h.canonical(prior_cp_raw)
                prior_count = prior_cp["count"]
                new_cp = _verify_witness_envelope(peer, witness_envelope)
                new_count = new_cp["count"]
                if new_count < prior_count:
                    raise OperatorError(ERR_ROLLBACK, "witness envelope rolls back retained signed head")
                if new_count == prior_count:
                    require(witness_envelope == prior_env, ERR_CONTINUITY, "conflicting witness envelope at retained count")
                # Native replay + prefix continuity check against C's retained signed checkpoint.
                prior_digest = h.digest("checkpoint", prior_cp).hex() if prior_count > 0 else None
                left = _remaining_deadline(_deadline)
                verify_timeout = 15.0 if left is None else min(15.0, left)
                report, verified_cp_raw = _verify_bundle_extension(
                    verifier_bin=cfg["verifier_bin"],
                    verifier_sha256=cfg["verifier_sha256"],
                    trust_raw=trust_raw,
                    trust_sha256=peer["trust_sha256"],
                    history_id=peer["history_id"],
                    bundle_raw=bundle_raw,
                    prior_cp_raw=prior_cp_raw if prior_count > 0 else None,
                    prior_cp_digest=prior_digest,
                    timeout_s=verify_timeout,
                )
                require(
                    verified_cp_raw == encode_cbor(new_cp)
                    and report["checkpoint_digest"] == h.digest("checkpoint", new_cp).hex()
                    and report["count"] == new_count
                    and report["head"] == new_cp["head"].hex(),
                    ERR_CONTINUITY, "witness envelope disagrees with natively verified bundle extension",
                )
                new_w_head = _witness_head(witness_envelope, new_cp)
                rec = {
                    **last_rec,
                    "seq": head_seq + 1,
                    "predecessor_digest": head_digest,
                    "transition": "witness_signed",
                    "request_id": request_id,
                    "request_digest": req_digest,
                    "prior_state_sha256": last_rec["new_state_sha256"],
                    "new_state_sha256": last_rec["new_state_sha256"],
                    "prior_witness_head": last_rec["new_witness_head"],
                    "new_witness_head": new_w_head,
                    "prior_accepted_head": last_rec["new_accepted_head"],
                    "new_accepted_head": last_rec["new_accepted_head"],
                    "reason_sha256": None,
                }
                # Linearizable commit admission fence: recheck deadline, config, listener epoch, and pin integrity.
                self._commit_admission_gate(db, rpc_guard=_rpc_guard, deadline=_deadline, tx_control=tx_ctl)
                receipt = self._emit_receipt_locked(db, key, rec)
                cur = db.execute(
                    "UPDATE slot_heads SET seq=?, record_digest=?, signed_envelope=?, signed_checkpoint=? "
                    "WHERE run_id=? AND peer_id=? AND seq=? AND record_digest=?",
                    (rec["seq"], receipt["record_digest"], witness_envelope, verified_cp_raw,
                     run_id, peer_id, expected_seq, expected_record_digest),
                )
                require(cur.rowcount == 1, ERR_CAS, "slot head CAS failed")
        return receipt

    def commit_state_transition(
        self,
        *,
        run_id: str,
        peer_id: str,
        transition: str,
        expected_seq: int,
        expected_record_digest: str,
        request_id: str,
        old_state_raw: bytes | None,
        new_state_raw: bytes,
        package_sha256: str | None = None,
        decision_sha256: str | None = None,
        reason: str | None = None,
        _rpc_guard: RpcGuard | None = None,
        _deadline: float | None = None,
    ) -> dict[str, Any]:
        """Atomically append one authenticated W state transition with CAS + idempotency."""
        _check_hex64(run_id, "run_id")
        c._check_node_id(peer_id, "peer_id")
        require(
            transition in ("reserve_attempt", "intent", "commit_complete", "state_sync", "disable", "reenable"),
            ERR_SCOPE, f"invalid state transition: {transition}",
        )
        _check_hex64(expected_record_digest, "expected_record_digest")
        _check_hex64(request_id, "request_id")
        require(contract.is_strict_int(expected_seq, 1, MAX_CHAIN_SEQ - 1), ERR_CAS, "invalid expected_seq")
        require(type(new_state_raw) is bytes and 1 <= len(new_state_raw) <= MAX_STATE_BYTES, ERR_QUOTA, "invalid new_state_raw size")
        old_sha = sha256_bytes(old_state_raw).hex() if old_state_raw is not None else ZERO32
        new_sha = sha256_bytes(new_state_raw).hex()
        r_sha = reason_digest(reason) if reason is not None else None
        if package_sha256 is not None:
            _check_hex64(package_sha256, "package_sha256")
        if decision_sha256 is not None:
            _check_hex64(decision_sha256, "decision_sha256")
        req_digest = _state_request_digest(
            transition=transition,
            expected_seq=expected_seq,
            expected_record_digest=expected_record_digest,
            old_state_sha256=old_sha,
            new_state_sha256=new_sha,
            package_sha256=package_sha256,
            decision_sha256=decision_sha256,
            reason_sha256=r_sha,
        )

        _remaining_deadline(_deadline)
        tx_ctl = {"admitted": False}
        with c.directory_lock(self.directory, deadline=_deadline, timeout_code=ERR_RPC_TIMEOUT):
            cfg, cfg_sha = self._load_config()
            self._check_rpc_guard(cfg, cfg_sha, _rpc_guard)
            require(cfg["enabled"] is True, ERR_DISABLED, "custodian is disabled")
            _remaining_deadline(_deadline)
            key = self._load_key(cfg["custodian_pub_hex"])
            pub_hex = cfg["custodian_pub_hex"]
            with self._db_tx(deadline=_deadline, tx_control=tx_ctl) as db:
                _check_schema(db)
                _load_meta(db, pub_hex)
                enr_digest, enr = _load_enrollment(db, pub_hex, run_id)
                replay = self._lookup_idempotent_locked(db, run_id, peer_id, request_id, req_digest)
                if replay is not None:
                    _remaining_deadline(_deadline)
                    if _rpc_guard is not None:
                        cfg_r, cfg_sha_r = self._load_config()
                        self._check_rpc_guard(cfg_r, cfg_sha_r, _rpc_guard)
                    return replay
                head_seq, head_digest, last_rec = _verify_chain_locked(db, pub_hex, run_id, peer_id, enr_digest, deadline=_deadline)
                slot = self._get_head_locked(db, run_id, peer_id)
                require(slot[0] == head_seq and slot[1] == head_digest, ERR_CHAIN, "slot head mismatch")
                require(head_seq == expected_seq and head_digest == expected_record_digest, ERR_CAS, "expected-head CAS conflict")
                require(slot[4] == old_sha, ERR_SPLIT, "old state digest disagrees with custodian head")
                if old_state_raw is not None:
                    require(slot[5] is not None and bytes(slot[5]) == old_state_raw, ERR_SPLIT, "old state bytes mismatch")
                else:
                    require(slot[5] is None, ERR_SPLIT, "expected empty prior state blob")

                lim = enr["limits"]
                inv = enr["inventory"]
                peer = next(p for p in inv["topology"]["peers"] if p["peer_id"] == peer_id)
                state = c.parse_strict_json(new_state_raw, max_bytes=MAX_STATE_BYTES, code=ERR_SCOPE)
                # Closed 48C state schema + exact enrollment binding.
                require(
                    state.keys() in (_SYNC_STATE_BASE_FIELDS, _SYNC_STATE_WITH_ERRORS_FIELDS),
                    ERR_SCOPE, "invalid sync state schema fields",
                )
                require(
                    state.get("version") == "ailee-local-pull-state/1"
                    and state.get("approval") == enr["approval_sha256"],
                    ERR_SCOPE, "state version or approval digest mismatch",
                )
                require(
                    state.get("run_id") == run_id
                    and state.get("peer") == peer_id
                    and state.get("config_sha256") == inv["config_sha256"]
                    and state.get("config_generation") == inv["generation"],
                    ERR_SCOPE, "state binding disagrees with enrollment",
                )
                prior_state = (
                    c.parse_strict_json(bytes(slot[5]), max_bytes=MAX_STATE_BYTES, code=ERR_CORRUPT)
                    if slot[5] is not None else None
                )
                expected_rev = 1 if prior_state is None else prior_state["revision"] + 1
                require(
                    contract.is_strict_int(state.get("revision"), expected_rev, expected_rev),
                    ERR_CONTINUITY, "state revision must increment by exactly 1",
                )
                require(state.get("phase") in ("idle", "poll", "commit", "recover"), ERR_SCOPE, "invalid state phase")
                require(
                    type(state.get("controls")) is list
                    and state.get("generation") == peer["generation"] + len(state["controls"])
                    and type(state.get("audit")) is list
                    and type(state.get("retained")) is list and len(state["retained"]) <= 17
                    and (state.get("cursor") == "" or _is_hex64(state.get("cursor")))
                    and (state.get("selected") is None or _is_hex64(state.get("selected"))),
                    ERR_SCOPE, "invalid sync state metadata",
                )
                max_att = min(lim["max_attempts_per_round"], 1 + inv["topology"]["max_retries"])
                new_rem = state.get("remaining")
                require(
                    type(new_rem) is dict
                    and (not state["round"] or (
                        new_rem.keys() == {"index", "package"}
                        and all(contract.is_strict_int(v, 0, max_att) for v in new_rem.values())
                    )),
                    ERR_CONTINUITY, "invalid remaining attempt budget",
                )
                new_round = state.get("round")
                new_attempts = state.get("attempts")
                new_gen = state.get("generation")
                new_enabled = state.get("enabled")
                new_exhausted = state.get("exhausted")
                prior_round = int(slot[10])
                prior_attempts = int(slot[11])
                prior_gen = int(slot[2])
                prior_enabled = bool(slot[3])
                require(
                    contract.is_strict_int(new_round, prior_round, min(lim["max_rounds"], prior_round + 1))
                    and contract.is_strict_int(new_attempts, prior_attempts, lim["max_attempts_per_round"] * new_round)
                    and contract.is_strict_int(new_gen, prior_gen, c.MAX_GENERATION)
                    and type(new_enabled) is bool
                    and contract.is_strict_int(new_exhausted, 0, 3),
                    ERR_CONTINUITY, "monotonic budget or generation violation",
                )
                if prior_state is None:
                    require(
                        transition == "state_sync"
                        and new_round == 0 and new_attempts == 0
                        and state["phase"] == "idle" and state["intent"] is None
                        and new_gen == peer["generation"] and new_enabled == peer["enabled"]
                        and state["controls"] == [] and state["audit"] == []
                        and state["retained"] == [] and state["hold"] is None and new_exhausted == 0,
                        ERR_CONTINUITY, "invalid initial sync state",
                    )
                require(
                    len(state["audit"]) == new_round - int(state["phase"] != "idle"),
                    ERR_CONTINUITY, "audit count disagrees with round and phase",
                )
                if prior_state is not None and new_round == prior_round and new_round > 0 and prior_state.get("remaining"):
                    require(
                        all(new_rem[k] <= prior_state["remaining"][k] for k in ("index", "package")),
                        ERR_CONTINUITY, "remaining attempt budget cannot be refunded within a round",
                    )

                new_acc = _validate_accepted_head(_accepted_from_row(state["accepted"]))
                prior_acc = last_rec["new_accepted_head"]
                prior_wit = last_rec["new_witness_head"]
                require(
                    state.get("signed") == bytes(slot[6]).hex()
                    and state.get("signed_count") == prior_wit["count"]
                    and state.get("signed_digest") == prior_wit["checkpoint_digest"],
                    ERR_CONTINUITY, "state signed head disagrees with custodian witness head",
                )
                require(new_acc["policy"] == prior_acc["policy"], ERR_SCOPE, "policy pin cannot change")
                require(
                    new_acc["version"] >= prior_acc["version"]
                    and new_acc["count"] >= prior_acc["count"],
                    ERR_CONTINUITY, "accepted head cannot roll back",
                )
                if new_acc["version"] == prior_acc["version"]:
                    require(new_acc == prior_acc, ERR_CONTINUITY, "accepted head changed without version advance")
                else:
                    require(new_acc["version"] == prior_acc["version"] + 1 and new_acc["count"] > prior_acc["count"],
                            ERR_CONTINUITY, "accepted version advance must strictly extend count")
                require(
                    new_acc["count"] <= prior_wit["count"]
                    and (new_acc["count"] != prior_wit["count"] or new_acc["head"] == prior_wit["head"]),
                    ERR_CONTINUITY, "accepted head cannot advance past custodian signed witness head",
                )

                pending_digest = intent_digest(state.get("intent"))
                prior_intent_digest = slot[9]
                if transition == "disable":
                    require(
                        prior_enabled is True and new_enabled is False and new_gen == prior_gen + 1
                        and r_sha is not None
                        and new_acc == prior_acc and pending_digest == prior_intent_digest
                        and new_round == prior_round and new_attempts == prior_attempts,
                        ERR_CONTINUITY, "invalid disable transition",
                    )
                elif transition == "reenable":
                    transient_suspended = prior_state is not None and prior_state.get("hold") in _TRANSIENT_HOLDS
                    require(
                        (prior_enabled is False or transient_suspended)
                        and new_enabled is True and new_gen == prior_gen + 1
                        and prior_intent_digest is None and pending_digest is None
                        and state.get("hold") is None and new_exhausted == 0
                        and new_acc == prior_acc and new_round == prior_round and new_attempts == prior_attempts
                        and new_round < lim["max_rounds"] and r_sha is not None,
                        ERR_CONTINUITY, "invalid reenable transition",
                    )
                else:
                    require(new_gen == prior_gen and new_enabled == prior_enabled,
                            ERR_CONTINUITY, f"transition {transition} cannot alter generation or enablement")
                    if transition == "intent":
                        require(
                            new_enabled is True and new_acc == prior_acc
                            and prior_state is not None and prior_state.get("phase") == "poll"
                            and new_round == prior_round and new_attempts == prior_attempts
                            and prior_intent_digest is None
                            and state.get("phase") == "commit" and pending_digest is not None
                            and package_sha256 == state["intent"]["digest"]
                            and decision_sha256 == state["intent"]["target"]["decision"],
                            ERR_CONTINUITY, "invalid intent transition",
                        )
                        target_acc = _validate_accepted_head(_accepted_from_row(state["intent"]["target"]))
                        require(
                            target_acc["count"] <= prior_wit["count"]
                            and (target_acc["count"] != prior_wit["count"] or target_acc["head"] == prior_wit["head"]),
                            ERR_CONTINUITY, "intent target exceeds custodian signed witness head",
                        )
                    elif transition == "commit_complete":
                        require(
                            prior_intent_digest is not None and prior_state is not None
                            and new_round == prior_round and new_attempts == prior_attempts
                            and state.get("phase") == "idle" and pending_digest is None
                            and package_sha256 == prior_state["intent"]["digest"]
                            and decision_sha256 == prior_state["intent"]["target"]["decision"]
                            and new_acc == _accepted_from_row(prior_state["intent"]["target"]),
                            ERR_CONTINUITY, "commit_complete disagrees with reserved intent",
                        )
                    elif transition == "reserve_attempt":
                        require(
                            new_enabled is True and new_acc == prior_acc
                            and state.get("phase") == "poll"
                            and new_round == prior_round
                            and new_attempts == prior_attempts + 1
                            and pending_digest == prior_intent_digest
                            and prior_state is not None
                            and prior_state.get("phase") == "poll"
                            and sum(new_rem.values()) == sum(prior_state["remaining"].values()) - 1,
                            ERR_CONTINUITY, "invalid reserve_attempt transition",
                        )
                    elif transition == "state_sync":
                        require(
                            new_acc == prior_acc and new_attempts == prior_attempts,
                            ERR_CONTINUITY, "state_sync cannot advance accepted head or alter attempts",
                        )
                        if prior_state is not None:
                            if new_round == prior_round + 1:
                                require(
                                    prior_state.get("phase") == "idle"
                                    and state.get("phase") in ("poll", "recover"),
                                    ERR_CONTINUITY, "invalid round admission in state_sync",
                                )
                            else:
                                require(
                                    prior_state.get("phase") != "idle" and state.get("phase") == "idle",
                                    ERR_CONTINUITY, "same-round state_sync must finish to idle",
                                )
                        if prior_intent_digest is not None and pending_digest != prior_intent_digest:
                            require(
                                pending_digest is None
                                and state.get("phase") == "idle"
                                and state.get("hold") == "ERR_INTERCHANGE_CONFLICT",
                                ERR_CONTINUITY, "state_sync cannot clear unresolved intent",
                            )

                # Enforce 16 MiB database quota before writing.
                db_size = (self.directory / "custodian.db").stat().st_size
                require(db_size + len(new_state_raw) + MAX_RECEIPT_BYTES <= MAX_DB_BYTES, ERR_QUOTA, "custodian db quota reached")

                rec = {
                    "version": RECORD_VERSION,
                    "custodian_id": cfg["custodian_id"],
                    "custodian_pub_hex": pub_hex,
                    "run_id": run_id,
                    "peer_id": peer_id,
                    "history_id": peer["history_id"],
                    "trust_sha256": peer["trust_sha256"],
                    "policy_digest": peer["policy_digest"],
                    "enrollment_digest": enr_digest,
                    "config_sha256": inv["config_sha256"],
                    "config_generation": inv["generation"],
                    "peer_generation": new_gen,
                    "seq": head_seq + 1,
                    "predecessor_digest": head_digest,
                    "transition": transition,
                    "request_id": request_id,
                    "request_digest": req_digest,
                    "prior_state_sha256": old_sha,
                    "new_state_sha256": new_sha,
                    "prior_witness_head": prior_wit,
                    "new_witness_head": prior_wit,
                    "prior_accepted_head": prior_acc,
                    "new_accepted_head": new_acc,
                    "round": new_round,
                    "attempts_consumed": new_attempts,
                    "pending_intent_digest": pending_digest,
                    "package_sha256": package_sha256,
                    "decision_sha256": decision_sha256,
                    "reason_sha256": r_sha,
                }
                # Linearizable commit admission fence: recheck deadline, config, listener epoch, and pin integrity.
                self._commit_admission_gate(db, rpc_guard=_rpc_guard, deadline=_deadline, tx_control=tx_ctl)
                receipt = self._emit_receipt_locked(db, key, rec)
                cur = db.execute(
                    "UPDATE slot_heads SET seq=?, record_digest=?, peer_generation=?, enabled=?, "
                    "state_sha256=?, state_blob=?, accepted_json=?, pending_intent_digest=?, "
                    "rounds=?, attempts=?, exhausted=? "
                    "WHERE run_id=? AND peer_id=? AND seq=? AND record_digest=?",
                    (rec["seq"], receipt["record_digest"], new_gen, int(new_enabled),
                     new_sha, new_state_raw, _canon(state["accepted"]), pending_digest,
                     new_round, new_attempts, new_exhausted,
                     run_id, peer_id, expected_seq, expected_record_digest),
                )
                require(cur.rowcount == 1, ERR_CAS, "slot head CAS failed")
        return receipt


class LocalCustodianBackend:
    """Single-host backend delegating strictly to a local Custodian instance."""

    def __init__(self, custodian: Custodian) -> None:
        self._custodian = custodian

    def fresh_read_extended(
        self,
        *,
        run_id: str,
        peer_id: str,
        challenge: str,
        from_seq: int,
        from_record_digest: str,
        max_steps: int = MAX_PROOF_STEP,
        _deadline: float | None = None,
    ) -> dict[str, Any]:
        return self._custodian.fresh_read_extended(
            run_id=run_id,
            peer_id=peer_id,
            challenge=challenge,
            from_seq=from_seq,
            from_record_digest=from_record_digest,
            max_steps=max_steps,
            _deadline=_deadline,
        )

    def lookup_request(
        self,
        *,
        run_id: str,
        peer_id: str,
        request_id: str,
        challenge: str,
        _deadline: float | None = None,
    ) -> dict[str, Any]:
        return self._custodian.lookup_request(
            run_id=run_id,
            peer_id=peer_id,
            request_id=request_id,
            challenge=challenge,
            _deadline=_deadline,
        )

    def check_enrollment(self, *, run_id: str, inventory: dict[str, Any], _deadline: float | None = None) -> str:
        return self._custodian.check_enrollment(run_id=run_id, inventory=inventory, _deadline=_deadline)

    def get_slot_state(self, *, run_id: str, peer_id: str, _deadline: float | None = None) -> tuple[bytes, bytes | None, int, str]:
        return self._custodian.get_slot_state(run_id=run_id, peer_id=peer_id, _deadline=_deadline)

    def record_witness_signed(
        self,
        *,
        run_id: str,
        peer_id: str,
        witness_envelope: bytes,
        bundle_raw: bytes,
        expected_seq: int,
        expected_record_digest: str,
        request_id: str,
        _deadline: float | None = None,
    ) -> dict[str, Any]:
        return self._custodian.record_witness_signed(
            run_id=run_id,
            peer_id=peer_id,
            witness_envelope=witness_envelope,
            bundle_raw=bundle_raw,
            expected_seq=expected_seq,
            expected_record_digest=expected_record_digest,
            request_id=request_id,
            _deadline=_deadline,
        )

    def commit_state_transition(
        self,
        *,
        run_id: str,
        peer_id: str,
        transition: str,
        expected_seq: int,
        expected_record_digest: str,
        request_id: str,
        old_state_raw: bytes | None,
        new_state_raw: bytes,
        package_sha256: str | None = None,
        decision_sha256: str | None = None,
        reason: str | None = None,
        _deadline: float | None = None,
    ) -> dict[str, Any]:
        return self._custodian.commit_state_transition(
            run_id=run_id,
            peer_id=peer_id,
            transition=transition,
            expected_seq=expected_seq,
            expected_record_digest=expected_record_digest,
            request_id=request_id,
            old_state_raw=old_state_raw,
            new_state_raw=new_state_raw,
            package_sha256=package_sha256,
            decision_sha256=decision_sha256,
            reason=reason,
            _deadline=_deadline,
        )


def _check_slot_snapshot(
    *,
    expected_seq: int,
    expected_digest: str,
    rec: dict[str, Any],
    signed_envelope: bytes,
    state_blob: bytes | None,
    cur_seq: int,
    cur_digest: str,
) -> None:
    """Reject any mixed snapshot between raw slot state and authenticated record."""
    require(cur_seq == expected_seq and cur_digest == expected_digest, ERR_CAS, "custodian head moved during slot read")
    exp_state_sha = rec["new_state_sha256"]
    if state_blob is None:
        require(exp_state_sha == ZERO32, ERR_SPLIT, "custodian returned empty state blob for populated record")
    else:
        require(
            exp_state_sha != ZERO32 and sha256_bytes(state_blob).hex() == exp_state_sha,
            ERR_SPLIT, "custodian state blob disagrees with authenticated record",
        )
    require(
        type(signed_envelope) is bytes
        and sha256_bytes(signed_envelope).hex() == rec["new_witness_head"]["envelope_sha256"],
        ERR_RECEIPT, "witness envelope disagrees with signed custodian receipt",
    )


class _CustodianClientCore:
    """Shared 48D verification core for local and remote custodian backends.

    Sole owner of durable client pin state (`client-state.json`), OS directory
    locking, pending CAS preconditions, `/2` extension proof traversal,
    idempotent lookup recovery, and receipt/raw-state verification.
    """

    def __init__(
        self,
        backend: CustodianBackend,
        pin: CustodianPin,
        *,
        state_dir: Path,
        create_state: bool = False,
    ) -> None:
        require(isinstance(pin, CustodianPin), ERR_SCOPE, "valid CustodianPin required")
        require(type(create_state) is bool, ERR_SCOPE, "create_state must be boolean")
        self._backend = backend
        self.state_dir = state_dir
        self.pin = pin
        self._pin_sha256 = sha256_bytes(_canon(pin.to_dict())).hex()
        self._state_path = state_dir / "client-state.json"
        if create_state:
            c.require_non_root()
            require(not state_dir.exists() and not state_dir.is_symlink(), "ERR_OP_EXISTS", "client state_dir exists")
            state_dir.mkdir(mode=0o700)
            init_doc = {
                "version": CLIENT_STATE_VERSION,
                "pin_sha256": self._pin_sha256,
                "custodian_id": pin.custodian_id,
                "custodian_pub_hex": pin.custodian_pub_hex,
                "run_id": pin.run_id,
                "enrollment_digest": pin.enrollment_digest,
                "retained": {
                    pid: {"seq": 1, "record_digest": pin.initial_receipts[pid]["record_digest"]}
                    for pid in pin.peer_ids
                },
                "pending": {pid: {} for pid in pin.peer_ids},
            }
            c.atomic_write_new_mode(self._state_path, c.encode_canonical_json(init_doc), 0o600)
            c.sync_directory(state_dir.parent)
        else:
            with c.directory_lock(self.state_dir):
                self._load_client_state_locked()

    def _load_client_state_locked(self) -> dict[str, Any]:
        c.require_non_root()
        try:
            c.check_private_dir(self.state_dir, code=ERR_CLIENT_CORRUPT)
        except OperatorError as exc:
            if exc.code == "ERR_OP_STATE_MISSING":
                raise OperatorError(ERR_CLIENT_MISSING, "client state_dir missing") from exc
            raise OperatorError(ERR_CLIENT_CORRUPT, exc.detail) from exc
        if not self._state_path.exists() and not self._state_path.is_symlink():
            raise OperatorError(ERR_CLIENT_MISSING, "client-state.json missing")
        raw, _ = c.read_checked_file(self._state_path, MAX_CLIENT_STATE_BYTES, secret=True, code=ERR_CLIENT_CORRUPT)
        doc = c.parse_strict_json(raw, max_bytes=MAX_CLIENT_STATE_BYTES, code=ERR_CLIENT_CORRUPT)
        require(doc.keys() == _CLIENT_STATE_FIELDS, ERR_CLIENT_CORRUPT, "invalid client state fields")
        require(
            doc["version"] == CLIENT_STATE_VERSION
            and doc["pin_sha256"] == self._pin_sha256
            and doc["custodian_id"] == self.pin.custodian_id
            and doc["custodian_pub_hex"] == self.pin.custodian_pub_hex
            and doc["run_id"] == self.pin.run_id
            and doc["enrollment_digest"] == self.pin.enrollment_digest,
            ERR_CLIENT_CORRUPT, "client state pin binding mismatch",
        )
        ret = doc["retained"]
        pend = doc["pending"]
        require(
            type(ret) is dict and set(ret.keys()) == set(self.pin.peer_ids)
            and type(pend) is dict and set(pend.keys()) == set(self.pin.peer_ids),
            ERR_CLIENT_CORRUPT, "client state peer sets mismatch",
        )
        for pid in self.pin.peer_ids:
            entry = ret[pid]
            require(
                type(entry) is dict and entry.keys() == {"seq", "record_digest"}
                and contract.is_strict_int(entry["seq"], 1, MAX_CHAIN_SEQ)
                and _is_hex64_nz(entry["record_digest"]),
                ERR_CLIENT_CORRUPT, "invalid retained anchor entry",
            )
            pmap = pend[pid]
            require(type(pmap) is dict and len(pmap) <= MAX_PENDING_REQUESTS_PER_PEER, ERR_CLIENT_CORRUPT, "invalid pending map")
            for rid, pval in pmap.items():
                require(
                    _is_hex64_nz(rid) and type(pval) is dict
                    and pval.keys() == {"transition", "expected_seq", "expected_record_digest", "request_digest"}
                    and pval["transition"] in _TRANSITIONS
                    and contract.is_strict_int(pval["expected_seq"], 1, MAX_CHAIN_SEQ - 1)
                    and _is_hex64_nz(pval["expected_record_digest"])
                    and _is_hex64_nz(pval["request_digest"]),
                    ERR_CLIENT_CORRUPT, "invalid pending request record",
                )
        return doc

    def _save_client_state_locked(self, doc: dict[str, Any]) -> None:
        raw = c.encode_canonical_json(doc)
        require(len(raw) <= MAX_CLIENT_STATE_BYTES, ERR_QUOTA, "client state exceeded bound")
        c.atomic_replace_private(self._state_path, raw)

    def _walk_extension_locked(
        self,
        peer_id: str,
        from_seq: int,
        from_digest: str,
        *,
        target_seq: int | None = None,
        _deadline: float | None = None,
    ) -> tuple[int, str, dict[str, Any]]:
        """Walk bounded contiguous /2 extension proof pages from exact anchor."""
        cur_seq, cur_digest = from_seq, from_digest
        last_rec: dict[str, Any] | None = None
        for _ in range((MAX_CHAIN_SEQ // MAX_PROOF_STEP) + 2):
            _remaining_deadline(_deadline)
            step_cap = MAX_PROOF_STEP if target_seq is None else min(MAX_PROOF_STEP, max(0, target_seq - cur_seq))
            challenge = secrets.token_hex(32)
            resp = self._backend.fresh_read_extended(
                run_id=self.pin.run_id,
                peer_id=peer_id,
                challenge=challenge,
                from_seq=cur_seq,
                from_record_digest=cur_digest,
                max_steps=step_cap,
                _deadline=_deadline,
            )
            last_rec = verify_extended_read(
                resp,
                expected_pub_hex=self.pin.custodian_pub_hex,
                expected_run_id=self.pin.run_id,
                expected_peer_id=peer_id,
                expected_enrollment_digest=self.pin.enrollment_digest,
                expected_challenge=challenge,
                from_seq=cur_seq,
                from_record_digest=cur_digest,
                max_steps=step_cap,
            )
            new_seq = int(resp["head_seq"])
            new_digest = str(resp["head_record_digest"])
            if new_seq == cur_seq:
                return cur_seq, cur_digest, last_rec
            cur_seq, cur_digest = new_seq, new_digest
            if target_seq is not None and cur_seq == target_seq:
                return cur_seq, cur_digest, last_rec
            if len(resp["extension_receipts"]) < step_cap:
                return cur_seq, cur_digest, last_rec
        raise OperatorError(ERR_CHAIN, "extension proof exceeded maximum chain span")

    def _refresh_locked(
        self,
        doc: dict[str, Any],
        peer_id: str,
        *,
        _deadline: float | None = None,
    ) -> tuple[int, str, dict[str, Any]]:
        anchor = doc["retained"][peer_id]
        new_seq, new_digest, rec = self._walk_extension_locked(
            peer_id, anchor["seq"], anchor["record_digest"], _deadline=_deadline
        )
        if new_seq > anchor["seq"]:
            doc["retained"][peer_id] = {"seq": new_seq, "record_digest": new_digest}
            self._save_client_state_locked(doc)
        return new_seq, new_digest, rec

    def _verify_and_integrate_receipt_locked(
        self,
        doc: dict[str, Any],
        peer_id: str,
        receipt: dict[str, Any],
        *,
        expected_transition: str,
        expected_request_id: str,
        expected_request_digest_fn: Any,
        expected_cas: tuple[int, str] | None = None,
        _deadline: float | None = None,
    ) -> dict[str, Any]:
        rec = verify_receipt(receipt, expected_pub_hex=self.pin.custodian_pub_hex)
        rec_digest = str(receipt["record_digest"])
        require(
            rec["custodian_id"] == self.pin.custodian_id
            and rec["run_id"] == self.pin.run_id
            and rec["peer_id"] == peer_id
            and rec["enrollment_digest"] == self.pin.enrollment_digest
            and rec["history_id"] == self.pin.history_ids[peer_id]
            and rec["trust_sha256"] == self.pin.trust_sha256s[peer_id]
            and rec["policy_digest"] == self.pin.policy_digests[peer_id]
            and rec["config_sha256"] == self.pin.config_sha256
            and rec["config_generation"] == self.pin.config_generation
            and rec["transition"] == expected_transition
            and rec["request_id"] == expected_request_id,
            ERR_RECEIPT, "receipt scope, transition, or request_id mismatch",
        )
        prior_seq = rec["seq"] - 1
        prior_digest = rec["predecessor_digest"]
        if expected_cas is not None:
            require((prior_seq, prior_digest) == expected_cas, ERR_CONFLICT, "receipt CAS precondition mismatch")
        want_req_digest = expected_request_digest_fn(prior_seq, prior_digest)
        require(rec["request_digest"] == want_req_digest, ERR_CONFLICT, "request_id reused with conflicting operation bytes")

        anchor = doc["retained"][peer_id]
        ret_seq, ret_digest = anchor["seq"], anchor["record_digest"]
        if rec["seq"] > ret_seq:
            # Verify contiguous extension from retained anchor through this receipt.
            if rec["seq"] == ret_seq + 1:
                require(prior_digest == ret_digest, ERR_CHAIN, "new receipt does not extend retained anchor")
            else:
                tip_seq, tip_digest, _ = self._walk_extension_locked(
                    peer_id, ret_seq, ret_digest, target_seq=rec["seq"], _deadline=_deadline
                )
                require(tip_seq == rec["seq"] and tip_digest == rec_digest, ERR_CHAIN, "receipt not on retained extension")
            doc["retained"][peer_id] = {"seq": rec["seq"], "record_digest": rec_digest}
        elif rec["seq"] == ret_seq:
            require(rec_digest == ret_digest, ERR_CHAIN, "conflicting receipt at retained seq")
        else:
            # Older valid idempotent receipt: prove it lies on retained ancestry,
            # and NEVER move the retained head backward.
            tip_seq, tip_digest, _ = self._walk_extension_locked(
                peer_id, rec["seq"], rec_digest, target_seq=ret_seq, _deadline=_deadline
            )
            require(tip_seq == ret_seq and tip_digest == ret_digest, ERR_CHAIN, "older receipt is not an ancestor of retained head")
        return rec

    def _lookup_verified_locked(
        self,
        peer_id: str,
        request_id: str,
        *,
        _deadline: float | None = None,
    ) -> dict[str, Any] | None:
        _remaining_deadline(_deadline)
        challenge = secrets.token_hex(32)
        resp = self._backend.lookup_request(
            run_id=self.pin.run_id, peer_id=peer_id, request_id=request_id, challenge=challenge, _deadline=_deadline
        )
        return verify_lookup_response(
            resp,
            expected_pub_hex=self.pin.custodian_pub_hex,
            expected_run_id=self.pin.run_id,
            expected_peer_id=peer_id,
            expected_enrollment_digest=self.pin.enrollment_digest,
            expected_request_id=request_id,
            expected_challenge=challenge,
        )

    def check(self, inventory: dict[str, Any], run_id: str, *, _deadline: float | None = None) -> None:
        _remaining_deadline(_deadline)
        require(run_id == self.pin.run_id, ERR_SCOPE, "run_id disagrees with custodian pin")
        require(
            sha256_bytes(c.encode_canonical_json(inventory)).hex() == self.pin.approval_sha256,
            ERR_SCOPE, "inventory disagrees with custodian pin",
        )
        enr_digest = self._backend.check_enrollment(run_id=run_id, inventory=inventory, _deadline=_deadline)
        require(enr_digest == self.pin.enrollment_digest, ERR_SCOPE, "enrollment_digest mismatch")
        with c.directory_lock(self.state_dir, deadline=_deadline, timeout_code=ERR_RPC_TIMEOUT):
            doc = self._load_client_state_locked()
            for pid in self.pin.peer_ids:
                self._refresh_locked(doc, pid, _deadline=_deadline)

    def fresh_read(self, peer_id: str, *, min_seq: int = 0, _deadline: float | None = None) -> dict[str, Any]:
        c._check_node_id(peer_id, "peer_id")
        _remaining_deadline(_deadline)
        with c.directory_lock(self.state_dir, deadline=_deadline, timeout_code=ERR_RPC_TIMEOUT):
            doc = self._load_client_state_locked()
            seq, _, rec = self._refresh_locked(doc, peer_id, _deadline=_deadline)
            require(seq >= min_seq, ERR_STALE, "custodian head behind required seq")
            return rec

    def signed(self, peer: dict[str, Any], *, _deadline: float | None = None) -> tuple[bytes, dict[str, Any]]:
        pid = c._check_node_id(peer["peer_id"], "peer_id")
        _remaining_deadline(_deadline)
        with c.directory_lock(self.state_dir, deadline=_deadline, timeout_code=ERR_RPC_TIMEOUT):
            doc = self._load_client_state_locked()
            seq, r_digest, rec = self._refresh_locked(doc, pid, _deadline=_deadline)
            _remaining_deadline(_deadline)
            raw, blob, cur_seq, cur_digest = self._backend.get_slot_state(
                run_id=self.pin.run_id, peer_id=pid, _deadline=_deadline
            )
        _check_slot_snapshot(
            expected_seq=seq, expected_digest=r_digest, rec=rec,
            signed_envelope=raw, state_blob=blob, cur_seq=cur_seq, cur_digest=cur_digest,
        )
        cp = _verify_witness_envelope(peer, raw)
        require(
            cp["count"] == rec["new_witness_head"]["count"]
            and cp["head"].hex() == rec["new_witness_head"]["head"]
            and h.digest("checkpoint", cp).hex() == rec["new_witness_head"]["checkpoint_digest"],
            ERR_RECEIPT, "witness envelope disagrees with signed custodian receipt",
        )
        return raw, cp

    def record_signed(
        self,
        peer: dict[str, Any],
        witness_envelope: bytes,
        *,
        bundle_raw: bytes,
        request_id: str | None = None,
        _deadline: float | None = None,
    ) -> dict[str, Any]:
        pid = c._check_node_id(peer["peer_id"], "peer_id")
        _remaining_deadline(_deadline)
        wit_sha = sha256_bytes(witness_envelope).hex()
        bun_sha = sha256_bytes(bundle_raw).hex()
        expected_cp = _verify_witness_envelope(peer, witness_envelope)
        expected_w_head = _witness_head(witness_envelope, expected_cp)

        def req_digest_for(exp_seq: int, exp_digest: str) -> str:
            return _witness_request_digest(
                expected_seq=exp_seq, expected_record_digest=exp_digest,
                witness_sha256=wit_sha, bundle_sha256=bun_sha,
            )

        with c.directory_lock(self.state_dir, deadline=_deadline, timeout_code=ERR_RPC_TIMEOUT):
            doc = self._load_client_state_locked()
            if request_id is not None:
                _check_hex64(request_id, "request_id")
                found = self._lookup_verified_locked(pid, request_id, _deadline=_deadline)
                if found is not None:
                    pend_entry = doc["pending"][pid].get(request_id)
                    exp_cas = (
                        (pend_entry["expected_seq"], pend_entry["expected_record_digest"])
                        if pend_entry is not None else None
                    )
                    old_ret = dict(doc["retained"][pid])
                    rec = self._verify_and_integrate_receipt_locked(
                        doc, pid, found,
                        expected_transition="witness_signed",
                        expected_request_id=request_id,
                        expected_request_digest_fn=req_digest_for,
                        expected_cas=exp_cas,
                        _deadline=_deadline,
                    )
                    require(rec["new_witness_head"] == expected_w_head, ERR_RECEIPT, "witness head mismatch")
                    popped = doc["pending"][pid].pop(request_id, None)
                    if popped is not None or doc["retained"][pid] != old_ret:
                        self._save_client_state_locked(doc)
                    return found

            pend_entry = doc["pending"][pid].get(request_id) if request_id is not None else None
            if pend_entry is not None:
                exp_seq = pend_entry["expected_seq"]
                exp_digest = pend_entry["expected_record_digest"]
                require(pend_entry["transition"] == "witness_signed"
                        and pend_entry["request_digest"] == req_digest_for(exp_seq, exp_digest),
                        ERR_CONFLICT, "pending request_id disagrees with operation bytes")
                req_id = request_id
            else:
                exp_seq, exp_digest, _ = self._refresh_locked(doc, pid, _deadline=_deadline)
                req_id = request_id or _dom_sha(_REQUEST_DOMAIN, {
                    "run_id": self.pin.run_id, "peer_id": pid, "transition": "witness_signed",
                    "seq": exp_seq, "witness_sha256": wit_sha, "bundle_sha256": bun_sha,
                })
                # Persist exact pending CAS precondition before sending write.
                require(len(doc["pending"][pid]) < MAX_PENDING_REQUESTS_PER_PEER, ERR_QUOTA, "pending request cap reached")
                doc["pending"][pid][req_id] = {
                    "transition": "witness_signed",
                    "expected_seq": exp_seq,
                    "expected_record_digest": exp_digest,
                    "request_digest": req_digest_for(exp_seq, exp_digest),
                }
                self._save_client_state_locked(doc)

            _remaining_deadline(_deadline)
            receipt = self._backend.record_witness_signed(
                run_id=self.pin.run_id,
                peer_id=pid,
                witness_envelope=witness_envelope,
                bundle_raw=bundle_raw,
                expected_seq=exp_seq,
                expected_record_digest=exp_digest,
                request_id=req_id,
                _deadline=_deadline,
            )
            rec = self._verify_and_integrate_receipt_locked(
                doc, pid, receipt,
                expected_transition="witness_signed",
                expected_request_id=req_id,
                expected_request_digest_fn=req_digest_for,
                expected_cas=(exp_seq, exp_digest),
                _deadline=_deadline,
            )
            require(rec["new_witness_head"] == expected_w_head, ERR_RECEIPT, "witness head mismatch")
            doc["pending"][pid].pop(req_id, None)
            self._save_client_state_locked(doc)
            return receipt

    def compare(self, pid: str, raw: bytes, *, _deadline: float | None = None) -> None:
        _remaining_deadline(_deadline)
        with c.directory_lock(self.state_dir, deadline=_deadline, timeout_code=ERR_RPC_TIMEOUT):
            doc = self._load_client_state_locked()
            seq, r_digest, rec = self._refresh_locked(doc, pid, _deadline=_deadline)
            _remaining_deadline(_deadline)
            env, blob, cur_seq, cur_digest = self._backend.get_slot_state(
                run_id=self.pin.run_id, peer_id=pid, _deadline=_deadline
            )
        _check_slot_snapshot(
            expected_seq=seq, expected_digest=r_digest, rec=rec,
            signed_envelope=env, state_blob=blob, cur_seq=cur_seq, cur_digest=cur_digest,
        )
        require(blob is not None and blob == raw and sha256_bytes(raw).hex() == rec["new_state_sha256"],
                ERR_SPLIT, "local state disagrees with authenticated custodian record")

    def replace(
        self,
        pid: str,
        old: bytes | None,
        new: bytes,
        *,
        transition: str = "state_sync",
        request_id: str | None = None,
        package_sha256: str | None = None,
        decision_sha256: str | None = None,
        reason: str | None = None,
        _deadline: float | None = None,
    ) -> dict[str, Any]:
        _remaining_deadline(_deadline)
        old_sha = sha256_bytes(old).hex() if old is not None else ZERO32
        new_sha = sha256_bytes(new).hex()
        r_sha = reason_digest(reason) if reason is not None else None
        parsed = c.parse_strict_json(new, max_bytes=MAX_STATE_BYTES, code=ERR_SCOPE)
        rev = parsed.get("revision", 0) if type(parsed) is dict else None
        require(contract.is_strict_int(rev, 0, (1 << 63) - 1), ERR_SCOPE, "invalid state revision")
        req_id = request_id or make_request_id(
            self.pin.run_id, pid, transition, rev, new_sha
        )
        _check_hex64(req_id, "request_id")

        def req_digest_for(exp_seq: int, exp_digest: str) -> str:
            return _state_request_digest(
                transition=transition,
                expected_seq=exp_seq,
                expected_record_digest=exp_digest,
                old_state_sha256=old_sha,
                new_state_sha256=new_sha,
                package_sha256=package_sha256,
                decision_sha256=decision_sha256,
                reason_sha256=r_sha,
            )

        with c.directory_lock(self.state_dir, deadline=_deadline, timeout_code=ERR_RPC_TIMEOUT):
            doc = self._load_client_state_locked()
            found = self._lookup_verified_locked(pid, req_id, _deadline=_deadline)
            if found is not None:
                pend_entry = doc["pending"][pid].get(req_id)
                exp_cas = (
                    (pend_entry["expected_seq"], pend_entry["expected_record_digest"])
                    if pend_entry is not None else None
                )
                old_ret = dict(doc["retained"][pid])
                rec = self._verify_and_integrate_receipt_locked(
                    doc, pid, found,
                    expected_transition=transition,
                    expected_request_id=req_id,
                    expected_request_digest_fn=req_digest_for,
                    expected_cas=exp_cas,
                    _deadline=_deadline,
                )
                require(
                    rec["prior_state_sha256"] == old_sha and rec["new_state_sha256"] == new_sha
                    and rec["package_sha256"] == package_sha256
                    and rec["decision_sha256"] == decision_sha256
                    and rec["reason_sha256"] == r_sha,
                    ERR_RECEIPT, "recovered receipt payload mismatch",
                )
                popped = doc["pending"][pid].pop(req_id, None)
                if popped is not None or doc["retained"][pid] != old_ret:
                    self._save_client_state_locked(doc)
                return found

            pend_entry = doc["pending"][pid].get(req_id)
            if pend_entry is not None:
                exp_seq = pend_entry["expected_seq"]
                exp_digest = pend_entry["expected_record_digest"]
                require(pend_entry["transition"] == transition
                        and pend_entry["request_digest"] == req_digest_for(exp_seq, exp_digest),
                        ERR_CONFLICT, "pending request_id disagrees with state transition bytes")
            else:
                exp_seq, exp_digest, rec = self._refresh_locked(doc, pid, _deadline=_deadline)
                _remaining_deadline(_deadline)
                env, blob, cur_seq, cur_digest = self._backend.get_slot_state(
                    run_id=self.pin.run_id, peer_id=pid, _deadline=_deadline
                )
                _check_slot_snapshot(
                    expected_seq=exp_seq, expected_digest=exp_digest, rec=rec,
                    signed_envelope=env, state_blob=blob, cur_seq=cur_seq, cur_digest=cur_digest,
                )
                if old is not None:
                    require(blob is not None and blob == old and old_sha == rec["new_state_sha256"],
                            ERR_SPLIT, "local state disagrees with authenticated custodian record")
                else:
                    require(blob is None and rec["new_state_sha256"] == ZERO32, ERR_SPLIT, "custodian already initialized")
                require(len(doc["pending"][pid]) < MAX_PENDING_REQUESTS_PER_PEER, ERR_QUOTA, "pending request cap reached")
                doc["pending"][pid][req_id] = {
                    "transition": transition,
                    "expected_seq": exp_seq,
                    "expected_record_digest": exp_digest,
                    "request_digest": req_digest_for(exp_seq, exp_digest),
                }
                self._save_client_state_locked(doc)

            _remaining_deadline(_deadline)
            receipt = self._backend.commit_state_transition(
                run_id=self.pin.run_id,
                peer_id=pid,
                transition=transition,
                expected_seq=exp_seq,
                expected_record_digest=exp_digest,
                request_id=req_id,
                old_state_raw=old,
                new_state_raw=new,
                package_sha256=package_sha256,
                decision_sha256=decision_sha256,
                reason=reason,
                _deadline=_deadline,
            )
            rec = self._verify_and_integrate_receipt_locked(
                doc, pid, receipt,
                expected_transition=transition,
                expected_request_id=req_id,
                expected_request_digest_fn=req_digest_for,
                expected_cas=(exp_seq, exp_digest),
                _deadline=_deadline,
            )
            require(
                rec["prior_state_sha256"] == old_sha and rec["new_state_sha256"] == new_sha
                and rec["package_sha256"] == package_sha256
                and rec["decision_sha256"] == decision_sha256
                and rec["reason_sha256"] == r_sha,
                ERR_RECEIPT, "returned receipt failed state binding checks",
            )
            doc["pending"][pid].pop(req_id, None)
            self._save_client_state_locked(doc)
            return receipt

    def retained_head(self, pid: str) -> tuple[int, str]:
        with c.directory_lock(self.state_dir, shared=True):
            doc = self._load_client_state_locked()
            entry = doc["retained"][pid]
            return int(entry["seq"]), str(entry["record_digest"])


class LocalCustodianClient(_CustodianClientCore):
    """Single-host W-side client wrapping an isolated local Custodian directory.

    Reuses `_CustodianClientCore` without network access. Never reads
    `custodian.key`. Always reports `independent_host=False`.
    """

    is_disposable = False
    mode = "local_custodian_single_host"

    def __init__(
        self,
        custodian_dir: Path,
        pin: CustodianPin,
        *,
        state_dir: Path,
        create_state: bool = False,
    ) -> None:
        require(isinstance(pin, CustodianPin), ERR_SCOPE, "valid CustodianPin required")
        require(type(create_state) is bool, ERR_SCOPE, "create_state must be boolean")
        c._check_disjoint_paths([custodian_dir, state_dir], "custodian and client state")
        self.root = custodian_dir
        self._custodian = Custodian(custodian_dir)
        super().__init__(
            LocalCustodianBackend(self._custodian),
            pin,
            state_dir=state_dir,
            create_state=create_state,
        )


def _cli(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python3 -m pilots.network.custodian", description=__doc__, allow_abbrev=False)
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", allow_abbrev=False)
    p_init.add_argument("--directory", type=Path, required=True)
    p_init.add_argument("--custodian-id", required=True)
    p_init.add_argument("--verifier-bin", required=True)
    p_init.add_argument("--verifier-sha256", required=True)

    p_en = sub.add_parser("set-enabled", allow_abbrev=False)
    p_en.add_argument("--directory", type=Path, required=True)
    p_en.add_argument("--enabled", choices=("true", "false"), required=True)
    p_en.add_argument("--expected-generation", type=int, required=True)
    p_en.add_argument("--reason", required=True)

    p_st = sub.add_parser("status", allow_abbrev=False)
    p_st.add_argument("--directory", type=Path, required=True)
    p_st.add_argument("--skip-binary-check", action="store_true")

    p_vc = sub.add_parser("verify-chain", allow_abbrev=False)
    p_vc.add_argument("--directory", type=Path, required=True)
    p_vc.add_argument("--run-id", required=True)
    p_vc.add_argument("--peer-id", required=True)

    p_rd = sub.add_parser("read", allow_abbrev=False)
    p_rd.add_argument("--directory", type=Path, required=True)
    p_rd.add_argument("--run-id", required=True)
    p_rd.add_argument("--peer-id", required=True)
    p_rd.add_argument("--challenge", required=True)

    p_vr = sub.add_parser("verify-receipt", allow_abbrev=False)
    p_vr.add_argument("--receipt", type=Path, required=True)
    p_vr.add_argument("--custodian-pub-hex", required=True)

    args = parser.parse_args(argv)
    try:
        cmd = args.command
        if cmd == "init":
            out = Custodian.init(
                args.directory, custodian_id=args.custodian_id,
                verifier_bin=args.verifier_bin, verifier_sha256=args.verifier_sha256,
            )
        elif cmd == "set-enabled":
            out = Custodian(args.directory).set_enabled(
                enabled=args.enabled == "true",
                expected_generation=args.expected_generation,
                reason=args.reason,
            )
        elif cmd == "status":
            out = Custodian(args.directory).status(check_binaries=not args.skip_binary_check)
        elif cmd == "verify-chain":
            out = Custodian(args.directory).verify_chain(run_id=args.run_id, peer_id=args.peer_id)
        elif cmd == "read":
            out = Custodian(args.directory).fresh_read(
                run_id=args.run_id, peer_id=args.peer_id, challenge=args.challenge,
            )
        elif cmd == "verify-receipt":
            raw, _ = c.read_checked_file(args.receipt, MAX_RECEIPT_BYTES, allowed_modes=frozenset((0o400, 0o600)), code=ERR_RECEIPT)
            rec = verify_receipt(c.parse_strict_json(raw, max_bytes=MAX_RECEIPT_BYTES, code=ERR_RECEIPT),
                                 expected_pub_hex=args.custodian_pub_hex)
            out = {"receipt_valid": True, "seq": rec["seq"], "transition": rec["transition"],
                   "run_id": rec["run_id"], "peer_id": rec["peer_id"], **_epistemics()}
        else:
            raise OperatorError(ERR_SCOPE, f"unsupported command: {cmd}")
    except OperatorError as exc:
        print(json.dumps({"error": exc.code, "detail": exc.detail, **_epistemics()}, sort_keys=True), file=sys.stderr)
        return 1
    print(json.dumps(out, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(_cli())
