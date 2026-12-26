"""Exact public profile and validation used when admitting and restoring local state."""

from __future__ import annotations

import re
from dataclasses import dataclass

from ailee_interop.cbor import decode_cbor, encode_cbor
from ailee_interop.crypto import ED_ALG, cose_key_thumbprint, sha256_bytes
from ailee_interop.idempotency import idempotency_key_hex, slot_key_hex
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

# Public fixture identities, never inferred from the supplied grant or state.
ROOT = bytes.fromhex("f76139aa5881512619ae8fb821ac4112787d0306caf8147dbe08ba35d27908c4")
ISSUER = bytes.fromhex("46b490eaa855d7b89940268bc1b8513f261c6a95a3a011c9410256cc521c051a")
EXECUTOR = bytes.fromhex("03252533bab9d9435ae5bfbb3e58d5271b519f72764da548fbd41000a9673e36")
# Same import-free fixture as phase41d/supervisor.py. No research code dependency.
ARTIFACT = bytes.fromhex("0061736d0100000001070160027f7f017f030201000707010361646400000a09010700200020016a0b")
GENESIS = bytes(32)
MAX_EVENTS = 16
TIMEOUT_MS = 3000
MAX_BYTES = 32768
NODE_MAJORS = (20, 22, 24, 26)


class PilotError(ValueError):
    """A stable refusal code. Never include a stored receipt in a conflict."""


def require(condition: bool, code: str) -> None:
    if not condition:
        raise PilotError(code)


@dataclass(frozen=True)
class Scope:
    root: bytes
    issuer: bytes
    executor: bytes
    history_id: str | None = None

    def __post_init__(self):
        keys = (self.root, self.issuer, self.executor)
        fixtures = (ROOT, ISSUER, EXECUTOR)
        if self.history_id is None:
            require(keys == fixtures, "UNTRUSTED_POLICY")
        else:
            identifier(self.history_id)
            require(all(type(k) is bytes and len(k) == 32 for k in keys), "INVALID_KEY")
            require(len(set(keys)) == 3 and set(keys).isdisjoint(fixtures), "INVALID_KEY_ROLES")


QUALIFICATION = Scope(ROOT, ISSUER, EXECUTOR)


def policy(scope: Scope = QUALIFICATION) -> dict:
    body = {
        "profile": "ailee-execution-history/1",
        "mode": "qualification",
        "network": "synthetic-offline",
        "epoch": 1,
        "max_events": MAX_EVENTS,
        "algorithm": "Ed25519",
        "root": scope.root,
        "issuer": scope.issuer,
        "executor": scope.executor,
        "artifact_sha256": sha256_bytes(ARTIFACT),
        "operation": "add",
        "abi": "i32le,i32le->i32le",
        "engine": "node:WebAssembly",
        "node_majors": list(NODE_MAJORS),
        "limits": {
            "guest_pages": 0,
            "imports": 0,
            "calls": 1,
            "input_bytes": 8,
            "output_bytes": 4,
            "timeout_ms": TIMEOUT_MS,
        },
    }

    if scope.history_id is not None:
        body.update(profile="ailee-execution-history/operator-v1", mode="offline_operator", history_id=scope.history_id)
    return body


def message(kind: str, obj: dict) -> bytes:
    return b"ailee-history-1/" + kind.encode("ascii") + b"\x00" + encode_cbor(obj)


def digest(kind: str, obj: dict) -> bytes:
    return sha256_bytes(message(kind, obj))


def verify(public: bytes, kind: str, obj: dict, signature: bytes) -> None:
    require(type(signature) is bytes and len(signature) == 64, "INVALID_SIGNATURE")
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(signature, message(kind, obj))
    except InvalidSignature as exc:
        raise PilotError("INVALID_SIGNATURE") from exc


def canonical(raw: bytes) -> dict:
    obj = decode_cbor(raw, allow_tag18=False, max_bytes=MAX_BYTES, max_array_items=MAX_EVENTS, max_map_entries=16)
    require(type(obj) is dict and encode_cbor(obj) == raw, "INVALID_CBOR")
    return obj


def fields(obj: dict, *names: str) -> None:
    require(type(obj) is dict and obj.keys() == set(names), "INVALID_FIELDS")


def identifier(value: str) -> str:
    require(type(value) is str and re.fullmatch("[0-9a-f]{32}", value) is not None, "INVALID_ID")
    return value


def request(history_id: str, nonce: str, data: bytes, scope: Scope = QUALIFICATION) -> dict:
    require(scope.history_id in (None, history_id), "HISTORY_MISMATCH")
    require(type(data) is bytes and len(data) == 8, "INVALID_INPUT")
    return {
        "history_id": identifier(history_id),
        "nonce": identifier(nonce),
        "policy_digest": digest("policy", policy(scope)),
        "input": data,
        "input_sha256": sha256_bytes(data),
    }


def check_grant(grant: dict, history_id: str, scope: Scope = QUALIFICATION) -> None:
    fields(grant, "request", "signature")
    req = grant["request"]
    require(type(req) is dict, "INVALID_REQUEST")
    expected = request(history_id, req.get("nonce"), req.get("input"), scope)
    require(encode_cbor(req) == encode_cbor(expected), "INVALID_REQUEST")
    verify(scope.issuer, "request", req, grant["signature"])


def receipt(
    grant: dict, sequence: int, previous: bytes, version: str, output: bytes, scope: Scope = QUALIFICATION
) -> dict:
    require(type(output) is bytes and len(output) == 4, "INVALID_OUTPUT")
    require(
        type(version) is str
        and re.fullmatch(r"(20|22|24|26)\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})", version) is not None,
        "UNSUPPORTED_ENGINE",
    )
    req = grant["request"]
    issuer = cose_key_thumbprint(ED_ALG, scope.issuer).hex()
    executor = cose_key_thumbprint(ED_ALG, scope.executor).hex()
    nonce = req["history_id"] + "/" + req["nonce"]
    return {
        "sequence": sequence,
        "previous": previous,
        "grant_digest": digest("grant", grant),
        "slot_key": slot_key_hex(issuer, executor, 1, nonce),
        "idempotency_key": idempotency_key_hex(issuer, executor, digest("request", req).hex(), 1, nonce),
        "node_version": version,
        "outcome": "reported_output",
        "output": output,
        "output_sha256": sha256_bytes(output),
    }


def check_history(history: dict, history_id: str, *, allow_empty: bool = False, scope: Scope = QUALIFICATION) -> None:
    require(scope.history_id in (None, history_id), "HISTORY_MISMATCH")
    fields(history, "history_id", "policy", "policy_signature", "artifact", "events", "head")
    require(history["history_id"] == identifier(history_id), "HISTORY_MISMATCH")
    require(encode_cbor(history["policy"]) == encode_cbor(policy(scope)), "UNTRUSTED_POLICY")
    verify(scope.root, "policy", history["policy"], history["policy_signature"])
    require(history["artifact"] == ARTIFACT, "INVALID_ARTIFACT")
    events = history["events"]
    require(type(events) is list and len(events) <= MAX_EVENTS, "INVALID_COUNT")
    require(allow_empty or len(events) > 0, "MISSING_RECEIPT")
    seen = set()
    head = GENESIS
    for sequence, event in enumerate(events, 1):
        fields(event, "grant", "receipt", "signature")
        grant, body = event["grant"], event["receipt"]
        check_grant(grant, history_id, scope)
        require(type(body) is dict, "INVALID_RECEIPT")
        expected = receipt(grant, sequence, head, body.get("node_version"), body.get("output"), scope)
        # Byte equality also rejects CBOR true masquerading as integer 1.
        require(encode_cbor(body) == encode_cbor(expected), "INVALID_RECEIPT")
        verify(scope.executor, "receipt", body, event["signature"])
        require(body["slot_key"] not in seen, "DUPLICATE_SLOT")
        seen.add(body["slot_key"])
        head = digest("event", event)
    require(history["head"] == head, "INVALID_HEAD")
