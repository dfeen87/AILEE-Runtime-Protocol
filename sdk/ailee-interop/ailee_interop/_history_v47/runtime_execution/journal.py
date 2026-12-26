"""Versioned catalog journal using the Phase 1-5 sealed reservation primitives.

The server-selected catalog-v1 mode uses this path; Phase 6 remains incomplete.
"""
from pathlib import Path
from ailee_interop._history_v47.execution_history import producer
from ailee_interop._history_v47.execution_history import profile as h
from . import auth_profile as auth


def initialize(path: Path, scope: h.Scope, executor: producer.Executor, signature: bytes) -> None:
    h.require(executor.scope == scope, "SCOPE_MISMATCH")
    history = {"history_id": h.identifier(scope.history_id), "policy": auth.policy(scope),
               "policy_signature": signature, "artifacts": [m.artifact for m in auth.MODULES],
               "events": [], "head": h.GENESIS}
    auth.check_history(history, scope.history_id, scope, allow_empty=True)
    producer._create_journal(path, producer._seal(history, None, executor))


def _load(db, history_id: str, scope: h.Scope):
    raw = producer._snapshot(db)
    obj = h.canonical(raw)
    h.fields(obj, "body", "signature")
    body = obj["body"]
    h.fields(body, "history", "pending")
    h.verify(scope.executor, "state", body, obj["signature"])
    history, pending = body["history"], body["pending"]
    auth.check_history(history, history_id, scope, allow_empty=True)
    if pending is not None:
        auth.check_grant(pending, history_id, scope)
        h.require(len(history["events"]) < h.MAX_EVENTS, "INVALID_PENDING")
        h.require(all(e["grant"]["request"]["nonce"] != pending["request"]["nonce"]
                      for e in history["events"]), "INVALID_PENDING")
    return raw, history, pending


def _execute(module_digest: bytes, data: bytes) -> tuple[str, bytes]:
    matches = [m for m in auth.MODULES if m.digest == module_digest]
    h.require(len(matches) == 1 and h.sha256_bytes(matches[0].artifact) == module_digest,
              "UNAUTHORIZED_MODULE")
    h.require(type(data) is bytes and len(data) == 8, "INVALID_INPUT")
    return producer._run_worker(matches[0].artifact, data, Path(__file__).with_name("catalog_worker.cjs"))


def dispatch(path: Path, signed_grant: bytes, executor: producer.Executor) -> bytes:
    scope = executor.scope
    history_id = scope.history_id
    grant = h.canonical(signed_grant)
    auth.check_grant(grant, history_id, scope)
    nonce = grant["request"]["nonce"]
    with producer._transaction(path) as db:
        raw, history, pending = _load(db, history_id, scope)
        events = history["events"]
        for i, event in enumerate(events, 1):
            if event["grant"]["request"]["nonce"] == nonce:
                h.require(event["grant"] == grant, "IDEMPOTENCY_CONFLICT")
                return h.encode_cbor({**history, "events": events[:i], "head": h.digest("event", event)})
        if pending is not None:
            if pending["request"]["nonce"] == nonce and pending != grant:
                raise h.PilotError("IDEMPOTENCY_CONFLICT")
            raise h.PilotError("UNRESOLVED_HOLD")
        h.require(len(events) < h.MAX_EVENTS, "HISTORY_FULL")
        reservation = producer._seal(history, grant, executor)
        producer._replace(db, raw, reservation)

    # Dispatch only after durable reservation. Any ambiguity remains held.
    version, output = _execute(grant["request"]["module_sha256"], grant["request"]["input"])
    with producer._transaction(path) as db:
        raw, history, pending = _load(db, history_id, scope)
        h.require(raw == reservation and pending == grant, "RESERVATION_CHANGED")
        body = auth.receipt(grant, len(history["events"]) + 1, history["head"], version, output, scope)
        event = {"grant": grant, "receipt": body, "signature": executor.sign("receipt", body)}
        history["events"].append(event)
        history["head"] = h.digest("event", event)
        auth.check_history(history, history_id, scope)
        producer._replace(db, reservation, producer._seal(history, None, executor))
    return h.encode_cbor(history)
