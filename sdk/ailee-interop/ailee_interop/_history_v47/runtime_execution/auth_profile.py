"""Versioned authenticated catalog profile; not a standalone execution authority."""
from ailee_interop._history_v47.execution_history import profile as history
from . import profile as catalog

PROFILE = "ailee-runtime-execution/operator-v1"
CATALOG_VERSION = "ailee-bounded-i32/catalog-v1"
MODULES = (catalog.ADD, catalog.MUL)


def policy(scope: history.Scope) -> dict:
    history.require(scope.history_id is not None, "OPERATOR_REQUIRED")
    for module in MODULES:
        history.require(history.sha256_bytes(module.artifact) == module.digest, "INVALID_CATALOG")
    body = history.policy(scope)
    del body["artifact_sha256"]
    del body["operation"]
    body.update(
        profile=PROFILE,
        catalog_version=CATALOG_VERSION,
        catalog=[{"sha256": m.digest, "export": m.export} for m in MODULES],
    )
    return body


def request(scope: history.Scope, nonce: str, data: bytes, module_digest: bytes) -> dict:
    history.require(type(module_digest) is bytes and module_digest in tuple(m.digest for m in MODULES), "UNAUTHORIZED_MODULE")
    body = history.request(scope.history_id, nonce, data, scope)
    body["policy_digest"] = history.digest("policy", policy(scope))
    body["module_sha256"] = module_digest
    return body


def check_grant(grant: dict, history_id: str, scope: history.Scope) -> None:
    history.fields(grant, "request", "signature")
    body = grant["request"]
    history.require(type(body) is dict and scope.history_id == history_id, "HISTORY_MISMATCH")
    expected = request(scope, body.get("nonce"), body.get("input"), body.get("module_sha256"))
    history.require(history.encode_cbor(body) == history.encode_cbor(expected), "INVALID_REQUEST")
    history.verify(scope.issuer, "request", body, grant["signature"])


def receipt(grant: dict, sequence: int, previous: bytes, version: str, output: bytes, scope: history.Scope) -> dict:
    body = history.receipt(grant, sequence, previous, version, output, scope)
    body["module_sha256"] = grant["request"]["module_sha256"]
    return body


def check_history(bundle: dict, history_id: str, scope: history.Scope, *, allow_empty: bool = False) -> None:
    history.fields(bundle, "history_id", "policy", "policy_signature", "artifacts", "events", "head")
    history.require(scope.history_id == history_id == history.identifier(bundle["history_id"]), "HISTORY_MISMATCH")
    history.require(history.encode_cbor(bundle["policy"]) == history.encode_cbor(policy(scope)), "UNTRUSTED_POLICY")
    history.verify(scope.root, "policy", bundle["policy"], bundle["policy_signature"])
    history.require(bundle["artifacts"] == [m.artifact for m in MODULES], "UNTRUSTED_ARTIFACT")
    events = bundle["events"]
    history.require(type(events) is list and len(events) <= history.MAX_EVENTS, "INVALID_COUNT")
    history.require(allow_empty or len(events) > 0, "MISSING_RECEIPT")
    seen, head = set(), history.GENESIS
    for sequence, event in enumerate(events, 1):
        history.fields(event, "grant", "receipt", "signature")
        grant, body = event["grant"], event["receipt"]
        check_grant(grant, history_id, scope)
        history.require(type(body) is dict, "INVALID_RECEIPT")
        expected = receipt(grant, sequence, head, body.get("node_version"), body.get("output"), scope)
        history.require(history.encode_cbor(body) == history.encode_cbor(expected), "INVALID_RECEIPT")
        history.verify(scope.executor, "receipt", body, event["signature"])
        history.require(body["slot_key"] not in seen, "DUPLICATE_SLOT")
        seen.add(body["slot_key"])
        head = history.digest("event", event)
    history.require(bundle["head"] == head, "INVALID_HEAD")
