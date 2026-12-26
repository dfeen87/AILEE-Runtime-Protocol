"""Unit checks only: this profile is not wired to dispatch or verification."""
import copy
import pytest
from pilots.execution_history import operator, profile as history
from pilots.execution_history.tests.operator_support import LocalOperator
from pilots.runtime_execution import auth_profile as auth, profile as catalog


@pytest.fixture
def example(tmp_path):
    tmp_path.chmod(0o700)
    op = LocalOperator(tmp_path)
    scope = op.scope
    root = operator.load_key(op.keys / "root.key", scope.root)
    issuer = operator.load_key(op.keys / "issuer.key", scope.issuer)
    executor = operator.load_key(op.keys / "executor.key", scope.executor)
    policy = auth.policy(scope)
    bundle = {"history_id": scope.history_id, "policy": policy,
              "policy_signature": root.sign(history.message("policy", policy)),
              "artifacts": [m.artifact for m in auth.MODULES], "events": [], "head": history.GENESIS}
    for sequence, module in enumerate(auth.MODULES, 1):
        req = auth.request(scope, f"{sequence:032x}", bytes.fromhex("1100000019000000"), module.digest)
        grant = {"request": req, "signature": issuer.sign(history.message("request", req))}
        body = auth.receipt(grant, sequence, bundle["head"], "22.0.0", bytes(4), scope)
        event = {"grant": grant, "receipt": body, "signature": executor.sign(history.message("receipt", body))}
        bundle["events"].append(event)
        bundle["head"] = history.digest("event", event)
    return scope, issuer, bundle


def test_two_signed_modules_and_canonical_roundtrip(example):
    scope, _, bundle = example
    raw = history.encode_cbor(bundle)
    decoded = history.canonical(raw)
    auth.check_history(decoded, scope.history_id, scope)
    assert [e["receipt"]["module_sha256"] for e in decoded["events"]] == [catalog.ADD.digest, catalog.MUL.digest]
    with pytest.raises(history.PilotError):
        history.check_history(decoded, scope.history_id, scope=scope)


def test_grants_bind_policy_input_module_and_disallow_extra_fields(example):
    scope, issuer, bundle = example
    original = bundle["events"][0]["grant"]
    for name, value in [("policy_digest", bytes(32)), ("input_sha256", bytes(32)),
                        ("module_sha256", bytes(32)), ("allowlist", [catalog.MUL.digest])]:
        grant = copy.deepcopy(original)
        grant["request"][name] = value
        grant["signature"] = issuer.sign(history.message("request", grant["request"]))
        with pytest.raises(history.PilotError):
            auth.check_grant(grant, scope.history_id, scope)
    changed = copy.deepcopy(original)
    changed["request"]["module_sha256"] = catalog.MUL.digest
    with pytest.raises(history.PilotError, match="INVALID_SIGNATURE"):
        auth.check_grant(changed, scope.history_id, scope)
    with pytest.raises(history.PilotError):
        history.check_grant(original, scope.history_id, scope)
