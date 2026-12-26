import pytest

from pilots.execution_history import operator, producer, profile
from pilots.execution_history.tests.operator_support import LocalOperator
from pilots.runtime_execution.api_service import from_config

NONCE = "11" * 16
DATA = bytes.fromhex("1100000019000000")


@pytest.fixture
def prepared(tmp_path):
    tmp_path.chmod(0o700)
    op = LocalOperator(tmp_path)
    config = {
        "AILEE_RUNTIME_TRUST": str(op.trust),
        "AILEE_RUNTIME_TRUST_SHA256": op.pin,
        "AILEE_RUNTIME_EXECUTOR_KEY": str(op.keys / "executor.key"),
        "AILEE_RUNTIME_STATE": str(op.state),
    }
    return op, config


def grant(op, data=DATA):
    return operator.issue(op.scope, op.keys / "issuer.key", NONCE, data)


def test_commit_retry_and_conflict(prepared):
    op, config = prepared
    service = from_config(config)
    signed = grant(op)
    result = service.execute(signed)
    history = profile.canonical(result)
    assert history["events"][0]["receipt"]["output"] == bytes.fromhex("2a000000")
    assert from_config(config).execute(signed) == result
    with pytest.raises(profile.PilotError, match="IDEMPOTENCY_CONFLICT"):
        service.execute(grant(op, b"12345678"))


def test_unauthorized_grant_never_reserves(prepared):
    op, config = prepared
    service = from_config(config)
    obj = profile.canonical(grant(op))
    obj["signature"] = bytes(64)
    with pytest.raises(profile.PilotError, match="INVALID_SIGNATURE"):
        service.execute(profile.encode_cbor(obj))
    with producer._transaction(op.state) as db:
        _, history, pending = producer._load(db, op.scope.history_id, op.scope)
    assert history["events"] == [] and pending is None


def test_ambiguous_dispatch_is_held_after_reloading(prepared, monkeypatch):
    op, config = prepared
    service = from_config(config)
    def crash(*args):
        raise RuntimeError("simulated crash after reservation")
    monkeypatch.setattr(producer, "_execute", crash)
    with pytest.raises(RuntimeError):
        service.execute(grant(op))
    restarted = from_config(config)
    with pytest.raises(profile.PilotError, match="UNRESOLVED_HOLD"):
        restarted.execute(grant(op))
    with pytest.raises(profile.PilotError, match="IDEMPOTENCY_CONFLICT"):
        restarted.execute(grant(op, b"12345678"))


def test_server_pins_and_protected_state_are_required(prepared):
    op, config = prepared
    bad = dict(config, AILEE_RUNTIME_TRUST_SHA256="00" * 32)
    with pytest.raises(profile.PilotError):
        from_config(bad)
    op.state.chmod(0o644)
    with pytest.raises(ValueError, match="unsafe state file"):
        from_config(config)

def test_symlink_state_is_rejected(prepared):
    op, config = prepared
    original = op.state.with_name("original.sqlite")
    op.state.rename(original)
    op.state.symlink_to(original)
    with pytest.raises(ValueError, match="unsafe state file"):
        from_config(config)
