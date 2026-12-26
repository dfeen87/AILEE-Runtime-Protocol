"""Unit tests for the unwired catalog journal; not an API qualification."""
import pytest
from pilots.execution_history import operator, producer, profile as h
from pilots.execution_history.tests.operator_support import LocalOperator
from pilots.runtime_execution import auth_profile as auth, journal, profile as catalog


@pytest.fixture
def prepared(tmp_path):
    tmp_path.chmod(0o700)
    op = LocalOperator(tmp_path)
    root = operator.load_key(op.keys / "root.key", op.scope.root)
    issuer = operator.load_key(op.keys / "issuer.key", op.scope.issuer)
    state = tmp_path / "catalog.db"
    sig = root.sign(h.message("policy", auth.policy(op.scope)))
    journal.initialize(state, op.scope, op.executor, sig)
    def grant(nonce, module, data=bytes.fromhex("1100000019000000")):
        req = auth.request(op.scope, nonce, data, module.digest)
        return h.encode_cbor({"request": req, "signature": issuer.sign(h.message("request", req))})
    return op, state, grant


def test_two_modules_replay_and_conflict(prepared):
    op, state, grant = prepared
    add, mul = grant("1" * 32, catalog.ADD), grant("2" * 32, catalog.MUL)
    first = journal.dispatch(state, add, op.executor)
    second = journal.dispatch(state, mul, op.executor)
    history = h.canonical(second)
    auth.check_history(history, op.scope.history_id, op.scope)
    assert [e["receipt"]["output"] for e in history["events"]] == [bytes.fromhex("2a000000"), bytes.fromhex("a9010000")]
    assert journal.dispatch(state, add, op.executor) == first
    with pytest.raises(h.PilotError, match="IDEMPOTENCY_CONFLICT"):
        journal.dispatch(state, grant("1" * 32, catalog.MUL), op.executor)


def test_invalid_grant_does_not_reserve_and_ambiguous_failure_stays_held(prepared, monkeypatch):
    op, state, grant = prepared
    signed = grant("3" * 32, catalog.MUL)
    invalid = h.canonical(signed)
    invalid["signature"] = bytes(64)
    with pytest.raises(h.PilotError):
        journal.dispatch(state, h.encode_cbor(invalid), op.executor)
    with producer._transaction(state) as db:
        _, history, pending = journal._load(db, op.scope.history_id, op.scope)
        assert pending is None and not history["events"]
    def fail(*args):
        raise RuntimeError("ambiguous")
    with monkeypatch.context() as m:
        m.setattr(journal, "_execute", fail)
        with pytest.raises(RuntimeError, match="ambiguous"):
            journal.dispatch(state, signed, op.executor)
    with producer._transaction(state) as db:
        _, history, pending = journal._load(db, op.scope.history_id, op.scope)
        assert pending == h.canonical(signed) and not history["events"]
    with pytest.raises(h.PilotError, match="UNRESOLVED_HOLD"):
        journal.dispatch(state, signed, op.executor)
    with pytest.raises(h.PilotError, match="IDEMPOTENCY_CONFLICT"):
        journal.dispatch(state, grant("3" * 32, catalog.ADD), op.executor)
