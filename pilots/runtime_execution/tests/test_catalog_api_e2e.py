"""Catalog acceptance through two ARP processes and an independently installed verifier."""
import contextlib
import urllib.error
import pytest
from pilots.execution_history import operator, producer, profile as h
from pilots.execution_history.tests.operator_support import LocalOperator, HISTORY
from pilots.runtime_execution import catalog_operator, journal, profile as catalog
from pilots.runtime_execution.tests.test_api_e2e import server, post, verify, DATA

class CatalogOperator(LocalOperator):
    def __init__(self, folder):
        self.folder = folder
        self.keys = folder / "roles"
        self.trust = self.keys / "trust.cbor"
        self.pin = catalog_operator.provision(self.keys, HISTORY)["trust_sha256"]
        self.scope, self.signature = catalog_operator.load_trust(self.trust, self.pin)
        self.executor = producer.Executor(self.scope, operator.load_key(self.keys / "executor.key", self.scope.executor))
        self.state = folder / "state.db"
        journal.initialize(self.state, self.scope, self.executor, self.signature)
        self.runtime_profile = "catalog-v1"

@pytest.fixture
def op(tmp_path):
    folder = tmp_path / "journal"
    folder.mkdir(mode=0o700)
    return CatalogOperator(folder)

def issue(op, nonce, module=catalog.ADD, data=DATA):
    return catalog_operator.issue(op.scope, op.keys / "issuer.key", nonce, data, module.digest)

def resign(op, grant):
    issuer = operator.load_key(op.keys / "issuer.key", op.scope.issuer)
    grant["signature"] = issuer.sign(h.message("request", grant["request"]))
    return h.encode_cbor(grant)

@pytest.mark.parametrize("first", [0, 1])
def test_catalog_two_processes(op, tmp_path, first):
    with contextlib.ExitStack() as stack:
        servers = [stack.enter_context(server(op, tmp_path, str(i))) for i in range(2)]
        assert servers[0][0].pid != servers[1][0].pid
        ports = [s[1] for s in servers]
        signed = issue(op, "11" * 16)
        bad = h.canonical(signed)
        bad["signature"] = bytes(64)
        wrong_policy = h.canonical(signed)
        wrong_policy["request"]["policy_digest"] = bytes(32)
        unknown = h.canonical(signed)
        unknown["request"]["module_sha256"] = bytes(32)
        extra = h.canonical(signed)
        extra["request"]["allowlist"] = [catalog.ADD.artifact]
        for port in ports:
            assert post(port, signed, None)[0] in (401, 403)
            assert post(port, signed, "wrong")[0] == 401
            assert post(port, h.encode_cbor(bad))[0] == 403
            for invalid in (wrong_policy, unknown, extra):
                assert post(port, resign(op, invalid))[0] == 403
        status, one = post(ports[first], signed)
        assert status == 200
        assert h.canonical(one)["events"][0]["receipt"]["output"] == bytes.fromhex("2a000000")
        report_one = verify(op, tmp_path, one, "one.cbor")
        assert report_one["replay_verified"] is True
        assert report_one["operation"] == "catalog"
        assert report_one["artifact_sha256"] is None
        assert report_one["assertions"][0]["module_sha256"] == catalog.ADD.digest.hex()
        assert report_one["assertions"][0]["operation"] == "add"
        bad_artifact = h.canonical(one)
        bad_artifact["artifacts"][0] = b"not the pinned module"
        verify(op, tmp_path, h.encode_cbor(bad_artifact), "bad-artifact.cbor", error="ERR_HISTORY_INVALID")
        mismatch = h.canonical(one)
        event = mismatch["events"][0]
        event["receipt"]["module_sha256"] = catalog.MUL.digest
        event["signature"] = op.executor.sign("receipt", event["receipt"])
        mismatch["head"] = h.digest("event", event)
        verify(op, tmp_path, h.encode_cbor(mismatch), "mismatch.cbor", error="ERR_HISTORY_INVALID")
        assert post(ports[1-first], signed) == (200, one)
        conflict = issue(op, "11" * 16, catalog.MUL)
        for port in ports:
            assert post(port, conflict)[0] == 409
        status, two = post(ports[1-first], issue(op, "22" * 16, catalog.MUL))
        assert status == 200
        events = h.canonical(two)["events"]
        assert [e["receipt"]["output"] for e in events] == [bytes.fromhex("2a000000"), bytes.fromhex("a9010000")]
        assert [e["receipt"]["module_sha256"] for e in events] == [catalog.ADD.digest, catalog.MUL.digest]
        report_two = verify(op, tmp_path, two, "two.cbor")
        assert report_two["replay_verified"] is True
        assert report_two["operation"] == "catalog" and report_two["artifact_sha256"] is None
        assert [a["input_hex"] for a in report_two["assertions"]] == [DATA.hex(), DATA.hex()]
        assert [a["reported_output_hex"] for a in report_two["assertions"]] == ["2a000000", "a9010000"]
        assert [a["replayed_output_hex"] for a in report_two["assertions"]] == ["2a000000", "a9010000"]
        assert [a["module_sha256"] for a in report_two["assertions"]] == [catalog.ADD.digest.hex(), catalog.MUL.digest.hex()]
        assert [a["operation"] for a in report_two["assertions"]] == ["add", "mul"]
        assert post(ports[first], signed) == (200, one)
    with producer._transaction(op.state) as db:
        _, committed, pending = journal._load(db, op.scope.history_id, op.scope)
    assert pending is None
    exported = h.encode_cbor(committed)
    assert exported == two
    assert verify(op, tmp_path, exported, "export.cbor")["replay_verified"] is True

@pytest.mark.parametrize("target", [0, 1])
@pytest.mark.parametrize("module", [catalog.ADD, catalog.MUL])
def test_catalog_crash_restart_hold(op, tmp_path, target, module):
    with contextlib.ExitStack() as stack:
        servers = [stack.enter_context(server(op, tmp_path, f"crash-{i}", fault="crash" if i == target else "none")) for i in range(2)]
        signed = issue(op, "33" * 16, module)
        with pytest.raises((OSError, urllib.error.URLError)):
            post(servers[target][1], signed)
        assert servers[target][0].wait(timeout=5) == 73
        assert post(servers[1-target][1], signed)[0] == 409
        restarted = stack.enter_context(server(op, tmp_path, "restarted"))
        assert post(restarted[1], signed)[0] == 409
        assert post(restarted[1], issue(op, "33" * 16, module, b"12345678"))[0] == 409

@pytest.mark.parametrize("target", [0, 1])
@pytest.mark.parametrize("module", [catalog.ADD, catalog.MUL])
def test_catalog_signed_false_output(op, tmp_path, target, module):
    with contextlib.ExitStack() as stack:
        servers = [stack.enter_context(server(op, tmp_path, f"lie-{i}", fault="lie" if i == target else "none")) for i in range(2)]
        signed = issue(op, "44" * 16, module)
        status, false_bundle = post(servers[target][1], signed)
        assert status == 200
        assert post(servers[1-target][1], signed) == (200, false_bundle)
        verify(op, tmp_path, false_bundle, "false.cbor", error="ERR_REPLAY_OUTPUT_MISMATCH")

def test_catalog_default_off(op, tmp_path):
    with contextlib.ExitStack() as stack:
        servers = [stack.enter_context(server(op, tmp_path, f"off-{i}", enabled=False)) for i in range(2)]
        signed = issue(op, "55" * 16, catalog.MUL)
        for _, port in servers:
            assert post(port, signed, None)[0] in (401, 403)
            assert post(port, signed)[0] == 404

@pytest.mark.parametrize("module", [catalog.ADD, catalog.MUL])
def test_catalog_concurrent_same_grant(op, tmp_path, module):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier
    with contextlib.ExitStack() as stack:
        servers = [stack.enter_context(server(op, tmp_path, f"race-{i}")) for i in range(2)]
        signed = issue(op, "66" * 16, module)
        gate = Barrier(2)
        def send(port):
            gate.wait(timeout=5)
            return post(port, signed)
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(send, [s[1] for s in servers]))
        assert all(status in (200, 409) for status, _ in results)
        bundles = [raw for status, raw in results if status == 200]
        assert bundles and all(raw == bundles[0] for raw in bundles)
        assert len(h.canonical(bundles[0])["events"]) == 1
        assert verify(op, tmp_path, bundles[0], "race.cbor")["replay_verified"] is True
        for _, port in servers:
            assert post(port, signed) == (200, bundles[0])
    with producer._transaction(op.state) as db:
        _, committed, pending = journal._load(db, op.scope.history_id, op.scope)
    assert pending is None and h.encode_cbor(committed) == bundles[0]

@pytest.mark.parametrize("bad_state", [bytes.fromhex("a1"), bytes.fromhex("80"), "bad-signature"])
def test_catalog_malformed_grants_and_corrupt_state_are_distinct(op, tmp_path, bad_state):
    malformed = (
        bytes.fromhex("a0"),  # valid CBOR, wrong grant shape
        bytes.fromhex("a1"),
        bytes.fromhex("a2617801617802"),
        bytes.fromhex("a161781800"),
        bytes.fromhex("a000"),
        bytes.fromhex("a16178") + bytes.fromhex("81") * 17 + bytes.fromhex("00"),
    )
    with server(op, tmp_path, "malformed-catalog") as (_, port):
        for raw in malformed:
            assert post(port, raw)[0] == 403
        with producer._transaction(op.state) as db:
            _, history, pending = journal._load(db, op.scope.history_id, op.scope)
        assert history["events"] == [] and pending is None
        status, result = post(port, issue(op, "11" * 16))
        assert status == 200 and len(h.canonical(result)["events"]) == 1
        with producer._transaction(op.state) as db:
            if bad_state == "bad-signature":
                obj = h.canonical(producer._snapshot(db))
                obj["signature"] = bytes(64)
                bad_state = h.encode_cbor(obj)
            db.execute("UPDATE journal SET snapshot=? WHERE id=1", (bad_state,))
        assert post(port, issue(op, "22" * 16))[0] == 503
