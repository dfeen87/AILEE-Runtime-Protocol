"""Acceptance tests use real loopback ARP processes and an installed verifier."""
import contextlib
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest
from pilots.execution_history import operator, producer, profile
from pilots.execution_history.tests.operator_support import LocalOperator

ROOT = Path(__file__).resolve().parents[3]
SERVER = Path(__file__).with_name("api_server.py")
KEY = "test-only-api-key"
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
DATA = bytes.fromhex("1100000019000000")


def issue(op, nonce, data=DATA):
    return operator.issue(op.scope, op.keys / "issuer.key", nonce, data)


def post(port, body, key=KEY):
    headers = {"Content-Type": "application/cbor"}
    if key is not None:
        headers["Authorization"] = "Bearer " + key
    req = urllib.request.Request(f"http://127.0.0.1:{port}/runtime/execution", body, headers, method="POST")
    try:
        with OPENER.open(req, timeout=8) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


@contextlib.contextmanager
def server(op, folder, index, fault="none", enabled=True):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    env = dict(os.environ)
    env.update({
        "PYTHONPATH": os.pathsep.join((str(ROOT), str(ROOT / "sdk/ailee-interop"))),
        "AILEE_API_KEY": KEY,
        "AILEE_DB_PATH": str(folder / f"arp-{index}.db"),
        "AILEE_AUDIT_LOG_PATH": str(folder / f"audit-{index}.log"),
        "AILEE_NODE_URL": "http://127.0.0.1:1",
        "AILEE_KEEPALIVE_ENABLED": "false",
        "AILEE_RUNTIME_EXECUTION_ENABLED": "1" if enabled else "0",
        "AILEE_RUNTIME_PROFILE": getattr(op, "runtime_profile", "single-add"),
        "AILEE_RUNTIME_TRUST": str(op.trust),
        "AILEE_RUNTIME_TRUST_SHA256": op.pin,
        "AILEE_RUNTIME_EXECUTOR_KEY": str(op.keys / "executor.key"),
        "AILEE_RUNTIME_STATE": str(op.state),
    })
    log_path = folder / f"server-{index}.log"
    with log_path.open("wb") as log:
        proc = subprocess.Popen([sys.executable, str(SERVER), str(port), fault], cwd=ROOT, env=env, stdout=log, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    raise AssertionError(log_path.read_text(errors="replace"))
                try:
                    with OPENER.open(f"http://127.0.0.1:{port}/health", timeout=1) as response:
                        if response.status == 200:
                            break
                except (OSError, urllib.error.URLError):
                    time.sleep(0.1)
            else:
                raise AssertionError("server did not become ready: " + log_path.read_text(errors="replace"))
            yield proc, port
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()


@pytest.fixture
def op(tmp_path):
    folder = tmp_path / "journal"
    folder.mkdir(mode=0o700)
    return LocalOperator(folder)


def verify(op, folder, raw, name, error=None):
    binary = Path(os.environ["AILEE_VERIFY_BIN"]).resolve()
    assert binary.is_file() and not binary.is_relative_to(ROOT)
    bundle = folder / name
    bundle.write_bytes(raw)
    return op.verify(bundle, error=error)


def test_default_off(op, tmp_path):
    with server(op, tmp_path, "off", enabled=False) as (_, port):
        signed = issue(op, "11" * 16)
        assert post(port, signed, None)[0] in (401, 403)
        assert post(port, signed)[0] == 404


def test_two_processes_auth_commit_replay_conflict_and_export(op, tmp_path):
    with contextlib.ExitStack() as stack:
        first = stack.enter_context(server(op, tmp_path, "a"))
        second = stack.enter_context(server(op, tmp_path, "b"))
        assert first[0].pid != second[0].pid
        ports = [first[1], second[1]]
        signed = issue(op, "11" * 16)
        bad = profile.canonical(signed)
        bad["signature"] = bytes(64)
        issuer = operator.load_key(op.keys / "issuer.key", op.scope.issuer)
        wrong_policy = profile.canonical(signed)
        wrong_policy["request"]["policy_digest"] = bytes(32)
        wrong_policy["signature"] = issuer.sign(profile.message("request", wrong_policy["request"]))
        extra = profile.canonical(signed)
        extra["request"]["allowlist"] = [profile.ARTIFACT]
        extra["signature"] = issuer.sign(profile.message("request", extra["request"]))
        for port in ports:
            assert post(port, signed, None)[0] in (401, 403)
            assert post(port, signed, "wrong")[0] == 401
            assert post(port, profile.encode_cbor(bad))[0] == 403
            assert post(port, profile.encode_cbor(wrong_policy))[0] == 403
            assert post(port, profile.encode_cbor(extra))[0] == 403
        status, one = post(ports[0], signed)
        assert status == 200
        assert profile.canonical(one)["events"][0]["receipt"]["output"] == bytes.fromhex("2a000000")
        assert verify(op, tmp_path, one, "one.cbor")["replay_verified"] is True
        assert post(ports[1], signed) == (200, one)
        conflict = issue(op, "11" * 16, b"12345678")
        for port in ports:
            assert post(port, conflict)[0] == 409
        status, two = post(ports[1], issue(op, "22" * 16))
        assert status == 200
        report_two = verify(op, tmp_path, two, "two.cbor")
        assert report_two["replay_verified"] is True
        assert report_two["operation"] == "add"
        assert report_two["artifact_sha256"] == profile.sha256_bytes(profile.ARTIFACT).hex()
        assert all("module_sha256" not in a and "operation" not in a for a in report_two["assertions"])
        assert post(ports[0], signed) == (200, one)


    with producer._transaction(op.state) as db:
        _, committed, pending = producer._load(db, op.scope.history_id, op.scope)
    assert pending is None
    exported = profile.encode_cbor(committed)
    assert exported == two
    assert verify(op, tmp_path, exported, "export.cbor")["replay_verified"] is True


@pytest.mark.parametrize("target", [0, 1])
def test_process_crash_and_restart_hold(op, tmp_path, target):
    with contextlib.ExitStack() as stack:
        servers = [stack.enter_context(server(op, tmp_path, f"crash-{i}", fault="crash" if i == target else "none")) for i in range(2)]
        signed = issue(op, "33" * 16)
        with pytest.raises((OSError, urllib.error.URLError)):
            post(servers[target][1], signed)
        assert servers[target][0].wait(timeout=5) == 73
        assert post(servers[1-target][1], signed)[0] == 409
        restarted = stack.enter_context(server(op, tmp_path, "restarted"))
        assert post(restarted[1], signed)[0] == 409
        assert post(restarted[1], issue(op, "33" * 16, b"12345678"))[0] == 409


@pytest.mark.parametrize("target", [0, 1])
def test_signed_false_output_is_refused(op, tmp_path, target):
    with contextlib.ExitStack() as stack:
        servers = [stack.enter_context(server(op, tmp_path, f"lie-{i}", fault="lie" if i == target else "none")) for i in range(2)]
        signed = issue(op, "44" * 16)
        status, false_bundle = post(servers[target][1], signed)
        assert status == 200
        assert post(servers[1-target][1], signed) == (200, false_bundle)
        verify(op, tmp_path, false_bundle, "false.cbor", error="ERR_REPLAY_OUTPUT_MISMATCH")

def test_malformed_grants_are_rejected_without_reservation(op, tmp_path):
    malformed = (
        bytes.fromhex("a0"),  # valid CBOR, wrong grant shape
        bytes.fromhex("a1"),  # truncated map
        bytes.fromhex("a2617801617802"),  # duplicate key
        bytes.fromhex("a161781800"),  # non-minimal integer
        bytes.fromhex("a000"),  # trailing bytes
        bytes.fromhex("a16178") + bytes.fromhex("81") * 17 + bytes.fromhex("00"),
    )
    with server(op, tmp_path, "malformed") as (_, port):
        for raw in malformed:
            assert post(port, raw)[0] == 403
        with producer._transaction(op.state) as db:
            _, history, pending = producer._load(db, op.scope.history_id, op.scope)
        assert history["events"] == [] and pending is None
        status, result = post(port, issue(op, "11" * 16))
        assert status == 200 and len(profile.canonical(result)["events"]) == 1


@pytest.mark.parametrize("bad_state", [bytes.fromhex("a1"), bytes.fromhex("80"), "bad-signature"])
def test_single_corrupt_state_is_unavailable(op, tmp_path, bad_state):
    with server(op, tmp_path, "corrupt-single") as (_, port):
        assert post(port, issue(op, "11" * 16))[0] == 200
        with producer._transaction(op.state) as db:
            if bad_state == "bad-signature":
                obj = profile.canonical(producer._snapshot(db))
                obj["signature"] = bytes(64)
                bad_state = profile.encode_cbor(obj)
            db.execute("UPDATE journal SET snapshot=? WHERE id=1", (bad_state,))
        assert post(port, issue(op, "22" * 16))[0] == 503

def test_non_ascii_bearer_rejected_without_reservation(op, tmp_path):
    with server(op, tmp_path, "unicode-auth") as (_, port):
        status, _ = post(port, issue(op, "71" * 16), "\u00e9")
        assert status == 401
    with producer._transaction(op.state) as db:
        _, committed, pending = producer._load(db, op.scope.history_id, op.scope)
    assert committed["events"] == [] and pending is None
