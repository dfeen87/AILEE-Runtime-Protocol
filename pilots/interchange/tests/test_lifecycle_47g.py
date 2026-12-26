"""Finite local lifecycle checks. No server or external traffic."""

import fcntl
import json
import os
import ssl
import subprocess
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from pilots.interchange import cli, store
from pilots.interchange import importer as imp
from pilots.interchange import transport as tr
from pilots.interchange.contract import InterchangeError
from pilots.interchange.tests.support import VERIFY
from pilots.interchange.tests.test_transport import _make_tls_domain

F = Path(tr.__file__).parent / "fixtures/interchange-v1"


@pytest.mark.parametrize("route", ["index", "package"])
def test_deadline(tmp_path, route):
    box = tmp_path / "box"
    box.mkdir(mode=0o700)
    digest = tr.stage_package(outbox_dir=box, package_path=F / "catalog-two.cbor")["package_sha256"]
    tls = _make_tls_domain(tmp_path / "synthetic", "check")
    server = object.__new__(tr.ExchangeServer)
    server.config = SimpleNamespace(outbox_dir=box)
    server._slots = threading.BoundedSemaphore(1)
    server.request_timeout_s = 0.5
    server.allowed_client_spkis = {tls.client_spki}
    server.bearer_token = tr.load_bearer_token(tls.bearer_file)
    server.rate_limiter = tr._SlidingRateLimiter(20, 10.0)
    server.auth_fail_limiter = tr._SlidingRateLimiter(20, 10.0)

    def single_call():
        conn = Mock()
        conn.getpeercert.return_value = ssl.PEM_cert_to_DER_cert(tls.client_cert.read_text())
        path = "index" if route == "index" else "packages/" + digest
        conn.recv.side_effect = [
            f"GET /interchange/v1/{path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {server.bearer_token}\r\n\r\n".encode(),
            b"",
        ]
        sent = []

        def send(chunk):
            sent.append(bytes(chunk))
            return len(chunk)

        conn.send.side_effect = send
        assert server._slots.acquire(False)
        t0 = time.monotonic()
        server._handle_connection(conn, ("127.0.0.1", 1))
        elapsed = time.monotonic() - t0
        assert conn.close.called and server._slots.acquire(False)
        server._slots.release()
        return elapsed, b"".join(sent)

    dt, response = single_call()
    assert response.startswith(b"HTTP/1.1 200")
    fd = os.open(box, os.O_RDONLY | os.O_DIRECTORY)
    fcntl.flock(fd, fcntl.LOCK_EX)
    timer = threading.Timer(0.90, fcntl.flock, args=(fd, fcntl.LOCK_UN))
    timer.start()
    try:
        elapsed, result = single_call()
    finally:
        timer.join()
        os.close(fd)
    recovery, out = single_call()
    assert out.startswith(b"HTTP/1.1 200")
    print(
        f"CHECK route={route} normal_ms={dt * 1000:.2f} timeout_ms=500 lock_ms=900 elapsed_ms={elapsed * 1000:.2f} sent={len(result)} slot_recovered=True recovery_ms={recovery * 1000:.2f}"
    )
    assert 0.45 <= elapsed < 0.75 and not result


@pytest.mark.parametrize("fail_at", [1, 2])
@pytest.mark.parametrize("via_cli", [False, True])
def test_reader_start_cleanup(tmp_path, monkeypatch, capsys, fail_at, via_cli):
    popen = subprocess.Popen
    real_start = threading.Thread.start
    children = []
    started = []

    def track(*args, **kwargs):
        child = popen(*args, **kwargs)
        children.append(child)
        return child

    def startup(t):
        if len(started) + 1 == fail_at:
            raise RuntimeError("can't start new thread")
        real_start(t)
        started.append(t)

    monkeypatch.setattr(subprocess, "Popen", track)
    monkeypatch.setattr(threading.Thread, "start", startup)
    try:
        if via_cli:
            m = json.loads((F / "manifest.json").read_text())
            pin, hid = m["catalog_trust_sha256"], m["history_id"]
            p = tmp_path / "peers"
            store.init_recipient(p)
            store.pin_peer(p, F / "catalog-trust.cbor", pin)
            rc = cli.main(
                [
                    "import",
                    "--verifier-bin",
                    str(VERIFY),
                    "--directory",
                    str(p),
                    "--package",
                    str(F / "catalog-two.cbor"),
                    "--peer-trust-sha256",
                    pin,
                    "--history-id",
                    hid,
                ]
            )
            captured = capsys.readouterr()
            assert (
                rc == 1
                and not captured.out
                and json.loads(captured.err)["error"] == "ERR_INTERCHANGE_VERIFIER_BIN"
            )
            assert store.inspect_peer(p, pin, hid)["row_version"] == 0
        else:
            with pytest.raises(InterchangeError, match="ERR_INTERCHANGE_VERIFIER_BIN"):
                imp._run_verifier_bounded(["/bin/sleep", "2"], tmp_path)
        (child,) = children
        assert child.returncode is not None and child.stdout.closed and child.stderr.closed
        assert len(started) == fail_at - 1 and not any(t.is_alive() for t in started)
    finally:
        for child in children:
            if child.poll() is None:
                child.kill()
            child.wait(timeout=3)
            for t in started:
                t.join(1)
            child.stdout.close()
            child.stderr.close()


@pytest.mark.parametrize("pipe", ["stdout", "stderr"])
def test_pipe_read_error(tmp_path, monkeypatch, pipe):
    real = imp._read_bounded_pipe
    fault_limit = imp.MAX_VERIFIER_STDERR_BYTES if pipe == "stderr" else imp.MAX_VERIFIER_STDOUT_BYTES

    def one_fault(stream, limit, out, flags, abort, *args):
        if limit == fault_limit:
            stream = Mock(wraps=stream)
            stream.read.side_effect = OSError("injected pipe read error")
        return real(stream, limit, out, flags, abort, *args)

    monkeypatch.setattr(imp, "_read_bounded_pipe", one_fault)
    with pytest.raises(InterchangeError, match="ERR_INTERCHANGE_VERIFIER_BIN"):
        imp._run_verifier_bounded(["/bin/echo", "control"], tmp_path)


@pytest.mark.parametrize("exclusive", [True, False])
def test_lock_never_waits_past_budget(tmp_path, exclusive):
    box = tmp_path / "outbox"
    box.mkdir(mode=0o700)
    # Keep a bounded escape even if the implementation regresses to a
    # blocking flock. Releasing the lock must not revive an expired request.
    fd = os.open(box, os.O_RDONLY | os.O_DIRECTORY)
    fcntl.flock(fd, fcntl.LOCK_EX)
    release = threading.Timer(1, fcntl.flock, args=(fd, fcntl.LOCK_UN))
    release.start()
    try:
        with pytest.raises(tr.InterchangeError, match="ERR_TRANSPORT_UNAVAILABLE"):
            with tr._outbox_lock(box, exclusive=exclusive, deadline=time.monotonic() + 0.05):
                pytest.fail("unexpected lock acquisition")
    finally:
        release.cancel()
        release.join()
        os.close(fd)
    with tr._outbox_lock(box, exclusive=exclusive, deadline=time.monotonic() + 1):
        pass


def test_expired_budget_never_enters_staging(tmp_path):
    box = tmp_path / "outbox"
    box.mkdir(mode=0o700)
    with pytest.raises(tr.InterchangeError, match="ERR_TRANSPORT_UNAVAILABLE"):
        with tr._outbox_lock(box, exclusive=True, deadline=time.monotonic() - 1):
            pytest.fail("expired lock acquired")


def test_budget_checked_between_index_entries(tmp_path, monkeypatch):
    box = tmp_path / "box"
    box.mkdir(mode=0o700)
    for name in ("catalog-two.cbor", "single-add-one.cbor"):
        tr.stage_package(outbox_dir=box, package_path=F / name)
    clock = [100.0]
    read = tr._read_outbox_package_locked
    calls = []

    def timed_read(*a):
        calls.append(1)
        result = read(*a)
        clock[0] += 0.6
        return result

    monkeypatch.setattr(tr, "time", SimpleNamespace(monotonic=lambda: clock[0]))
    monkeypatch.setattr(tr, "_read_outbox_package_locked", timed_read)
    with pytest.raises(InterchangeError, match="ERR_TRANSPORT_UNAVAILABLE"):
        tr._list_outbox_entries(box, deadline=100.5)
    assert len(calls) == 1
