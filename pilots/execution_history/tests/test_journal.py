"""Restart and failure boundaries for the local qualification store."""

import sqlite3
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing

import pytest
from ailee_interop.cbor import encode_cbor

from pilots.execution_history import producer
from pilots.execution_history.profile import MAX_BYTES, MAX_EVENTS, PilotError, canonical, check_history

HISTORY = "01" * 16
DATA = bytes.fromhex("1100000019000000")


def issue(n=1, data=DATA):
    return producer.issue(HISTORY, f"{n:032x}", data, qualification=True)


def submit(db, grant):
    return producer.submit(db, HISTORY, grant, qualification=True)


@pytest.fixture
def state(tmp_path):
    path = tmp_path / "history.sqlite"
    producer.initialize(path, HISTORY, qualification=True)
    return path


def no_dispatch(*_):
    pytest.fail("unexpected worker dispatch")


def test_opt_in_and_exclusive_initialization(tmp_path):
    path = tmp_path / "state"
    with pytest.raises(PilotError, match="QUALIFICATION_REQUIRED"):
        producer.initialize(path, HISTORY)
    with pytest.raises(PilotError, match="QUALIFICATION_REQUIRED"):
        producer.issue(HISTORY, "0" * 32, DATA)
    with pytest.raises(PilotError, match="QUALIFICATION_REQUIRED"):
        producer.submit(path, HISTORY, issue())
    with pytest.raises(FileNotFoundError):
        submit(path, issue())
    assert not path.exists()
    producer.initialize(path, HISTORY, qualification=True)
    with pytest.raises(FileExistsError):
        producer.initialize(path, HISTORY, qualification=True)
    wrong = producer.issue("02" * 16, "0" * 32, DATA, qualification=True)
    with pytest.raises(PilotError, match="HISTORY_MISMATCH"):
        producer.submit(path, "02" * 16, wrong, qualification=True)


def test_rejections_consume_no_authority(state, monkeypatch):
    before = state.read_bytes()
    with monkeypatch.context() as patch:
        patch.setattr(producer, "_execute", no_dispatch)
        signed = issue()
        bad = canonical(signed)
        bad["request"]["input"] = bytes(8)
        forged = canonical(signed)
        forged["signature"] = producer._sign("executor", "request", forged["request"])
        for grant in (signed[:-1], signed + b"\0", b"x" * (MAX_BYTES + 1), encode_cbor(bad), encode_cbor(forged)):
            with pytest.raises(ValueError):
                submit(state, grant)
        for data in (bytes(9), bytes(7), "00000000"):
            with pytest.raises(PilotError, match="INVALID_INPUT"):
                issue(data=data)
    assert state.read_bytes() == before
    assert canonical(submit(state, issue()))["events"][0]["receipt"]["sequence"] == 1


@pytest.mark.parametrize("damage", ["truncated", "empty", "row_lost", "seal", "policy", "receipt", "link"])
def test_corrupt_state_never_resets(state, monkeypatch, damage):
    submit(state, issue())
    monkeypatch.setattr(producer, "_execute", no_dispatch)
    if damage in ("truncated", "empty"):
        state.write_bytes(b"truncated" if damage == "truncated" else b"")
    elif damage == "link":
        link = state.with_suffix(".link")
        link.symlink_to(state)
        state = link
    else:
        with closing(sqlite3.connect(state)) as conn, conn:
            raw = conn.execute("SELECT snapshot FROM journal").fetchone()[0]
            obj = canonical(raw)
            history = obj["body"]["history"]
            if damage == "row_lost":
                conn.execute("DELETE FROM journal")
            else:
                if damage == "seal":
                    obj["signature"] = bytes(64)
                    raw = encode_cbor(obj)
                else:
                    # Even a valid outer state signature must not skip inner checks.
                    if damage == "policy":
                        history["policy"]["epoch"] = 2
                        history["policy_signature"] = producer._sign("root", "policy", history["policy"])
                    else:
                        history["events"][0]["receipt"]["output"] = bytes(4)
                    raw = producer._seal(history, None)
                conn.execute("UPDATE journal SET snapshot=?", (raw,))
    with pytest.raises((ValueError, sqlite3.Error)):
        submit(state, issue())


def test_concurrent_retries_are_serialized_and_conflicts_are_private(state, monkeypatch):
    first = submit(state, issue())
    started, release = threading.Event(), threading.Event()
    execute = producer._execute
    calls = []

    def blocked(*args):
        calls.append(args)
        started.set()
        assert release.wait(10)
        return execute(*args)

    monkeypatch.setattr(producer, "_execute", blocked)
    with ThreadPoolExecutor(max_workers=1) as pool:
        running = pool.submit(submit, state, issue(2))
        try:
            assert started.wait(10)
            for grant in (issue(2), issue(3)):
                with pytest.raises(PilotError, match="UNRESOLVED_HOLD"):
                    submit(state, grant)
            for grant in (issue(1, bytes(8)), issue(2, bytes(8))):
                with pytest.raises(PilotError, match="^IDEMPOTENCY_CONFLICT$"):
                    submit(state, grant)
            assert submit(state, issue()) == first
        finally:
            release.set()
        second = running.result(timeout=10)
    assert submit(state, issue(2)) == second
    assert submit(state, issue()) == first
    assert len(calls) == 1


def test_timeout_is_indeterminate_and_blocks_followup(state, monkeypatch):
    wait = subprocess.Popen.wait

    def fail_wait(child, timeout=None):
        if timeout is None:
            return wait(child)
        assert timeout == 3
        raise subprocess.TimeoutExpired("node", 3)

    monkeypatch.setattr(subprocess.Popen, "wait", fail_wait)
    with pytest.raises(PilotError, match="WORKER_FAILED"):
        submit(state, issue())
    monkeypatch.setattr(producer, "_execute", no_dispatch)
    for grant in (issue(), issue(2)):
        with pytest.raises(PilotError, match="UNRESOLVED_HOLD"):
            submit(state, grant)


@pytest.mark.parametrize("length", [9, 15, 1048576])
def test_invalid_worker_response_never_releases_hold(state, monkeypatch, length):
    popen = subprocess.Popen

    def oversized(_argv, **kwargs):
        return popen([sys.executable, "-B", "-c", f"import sys;sys.stdout.buffer.write(bytes({length}))"], **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(subprocess, "Popen", oversized)
        patch.setattr(producer, "TIMEOUT_MS", 500)
        with pytest.raises(PilotError, match="INVALID_WORKER_RESPONSE|WORKER_FAILED"):
            submit(state, issue())
    with pytest.raises(PilotError, match="UNRESOLVED_HOLD"):
        submit(state, issue())


def test_bounded_history(state, monkeypatch):
    for n in range(1, MAX_EVENTS + 1):
        raw = submit(state, issue(n))
    assert len(raw) < MAX_BYTES
    check_history(canonical(raw), HISTORY)
    monkeypatch.setattr(producer, "_execute", no_dispatch)
    assert submit(state, issue(MAX_EVENTS)) == raw
    with pytest.raises(PilotError, match="HISTORY_FULL"):
        submit(state, issue(MAX_EVENTS + 1))


# Exit the process without cleanup, including while an SQLite write is
# uncommitted. Hooks live exclusively in this child test, never in the worker.
CHILD = """
import os, sys
from pathlib import Path
from pilots.execution_history import producer as p

path, marker = map(Path, sys.argv[1:3])
phase, history, grant = sys.argv[3:]
execute, replace = p._execute, p._replace
updates = 0

def write(*args):
    global updates
    replace(*args)
    updates += 1
    if (phase, updates) in (("reserving", 1), ("completing", 2)):
        os._exit(84)

def dispatch(*args):
    if phase == "reserved":
        os._exit(84)
    marker.write_bytes(b"dispatched")
    result = execute(*args)
    if phase == "executed":
        os._exit(84)
    return result

p._replace, p._execute = write, dispatch
p.submit(path, history, bytes.fromhex(grant), qualification=True)
if phase == "committed":
    os._exit(84)
"""


@pytest.mark.parametrize("phase", ["reserving", "reserved", "executed", "completing", "committed"])
def test_real_process_exit_at_commit_boundaries(state, monkeypatch, phase):
    marker = state.with_suffix(".marker")
    result = subprocess.run(
        [sys.executable, "-B", "-c", CHILD, str(state), str(marker), phase, HISTORY, issue().hex()],
        check=False,
        timeout=15,
    )
    assert result.returncode == 84
    assert marker.exists() == (phase in ("executed", "completing", "committed"))
    if phase != "reserving":
        monkeypatch.setattr(producer, "_execute", no_dispatch)
    if phase in ("reserving", "committed"):
        # Before the first commit no dispatch was possible. After the last,
        # a lost response is recovered from the persisted exact receipt.
        recovered = submit(state, issue())
        assert canonical(recovered)["events"][0]["receipt"]["output"] == bytes.fromhex("2a000000")
        assert submit(state, issue()) == recovered
    else:
        for grant in (issue(), issue(2)):
            with pytest.raises(PilotError, match="UNRESOLVED_HOLD"):
                submit(state, grant)


def test_worker_pipe_must_reach_eof(monkeypatch):
    import os
    import io

    class ExitedWorkerWithOpenPipe:
        def __init__(self, *args, **kwargs):
            self.stdin = io.BytesIO()
            read_fd, self.write_fd = os.pipe()
            os.write(self.write_fd, b"0000v1.2.3")
            self.stdout = os.fdopen(read_fd, "rb", buffering=0)

        def __enter__(self):
            return self

        def __exit__(self, *args):
            self.stdout.close()
            os.close(self.write_fd)

        def wait(self, timeout=None):
            return 0

    monkeypatch.setattr(subprocess, "Popen", ExitedWorkerWithOpenPipe)
    with pytest.raises(PilotError, match="INVALID_WORKER_RESPONSE"):
        producer._execute(producer.ARTIFACT, bytes(8))
