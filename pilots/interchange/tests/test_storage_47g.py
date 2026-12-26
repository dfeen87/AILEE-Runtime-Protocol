"""Process-exit recovery and SQLite serialization with independent connections."""

import errno
import json
import os
import sqlite3
import stat
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from pilots.interchange import cli, importer, store
from pilots.interchange import contract as ct
from pilots.interchange import transport as tr

F = Path(ct.__file__).parent / "fixtures/interchange-v1"
M = json.loads((F / "manifest.json").read_text())
pin, hid = M["catalog_trust_sha256"], M["history_id"]


def prepare(p):
    store.init_recipient(p)
    store.pin_peer(p, F / "catalog-trust.cbor", pin)


def inspect(p):
    return store.inspect_peer(p, pin, hid)


def invoke(p):
    return importer.import_package(
        directory=p, package_path=F / "catalog-two.cbor", peer_trust_sha256=pin, history_id=hid
    )


def crash(which, p):
    if which in ["beforecommit", "aftercommit"]:
        if which == "beforecommit":
            update = store._replace_state

            def abort_before(*a, **kw):
                assert update(*a, **kw)
                os._exit(71)

            store._replace_state = abort_before
        else:
            cas = importer.cas_advance_peer_state

            def abort_after(*a, **kw):
                assert cas(*a, **kw) == (True, 1)
                os._exit(72)

            importer.cas_advance_peer_state = abort_after
        invoke(p)
    elif which in ["beforelink", "afterlink"]:
        link = os.link

        def stop(*a, **kw):
            if which == "beforelink":
                os._exit(73)
            link(*a, **kw)
            os._exit(74)

        os.link = stop
        tr.stage_package(outbox_dir=p, package_path=F / "catalog-two.cbor")
    raise RuntimeError("unreached")


if __name__ == "__main__":
    crash(sys.argv[1], Path(sys.argv[2]))


def interrupt(which, p, code):
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(sys.path))
    proc = subprocess.run([sys.executable, "-B", __file__, which, str(p)], timeout=15, env=env)
    assert proc.returncode == code


@pytest.mark.parametrize("which,code", [("beforecommit", 71), ("aftercommit", 72)])
def test_commit_boundary(tmp_path, which, code):
    p = tmp_path / "peers"
    prepare(p)
    interrupt(which, p, code)
    s = inspect(p)
    retry = invoke(p)
    print(
        f"CHECK {which} exit={code} retained={s['retained_count']} version={s['row_version']} retry={retry['delivery']} new_version={retry['row_version']} count={inspect(p)['retained_count']}"
    )
    if code == 71:
        assert (s["retained_count"], s["row_version"], retry["delivery"]) == (0, 0, "new")
    else:
        assert (s["retained_count"], s["row_version"], retry["delivery"]) == (2, 1, "duplicate")
        assert retry["decision_sha256"] == s["decision_sha256"] and retry["verdict"] == s["recorded_verdict"]
    assert retry["row_version"] == 1 and inspect(p)["retained_count"] == 2


@pytest.mark.parametrize("which,code", [("beforelink", 73), ("afterlink", 74)])
def test_interrupted_stage(tmp_path, which, code):
    p = tmp_path / "box"
    p.mkdir(mode=0o700)
    interrupt(which, p, code)
    names = sorted(p.iterdir())
    counts = [x.stat().st_nlink for x in names]
    assert counts == ([1] if which == "beforelink" else [2, 2])
    assert all(x.read_bytes() == (F / "catalog-two.cbor").read_bytes() for x in names)

    def check(f):
        try:
            f()
            return "OK"
        except ct.InterchangeError as e:
            return e.code

    scan = check(lambda: tr._list_outbox_entries(p))
    restage = check(lambda: tr.stage_package(outbox_dir=p, package_path=F / "catalog-two.cbor"))
    print(
        f"CHECK {which} exit={code} names={len(names)} nlink={counts} list={scan} restage={restage} intact=True"
    )
    assert scan == "ERR_TRANSPORT_OUTBOX"  # Reads never repair the outbox.
    assert restage == "OK" and len(tr._list_outbox_entries(p)) == 1
    (final,) = p.iterdir()
    assert final.stat().st_nlink == 1 and final.read_bytes() == (F / "catalog-two.cbor").read_bytes()
    assert tr.stage_package(outbox_dir=p, package_path=F / "catalog-two.cbor")["already_staged"]


@pytest.mark.parametrize("op", ["write", "init"])
def test_real_directory_errors(tmp_path, monkeypatch, op):
    sync = os.fsync
    errors = []

    def inject(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            errors.append(1)
            raise OSError(errno.EIO, "simulated directory sync failure")
        sync(fd)

    monkeypatch.setattr(os, "fsync", inject)
    with pytest.raises(ct.InterchangeError, match="ERR_INTERCHANGE_FILE"):
        if op == "write":
            ct.atomic_write_new(tmp_path / "test", b"test")
        else:
            store.init_recipient(tmp_path / "peers")

    assert errors


@pytest.mark.parametrize("operation", ["inspect", "snapshot", "transaction", "register"])
def test_overlapping_transactions(tmp_path, monkeypatch, operation):
    # A second thread must never drop this process's existing SQLite locks.
    # Observe its BEGIN via SQLite rather than depending on source line numbers.
    p = tmp_path / "peer"
    prepare(p)

    def probe():
        code = """import sqlite3,sys
db=sqlite3.connect(sys.argv[1],timeout=0.05,isolation_level=None)
try:
    db.execute('BEGIN IMMEDIATE')
    db.rollback()
    print('acquired')
except sqlite3.OperationalError as exc:
    print(exc.sqlite_errorname)
finally:
    db.close()
"""
        return subprocess.check_output(
            [sys.executable, "-B", "-c", code, str(p / "peer_store.db")], timeout=5, text=True
        ).strip()

    waiting = threading.Event()
    connect = sqlite3.connect

    def observing_connect(*args, **kwargs):
        conn = connect(*args, **kwargs)

        def trace(sql):
            if sql.startswith("BEGIN IMMEDIATE"):
                waiting.set()

        conn.set_trace_callback(trace)
        return conn

    def second():
        if operation == "inspect":
            assert inspect(p)["row_version"] == 0
        elif operation == "snapshot":
            assert store.read_peer_snapshot(p, pin, hid).row_version == 0
        elif operation == "register":
            store.register_local_trust(p, F / "single-add-trust.cbor", M["single_add_trust_sha256"])
        else:
            with store._transaction(p) as db:
                store._check_schema(db)

    with ThreadPoolExecutor(1) as pool:
        with store._transaction(p) as first:
            assert probe() == "SQLITE_BUSY"
            monkeypatch.setattr(store.sqlite3, "connect", observing_connect)
            other = pool.submit(second)
            assert waiting.wait(3)
            during = probe()
            assert first.in_transaction and not other.done()
        other.result(timeout=6)
    assert probe() == "acquired"
    assert during == "SQLITE_BUSY"


def test_no_local_changes(tmp_path):
    local = tmp_path / "local"
    info = cli._operator_provision(local, "aa" * 16, "catalog-v1")
    db = local / "local_state.db"
    trust = local / "roles/trust.cbor"
    p = local / "peer_store"
    initial = db.read_bytes(), trust.read_bytes()
    store.pin_peer(p, F / "catalog-trust.cbor", pin)
    result = invoke(p)
    dup = invoke(p)
    assert initial == (db.read_bytes(), trust.read_bytes())
    assert (
        not result["verdict"]["local_execution_authorized"] and not result["verdict"]["trust_policy_modified"]
    )
    assert dup["verdict"] == result["verdict"] and dup["delivery"] == "duplicate"
    assert info["trust_sha256"] != pin
    print("CHECK import+duplicate: local DB and trust bytes unchanged, authority=False")


@pytest.mark.parametrize("fault", ["partial", "symlink", "foreign-link", "wrong-bytes", "wrong-mode"])
def test_recovery_refuses_ambiguous_files(tmp_path, fault):
    box = tmp_path / "box"
    box.mkdir(mode=0o700)
    pkg = F / "catalog-two.cbor"
    digest = ct.parse_package(pkg.read_bytes()).package_sha256
    tmp = box / f".{digest}{tr.PACKAGE_SUFFIX}.tmp-0123456789abcdef"
    if fault == "symlink":
        tmp.symlink_to(pkg)
    else:
        tmp.write_bytes(
            b"partial"
            if fault == "partial"
            else (F / "single-add-one.cbor" if fault == "wrong-bytes" else pkg).read_bytes()
        )
        tmp.chmod(0o644 if fault == "wrong-mode" else 0o600)
        if fault == "foreign-link":
            os.link(tmp, tmp_path / "other")
    before = tmp.lstat()
    with pytest.raises(ct.InterchangeError, match="ERR_TRANSPORT_OUTBOX"):
        tr.stage_package(outbox_dir=box, package_path=pkg)
    assert list(box.iterdir()) == [tmp] and os.path.samestat(before, tmp.lstat())


def test_unsupported_directory_sync_only(tmp_path, monkeypatch):
    sync = os.fsync

    def unsupported(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError(errno.EINVAL, "directory sync unsupported")
        sync(fd)

    monkeypatch.setattr(os, "fsync", unsupported)
    ct.atomic_write_new(tmp_path / "test", b"complete")
    assert (tmp_path / "test").read_bytes() == b"complete"


def test_atomic_temp_collision_preserves_existing_file(tmp_path, monkeypatch):
    monkeypatch.setattr(ct.secrets, "token_hex", lambda n: "a" * 16)
    existing = tmp_path / (".output.tmp-" + "a" * 16)
    existing.write_bytes(b"existing")
    with pytest.raises(ct.InterchangeError, match="ERR_INTERCHANGE_FILE"):
        ct.atomic_write_new(tmp_path / "output", b"new")
    assert existing.read_bytes() == b"existing"


def test_stage_retry_requires_directory_sync(tmp_path, monkeypatch):
    box = tmp_path / "box"
    box.mkdir(mode=0o700)
    pkg = F / "catalog-two.cbor"
    sync = os.fsync

    def failing_sync(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError(errno.EIO, "sync failed")
        sync(fd)

    with monkeypatch.context() as m:
        m.setattr(os, "fsync", failing_sync)
        for _ in range(2):
            with pytest.raises(ct.InterchangeError, match="ERR_TRANSPORT_OUTBOX"):
                tr.stage_package(outbox_dir=box, package_path=pkg)
            assert len(list(box.iterdir())) == 1
    assert tr.stage_package(outbox_dir=box, package_path=pkg)["already_staged"]


def test_identity_rechecked_after_sqlite_open(tmp_path, monkeypatch):
    p = tmp_path / "peer"
    prepare(p)
    original = store.sqlite3.connect
    path = p / "peer_store.db"
    # Simulate a stale path observation without replacing the open database.
    lstat = Path.lstat

    def after_connect(*args, **kwargs):
        db = original(*args, **kwargs)

        def changed(x):
            return lstat(p / "store.key" if x == path else x)

        monkeypatch.setattr(Path, "lstat", changed)
        return db

    monkeypatch.setattr(store.sqlite3, "connect", after_connect)
    with pytest.raises(ct.InterchangeError, match="ERR_INTERCHANGE_STATE_CORRUPT"):
        inspect(p)
