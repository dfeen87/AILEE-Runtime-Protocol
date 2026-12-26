"""Regression controls for the reported 48B handoff, store and lifecycle findings."""

import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path

import pytest

from pilots.network import components as c, handoff as h, lifecycle as life
from pilots.network.tests.test_operators_48b import _run_op, bins, edge_pki, full_lab  # noqa: F401


def _write(path, data):
    path.chmod(0o600)
    path.write_bytes(data)
    path.chmod(0o400)


def _update(path, **values):
    _write(path, c.encode_canonical_json({**json.loads(path.read_bytes()), **values}))


@pytest.fixture
def chain(full_lab):
    lab = full_lab
    p, w = (lab["dirs"][name] for name in ("producer_a", "witness_a"))
    for path in (p, w):
        c.set_enabled(path, enabled=True, expected_generation=1, reason="local handoff")
    requests = []
    for i in (1, 2, 3):
        bundle = lab["root"] / f"{i}.cbor"
        _run_op(lab["bins"], p, lab["meta_a"]["trust_sha256"], str(i)*32, "1100000019000000", "add", bundle)
        requests.append(lab["root"] / f"request-{i}")
        h.prepare_handoff(p, bundle_path=bundle, out_dir=requests[-1])
    return p, w, requests, lab["w_a"]["witness_key"]


def _sign(w, req, out, prior=None):
    args = {}
    if prior:
        args = dict(previous_checkpoint=prior / "checkpoint.cbor",
                    previous_digest=json.loads((prior / "handoff-response.json").read_bytes())["checkpoint_digest"])
    return h.sign_handoff(w, handoff_dir=req, out_dir=out, **args)


def test_response_reauthenticates_immutable_bundle_and_metadata(chain, tmp_path):
    p, w, requests, key = chain
    response = tmp_path / "response"
    _sign(w, requests[0], response)
    def verify(req, resp):
        return h.verify_handoff_response(p, handoff_dir=req, response_dir=resp, expected_witness_key=key)
    assert verify(requests[0], response)["response_valid"]
    for i, raw in enumerate((b"invalid bundle", (requests[1] / "bundle.cbor").read_bytes())):
        req = shutil.copytree(requests[0], tmp_path / f"request-copy-{i}")
        resp = shutil.copytree(response, tmp_path / f"response-copy-{i}")
        _write(req / "bundle.cbor", raw)
        digest = hashlib.sha256(raw).hexdigest()
        _update(req / "handoff.json", bundle_sha256=digest, bundle_bytes=len(raw))
        _update(resp / "handoff-response.json", bundle_sha256=digest)
        with pytest.raises(c.OperatorError):
            verify(req, resp)
    for i, fields in enumerate((dict(event_count=True), dict(generation=77), dict(epoch=True),
                                dict(replay_verified_before_sign=False), dict(history_profile="unknown"))):
        resp = shutil.copytree(response, tmp_path / f"metadata-{i}")
        _update(resp / "handoff-response.json", **fields)
        with pytest.raises(c.OperatorError):
            verify(requests[0], resp)


def test_admission_requires_current_prior(chain, tmp_path):
    _, w, (one, two, three), _ = chain
    a, b = tmp_path / "a", tmp_path / "b"
    _sign(w, one, a)
    _sign(w, two, b, a)
    with pytest.raises(c.OperatorError, match="PRIOR"):
        _sign(w, three, tmp_path / "stale", a)
    assert c.validate_component(w)["signed_count"] == 2
    with pytest.raises(c.OperatorError, match="PRIOR"):
        _sign(w, three, tmp_path / "missing")
    _sign(w, three, tmp_path / "ok", b)


def _probe(path):
    return subprocess.check_output([sys.executable, "-B", "-c", """
import sqlite3,sys
db=sqlite3.connect(sys.argv[1],timeout=0)
try:
    db.execute('BEGIN IMMEDIATE')
    print('writer acquired')
except sqlite3.OperationalError as exc:
    print(exc.sqlite_errorname)
finally:
    db.close()
""", str(path)], text=True, timeout=5).strip()


@pytest.mark.parametrize("role,filename", [
    ("producer_a", "local_state.db"), ("witness_a", "signer/witness.db"), ("relying", "store/peer_store.db"),
])
def test_metadata_retains_sqlite_lock(full_lab, role, filename):
    path = full_lab["dirs"][role] / filename
    with closing(sqlite3.connect(path, isolation_level=None)) as writer, ThreadPoolExecutor(1) as pool:
        writer.execute("BEGIN IMMEDIATE")
        assert _probe(path) == "SQLITE_BUSY"
        pool.submit(c._check_sqlite_file, path, max_bytes=16 << 20).result(timeout=5)
        assert writer.in_transaction
        assert _probe(path) == "SQLITE_BUSY"
        writer.rollback()
        assert _probe(path) == "writer acquired"


def test_installed_module_bytes_match_record(tmp_path, bins):
    original = Path(bins["interop_bin"])
    record = c._find_interop_record(original)
    package = record.parent.parent
    copy = tmp_path / "lib" / package.parent.name / "site-packages"
    shutil.copytree(package / "ailee_interop", copy / "ailee_interop")
    shutil.copytree(record.parent, copy / record.parent.name)
    launcher = tmp_path / "bin" / original.name
    launcher.parent.mkdir()
    shutil.copy2(original, launcher)
    args = dict(interop_bin=str(launcher), interop_sha256=bins["interop_sha256"],
                interop_record_sha256=hashlib.sha256(record.read_bytes()).hexdigest())
    c.verify_artifacts(**args)
    with (copy / "ailee_interop/history.py").open("ab") as mod:
        mod.write(b"\n# drift\n")
    with pytest.raises(c.OperatorError, match="BINARY"):
        c.verify_artifacts(**args)


def test_version_probe_executes_checked_snapshot(tmp_path, bins, monkeypatch):
    binary = tmp_path / "verifier"
    shutil.copy2(bins["verifier_bin"], binary)
    actual = c.run_scrubbed
    def observe(cmd, **kw):
        assert Path(cmd[0]) != binary, "mutable original executable path was reopened"
        assert hashlib.sha256(Path(cmd[0]).read_bytes()).hexdigest() == bins["verifier_sha256"]
        return actual(cmd, **kw)
    monkeypatch.setattr(c, "run_scrubbed", observe)
    c.check_pinned_binary(str(binary), bins["verifier_sha256"], kind="verifier")


def test_pid_marker_is_not_process_identity(monkeypatch):
    monkeypatch.setattr(life, "_query_process", lambda pid: ("old", "unrelated notes-transport-serve.txt"))
    assert not life._matches_server_process({"pid": 23, "lstart": "old"})


def test_config_refusals_are_typed(full_lab):
    d = full_lab["dirs"]["relying"]
    path = d / "config.json"
    cfg = json.loads(path.read_bytes())
    for fields in ({"role": []}, {"peer_ids": ["a", []]}, {"local_trust_sha256s": [None, "a"]},
                   {"interop_bin": False}, {"peer_ids": ["../a", "b"]}):
        path.write_bytes(c.encode_canonical_json({**cfg, **fields}))
        with pytest.raises(c.OperatorError, match="ERR_OP_CONFIG"):
            c.load_component_config(d)


def test_single_config_cas_winner(full_lab, monkeypatch):
    d = full_lab["dirs"]["witness_a"]
    entered, release = threading.Event(), threading.Event()
    original = c.validate_component
    def slow(*a, **kw):
        entered.set()
        assert release.wait(5)
        return original(*a, **kw)
    monkeypatch.setattr(c, "validate_component", slow)
    def change(flag):
        try:
            return c.set_enabled(d, enabled=flag, expected_generation=1, reason="race")["generation"]
        except c.OperatorError as exc:
            return exc.code
    with ThreadPoolExecutor(2) as pool:
        a = pool.submit(change, True)
        assert entered.wait(5)
        b = pool.submit(change, False)
        try:
            b.result(0.25)
        except TimeoutError:
            pass
        finally:
            release.set()
        assert {a.result(), b.result()} == {2, "ERR_OP_GENERATION_MISMATCH"}


def test_post_commit_output_failure_is_recoverable(chain, tmp_path, monkeypatch):
    p, w, (one, _, _), key = chain
    out = tmp_path / "aborted"
    def interrupt(path):
        raise c.OperatorError("ERR_OP_IO", "injected directory sync error")
    with monkeypatch.context() as m:
        m.setattr(h, "sync_directory", interrupt)
        with pytest.raises(c.OperatorError, match="COMMITTED"):
            _sign(w, one, out)
    assert c.validate_component(w)["signed_count"] == 1
    recovered = tmp_path / "recovered"
    _sign(w, one, recovered)
    assert h.verify_handoff_response(p, handoff_dir=one, response_dir=recovered, expected_witness_key=key)["response_valid"]
