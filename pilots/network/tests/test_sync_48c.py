"""Single-host 48C exercises with disposable signed evidence and a second directory."""

import json
import shutil
import socket
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from pilots.execution_history import profile as h
from pilots.execution_history.tests.test_checkpoint_bitcoin import synthetic_anchor
from pilots.interchange import contract, importer, transport, vectors
from pilots.network import components as c, sync
from pilots.network._disposable import DisposableReference
from pilots.network import _sync_io as io
from pilots.network.tests.test_operators_48b import bins, edge_pki, full_lab


def package(lab, pid, calls, *, false=None, wrong=False, unsigned=False, extra=False):
    roles = lab["dirs"]["producer_" + pid] / "roles"
    trust = (roles / "trust.cbor").read_bytes()
    scope, catalog, *_ = contract.load_v46_trust_bytes(trust, io.sha(trust))
    keys = {k: Ed25519PrivateKey.from_private_bytes((roles / (k + ".key")).read_bytes())
            for k in ("issuer", "executor")}
    raw, bundle = vectors._build_bundle(scope, keys, h.canonical(trust)["policy_signature"], calls,
                                        catalog_mode=catalog, false_output_at=false)
    key = lab["dirs"]["witness_" + pid] / "signer/witness.key"
    signer = Ed25519PrivateKey.generate() if wrong else Ed25519PrivateKey.from_private_bytes(key.read_bytes())
    wit = None if unsigned else vectors._witness_bytes(scope, signer, bundle, catalog_mode=catalog)
    result = contract.build_package(raw, trust, io.sha(trust), witness_raw=wit)[0]
    if extra:
        anchor, _ = synthetic_anchor(contract.parse_package(result).checkpoint_digest.hex())
        result = contract.build_package(raw, trust, io.sha(trust), witness_raw=wit,
                                        bitcoin_anchor_raw=json.dumps(anchor).encode())[0]
    return result


@pytest.fixture(scope="module")
def source(tmp_path_factory, bins):
    root = tmp_path_factory.mktemp("host")
    lab = full_lab.__wrapped__(root, bins, edge_pki.__wrapped__(root))
    first = [("add", 17, 25, 1)]
    second = first + [("mul", 2, 3, 2)]
    lab["packages"] = dict(
        a=package(lab, "a", first), b=package(lab, "b", first), a2=package(lab, "a", second),
        fork=package(lab, "a", [("add", 3, 4, 1)]), false=package(lab, "a", first, false=1),
        wrong=package(lab, "a", first, wrong=True), unsigned=package(lab, "a", first, unsigned=True),
        extra=package(lab, "a", first, extra=True))
    return lab


class Clock:
    now = 0

    def __init__(self):
        self.waits = []

    def monotonic_ns(self):
        return self.now

    def sleep(self, seconds):
        self.waits.append(seconds)
        self.now += seconds * 10**9


def index(*digests):
    return dict(format=transport.INDEX_FORMAT, metadata_is_untrusted=True, max_packages=64, packages=[
        dict(package_sha256=d, bytes=1, history_id="f"*32, history_profile=contract.SINGLE_PROFILE,
             epoch=1, event_count=16, checkpoint_digest="2"*64, witness_included=False) for d in digests])


class Lab:
    def __init__(self, root, source, retries):
        self.w = shutil.copytree(source["dirs"]["relying"], root / "w")
        self.packages = source["packages"]
        self.names = {"a": "a", "b": "b"}
        self.gets = []
        self.clock = Clock()
        topo = json.loads((self.w / "topology.json").read_bytes())
        topo.update(max_retries=retries, poll_interval_s=30)
        for peer in topo["peers"]:
            peer.update(enabled=True, generation=2)
        raw = c.encode_canonical_json(topo)
        cfg, _ = c.load_component_config(self.w)
        c.atomic_replace_private(self.w / "topology.json", raw)
        c.atomic_replace_private(self.w / "config.json", c.encode_canonical_json(
            dict(cfg, topology_sha256=io.sha(raw), enabled=True, generation=2)))
        self.approval = sync.inventory(self.w)
        self.peers = {p["peer_id"]: p for p in topo["peers"]}
        self.ref = DisposableReference.provision(root / "test-reference", run_id="9"*64, inventory=self.approval,
                                                signed={p: self.witness(p) for p in self.peers})
        self.args = dict(run_id="9"*64, expected_generation=2, expected_config_sha256=self.approval["config_sha256"],
                         authorize=True, reference=self.ref, disposable_test=True)

    def witness(self, name):
        return contract.parse_package(self.packages[name]).witness_raw

    def open(self, **kwargs):
        self.run = sync.open_run(self.w, **{**self.args, **kwargs})
        return self.run

    def state(self, pid="a"):
        return json.loads((self.w / "sync" / pid / "state.json").read_bytes())

    def row(self, pid="a"):
        return io.row(io.snapshot(self.w, self.peers[pid]))

    def get(self, peer, files, digest, budget):
        pid = peer["peer_id"]
        self.gets.append((pid, digest))
        raw = self.packages[self.names[pid]]
        return index(io.sha(raw)) if digest is None else raw

    def next(self, name="a"):
        self.names["a"] = name
        self.clock.sleep(30)
        return self.run.step("a")


@pytest.fixture
def lab(request, tmp_path, source, monkeypatch):
    instance = Lab(tmp_path, source, getattr(request, "param", 1))
    monkeypatch.setattr(sync, "time", instance.clock)
    monkeypatch.setattr(io, "fetch", instance.get)
    return instance


def test_disabled_and_authority(lab):
    for kw in (dict(authorize=False), dict(expected_generation=True), dict(reference=None),
               dict(disposable_test=False), dict(run_id="8"*64)):
        with pytest.raises(c.OperatorError):
            lab.open(create=True, **kw)
    with pytest.raises(c.OperatorError):
        lab.open()
    assert not lab.gets
    run = lab.open(create=True)
    with pytest.raises(c.OperatorError):
        lab.open(create=True)
    results = run.tick()
    for pid in ("a", "b"):
        assert results[pid]["status"] == "new", results[pid]
        assert lab.row(pid)["version"] == 1
        assert results[pid]["receipt"]["verdict"]["assertions"][0]["replayed_output_hex"] == "2a000000"
        assert not results[pid]["operational_authority"]
    assert run.step("a")["status"] == "waiting"
    dup = lab.next()
    assert dup["status"] == "duplicate"
    assert dup["receipt"]["verdict"] == results["a"]["receipt"]["verdict"]
    assert lab.row()["version"] == 1
    lab.ref.record_signed(lab.peers["a"], lab.witness("a2"))
    assert lab.next("a2")["status"] == "new"
    assert lab.next()["error"] == "ERR_HISTORY_ROLLBACK"
    assert lab.row()["version"] == 2 and lab.row("b")["version"] == 1


@pytest.mark.parametrize("name,code", [
    ("fork", "ERR_HISTORY_FORK"), ("false", "ERR_REPLAY_OUTPUT_MISMATCH"),
    ("unsigned", "ERR_INTERCHANGE_WITNESS_REQUIRED"), ("wrong", "ERR_SIGNATURE_INVALID"),
    ("extra", "ERR_INTERCHANGE_CONFLICT"), ("a2", "ERR_SYNC_OUTSTANDING"),
    ("b", "ERR_INTERCHANGE_HISTORY_MISMATCH"),
])
def test_refusals_preserve_row_and_peer_isolation(lab, name, code):
    run = lab.open(create=True)
    if name in ("fork", "extra"):
        assert run.step("a")["status"] == "new"
    before = lab.row()
    result = lab.next(name)
    assert result["error"] == code, result
    assert lab.row() == before
    assert run.step("a")["status"] == "held"
    assert run.step("b")["status"] == "new"


@pytest.mark.parametrize("after", [False, True])
def test_lost_import_requires_exactly_one_reconciliation(lab, monkeypatch, after):
    run = lab.open(create=True)
    original = importer.import_package
    def interrupted(**kw):
        assert lab.state()["phase"] == "commit"
        if after:
            original(**kw)
        raise OSError("lost result")
    with monkeypatch.context() as m:
        m.setattr(importer, "import_package", interrupted)
        assert run.step("a")["status"] == "blocked"
    assert lab.row()["version"] == int(after)
    target = lab.state()["intent"]["target"]
    assert lab.open().step("a")["status"] == "interrupted"
    assert lab.run.step("a")["status"] == "waiting"
    result = lab.next()
    assert result["recovered"] and result["round"] == 2
    assert result["status"] == ("duplicate" if after else "new")
    assert lab.row() == target and target["version"] == 1
    assert len(lab.gets) == 2 and lab.state()["intent"] is None


def test_second_recovery_interruption_holds(lab, monkeypatch):
    run = lab.open(create=True)
    def crash(**kw):
        raise OSError()
    monkeypatch.setattr(importer, "import_package", crash)
    assert run.step("a")["status"] == "blocked"
    assert lab.open().step("a")["status"] == "interrupted"
    assert lab.next()["status"] == "blocked"
    assert lab.open().step("a")["error"] == "ERR_SYNC_RECOVERY_INTERRUPTED"
    assert lab.next()["status"] == "held"
    assert lab.row()["version"] == 0


@pytest.mark.parametrize("lab", [3], indirect=True)
def test_reserved_retries_and_lost_get(lab, monkeypatch):
    run = lab.open(create=True)
    calls = []
    def lost(peer, files, digest, budget):
        result = lab.get(peer, files, digest, budget)
        calls.append(digest)
        assert lab.state()["attempts"] == len(calls)
        if len(calls) % 4:
            raise contract.InterchangeError("ERR_TRANSPORT_RATE_LIMITED" if digest else "ERR_TRANSPORT_UNAVAILABLE")
        return result
    monkeypatch.setattr(io, "fetch", lost)
    assert run.step("a")["status"] == "new"
    assert calls == [None]*4 + [io.sha(lab.packages["a"])]*4
    assert lab.clock.waits == [1, 2, 3]*2
    assert lab.state()["remaining"] == {"index": 0, "package": 0}


@pytest.mark.parametrize("lab", [0, 3], indirect=True)
def test_partition_suspends_only_one_peer(lab, monkeypatch):
    run = lab.open(create=True)
    def partition(peer, *args):
        if peer["peer_id"] == "a":
            raise contract.InterchangeError("ERR_TRANSPORT_UNAVAILABLE")
        return lab.get(peer, *args)
    monkeypatch.setattr(io, "fetch", partition)
    first = run.tick()
    assert first["b"]["status"] == "new" and first["a"]["status"] == "refused"
    assert lab.next()["status"] == "refused"
    assert lab.next()["status"] == "suspended"
    assert lab.open().step("a")["status"] == "held"
    assert lab.state()["attempts"] == 3 * run.attempts


def test_crash_after_reservation_and_restart_clock(lab, monkeypatch):
    run = lab.open(create=True)
    def crash(*args):
        raise OSError()
    with monkeypatch.context() as m:
        m.setattr(io, "fetch", crash)
        assert run.step("a")["status"] == "blocked"
    assert lab.state()["round"] == lab.state()["attempts"] == 1
    lab.clock.sleep(400)
    assert lab.open().step("a")["status"] == "interrupted"
    assert lab.run.step("a")["status"] == "waiting"
    assert lab.next()["status"] == "new"
    assert lab.state()["attempts"] == 3
    lab.clock.sleep(100000)
    assert lab.run.step("a")["status"] == "duplicate"
    assert lab.run.step("a")["status"] == "waiting"


def test_absolute_deadline(lab, monkeypatch):
    run = lab.open(create=True)
    def late(*args):
        lab.clock.sleep(150)
        return lab.get(*args)
    monkeypatch.setattr(io, "fetch", late)
    assert run.step("a")["error"] == "ERR_SYNC_DEADLINE"
    assert len(lab.gets) == 1 and lab.row()["version"] == 0


def test_cyclic_cursor_and_round_limit_survive_restart(lab, monkeypatch):
    run = lab.open(create=True)
    seen = []
    choices = [f"{x:064x}" for x in range(64)]
    def listing(peer, files, digest, budget):
        if digest is None:
            return index(*reversed(choices))
        seen.append(digest)
        raise contract.InterchangeError("ERR_TRANSPORT_NOT_FOUND")
    monkeypatch.setattr(io, "fetch", listing)
    assert io.select_digest(index(*[choices[1]]*3, choices[2]), choices[1]) == choices[2]
    for i in range(128):
        if i == 31:
            run = lab.open()
            assert run.step("a")["status"] == "waiting"
        assert lab.next()["error"] == "ERR_TRANSPORT_NOT_FOUND"
    assert seen == choices * 2
    assert lab.open().step("a")["status"] == "exhausted"
    assert lab.state()["attempts"] == 256


@pytest.mark.parametrize("damage", ["state", "missing", "store", "route", "topology", "reference", "signed", "trust", "seal"])
def test_missing_or_changed_custody_blocks_before_get(lab, damage):
    run = lab.open(create=True)
    path = {
        "state": lab.w / "sync/a/state.json", "missing": lab.w / "sync/a/state.json",
        "store": lab.w / "store/peer_store.db", "route": lab.w / "tls/a/server-ca.pem",
        "topology": lab.w / "topology.json", "reference": lab.ref.root / "a.state",
        "signed": lab.ref.root / "a.signed", "trust": lab.w / "trust/a.cbor", "seal": lab.w / "store/store.key",
    }[damage]
    if damage in ("missing", "store", "reference", "signed"):
        path.unlink()
    else:
        path.write_bytes(b"changed")
    assert run.step("a")["status"] == "blocked" and not lab.gets
    with pytest.raises((c.OperatorError, contract.InterchangeError)):
        lab.open()
    if damage in ("missing", "store", "reference", "signed"):
        assert not path.exists()


def test_restore_whole_w_with_seal_and_scheduler(lab):
    run = lab.open(create=True)
    assert run.step("a")["status"] == "new"
    old = shutil.copytree(lab.w, lab.w.parent / "old")
    lab.ref.record_signed(lab.peers["a"], lab.witness("a2"))
    assert lab.next("a2")["status"] == "new"
    lab.w.rename(lab.w.parent / "preserved")
    old.rename(lab.w)
    with pytest.raises(c.OperatorError):
        lab.open()
    assert run.step("a")["status"] == "blocked" and len(lab.gets) == 4
    assert lab.row()["version"] == 1


@pytest.mark.parametrize("change", ["disable", "rotate", "outage"])
def test_disable_race_and_late_data(lab, monkeypatch, change):
    run = lab.open(create=True)
    entered, release = threading.Event(), threading.Event()
    def pause(peer, files, digest, budget):
        if digest is not None:
            entered.set()
            assert release.wait(10)
        return lab.get(peer, files, digest, budget)
    monkeypatch.setattr(io, "fetch", pause)
    saved = run.workers["a"].save
    disabled = threading.Event()
    def save(state, **kw):
        saved(state, **kw)
        if not state["enabled"]:
            disabled.set()
    monkeypatch.setattr(run.workers["a"], "save", save)
    with ThreadPoolExecutor(2) as pool:
        task = pool.submit(run.step, "a")
        try:
            assert entered.wait(10)
            assert run.step("a")["error"] == "ERR_OP_BUSY"
            if change == "disable":
                stop = pool.submit(run.disable_peer, "a", expected_generation=2, reason="review")
                assert disabled.wait(5) and not stop.done()
            elif change == "rotate":
                c.set_enabled(lab.w, expected_generation=2, enabled=False, reason="rotate")
                c.set_enabled(lab.w, expected_generation=3, enabled=True, reason="fresh")
            else:
                (lab.ref.root / "a.signed").unlink()
        finally:
            release.set()
        assert task.result()["status"] == "blocked"
        if change == "disable":
            assert stop.result()["generation"] == 3
            assert lab.open().step("a")["status"] == "disabled"
            assert lab.run.step("b")["status"] == "waiting"
            lab.clock.sleep(30)
            assert lab.run.step("b")["status"] == "new"
    assert lab.row()["version"] == 0


@pytest.mark.parametrize("case", ["extra", "oversize", "type", "digest", "quota"])
def test_index_digest_quota_fail_closed(lab, monkeypatch, case):
    run = lab.open(create=True)
    calls = []
    def broken(peer, files, digest, budget):
        calls.append(digest)
        doc = index("1"*64)
        if case == "extra":
            doc["trust"] = "peer"
        elif case == "oversize":
            doc["packages"] *= 65
        elif case == "type":
            doc["packages"][0]["history_profile"] = []
        elif digest:
            return lab.packages["a"]
        return doc
    monkeypatch.setattr(io, "fetch", broken)
    if case == "quota":
        monkeypatch.setattr(sync, "SLOT_QUOTA", 4096)
    error = {"quota": "ERR_SYNC_QUOTA", "digest": "ERR_TRANSPORT_DIGEST_MISMATCH"}
    assert run.step("a")["error"] == error.get(case, "ERR_TRANSPORT_RESPONSE")
    assert len(calls) == {"quota": 0, "digest": 2}.get(case, 1) and lab.row()["version"] == 0


REAL_FETCH = io.fetch


def test_two_real_loopback_tls_edges(lab, source, tmp_path, monkeypatch):
    # Only TCP destinations are redirected. The 47C client validates the
    # original private SANs, SPKIs and client identity on the real TLS streams.
    run = lab.open(create=True)
    servers, addresses, threads = [], {}, []
    connect = socket.create_connection
    def loopback(addr, **kw):
        assert addr in addresses
        return connect(addresses[addr], **kw)
    monkeypatch.setattr(socket, "create_connection", loopback)
    monkeypatch.setattr(io, "fetch", REAL_FETCH)
    try:
        for pid in ("a", "b"):
            material = source["edge_pki"][pid]
            outbox = tmp_path / ("out-" + pid)
            outbox.mkdir(mode=0o700)
            path = tmp_path / (pid + ".cbor")
            c.atomic_write_new_mode(path, lab.packages[pid])
            transport.stage_package(outbox_dir=outbox, package_path=path)
            srv = transport.ExchangeServer(transport.ExchangeConfig(
                enabled=True, host="127.0.0.1", port=0, outbox_dir=outbox,
                server_cert=material["server_cert"], server_key=material["server_key"],
                client_ca=material["client_ca"], bearer_token_file=material.get("bearer_token_file"),
                allowed_client_spki_sha256=(material["client_spki_sha256"],)))
            servers.append(srv)
            addresses[c._check_private_endpoint(material["endpoint"])] = srv.server_address
            threads.append(threading.Thread(target=srv.serve_forever, daemon=True))
            threads[-1].start()
        results = run.tick()
        assert [r["status"] for r in results.values()] == ["new", "new"], results
        assert lab.row()["version"] == lab.row("b")["version"] == 1
        original = transport.fetch_https_index
        def mismatch(**kw):
            assert kw["max_retries"] == 0 and kw["read_timeout_s"] == kw["connect_timeout_s"] == 5
            if kw["endpoint"] == lab.peers["a"]["endpoint"]:
                kw["server_spki_sha256"] = "44" * 32
            return original(**kw)
        monkeypatch.setattr(transport, "fetch_https_index", mismatch)
        lab.clock.sleep(30)
        results = run.tick()
        assert results["a"]["error"] == "ERR_TRANSPORT_TLS" and lab.state()["attempts"] == 3
        assert results["b"]["status"] == "duplicate"
    finally:
        for srv in servers:
            srv.shutdown()
            srv.server_close()
        for thread in threads:
            thread.join(timeout=3)
            assert not thread.is_alive()


def test_manual_reapproval_fences_prior_handles_and_keeps_budget(lab):
    old = lab.open(create=True)
    assert old.step("a")["status"] == "new"
    prior = lab.row()
    current = lab.open()
    assert current.disable_peer("a", expected_generation=2, reason="manual")["generation"] == 3
    with pytest.raises(c.OperatorError):
        current.resume_peer("a", expected_generation=3, reason="missing permission")
    assert current.resume_peer("a", expected_generation=3, authorize=True, reason="same pins")["generation"] == 4
    assert old.step("a")["error"] == "ERR_SYNC_FENCED"
    assert current.step("a")["status"] == "waiting"
    assert lab.next()["status"] == "duplicate"
    assert lab.state()["round"] == 2 and lab.row() == prior
    assert [event["action"] for event in lab.state()["controls"]] == ["disable", "resume"]


def test_two_inflight_no_third_worker(lab, monkeypatch):
    run = lab.open(create=True)
    barrier = threading.Barrier(2, timeout=5)
    def overlap(peer, files, digest, budget):
        if digest is None:
            barrier.wait()
            assert run.step(peer["peer_id"])["error"] == "ERR_OP_BUSY"
        return lab.get(peer, files, digest, budget)
    monkeypatch.setattr(io, "fetch", overlap)
    assert [r["status"] for r in run.tick().values()] == ["new", "new"]
    assert len(lab.gets) == 4


def test_split_state_write_is_a_hold(lab, monkeypatch):
    run = lab.open(create=True)
    real = c.atomic_replace_private
    def interrupt(path, raw):
        if path == lab.w / "sync/a/state.json":
            raise OSError("interrupted metadata flush")
        real(path, raw)
    with monkeypatch.context() as m:
        m.setattr(c, "atomic_replace_private", interrupt)
        assert run.step("a")["status"] == "blocked"
    with pytest.raises(c.OperatorError):
        lab.open()
    assert not lab.gets and lab.row()["version"] == 0


def test_timeout_after_commit_retains_intent(lab, monkeypatch):
    run = lab.open(create=True)
    real = importer.import_package
    def late(**kwargs):
        result = real(**kwargs)
        lab.clock.sleep(151)
        return result
    with monkeypatch.context() as m:
        m.setattr(importer, "import_package", late)
        assert run.step("a")["error"] == "ERR_SYNC_DEADLINE"
    assert lab.row()["version"] == 1 and lab.state()["intent"]["target"] == lab.row()
    assert lab.open().step("a")["status"] == "interrupted"
    assert lab.next()["status"] == "duplicate"
    assert lab.row()["version"] == 1


@pytest.mark.parametrize("cut", [71, 72])
def test_process_exit_around_import(lab, cut):
    import subprocess
    import sys

    c.atomic_write_new_mode(lab.w.parent / "candidate", lab.packages["a"])
    script = """
import os, sys
from pathlib import Path
from pilots.network import sync, _sync_io as io
from pilots.network.tests.test_sync_48c import index
from pilots.interchange import importer
root = Path(sys.argv[1])
cut = int(sys.argv[2])
raw = (root / "candidate").read_bytes()
io.fetch = lambda peer, files, digest, budget: raw if digest else index(io.sha(raw))
real = importer.import_package
def interrupted(**kwargs):
    if cut == 72:
        real(**kwargs)
    os._exit(cut)
importer.import_package = interrupted
sync.open_run(root / "w", create=True, run_id="9"*64, expected_config_sha256=sys.argv[3],
              expected_generation=2, authorize=True, disposable_test=True,
              reference=sync.DisposableReference(root / "test-reference")).step("a")
"""
    proc = subprocess.run([sys.executable, "-B", "-c", script, str(lab.w.parent), str(cut),
                           lab.args["expected_config_sha256"]], timeout=20)
    assert proc.returncode == cut
    assert lab.row()["version"] == cut - 71
    assert lab.open().step("a")["status"] == "interrupted"
    assert lab.next()["status"] == ("new" if cut == 71 else "duplicate")
    assert lab.state()["round"] == 2 and lab.row()["version"] == 1
    assert not lab.gets


def test_outage_is_local_during_an_authorized_window(lab):
    run = lab.open(create=True)
    (lab.ref.root / "a.signed").unlink()
    results = run.tick()
    assert results["a"]["status"] == "blocked"
    assert results["b"]["status"] == "new"
    assert [pid for pid, _ in lab.gets] == ["b", "b"]


def test_disabled_peer_cannot_be_activated_by_run_permission(lab):
    cfg, _ = c.load_component_config(lab.w)
    topo = lab.approval["topology"]
    topo["peers"][0]["enabled"] = False
    raw = c.encode_canonical_json(topo)
    c.atomic_replace_private(lab.w / "topology.json", raw)
    c.atomic_replace_private(lab.w / "config.json", c.encode_canonical_json(dict(cfg, topology_sha256=io.sha(raw))))
    approval = sync.inventory(lab.w)
    ref = DisposableReference.provision(lab.w.parent / "disabled-test", inventory=approval, run_id="9"*64,
                                        signed={p: lab.witness(p) for p in lab.peers})
    run = lab.open(create=True, expected_config_sha256=approval["config_sha256"], reference=ref)
    assert run.step("a")["status"] == "disabled"
    with pytest.raises(c.OperatorError):
        run.resume_peer("a", expected_generation=2, authorize=True, reason="no prior eligibility")
    assert not lab.gets
