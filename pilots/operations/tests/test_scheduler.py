"""Tests for the local, single-owner optional replay queue and real entry point."""
from dataclasses import replace
import json
import os
import subprocess
import sys
import time

import pytest

from pilots.mainnet import chain_view as cv
from pilots.operations import metrics

MS = 1_000_000


def cli(*args):
    return subprocess.run([sys.executable, "-B", "-m", "pilots.operations.node_trials", *args],
                          capture_output=True, timeout=150)


def test_off_by_default_and_no_external_endpoint():
    out = cli()
    assert out.returncode == 0 and json.loads(out.stdout) == {
        "adaptive": False, "model_activated": False, "node_connected": False}
    for arg in ("--adaptive", "--mainnet", "--rpcport=1234", "--isolated"):
        assert cli(arg).returncode != 0


def test_real_core_operator_path():
    out = cli("--isolated-regtest", "--adaptive", "--rounds", "1")
    assert out.returncode == 0, out.stderr
    assert b"__cookie__" not in out.stdout + out.stderr and b"Authorization:" not in out.stdout
    result = json.loads(out.stdout)
    assert result["network"] == "regtest" and result["energy_joules"] is None
    assert result["model_activated"] is False
    a, b, control = result["trials"]
    assert [r["arm"] for r in (a, b, control)] == ["51B", "51C", "node_only"]
    assert a["node_calls"] == b["node_calls"] == control["node_calls"] == 290
    assert a["tip"] == b["tip"] == control["tip"]
    assert a["verified_records"] == b["verified_records"] == 4 and control["verified_records"] == 0
    assert a["output_sha256"] == b["output_sha256"] and a["subprocesses"] == b["subprocesses"] > 0
    assert a["heartbeat"]["ticks"] == b["heartbeat"]["ticks"] == 600
    assert a["heartbeat"]["root"] == b["heartbeat"]["root"]
    assert a["deferred"] is False
    if b["dispatch_state"] == "busy":
        assert b["deferred"] and b["wait_ns"] > 0


class Clock:
    def __init__(self):
        self.t = 10_000*MS

    def __call__(self):
        return self.t


@pytest.fixture
def lab():
    from pilots.operations import scheduler as s
    clock = Clock()
    origin = s.Origin("ab"*32, "cd"*32, 48, "ef"*32)
    queue = s.LocalScheduler(origin, enabled=True, clock=clock)
    sequence = 0

    def sample(busy=True, **updates):
        nonlocal sequence
        sequence += 1
        start = clock.t
        clock.t += 10*MS
        host = metrics.HostSample("os.getloadavg/1m", os.getpid(), time.time_ns(),
                                  clock.t, os.cpu_count(), 1.0)
        channel = dict(observed_ns=host.observed_ns, source="IORegistry/AppleSmartBattery/PowerTelemetryData",
                       raw={"PowerTelemetryErrorCount": 0, "SystemPowerIn": 52000, "SystemLoad": 31000})
        w = s.Window(origin, sequence, start, clock.t, "regtest", 48, 48, origin.tip, False,
                     1.0, (MS,)*9 if busy else (MS//10,)*9, host, channel)
        return replace(w, **updates)

    return s, queue, clock, sample


def test_hysteresis_and_starvation_cap(lab):
    s, q, clock, sample = lab
    assert q.observe(sample()) == "baseline"
    assert q.observe(sample()) == "busy"
    ticket = q.enqueue(clock()+30_000*MS)
    assert q.poll() == (min(s.MAX_WAIT, s.MAX_AGE), None)
    assert q.observe(sample(False)) == "busy"
    assert q.observe(sample(False)) == "baseline"
    assert q.poll() == (0, ticket)
    q.complete(ticket)
    with pytest.raises(cv.ViewRefused):
        q.complete(ticket)
    for _ in range(2):
        q.observe(sample())
    next_job = q.enqueue(clock()+30_000*MS)
    for _ in range(25):
        q.observe(sample())
    assert q.poll() == (0, next_job)


@pytest.mark.parametrize("field,value", [
    ("network", "main"), ("tip", "af"*32), ("ibd", True), ("ibd", 0),
    ("blocks", True), ("headers", 47), ("progress", float("nan")),
    ("progress", 1.1), ("progress", False), ("sequence", 1), ("sequence", 9),
    ("calls", (True,)*9), ("calls", (MS,)*100), ("calls", (500*MS,)*9),
    ("channel", None), ("channel", {"observed_ns": 0}), ("host", None),
    ("end", -1), ("start", 0),
])
def test_hostile_or_incompatible_windows_release_to_baseline(lab, field, value):
    s, q, clock, sample = lab
    q.observe(sample())
    q.observe(sample())
    ticket = q.enqueue(clock()+30_000*MS)
    assert q.observe(sample(**{field: value})) == "fallback"
    assert q.poll() == (0, ticket)
    assert q.proposal is None


def test_epoch_source_freshness_and_missing_energy(lab):
    s, q, clock, sample = lab
    w = sample()
    for bad in (replace(w, origin=replace(w.origin, source="df"*32)),
                replace(w, origin=replace(w.origin, epoch="be"*32)),
                replace(w, host=replace(w.host, load=float("inf"))),
                replace(w, host=replace(w.host, load=10**8)),
                replace(w, host=replace(w.host, pid=0)),
                replace(w, channel={**w.channel, "observed_ns": 1}),
                replace(w, channel={**w.channel, "source": "estimated"}),
                replace(w, channel={**w.channel, "raw": {"PowerTelemetryErrorCount": 1}}),
                replace(w, end=clock()+1), None):
        assert s.LocalScheduler(w.origin, enabled=True, clock=clock).observe(bad) == "fallback"
    clock.t += 300*MS
    assert q.observe(w) == "fallback"


def test_expiry_dropout_restart_and_clock_rollback(lab):
    s, q, clock, sample = lab
    q.observe(sample())
    w = sample()
    q.observe(w)
    job = q.enqueue(clock()+30_000*MS)
    clock.t += 200*MS
    assert q.poll() == (0, job)
    clock.t -= 10*MS
    with pytest.raises(cv.ViewRefused):
        q.complete(job)
    assert q.proposal is None
    other = s.LocalScheduler(replace(w.origin, epoch="aa"*32), enabled=True, clock=clock)
    assert other.observe(w) == "fallback"
    with pytest.raises(cv.ViewRefused):
        other.complete(job)


def test_bounded_fifo_reserve_and_late_mutation(lab):
    s, q, clock, sample = lab
    q.observe(sample())
    q.observe(sample())
    with pytest.raises(cv.ViewRefused):
        q.enqueue(clock()+s.RESERVE-1)
    jobs = [q.enqueue(clock()+s.RESERVE+MS) for _ in range(s.MAX_QUEUE)]
    with pytest.raises(cv.ViewRefused):
        q.enqueue(clock()+30_000*MS)
    assert q.poll() == (MS, None)
    clock.t += MS
    assert q.poll() == (0, jobs[0])
    with pytest.raises(cv.ViewRefused):
        q.poll()
    with pytest.raises(cv.ViewRefused):
        q.complete(replace(jobs[0]))
    clock.t = jobs[0].deadline
    with pytest.raises(cv.ViewRefused):
        q.complete(jobs[0])
    with pytest.raises(cv.ViewRefused):
        q.poll()


def test_shadow_is_causal_local_and_never_activated(lab):
    s, q, clock, sample = lab
    for _ in range(4):
        q.observe(sample())
        assert q.proposal is None
    q.observe(sample())
    proposal = q.proposal
    assert proposal and proposal.cutoff == clock() and 0 < proposal.predicted_us <= 2000
    assert q.review(proposal)
    assert not q.review(replace(proposal)) and not q.review({"model_activated": True})
    assert not q.model_activated
    q.observe(sample())
    assert not q.review(proposal)
    clock.t += 500*MS
    assert not q.review(q.proposal)
    assert q.observe(None) == "fallback" and q.proposal is None


def test_disabled_or_unqualified_never_delays(lab):
    s, q, clock, sample = lab
    for opts in ({}, {"enabled": 1}, {"enabled": True, "policy": "publisher"}):
        local = s.LocalScheduler(q.origin, clock=clock, **opts)
        for _ in range(6):
            assert local.observe(sample()) == "fallback"
        assert local.proposal is None
        ticket = local.enqueue(clock()+30_000*MS)
        assert local.poll() == (0, ticket)


def test_unsafe_rpc_method_refused_before_transport():
    from pilots.operations import node_trials
    reader = object.__new__(node_trials.Reader)
    for method in ("stop", "sendrawtransaction", "getwalletinfo", "getblockchaininfo ", "setnetworkactive"):
        with pytest.raises(cv.ViewRefused):
            reader.read(method)

def test_five_individually_fresh_windows_can_span_more_than_one_signal_lifetime(lab):
    s, q, clock, sample = lab
    for _ in range(5):
        clock.t += 40*MS
        w = sample()
        w = replace(w, start=w.start-40*MS, calls=(5*MS,)*9)
        q.observe(w)
    assert q.proposal is not None and q.proposal.predicted_us == 5000
    clock.t += s.MAX_AGE
    assert q.proposal is None


def test_shadow_abstains_on_dispersion_or_loss(lab):
    s, q, clock, sample = lab
    for value in (1, 4, 7, 10, 13):
        clock.t += 115*MS
        w = sample()
        q.observe(replace(w, start=w.start-115*MS, calls=(value*MS,)*9))
    assert q.proposal is None
    q.observe(None)
    for _ in range(4):
        q.observe(sample())
    assert q.proposal is None


def test_recovered_transport_resumes_only_after_two_new_samples(lab):
    s, q, clock, sample = lab
    q.observe(sample())
    q.observe(sample())
    q.enqueue(clock()+30_000*MS)
    assert q.poll()[1] is None
    assert q.observe(None) == "fallback"
    _, ticket = q.poll()
    assert ticket is not None
    q.complete(ticket)
    assert q.observe(sample()) == "baseline"
    assert q.observe(sample()) == "busy"


def test_clock_regression_without_inflight_work_uses_baseline(lab):
    s, q, clock, sample = lab
    q.observe(sample())
    q.observe(sample())
    clock.t -= 100*MS
    assert q.observe(sample()) == "fallback"
    job = q.enqueue(clock()+30_000*MS)
    assert q.poll() == (0, job)


def test_expiring_ticket_cannot_be_replaced_by_a_later_deadline(lab):
    s, q, clock, sample = lab
    ticket = q.enqueue(clock()+s.RESERVE)
    clock.t += 1
    with pytest.raises(cv.ViewRefused):
        q.poll()
    with pytest.raises(cv.ViewRefused):
        q.complete(ticket)


def test_raw_rpc_denial_timeout_and_oversized_reply_do_not_expose_credentials():
    from pilots.operations import node_trials as n
    class Connection:
        status = 200
        length = 16385

        def request(self, *args):
            pass

        def getresponse(self):
            return self

        def read(self, n):
            pytest.fail("oversized body reached read")

    reader = object.__new__(n.Reader)
    reader._auth = "private-credential"
    reader._sequence = 0
    reader._http = Connection()
    with pytest.raises(cv.ViewRefused):
        reader.read("getblockchaininfo")

    def timeout(*args):
        raise TimeoutError(reader._auth)
    reader._http.request = timeout
    with pytest.raises(cv.ViewRefused) as error:
        reader.read("getblockchaininfo")
    assert "private-credential" not in str(error.value)


def test_elapsed_sample_cannot_outlive_disconnect(lab):
    s, q, clock, sample = lab
    q.observe(sample())
    q.observe(sample())
    job = q.enqueue(clock()+30_000*MS)
    clock.t += s.MAX_AGE
    assert q.poll() == (0, job)


@pytest.mark.parametrize("stall", [False, True])
def test_node_timeout_does_not_cancel_independent_replay_or_heartbeat(lab, monkeypatch, stall):
    import threading
    from pilots.operations import node_trials as n
    s, q, clock, sample = lab

    released = threading.Event()
    timed_out = threading.Event()
    monkeypatch.setattr(n, "NODE_BUDGET", 20*MS, raising=False)

    class Offline:
        def workload(self, *args):
            if stall and not released.wait(1):
                timed_out.set()
            raise TimeoutError("unavailable")

    class Pipe:
        def __init__(self, report):
            self.sent = self.received = 0
            self.report = report

        def send(self, command):
            self.sent += 1

        def poll(self, timeout):
            return True

        def recv(self):
            self.received += 1
            released.set()
            return self.report

    proof = Pipe(dict(output_sha256=n.benchmark.OUTPUT, verified_records=4, launches=[],
                      writes=[], cpu_ns=1, start=1, end=2))
    heartbeat = Pipe({"ticks": 600})
    with pytest.raises(cv.ViewRefused, match="ERR_NODE_TRIAL_INCOMPLETE"):
        n._dispatch(Offline(), q.origin, "51C", None, proof, heartbeat)
    assert proof.sent == heartbeat.sent == proof.received == heartbeat.received == 1
    assert not timed_out.is_set(), "observer blocked independent work"
