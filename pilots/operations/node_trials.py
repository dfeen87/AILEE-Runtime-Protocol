"""Wallet-free local Core qualification. No caller-selected node, credentials or RPCs."""
import argparse
import base64
from collections import Counter
from threading import Thread
from contextlib import contextmanager, ExitStack
import http.client
import json
import math
import os
from pathlib import Path
import platform
from queue import Empty, Queue
import secrets
import statistics
import subprocess
import sys
import tempfile
import time

from pilots.bridge.tests import regtest
from pilots.mainnet import chain_view as cv, evidence_density as density, observatory
from pilots.network import components as op
from . import benchmark, metrics, scheduler

require = cv.require
clock = time.monotonic_ns
MS = scheduler.MS
NODE_BUDGET = 10_000*MS
ORDERS = (("51B", "51C", "node_only"), ("51C", "51B", "node_only"),
          ("node_only", "51B", "51C"), ("node_only", "51C", "51B"),
          ("51B", "node_only", "51C"), ("51C", "node_only", "51B"))


@contextmanager
def lab():
    # Lab setup only. No wallet creation or wallet RPC, no changes between arms.
    with tempfile.TemporaryDirectory(prefix="ailee-core-local-") as directory:
        core = regtest._Core(Path(directory).resolve())
        try:
            core.start()
            blocks = json.loads(core.call("generatetodescriptor", "48", "raw(51)"))
            tip = json.loads(regtest.select_tip(core))
            require(tip["height"] == 48 and tip["hash"] == blocks[-1], "ERR_LAB_TIP")
            yield core, tip
        finally:
            core.stop()


class Reader:
    """Pinned process on loopback only. Measure local read service, never credentials."""

    def __init__(self, core):
        require(type(core) is regtest._Core and core.args[0] == "-regtest"
                and core.process.poll() is None, "ERR_REGTEST_ONLY")
        cookie = op.read_checked_file(core.cookie, 256, secret=True)[0].strip()
        require(cookie.startswith(b"__cookie__:") and len(cookie) >= 40, "ERR_LAB_COOKIE")
        self._auth = "Basic "+base64.b64encode(cookie).decode("ascii")
        self._http = http.client.HTTPConnection("127.0.0.1", core.port, timeout=.1)
        self._sequence = 0

    def close(self):
        self._http.close()
        self._auth = None

    def read(self, method):
        require(method in ("getblockchaininfo", "verifychain"), "ERR_RPC_METHOD")
        self._sequence += 1
        require(self._sequence <= 292 and self._auth is not None, "ERR_RPC_BUDGET")
        params = [] if method == "getblockchaininfo" else [2, 48]
        payload = cv.canonical(dict(jsonrpc="2.0", method=method, params=params, id=self._sequence))
        start = clock()
        try:
            self._http.request("POST", "/", payload, {"Authorization": self._auth,
                                                      "Content-Type": "application/json"})
            response = self._http.getresponse()
            size = response.length
            require(response.status == 200 and cv.strict_int(size, 1, 16384), "ERR_RPC_HEADER")
            raw = response.read(size)
            require(len(raw) == size, "ERR_RPC_TRUNCATED")
            doc = observatory.strict_runtime_json(raw)
        except (OSError, ValueError, http.client.HTTPException):
            raise cv.ViewRefused("ERR_NODE_UNAVAILABLE") from None
        elapsed = clock()-start
        require(elapsed <= 100*MS and cv.strict_int(doc.get("id"), self._sequence, self._sequence)
                and doc.get("jsonrpc") == "2.0" and "error" not in doc and "result" in doc,
                "ERR_RPC_RESPONSE")
        result = doc["result"]
        if method == "verifychain":
            require(result is True, "ERR_CHAIN_CHECK")
        else:
            require(type(result) is dict and result.get("chain") == "regtest", "ERR_RPC_NETWORK")
        return result, elapsed

    def workload(self, origin, channel, mailbox):
        self.read("verifychain")
        info, _ = self.read("getblockchaininfo")
        require(info.get("bestblockhash") == origin.tip, "ERR_CHANGED_VIEW")
        start = clock()
        timings = []
        for seq in range(1, 35):
            opening = clock()
            calls = []
            if seq <= 32:
                for _ in range(8):
                    calls.append(self.read("verifychain")[1])
            else:
                # Two low-duty probes allow the fixed hysteresis to clear.
                time.sleep(.010)
            info, ns = self.read("getblockchaininfo")
            calls.append(ns)
            end = clock()
            progress = info.get("verificationprogress")
            require(info.get("blocks") == info.get("headers") == origin.height and
                    info.get("bestblockhash") == origin.tip and info.get("initialblockdownload") is False
                    and type(progress) in (float, int) and 0.99 <= progress <= 1, "ERR_TRIAL_VIEW")
            w = scheduler.Window(origin, seq, opening, end, info["chain"], info["blocks"],
                                 info["headers"], info["bestblockhash"], info["initialblockdownload"],
                                 float(progress), tuple(calls), metrics.capture(), channel)
            mailbox.put_nowait(w)
            timings.extend(calls)
            if seq == 32:
                burst_end = end
        return start, burst_end, end, timings


def _proof(pipe, data):
    raw, pin, proofs, ctx = data
    launches, writes = [], []

    def audit(event, args):
        if event == "subprocess.Popen":
            launches.append(clock())
        elif event == "open" and args[2] & (os.O_WRONLY | os.O_RDWR):
            writes.append(clock())

    sys.addaudithook(audit)
    pipe.send("ready")
    deadline = pipe.recv()
    start = clock()
    require(start < deadline, "ERR_REPLAY_START")
    cpu = benchmark.usage()[0]
    launches.clear()
    writes.clear()
    members = density.verify_pair(raw, pin, proofs, ctx)
    digest = cv.sha(cv.canonical(members))
    count = sum(x["history"]["execution_count"] for x in members)
    require(count == 4 and digest == benchmark.OUTPUT and clock() < deadline, "ERR_REPLAY")
    pipe.send(dict(start=start, end=clock(), cpu_ns=benchmark.usage()[0]-cpu,
                   launches=launches, writes=writes, output_sha256=digest, verified_records=count))


def _heartbeat(pipe, binaries):
    # Independent pinned process, real native simulated clock with cumulative
    # snapshot CAS. No RPCs, queue or learning operations on this path.
    with tempfile.TemporaryDirectory(prefix="ailee-cadence-") as tmp, op.executable_snapshot(
            binaries.clock, binaries.clock_sha256, kind="verifier") as (cmd, _):
        state = Path(tmp)/"clock"
        previous = None
        lag, completion = [], []
        pipe.send("ready")
        epoch = pipe.recv()
        cpu = benchmark.usage()[0]
        for i in range(12):
            target = epoch+i*500*MS
            args = [*cmd, "--mode", "SIMULATED", "--fast-ticks", "50", "--continuity-scope",
                    benchmark.SCOPE, "--state-dir", str(state)]
            if previous:
                args.extend(["--continuity-state-pin", previous["snapshot_pin"]])
            time.sleep(max(0, target-clock())/1e9)
            lag.append(clock()-target)
            raw = subprocess.check_output(args, env={"PATH": ""}, timeout=5)
            sample = observatory.NativeSample(raw, cv.sha(raw), i, (state/"runtime_meta.json").read_bytes())
            current = observatory.inspect_sample(sample, benchmark.SCOPE)
            require(current["tick"] == (i+1)*50 and not current["quarantined"]
                    and current["snapshot_metadata_verified"], "ERR_HEARTBEAT")
            if previous:
                observatory.extension(previous, current)
            previous = current
            completion.append(clock()-target)
        pipe.send(dict(ticks=current["tick"], root=current["root"], start_lag_ns=lag,
                       completion_ns=completion, missed=sum(x > 500*MS for x in completion),
                       cpu_ns=benchmark.usage()[0]-cpu))


def _recv(pipe, deadline):
    require(pipe.poll(max(0, deadline-clock())/1e9), "ERR_WORKER_TIMEOUT")
    return pipe.recv()


@contextmanager
def _worker(target, data):
    pipe, other = benchmark.SPAWN.Pipe()
    child = benchmark.SPAWN.Process(target=target, args=(other, data))
    child.start()
    other.close()
    try:
        require(_recv(pipe, clock()+15_000*MS) == "ready", "ERR_START")
        yield pipe
        child.join(5)
        require(child.exitcode == 0, "ERR_WORKER")
    finally:
        pipe.close()
        if child.is_alive():
            child.kill()
            child.join()


def _p(values, q):
    return sorted(values)[math.ceil(q*len(values))-1]


def _sample_stream(reader, origin, channel, pending):
    try:
        pending.put_nowait(reader.workload(origin, channel, pending))
    except (OSError, ValueError, http.client.HTTPException):
        pending.put_nowait(None)


def _dispatch(reader, origin, arm, channel, proof, heartbeat):
    """Arrival follows two warm activity windows. Signals never block heartbeat."""
    pending = Queue(maxsize=35)
    policy = scheduler.LocalScheduler(origin, enabled=arm == "51C")
    ticket = None
    admitted = False
    states = Counter()
    errors = []
    overhead = 0
    decision = dict(deferred=False, dispatch_state="none", wait_ns=0)
    epoch = clock()
    if heartbeat:
        heartbeat.send(epoch)
    # Never join a potentially stalled observer on the delivery path. A late
    # write can reach only this abandoned, bounded mailbox, never a new epoch.
    Thread(target=_sample_stream, args=(reader, origin, channel, pending), daemon=True).start()
    received = 0
    service = None
    while clock() < epoch+NODE_BUDGET:
        wake = min(100*MS, epoch+NODE_BUDGET-clock())
        if ticket and not admitted:
            delay, job = policy.poll()
            if job is not None:
                require(job is ticket, "ERR_ORDER")
                decision["wait_ns"] = clock()-ticket.arrived
                proof.send(ticket.deadline)
                admitted = True
            else:
                decision["deferred"] = True
                wake = min(wake, delay)
        try:
            w = pending.get(timeout=max(0, wake)/1e9)
        except Empty:
            policy.observe(None)
            if proof and not ticket:
                ticket = policy.enqueue(clock()+30_000*MS)
            continue
        if clock() >= epoch+NODE_BUDGET:
            break
        if w is None or type(w) is tuple:
            service = w
            break
        received += 1
        if not proof:
            continue
        before = clock()
        prediction = policy.proposal
        state = policy.observe(w)
        states[state] += 1
        if state != "fallback" and prediction and prediction.cutoff <= w.start and len(w.calls) == 9:
            errors.append(abs(prediction.predicted_us-max(w.calls)//1000))
        if received == 2 and not ticket:
            decision["dispatch_state"] = state
            ticket = policy.enqueue(clock()+30_000*MS)
        overhead += clock()-before
    if proof and not ticket:
        ticket = policy.enqueue(clock()+30_000*MS)
    if ticket and not admitted:
        # The fixed stream ended. No positive fallback from stale pressure.
        policy.observe(None)
        _, job = policy.poll()
        require(job is ticket, "ERR_ORDER")
        decision["wait_ns"] = clock()-ticket.arrived
        proof.send(ticket.deadline)
    if ticket:
        try:
            report = _recv(proof, ticket.deadline)
            policy.complete(ticket)
            require(report["output_sha256"] == benchmark.OUTPUT and report["verified_records"] == 4,
                    "ERR_UNVERIFIED")
        finally:
            cadence = _recv(heartbeat, epoch+30_000*MS)
    # Missing measurements invalidate the comparison, never the independent work.
    require(service is not None and received == 34, "ERR_NODE_TRIAL_INCOMPLETE")
    start, burst_end, end, timings = service
    require(len(timings) == 290, "ERR_NODE_COUNT")
    row = dict(arm=arm, tip=origin.tip, node_calls=len(timings), node_elapsed_ns=end-start,
               node_rpc_per_s=round(len(timings)*1e9/(end-start), 3),
               p50_us=round(_p(timings, .5)/1000, 3), p95_us=round(_p(timings, .95)/1000, 3),
               rpc_us=[round(x/1000, 3) for x in timings], verified_records=0,
               burst_ns=burst_end-start, states=dict(states), scheduler_ns=overhead,
               shadow_scores=len(errors), shadow_mae_us=statistics.mean(errors) if errors else None,
               **decision)
    if ticket:
        row.update(verified_records=4, output_sha256=report["output_sha256"], cpu_ns=report["cpu_ns"],
                   replay_ns=report["end"]-report["start"], service_ns=report["end"]-ticket.arrived,
                   subprocesses=len(report["launches"]), write_opens=len(report["writes"]),
                   burst_subprocesses=sum(t <= burst_end for t in report["launches"]),
                   burst_write_opens=sum(t <= burst_end for t in report["writes"]),
                   burst_overlap_ns=max(0, min(burst_end, report["end"])-report["start"]),
                   heartbeat=cadence)
    return row


def trial(core, tip, data, arm):
    source = cv.sha(cv.canonical([os.environ["CORE_DAEMON_SHA256"], core.port, core.process.pid]))
    origin = scheduler.Origin(source, secrets.token_hex(32), tip["height"], tip["hash"])
    cpu = benchmark.usage()[0]
    start = clock()
    with ExitStack() as stack:
        proof = heartbeat = None
        if arm != "node_only":
            proof = stack.enter_context(_worker(_proof, data))
            heartbeat = stack.enter_context(_worker(_heartbeat, data[3].capsule.binaries))
        reader = Reader(core)
        stack.callback(reader.close)
        channel = metrics.host_counters() if proof else None
        row = _dispatch(reader, origin, arm, channel, proof, heartbeat)
        row["telemetry_present"] = channel is not None
    row.update(total_trial_ns=clock()-start, controller_and_children_cpu_ns=benchmark.usage()[0]-cpu)
    return row


def summarize(rows):
    output = {}
    for arm in ORDERS[0]:
        group = [r for r in rows if r["arm"] == arm]
        fields = ["p50_us", "p95_us", "node_rpc_per_s", "total_trial_ns",
                  "controller_and_children_cpu_ns"]
        if arm != "node_only":
            fields.extend(["cpu_ns", "replay_ns", "service_ns", "wait_ns", "subprocesses",
                           "write_opens", "burst_subprocesses", "burst_write_opens",
                           "burst_overlap_ns", "scheduler_ns"])
        output[arm] = {k: dict(mean=round(statistics.mean(r[k] for r in group), 3),
                               sd=round(statistics.stdev(r[k] for r in group), 3) if len(group)>1 else None)
                       for k in fields}
    return output


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--isolated-regtest", action="store_true")
    parser.add_argument("--adaptive", action="store_true", help="compare opt-in pacing with paired 51B")
    parser.add_argument("--rounds", type=int, choices=range(1, 7), default=6)
    args = parser.parse_args(argv)
    if not args.isolated_regtest and not args.adaptive:
        print(json.dumps(dict(adaptive=False, node_connected=False, model_activated=False)))
        return
    if not args.isolated_regtest or not args.adaptive:
        parser.error("qualification requires both --isolated-regtest and --adaptive")
    require(__debug__, "ERR_DEBUG_REQUIRED")
    data = benchmark.workload()
    raw, pin, proofs, ctx = data
    require(cv.sha(cv.canonical([cv.sha(x) for x in (raw, *proofs)])) == benchmark.INPUT
            and density.commit(raw) == pin, "ERR_WORKLOAD_PIN")
    rows = []
    with lab() as (core, tip):
        for i, order in enumerate(ORDERS[:args.rounds], 1):
            for arm in order:
                rows.append(dict(round=i, **trial(core, tip, data, arm)))
        require(json.loads(regtest.select_tip(core)) == tip, "ERR_FINAL_TIP")
    require(len({r["heartbeat"]["root"] for r in rows if "heartbeat" in r}) == 1, "ERR_CLOCK_RESULT")
    print(json.dumps(dict(network="regtest", model_activated=False, energy_joules=None,
                          input_sha256=benchmark.INPUT, clock_sha256=ctx.capsule.binaries.clock_sha256,
                          verifier_sha256=ctx.capsule.binaries.verifier_sha256,
                          core_sha256=os.environ["CORE_DAEMON_SHA256"], policy=scheduler.POLICY,
                          host=platform.platform(), cpus=os.cpu_count(), trials=rows, summary=summarize(rows)),
                     sort_keys=True, allow_nan=False))


if __name__ == "__main__":
    main()
