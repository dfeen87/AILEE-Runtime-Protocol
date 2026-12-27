"""Paired offline v50J workload. One batch of four verified records per request."""
import argparse
import base64
import binascii
from collections import Counter
import json
import math
import multiprocessing
import os
from pathlib import Path
import platform
import resource
import sys
import time

from pilots.bridge.native import Binaries
from pilots.mainnet import chain_view as cv, evidence_density as d, upstream, observatory
from pilots.mainnet.tests.qualify_peer_exchange import load, EXCHANGE
from pilots.mainnet.tests.test_anchor_set import step
from . import metrics
from .qualify_authority import INTENT, ROOT, SCOPE

SPAWN = multiprocessing.get_context("spawn")
INPUT = "24c2bf819c2b08267c1631031f84b16e867d3eb747db7c0a79afe637dfa76ca7"
OUTPUT = "9a7ed0c7cdbddbe11fbebd4af36b56bed481defc8e0f87266aac3c6f3d3f730b"

# Preserve the original 51B synthetic workload byte-for-byte across platforms.
# JsonCpp rendering and snapshot component serialization can differ by build.
# The fixture is evidence, not a cached verifier verdict or new trust root.
FIXTURE = Path(__file__).resolve().parent / "fixtures"
NATIVE_SAMPLE_PIN = "4c84f70a546ad851868e7603d79a9efb44ab2f47d20d1ad93a01c3ce4c15adf3"
NATIVE_META_PIN = "b72857bcfd59508a02769b0d95222d9a6bbe2223d4cecf796e5c844c0b1ef0d6"


def _fixture_bytes(path, expected_size, pin):
    encoded_size = 4 * ((expected_size + 2) // 3) + 1
    try:
        with path.open("rb") as stream:
            encoded = stream.read(encoded_size + 1)
        cv.require(len(encoded) == encoded_size and encoded.endswith(b"\n"), "ERR_WORKLOAD_PIN")
        raw = base64.b64decode(encoded[:-1], validate=True)
    except (OSError, ValueError, binascii.Error):
        raise cv.ViewRefused("ERR_WORKLOAD_PIN") from None
    cv.require(len(raw) == expected_size and cv.sha(raw) == pin, "ERR_WORKLOAD_PIN")
    return raw


def frozen_selection():
    raw = _fixture_bytes(FIXTURE / "paired-native-sample.b64", 12581, NATIVE_SAMPLE_PIN)
    meta = _fixture_bytes(FIXTURE / "paired-native-meta.b64", 1115, NATIVE_META_PIN)
    selected = observatory.NativeSample(raw, NATIVE_SAMPLE_PIN, 120, meta)
    state = observatory.inspect_sample(selected, SCOPE)
    cv.require(state["selected"] is not None and state["selection_persisted"]
               and state["snapshot_metadata_verified"], "ERR_WORKLOAD_PIN")
    return selected


def workload():
    binaries = Binaries(*(os.environ["BRIDGE_"+k] for k in ("CLOCK", "CLOCK_SHA256", "VERIFY", "VERIFY_SHA256")))
    selected = frozen_selection()
    raw = (INTENT/"pins.json").read_bytes()
    cv.require(cv.sha(raw) == "983f76b074759803245cfb3daed744285ca6b20e46076323b4346b4d243fec99", "ERR_PINS")
    pins = json.loads(raw)
    capsule = observatory.CapsuleContext(selected, SCOPE, (INTENT/"intent.json").read_bytes(),
        pins.pop("commitment"), upstream.read_bridge(ROOT/"bridge-pair-v49"),
        upstream.read_admin(INTENT), binaries, pins)
    peers, trust = load()

    def side(name):
        package = (EXCHANGE/f"exchange-{name}.json").read_bytes()
        cv.require(cv.sha(package) == peers[name]["exchange_sha256"], "ERR_PACKAGE")
        return (package, [None if i is None else step(i)[0] for i in peers[name]["context_indices"]],
                peers[name]["head_body_digest"])

    ctx = d.EvidenceContext(capsule, *side("a"), *side("b"), trust, peers["trust_sha256"])
    fixture = d.build(ctx)
    proofs = tuple(cv.canonical(d.member_proof(fixture, i)) for i in range(2))
    return cv.canonical(fixture["manifest"]), fixture["commitment"], proofs, ctx


def usage():
    own = resource.getrusage(resource.RUSAGE_SELF)
    child = resource.getrusage(resource.RUSAGE_CHILDREN)
    return (round(1e9*(own.ru_utime+own.ru_stime+child.ru_utime+child.ru_stime)),
            own.ru_inblock+child.ru_inblock, own.ru_oublock+child.ru_oublock)


def _worker(data, mode, cases, out):
    raw, pin, proofs, ctx = data
    counts = Counter()

    # Passive audit events in this short-lived worker. No wrapping or
    # replacement of any verifier, input read, file publication or timeout.
    def audit(event, args):
        if event == "subprocess.Popen":
            counts["subprocesses"] += 1
        elif event == "open":
            path, _, flags = args
            if flags & (os.O_WRONLY | os.O_RDWR):
                counts["write_opens"] += 1
                if isinstance(path, str) and path.endswith("/verifier"):
                    counts["snapshot_writes"] += 1
            else:
                counts["read_opens"] += 1

    sys.addaudithook(audit)
    for case in cases:
        counters_before = metrics.host_counters()
        counts.clear()
        before = usage()
        start = time.perf_counter_ns()
        sample = metrics.capture()
        # Hypothetical 100 ms gap with 90 ms reserved. Shadow only, both arms.
        delay = metrics.suggest_delay_ns(sample, time.monotonic_ns(),
                                         sample.monotonic_ns+100_000_000, 90_000_000)
        if mode == "baseline":
            members = tuple(d.verify_member(raw, pin, p, ctx) for p in proofs)
        else:
            members = d.verify_pair(raw, pin, proofs, ctx)
        # Refuse partial or divergent output before crediting any work.
        expected = tuple(json.loads(p)["member"] for p in proofs)
        cv.require(cv.canonical(members) == cv.canonical(expected), "ERR_OUTPUT")
        records = sum(m["history"]["execution_count"] for m in members)
        cv.require(records == json.loads(raw)["independently_replayed_execution_records"] == 4,
                   "ERR_DENOMINATOR")
        elapsed = time.perf_counter_ns()-start
        cpu, reads, writes = (a-b for a, b in zip(usage(), before))
        events = dict(counts)
        counters_after = metrics.host_counters()
        out.send(dict(registry_before=counters_before, registry_after=counters_after,
                      mode=mode, case=case, observed_ns=sample.observed_ns, elapsed_ns=elapsed, cpu_ns=cpu,
                      load_1m=sample.load, shadow_delay_ns=delay,
                      input_blocks=reads, output_blocks=writes, correct=True, records=records,
                      output_sha256=cv.sha(cv.canonical(members)), **events))
    out.close()


def _noise(binaries, ready, stop):
    # Separate, uncredited native work in a sibling process. Its CPU and
    # I/O are outside the foreground process tree.
    for _ in range(1000):
        binaries.rollover()
        ready.set()
        if stop.wait(0.025):
            return


def run(data, mode, cases):
    r, w = SPAWN.Pipe(duplex=False)
    child = SPAWN.Process(target=_worker, args=(data, mode, cases, w))
    start = time.perf_counter_ns()
    child.start()
    w.close()
    try:
        rows = []
        for _ in cases:
            cv.require(r.poll(120), "ERR_MEASURE_TIMEOUT")
            rows.append(r.recv())
        child.join(10)
        cv.require(child.exitcode == 0, "ERR_MEASURE_WORKER")
        overhead = time.perf_counter_ns()-start-sum(row["elapsed_ns"] for row in rows)
        rows[0]["worker_overhead_ns"] = overhead
        return rows
    finally:
        if child.is_alive():
            child.kill()
            child.join()
        r.close()


def summarize(rows):
    n = len(rows)
    elapsed = sum(r["elapsed_ns"] for r in rows)
    records = sum(r["records"] for r in rows)
    return dict(requests=n, records=records, elapsed_s=round(elapsed/1e9, 6),
                cpu_s=round(sum(r["cpu_ns"] for r in rows)/1e9, 6),
                worker_overhead_s=round(sum(r.get("worker_overhead_ns", 0) for r in rows)/1e9, 6),
                records_per_second=round(records*1e9/elapsed, 4),
                p95_ms=round(sorted(r["elapsed_ns"] for r in rows)[math.ceil(.95*n)-1]/1e6, 3),
                **{k: sum(r[k] for r in rows) for k in ("subprocesses", "write_opens", "read_opens",
                                                        "snapshot_writes", "input_blocks", "output_blocks")})


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--rounds", type=int, choices=range(1, 11), default=3)
    parser.add_argument("--baseline", action="store_true")
    args = parser.parse_args()
    cv.require(__debug__, "ERR_REQUIRE_FIXTURE_ASSERTIONS")
    data = workload()
    manifest, pin, proofs, ctx = data
    cv.require(cv.sha(cv.canonical([cv.sha(x) for x in (manifest, *proofs)])) == INPUT
               and d.commit(manifest) == pin, "ERR_WORKLOAD_PIN")
    binaries = ctx.capsule.binaries
    modes = ["baseline"] if args.baseline else ["baseline", "paired"]
    samples = []
    for i in range(args.rounds):
        order = modes if i % 2 == 0 else modes[::-1]
        for cases in (("cold", "warm"), ("noisy",), ("restart",)):
            noise = None
            if cases == ("noisy",):
                ready, stop = SPAWN.Event(), SPAWN.Event()
                noise = SPAWN.Process(target=_noise, args=(binaries, ready, stop))
                noise.start()
            try:
                if noise:
                    cv.require(ready.wait(15), "ERR_NOISE_START")
                for mode in order:
                    samples.extend(dict(row, round=i+1) for row in run(data, mode, cases))
                if noise:
                    cv.require(noise.is_alive(), "ERR_NOISE_STOP")
            finally:
                if noise:
                    stop.set()
                    noise.join(20)
                    if noise.is_alive():
                        noise.kill()
                        noise.join()
                    cv.require(noise.exitcode == 0, "ERR_NOISE_WORKER")
    cv.require({r["output_sha256"] for r in samples} == {OUTPUT}, "ERR_DIFFERENT_OUTPUT")
    print(json.dumps(dict(samples=samples, energy_joules=None, joules_per_record=None,
          power_source="raw host snapshots only, no calibrated energy source", provenance="perf_counter_ns, getrusage self+children, CPython audit events, os.getloadavg/1m",
          host=dict(machine=platform.machine(), os=platform.platform(), cpus=os.cpu_count(),
                    python=platform.python_version()),
          clock_sha256=binaries.clock_sha256, verifier_sha256=binaries.verifier_sha256,
          commitment=pin, input_sha256=INPUT,
          summary={m: summarize([r for r in samples if r["mode"] == m]) for m in modes}),
          indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
