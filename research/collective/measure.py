"""Paired, bounded offline benchmark. All multiprocessing IPC is trusted local test plumbing."""
from dataclasses import asdict, replace
import json
from math import ceil
import multiprocessing
import os
from pathlib import Path
import platform
import tempfile
from time import perf_counter_ns, process_time_ns

from pilots.mainnet import chain_view as cv
from . import lab, model as m


def pin(batch):
    return m.digest("manifest", json.loads(batch.manifest))


def export(batch):
    """Local archive of public bytes. No trust inputs or authority in the frame."""
    parts = [batch.manifest]
    for offer, proof in zip(batch.offers, batch.proofs, strict=True):
        parts.extend([offer.raw, offer.meta, offer.envelope, proof])
    return b"".join(len(x).to_bytes(4,"big")+x for x in parts)


def replay(plan, retained, commitment, data):
    m.bounded(data, 1400000)
    cv.require(m.policy(plan) == retained, "local policy pin")
    pos = 0

    def take(limit=m.LIMIT):
        nonlocal pos
        cv.require(pos+4 <= len(data), "truncated length")
        n = int.from_bytes(data[pos:pos+4], "big")
        pos += 4
        cv.require(0 < n <= limit and pos+n <= len(data), "frame")
        pos += n
        return data[pos-n:pos]

    manifest = take()
    offers, paths = [], []
    for _ in plan.roster:
        offers.append(m.Offer(take(262144), take(65536), take()))
        paths.append(take())
    cv.require(pos == len(data), "trailing bytes")
    return m.verify(plan, m.Batch(tuple(offers), manifest, tuple(paths)), commitment)


def size(batch):
    evidence = sum(len(x.raw)+len(x.meta)+len(x.envelope) for x in batch.offers)
    paths = [len(x) for x in batch.proofs]
    return dict(source=evidence, framed=len(export(batch)), manifest=len(batch.manifest), proofs=paths,
                total=evidence+sum(paths)+len(batch.manifest))


def receive(pipe):
    cv.require(pipe.poll(30), "lab timeout")
    return pipe.recv()


def actor(pipe, directory, index, n, round_id, rounds):
    name = "abcd"[index]
    identity, offer, key = lab.produce(directory, name, round_id)
    pipe.send((identity, offer))
    # Separate setup message from a single synthetic fixture controller.
    plan, reference, single_pins, reviewed = receive(pipe)
    cv.require(plan.roster[index] == identity and plan.round_id == round_id
               and reviewed.commitment == reference and reviewed.ceiling <= 500+index
               and reviewed.rate == 2000 and reviewed.view == m.digest("synthetic-view", 1),
               "recipient policy")
    batch, separate = receive(pipe)
    jobs = tuple((replace(plan, roster=(p,)), solo, chosen)
                 for p, solo, chosen in zip(plan.roster, separate, single_pins, strict=True))
    try:
        m.verify(plan, batch, "00"*31+"01")
    except cv.ViewRefused:
        rejected = True
    else:
        raise AssertionError("receiver accepted wrong pin")
    arms = {"separate": jobs, "batch": ((plan, batch, reference),), "self": (jobs[index],)}
    samples = []
    for r in range(rounds):
        order = ["separate", "batch"] if r % 2 == 0 else ["batch", "separate"]
        for mode in order+["self"]:
            start = perf_counter_ns()
            cpu = process_time_ns()
            count = sum(m.verify(*item).records for item in arms[mode])
            cost = process_time_ns()-cpu
            duration = perf_counter_ns()-start
            cv.require(count == (4 if mode == "self" else 4*n), "denominator")
            samples.append(dict(round=r, mode=mode, wall_ns=duration, cpu_ns=cost, records=count))
    fresh = m.verify(plan, batch, reference)
    # Only this disposable member process holds its private key.
    pipe.send((lab.approve((key,), reviewed)[0], dict(member=name, pid=os.getpid(),
               foreign_pin_refused=rejected, records=fresh.records, samples=samples)))
    pipe.close()


def summary(rows):
    out = {}
    for mode in ("self", "separate", "batch"):
        values = [s for r in rows for s in r["samples"] if s["mode"] == mode]
        result = dict(samples=len(values))
        for key in ("wall_ns", "cpu_ns"):
            xs = sorted(s[key] for s in values)
            result[key] = dict(p50=xs[ceil(len(xs)*.5)-1], p95=xs[ceil(len(xs)*.95)-1],
                               minimum=xs[0], maximum=xs[-1], total=sum(xs))
        out[mode] = result
    return out


def charges(n, records, unique):
    cv.require(cv.strict_int(n, 1, 4) and cv.strict_int(records, 1, 8*n)
               and cv.strict_int(unique, 1, records), "denominator")
    result = []
    for rate in (2000, 20000):
        f = m.fee(m.SIZE, rate)
        result.append(dict(msat_per_vbyte=rate, estimated_vbytes=m.SIZE, minimum_confirmations=3,
            separate=n*f, batch=f, separate_per_record=n*f/unique, batch_per_record=f/unique,
            disjoint_model=dict(unique=records, batch_per_record=f/records, separate_per_record=n*f/records),
            members=list(m.shares(tuple("abcd"[:n]), f)), break_even_extra_sat=(n-1)*f))
    return result


def scenarios(n):
    names = "abcd"[:n]
    rows = tuple((name, 0, 4) for name in names)
    result = {}
    for case in ("low","high","shock","outage","pressure","withheld"):
        result[case] = {}
        for arm in ("separate","batch"):
            groups = (rows,) if arm == "batch" else tuple((row,) for row in rows)
            log, waits, breaches, paid = [], [], [], 0
            for group in groups:
                for step in range(20):
                    rate = (75000 if case == "shock" and step < 4 else
                            20000 if case == "high" else 2000)
                    busy = case == "pressure" and step < 3
                    available = not ((case == "outage" and step < 18) or
                                     (case == "withheld" and group[-1][0] == names[-1]))
                    # Both arms use the same scheduled cutoff for a preselected cohort.
                    # A solo quote with a matched peer group is immediately eligible.
                    state, order = m.schedule(group, step, rate, available, busy,
                                              voluntary_wait=(arm == "batch" or n == 1))
                    log.append(dict(t=step, members=[row[0] for row in group], rate=rate,
                                    status=state, order=order))
                    if state == "ready":
                        waits.extend([step]*len(group))
                        paid += m.fee(m.SIZE, rate)
                        break
                    if state == "breach":
                        breaches.append(step)
            result[case][arm] = dict(served=len(waits), failed=n-len(waits), wait=max(waits, default=None),
                first_breach=min(breaches, default=None), proposed_sats=paid if waits else None,
                per_unique_payload=paid/4 if waits else None, trace=log)
    return result


def experiment(directory, n, rounds=24):
    cv.require(cv.strict_int(n, 1, 4) and cv.strict_int(rounds, 1, 100), "bounds")
    ctx = multiprocessing.get_context("spawn")
    round_id = m.digest("synthetic-round", n)
    ends, workers = [], []
    try:
        for i in range(n):
            parent, child = ctx.Pipe()
            process = ctx.Process(target=actor, args=(child, directory, i, n, round_id, rounds))
            process.start()
            child.close()
            ends.append(parent)
            workers.append(process)
        roster, offers = zip(*(receive(c) for c in ends))
        plan = m.Plan(round_id, 1, roster)
        batch = m.assemble(plan, offers)
        solo = tuple(m.assemble(replace(plan, roster=(p,)), (o,))
                     for p, o in zip(roster, offers, strict=True))
        reference = pin(batch)
        slot = directory/"slot"
        slot.mkdir(mode=0o700)
        view = m.digest("synthetic-view", 1)
        terms = m.Terms(reference, m.digest("candidate", reference), os.urandom(32).hex(), view,
                        m.slot(slot), 2000, 500, 99, 110, 1)
        now = m.Context(100, 1, view, 100, (0,)*n)
        for c in ends:
            c.send((plan, reference, tuple(map(pin, solo)), terms))
        for c in ends:
            c.send((batch, solo))
        sigs, recipients = zip(*(receive(c) for c in ends))
        for w in workers:
            w.join(10)
            cv.require(w.exitcode == 0, "operator interrupted")
        result = m.verify(plan, batch, reference)
        records = result.records
        m.record(slot, plan, batch, terms, sigs, lambda: now)
        try:
            m.record(slot, plan, batch, terms, sigs, lambda: now)
        except cv.ViewRefused as exc:
            cv.require(str(exc) == "spent or ambiguous", "unexpected error")
        else:
            raise AssertionError("replayed consent")
        sizes = size(batch)
        archive = export(batch)
        cv.require(replay(plan, m.policy(plan), reference, archive) == result, "archive")
        vector = dict(plan=asdict(plan), policy_pin=m.policy(plan), commitment=reference,
                      frame_hex=archive.hex(), terms=asdict(terms), sigs=sigs)
        sep = sum(size(b)["framed"] for b in solo)
        return dict(operators=n, commitment=reference, records=records, executed_records=None,
            native_state_bytes=sum(p.stat().st_size for a in "abcd"[:n] for p in (directory/a).iterdir()
                                   if p.is_file()), receipt_bytes=sum(p.stat().st_size for p in slot.iterdir()),
            vector=vector, envelope_bytes=sizes, separate_bytes=sep, batch_delivery_bytes=n*len(archive),
            separate_delivery_bytes=n*sep, self_delivery_bytes=sep, repeated_source_checks=n*(n-1),
            slot_state=m.status(slot), replayed_approval_refused=True, recipients=recipients, unique_payloads=result.unique_payloads,
            quantiles=summary(recipients), fees=charges(n, records, result.unique_payloads), scenarios=scenarios(n))
    finally:
        for c in ends:
            c.close()
        for w in workers:
            if w.is_alive():
                w.terminate()
                w.join(5)


def stress():
    busy = (("a",0,1),("b",0,1),("c",0,1),("d",0,1))
    first = (("d",0,1),("a",1,1),("b",1,1),("c",1,1))
    rejected = 0
    start = perf_counter_ns()
    for i in range(10000):
        try:
            m.schedule(busy+(("a",0,1),) if i % 2 else busy[:1]*2, 2, 2000, True, False)
        except cv.ViewRefused:
            rejected += 1
    ns = perf_counter_ns()-start
    cv.require(rejected == 10000, "flood")
    state, order = m.schedule(first, 2, 2000, True, False)
    cv.require(state == "ready" and order == ("d","a","b","c"), "oldest first")
    return dict(attempts=10000, refused=rejected, wall_ns=ns, next_order=order)


if __name__ == "__main__":
    output = dict(system=platform.system(), machine=platform.machine(), python=platform.python_version(),
                  rounds=24, stress=stress(), runs=[])
    for n in range(1, 5):
        with tempfile.TemporaryDirectory() as directory:
            output["runs"].append(experiment(Path(directory), n))
    print(json.dumps(output, indent=2))
