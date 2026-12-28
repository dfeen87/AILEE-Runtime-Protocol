"""Private synthetic fixtures. No keys are exported. Clock path and pin from lab owner."""
from dataclasses import asdict, replace
import json
import os
from pathlib import Path
import subprocess

from cryptography.hazmat.primitives.asymmetric import ec

from pilots.mainnet import chain_view as cv, observatory as obs
from pilots.operations.qualify_authority import public, sign
from . import model as m


def tick(path, scope, ticks, last=None, *, outage=False, core=None):
    binary = Path(os.environ["BRIDGE_CLOCK"])
    cv.require(binary.is_absolute() and cv.sha(binary.read_bytes()) == os.environ["BRIDGE_CLOCK_SHA256"],
               "native clock pin")
    args = [str(binary), "--continuity-scope", scope, "--fast-ticks", str(ticks),
            "--state-dir", str(path), "--required-confs", "3", "--select-continuity-tip"]
    if core is None:
        args += ["--mode", "SIMULATED"]
        if outage:
            args.append("--simulate-external-outage")
    else:
        from pilots.bridge.tests.regtest import _Core
        cv.require(type(core) is _Core and core.args[0] == "-regtest" and not outage, "isolated lab")
        args += ["--mode", "REGTEST_OBSERVATION", "--rpc-url", f"http://127.0.0.1:{core.port}",
                 "--cookie-file", str(core.cookie)]
    if last:
        args += ["--continuity-state-pin", obs.inspect_sample(last, scope)["snapshot_pin"]]
    raw = subprocess.check_output(args, env={"PATH": ""}, timeout=30)
    sample = obs.NativeSample(raw, cv.sha(raw), 0, (path/"runtime_meta.json").read_bytes())
    checked = obs.inspect_sample(sample, scope)
    if last:
        obs.extension(obs.inspect_sample(last, scope), checked)
    return sample


def resign(key, offer, changes):
    body = {**json.loads(offer.envelope)["body"], **changes}
    sig = sign(key, m.domain("offer"), body)
    return replace(offer, envelope=cv.canonical(dict(body=body, signature=sig)))


def cohort(directory, n):
    cv.require(cv.strict_int(n, 1, 4), "cohort size")
    keys, pins, offers = [], [], []
    for member in "abcd"[:n]:
        key = ec.generate_private_key(ec.SECP256R1())
        keys.append(key)
        scope = m.digest("synthetic-scope", member)
        path = directory/member
        first = tick(path, scope, 100, outage=True)
        sample = tick(path, scope, 100, first)
        pins.append(m.Pin(member, public(key.public_key()), scope, sample.sha256, cv.sha(sample.snapshot_meta)))
        offers.append(m.Offer(sample.raw, sample.snapshot_meta, b""))
    plan = m.Plan(m.digest("synthetic-round", n), 1, tuple(pins))
    for i, (key, pin, item) in enumerate(zip(keys, pins, offers, strict=True)):
        body = m.assertion(plan, pin, item)
        offers[i] = resign(key, replace(item, envelope=cv.canonical({"body": body})), {})
    return plan, m.assemble(plan, tuple(offers)), keys


def approve(keys, terms):
    return tuple(sign(k, m.domain("consent"), asdict(terms)) for k in keys)


def consent(case, directory):
    plan, batch, keys = case
    pin = m.digest("manifest", json.loads(batch.manifest))
    view = m.digest("synthetic-view", 1)
    terms = m.Terms(pin, m.digest("candidate", pin), os.urandom(32).hex(), view,
                    m.slot(directory), 2000, 500, 99, 110, plan.generation)
    m.verify(plan, batch, pin)
    return terms, approve(keys, terms), m.Context(100, plan.generation, view, 100, (0,)*len(keys))
