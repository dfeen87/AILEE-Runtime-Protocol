"""Acceptance and refusal contract. Synthetic keys, private directories, no spend."""
from dataclasses import replace
import json
import multiprocessing
import os

import pytest

from pilots.mainnet import chain_view as cv, observatory as obs
from pilots.network import components as op

BAD = "ab"*32


@pytest.fixture(scope="module")
def case(tmp_path_factory):
    from . import lab
    return lab.cohort(tmp_path_factory.mktemp("cohort"), 3)


@pytest.mark.parametrize("n", [1, 2, 3, 4])
def test_complete_ordered_replay(tmp_path, n):
    from . import lab, model as m
    plan, batch, keys = lab.cohort(tmp_path, n)
    pin = m.digest("manifest", json.loads(batch.manifest))
    result = m.verify(plan, batch, pin)
    assert result.records == n*4 and result.commitment == pin
    assert result.execution_records is None and result.broadcast is False
    for i, proof in enumerate(batch.proofs):
        path = json.loads(proof)
        assert path["index"] == i and len(path["siblings"]) == (n-1).bit_length()
        assert path["member"] == plan.roster[i].member
    # A new signature over the same body is the same assertion.
    again = lab.resign(keys[0], batch.offers[0], {})
    assert m.verify(plan, replace(batch, offers=(again, *batch.offers[1:])), pin) == result


def test_native_restart_no_heartbeat_dependency(tmp_path):
    from . import lab
    scope = cv.sha(b"offline")
    state = tmp_path/"clock"
    a = lab.tick(state, scope, 6000, outage=True)
    b = lab.tick(state, scope, 100, a, outage=False)
    c = lab.tick(state, scope, 100, b, outage=True)
    x, y, z = [obs.inspect_sample(s, scope) for s in (a, b, c)]
    assert x["count"] > 100 and not x["selected"]
    obs.extension(x, y)
    obs.extension(y, z)
    assert z["tick"] == 6200 and z["count"] > y["count"]
    assert z["selected"] == y["selected"] and not z["external_connected"]
    assert all(not cp["on_chain_settled"] for cp in z["checkpoints"])


@pytest.mark.parametrize("attack", [
    "missing", "duplicate", "reverse", "missing_path", "repeat_path", "index_bool",
    "sibling", "foreign_proof", "bad_root", "manifest_space", "big", "extra",
    "sample", "meta", "oversize_sample", "signature", "bad_pin", "tip", "stale_seq",
    "author", "generation", "previous", "key", "same_scope", "same_key", "age",
    "cap", "raw_pin", "overflow", "old_head", "untrusted_roster", "null_member",
])
def test_rejection_preserves_valid_input(case, attack):
    from . import lab, model as m
    plan, good, keys = case
    chosen = m.digest("manifest", json.loads(good.manifest))
    expected = m.verify(plan, good, chosen)
    batch, pin, policy = good, chosen, plan
    first, *tail = batch.offers
    proof = json.loads(batch.proofs[0])
    if attack == "missing": batch = replace(batch, offers=tuple(tail))
    if attack == "duplicate": batch = replace(batch, offers=(first, first, tail[-1]))
    if attack == "reverse": batch = replace(batch, offers=batch.offers[::-1])
    if attack == "overflow": batch = replace(batch, offers=(first,)*10000)
    if attack == "missing_path": batch = replace(batch, proofs=batch.proofs[:-1])
    if attack == "repeat_path": batch = replace(batch, proofs=(batch.proofs[0],)*3)
    if attack == "index_bool": proof["index"] = False
    if attack == "sibling": proof["siblings"][0] = BAD
    if attack == "foreign_proof": proof["member"] = "d"
    if attack == "big": batch = replace(batch, proofs=(b"x"*8193, *batch.proofs[1:]))
    if attack in ("index_bool", "sibling", "foreign_proof"):
        batch = replace(batch, proofs=(cv.canonical(proof), *batch.proofs[1:]))
    if attack == "bad_root":
        manifest = dict(json.loads(good.manifest), root=BAD)
        batch = replace(batch, manifest=cv.canonical(manifest))
        pin = m.digest("manifest", manifest)
    if attack == "manifest_space": batch = replace(batch, manifest=batch.manifest+b" ")
    if attack == "bad_pin": pin = BAD
    changes = {"tip": {"root": BAD}, "stale_seq": {"sequence": 0}, "author": {"member": "b"},
               "previous": {"previous": BAD}, "generation": {"generation": 2},
               "extra": {"authority": True}, "null_member": {"member": None}}
    if attack in changes: first = lab.resign(keys[0], first, changes[attack])
    if attack == "sample": first = replace(first, raw=tail[0].raw)
    if attack == "oversize_sample": first = replace(first, raw=b"x"*262145)
    if attack == "meta": first = replace(first, meta=tail[0].meta)
    if attack == "signature": first = replace(first, envelope=tail[0].envelope)
    if attack == "key": first = lab.resign(keys[1], first, {})
    if first != good.offers[0]: batch = replace(batch, offers=(first, *tail))
    a, b, c = plan.roster
    changes = {"same_key": {"key": b.key}, "same_scope": {"scope": b.scope},
               "age": {"max_age": 10}, "cap": {"max_count": 3}, "raw_pin": {"raw_pin": BAD},
               "old_head": {"sequence": 2}, "untrusted_roster": {"key": "02"+"00"*32}}
    if attack in changes:
        policy = replace(plan, roster=(replace(a, **changes[attack]), b, c))
    with pytest.raises(cv.ViewRefused):
        m.verify(policy, batch, pin)
    assert m.verify(plan, good, chosen) == expected


def test_same_author_conflict_requires_two_authentic_bodies(case):
    from . import lab, model as m
    plan, batch, keys = case
    a = batch.offers[0]
    assert not m.conflict(plan, a, lab.resign(keys[0], a, {}))
    assert m.conflict(plan, a, lab.resign(keys[0], a, {"root": BAD}))
    with pytest.raises(cv.ViewRefused):
        m.conflict(plan, a, lab.resign(keys[1], a, {"root": BAD}))


@pytest.mark.parametrize("attack", [
    "expired", "late", "revoked", "late_fence", "wrong_view", "partition", "view_changed",
    "fee", "rate", "substitute", "replacement", "reused_approval", "missing_consent",
    "nonce", "wrong_context", "unaffordable", "late_risk", "backward",
])
def test_consent_is_exact_and_one_shot(case, tmp_path, attack):
    from . import lab, model as m
    plan, batch, keys = case
    terms, approvals, now = lab.consent(case, tmp_path)
    after = now
    if attack == "expired": now = replace(now, time=terms.expiry)
    if attack == "late": after = replace(now, time=terms.expiry)
    if attack == "revoked": now = replace(now, generation=2)
    if attack == "late_fence": after = replace(now, generation=2)
    if attack == "wrong_view": now = replace(now, view=BAD)
    if attack == "partition": now = replace(now, view=None)
    if attack == "view_changed": after = replace(now, view=BAD)
    if attack == "late_risk": after = replace(now, elapsed_ticks=250)
    if attack == "backward": after = replace(now, time=now.time-1)
    if attack == "fee": terms = replace(terms, ceiling=terms.ceiling+1)
    if attack == "rate": terms = replace(terms, rate=terms.rate+1)
    if attack == "substitute": terms = replace(terms, commitment=BAD)
    if attack == "replacement": terms = replace(terms, candidate=BAD)
    if attack == "nonce": terms = replace(terms, nonce=BAD)
    if attack == "wrong_context": plan = replace(plan, round_id=BAD)
    if attack == "reused_approval": approvals = (approvals[0],)*3
    if attack == "missing_consent": approvals = approvals[:-1]
    if attack == "unaffordable":
        terms = replace(terms, rate=21000, ceiling=6000)
        approvals = lab.approve(keys, terms)
    clock = iter([now, after])
    with pytest.raises(cv.ViewRefused):
        m.record(tmp_path, plan, batch, terms, approvals, lambda: next(clock))
    assert m.status(tmp_path) == ("held" if attack in (
        "late", "late_fence", "view_changed", "late_risk", "backward") else "unused")


def _interrupted(path, plan, batch, terms, approvals, now, count):
    from . import model as m
    original = op.atomic_write_new_mode
    calls = 0

    def cut(*args):
        nonlocal calls
        original(*args)
        calls += 1
        if calls == count:
            os._exit(73)

    op.atomic_write_new_mode = cut
    if not count:
        os._exit(73)
    m.record(path, plan, batch, terms, approvals, lambda: now)


@pytest.mark.parametrize("count", [0, 1, 2])
def test_crash_restart_and_replay(tmp_path, case, count):
    from . import lab, model as m
    plan, batch, _ = case
    terms, approvals, now = lab.consent(case, tmp_path)
    child = multiprocessing.get_context("spawn").Process(target=_interrupted,
        args=(tmp_path, plan, batch, terms, approvals, now, count))
    child.start()
    child.join(20)
    assert child.exitcode == 73
    assert m.status(tmp_path) == ("unused", "held", "recorded")[count]
    if not count:
        m.record(tmp_path, plan, batch, terms, approvals, lambda: now)
        assert m.status(tmp_path) == "recorded"
    with pytest.raises(cv.ViewRefused):
        m.record(tmp_path, plan, batch, terms, approvals, lambda: now)


def test_priority_limits_and_flood():
    from . import model as m
    one = (("b", 0, 1),)
    assert m.schedule(one, 2, 2000, True, False) == ("wait", ())
    assert m.schedule(one, 3, 2000, True, False) == ("ready", ("b",))
    assert m.schedule(one, 3, 2000, True, True)[0] == "blocked"
    assert m.schedule(one, 6, 2000, True, True)[0] == "breach"
    assert m.schedule(one, 6, 2000, False, False)[0] == "breach"
    assert m.schedule(one, 6, 99000, True, False)[0] == "breach"
    assert m.schedule((("b", 0, 8),), 2, 1000, True, False)[0] == "ready"
    assert m.schedule((("b", 0, 9),), 2, 1000, True, False)[0] == "breach"
    assert m.schedule((("a", 1, 1), *one), 1, 2000, True, False) == ("ready", ("b","a"))
    for bad in (one*2, one*10000, (("b", 4, 1),)):
        with pytest.raises(cv.ViewRefused):
            m.schedule(bad, 3, 1000, True, False)


def test_exact_cost():
    from . import model as m
    assert m.fee(234, 2001) == 469
    assert m.shares(("a","b","c"), 469) == (157,156,156)
    with pytest.raises(cv.ViewRefused):
        m.shares(("a","a"), 469)


def test_approval_cannot_move_to_another_directory(case, tmp_path):
    from . import lab, model as m
    other = tmp_path/"other"
    other.mkdir(mode=0o700)
    terms, approvals, now = lab.consent(case, tmp_path)
    with pytest.raises(cv.ViewRefused):
        m.record(other, *case[:2], terms, approvals, lambda: now)
    assert m.status(other) == "unused"


@pytest.mark.parametrize("attack", ["missing","count","negative","bool","shrink","age","stale","low_budget"])
def test_every_member_must_remain_within_risk_limits(case, tmp_path, attack):
    from . import lab, model as m
    terms, approvals, now = lab.consent(case, tmp_path)
    after = now
    if attack == "count": after = replace(now, pending=(0,5,0))
    if attack == "negative": after = replace(now, pending=(0,-1,0))
    if attack == "missing": after = replace(now, pending=(0,))
    if attack == "bool": after = replace(now, pending=(0,False,0))
    if attack == "shrink": now = replace(now, pending=(0,1,0))
    if attack == "age": after = replace(now, elapsed_ticks=151)
    if attack == "stale": after = replace(now, elapsed_ticks=1, view_time=now.time-3)
    if attack == "low_budget":
        terms = replace(terms, ceiling=467)
        approvals = lab.approve(case[2], terms)
    values = iter([now, after])
    with pytest.raises(cv.ViewRefused):
        m.record(tmp_path, *case[:2], terms, approvals, lambda: next(values))
    assert m.status(tmp_path) != "recorded"


def test_per_member_sibling_oracle(case):
    from . import model as m
    plan, batch, keys = case
    doc = json.loads(batch.manifest)
    for i, raw in enumerate(batch.proofs):
        proof = json.loads(raw)
        own = m.digest("leaf", [i, json.loads(batch.offers[i].envelope)["body"]])
        for depth, sibling in enumerate(proof["siblings"]):
            children = [sibling, own] if i >> depth & 1 else [own, sibling]
            own = m.digest("node", children)
        assert own == doc["root"] and proof["commitment"] == m.digest("manifest", doc)
        if i == 2:
            assert proof["siblings"][0] == m.digest("empty", 3)


def test_multiple_producers_and_receivers(tmp_path):
    from . import measure
    data = measure.experiment(tmp_path, 3, rounds=2)
    assert len({r["pid"] for r in data["recipients"]}) == 3
    assert all(r["records"] == 12 and r["foreign_pin_refused"] for r in data["recipients"])
    assert data["slot_state"] == "recorded" and data["replayed_approval_refused"]
    assert data["fees"][0]["batch"] == 468 and data["fees"][0]["separate"] == 1404
    assert data["fees"][1]["batch"] == 4680 and data["fees"][1]["separate"] == 14040
    assert data["fees"][1]["members"] == [1560]*3
    assert len(data["recipients"][0]["samples"]) == 6


def test_outage_and_withheld_evidence():
    from . import measure
    data = measure.scenarios(4)
    assert data["low"]["batch"]["served"] == data["low"]["separate"]["served"] == 4
    assert data["shock"]["batch"]["wait"] == 4
    assert data["pressure"]["batch"]["wait"] == 3
    assert data["outage"]["batch"]["served"] == data["outage"]["separate"]["served"] == 0
    assert data["outage"]["batch"]["first_breach"] == 6
    assert data["withheld"]["separate"]["served"] == 3
    assert data["withheld"]["batch"]["served"] == 0


def test_frozen_peer_restart_and_rollback(case, tmp_path):
    from . import lab, measure, model as m
    plan, batch, keys = case
    retained = m.policy(plan)
    pin = measure.pin(batch)
    data = measure.export(batch)
    # After a restart, trust still comes from the receiver.
    assert measure.replay(plan, retained, pin, data).records == 12
    with pytest.raises(cv.ViewRefused):
        measure.replay(plan, BAD, pin, data)
    with pytest.raises(cv.ViewRefused):
        measure.replay(plan, retained, pin, data[:-1])
    with pytest.raises(cv.ViewRefused):
        measure.replay(plan, retained, pin, data[:-len(batch.proofs[-1])-4])
    assert measure.replay(plan, retained, pin, data).records == 12
    terms, approvals, now = lab.consent(case, tmp_path)
    m.record(tmp_path, plan, batch, terms, approvals, lambda: now)
    # Loss of either half cannot recreate an empty slot.
    (tmp_path/"reserved").unlink()
    assert m.status(tmp_path) == "held"
    with pytest.raises(cv.ViewRefused):
        m.record(tmp_path, plan, batch, terms, approvals, lambda: now)


def test_re_signed_and_locally_re_pinned_corrupt_prefix(case):
    from . import lab, model as m
    plan, batch, keys = case
    a = batch.offers[0]
    raw = json.loads(a.raw)
    raw["checkpoints"][1]["local_state_root"] = "0x"+BAD
    raw = cv.canonical(raw)
    bad = lab.resign(keys[0], replace(a, raw=raw), {"sample": cv.sha(raw)})
    p = replace(plan.roster[0], raw_pin=cv.sha(raw))
    plan = replace(plan, roster=(p, *plan.roster[1:]))
    with pytest.raises(cv.ViewRefused, match="ERR_RUNTIME_ROOT"):
        m.assemble(plan, (bad, *batch.offers[1:]))


def test_exact_replay_race(case, tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    from . import lab, model as m
    terms, approvals, now = lab.consent(case, tmp_path)

    def submit(_):
        try:
            m.record(tmp_path, *case[:2], terms, approvals, lambda: now)
            return True
        except (cv.ViewRefused, op.OperatorError):
            return False
    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sum(pool.map(submit, range(2))) == 1
    assert m.status(tmp_path) == "recorded"


def test_identical_native_work_does_not_multiply_payload_credit(case):
    from . import measure, model as m
    plan, batch, _ = case
    result = m.verify(plan, batch, measure.pin(batch))
    assert result.records == 12
    assert result.unique_payloads == 4
    low, high = measure.charges(3, result.records, result.unique_payloads)
    assert low["batch_per_record"] == 117 and low["separate_per_record"] == 351
    assert low["disjoint_model"]["batch_per_record"] == 39
    assert high["batch_per_record"] == 1170 and high["separate_per_record"] == 3510
    with pytest.raises(cv.ViewRefused):
        measure.charges(3, 12, 0)
