"""Test-only adversarial issuer. Deliberately bypasses package validation."""
from dataclasses import asdict, replace
import json

from pilots.mainnet import chain_view as cv
from . import lab, interchange as i, model as m, measure

NATIVE = ("authority", "journal", "confirmations", "active", "metadata", "summary",
          "tick", "chainwork", "inventory", "duplicate", "prefix", "mode", "nonascii",
          "numeric", "epoch", "provisional", "scope", "selection", "age", "count")
SIGNED = ("sequence", "generation", "equivocation", "fee", "expiry", "overflow",
          "wrong-member", "review-generation", "duplicate-member", "ceiling", "negative",
          "rate-bool", "slot", "unknown", "reused-scope")


def issue(case, terms, attack=None):
    plan, batch, keys = case
    pins, offers = list(plan.roster), list(batch.offers)
    a = offers[0]
    change = {}
    if attack in NATIVE:
        d, meta = json.loads(a.raw), json.loads(a.meta)
        cp = d["checkpoints"]
        if attack == "authority": d["execution_verified"] = True
        if attack == "journal": d["journal_tail"][1]["connected"] = False
        if attack == "confirmations": cp[0]["observed_confirmations"] = 8
        if attack == "active": meta["active_provisional_checkpoint_id"] = "other"
        if attack == "metadata": meta["required_confirmations"] = 1
        if attack == "summary": d["local_state_root"] = cp[0]["local_state_root"]
        if attack == "tick": d["fast_tick_index"] += 1
        if attack == "chainwork": d["external_chainwork"] = "1"*64
        if attack == "inventory": meta["continuity_inventory"]["journal.json"] = "0"*64
        if attack == "prefix": cp[1]["local_state_root"] = "a"*64
        if attack == "mode": d["mode"] = "REGTEST_OBSERVATION"
        if attack == "nonascii": d["rpc_reconcile_error"] = "é"
        if attack == "numeric": cp[0]["observed_height"] = False
        if attack == "epoch": d["local_epoch_id"] += 1
        if attack == "provisional": cp[-1]["settlement_txid"] = "b"*64
        if attack == "scope": d["continuity"]["scope"] = "b"*64
        if attack == "selection": d["continuity"]["selected"]["selection_id"] = "c"*64
        if attack == "age": pins[0] = replace(pins[0], max_age=149)
        if attack == "count": pins[0] = replace(pins[0], max_count=3)
        snapshot = cv.canonical(meta)
        d["continuity_snapshot_pin"] = cv.sha(snapshot)
        raw = cv.canonical(d)
        if attack == "duplicate": raw = b'{"mode":"SIMULATED",'+raw[1:]
        pins[0] = replace(pins[0], raw_pin=cv.sha(raw), meta_pin=cv.sha(snapshot))
        a = replace(a, raw=raw, meta=snapshot)
        change = dict(sample=cv.sha(raw), snapshot=cv.sha(snapshot), age=d["fast_tick_index"]-50)
    if attack in ("sequence", "generation"): change[attack] = 2
    if attack == "equivocation": change["root"] = "a"*64
    if attack == "wrong-member": change["member"] = "z"
    if attack == "unknown": change["authority"] = True
    if attack == "reused-scope": pins[1] = replace(pins[1], scope=pins[0].scope)
    offers[0] = lab.resign(keys[0], a, change)
    if attack == "duplicate-member": offers[1] = offers[0]
    plan = replace(plan, roster=tuple(pins))
    policy = m.digest("policy", asdict(plan))
    root, paths = m.tree([json.loads(o.envelope)["body"] for o in offers])
    manifest = dict(json.loads(batch.manifest), policy=policy, root=root)
    commitment = m.digest("manifest", manifest)
    proofs = tuple(cv.canonical(dict(index=j, member=p.member, commitment=commitment,
                                     siblings=paths[j])) for j, p in enumerate(pins))
    frame = measure.export(m.Batch(tuple(offers), cv.canonical(manifest), proofs))
    overrides = {"fee": dict(rate=20001), "expiry": dict(expiry=terms.issued+61),
                 "overflow": dict(issued=2**63-2, expiry=2**63-1),
                 "review-generation": dict(generation=2), "ceiling": dict(ceiling=467),
                 "negative": dict(rate=-1), "rate-bool": dict(rate=True), "slot":dict(slot="0"*64)}
    t = replace(terms, commitment=commitment, **overrides.get(attack, {}))
    h = cv.canonical(dict(terms=asdict(t), approvals=lab.approve(keys, t)))
    return plan, (policy, commitment, i.review_pin(t)), i.MAGIC+len(h).to_bytes(4,"big")+h+frame
