"""V50J: compact exact evidence, two distinct replayed histories, no double count."""
import json
from dataclasses import replace
import pytest

from pilots.mainnet import chain_view as cv,evidence_density as d
from pilots.mainnet.tests.test_observatory import capsule_context,samples,clock
from pilots.mainnet.tests.test_upstream import bridge,binaries
from pilots.mainnet.tests.test_anchor_set import step
from pilots.mainnet.tests.qualify_peer_exchange import load,EXCHANGE

@pytest.fixture(scope="module")
def context(capsule_context):
    pins,trust=load()
    def ctx(side):
        return [None if i is None else step(i)[0] for i in pins[side]["context_indices"]]
    return d.EvidenceContext(capsule_context,(EXCHANGE/"exchange-a.json").read_bytes(),ctx("a"),
        pins["a"]["head_body_digest"],(EXCHANGE/"exchange-b.json").read_bytes(),ctx("b"),
        pins["b"]["head_body_digest"],trust,pins["trust_sha256"])

def test_batch_binds_continuity_authority_and_multi_peer_evidence(context):
    r=d.build(context)
    m=r["manifest"]
    assert m["distinct_replayed_histories"]==2
    assert m["independently_replayed_execution_records"]==sum(v["history"]["execution_count"] for v in r["members"])
    assert m["selected_native_checkpoint_count"]==14 and m["local_only_checkpoint_count"]==13
    assert m["reconciliation_status"]=="chain_view_divergence" and m["reconciliation_required"]
    assert m["peer_a_head"]!=m["peer_b_head"]
    assert len(bytes.fromhex(r["commitment"]))==32 and r["op_return_script_hex"]=="6a20"+r["commitment"]
    assert not r["broadcast_authorized"] and not r["mainnet_anchored"] and not r["real_independent_administration_verified"]
    assert d.verify(cv.canonical(m),r["commitment"],context)==r

def test_membership_proof_is_scoped_to_distinct_replayed_history(context):
    r=d.build(context)
    for i,m in enumerate(r["members"]):
        p=d.member_proof(r,i)
        assert d.verify_member(cv.canonical(r["manifest"]),r["commitment"],cv.canonical(p),context)==m
        p["sibling"]="ab"*32
        with pytest.raises(cv.ViewRefused):
            d.verify_member(cv.canonical(r["manifest"]),r["commitment"],cv.canonical(p),context)

def test_rehashed_manifest_cannot_inflate_execution_or_operator_count(context):
    r=d.build(context)
    m={**r["manifest"],"distinct_replayed_histories":10000}
    raw=cv.canonical(m)
    with pytest.raises(cv.ViewRefused):d.verify(raw,d.commit(raw),context)
    m={**r["manifest"],"independently_replayed_execution_records":10000}
    raw=cv.canonical(m)
    with pytest.raises(cv.ViewRefused):d.verify(raw,d.commit(raw),context)

def test_swapped_peer_or_altered_pin_cannot_produce_batch(context):
    for bad in (replace(context,b_package=context.a_package),replace(context,b_head=context.a_head),
                replace(context,trust_pin="aa"*32),replace(context,a_package=context.a_package+b" ")):
        with pytest.raises(cv.ViewRefused):d.build(bad)

def test_native_selection_substitution_refuses(context,samples):
    with pytest.raises(cv.ViewRefused):d.build(replace(context,capsule=replace(context.capsule,selected=samples[0])))


def test_compact_replay_scope_and_independent_native_pins(context, monkeypatch):
    from pilots.mainnet import upstream, anchor_set
    from collections import Counter
    calls = Counter()
    for module, name in [(upstream, "verify_intent"), (anchor_set, "_proof")]:
        original = getattr(module, name)
        def counted(*args, _name=name, _fn=original, **kw):
            calls[_name] += 1
            return _fn(*args, **kw)
        monkeypatch.setattr(module, name, counted)
    result = d.build(context)
    assert calls == {"verify_intent": 1, "_proof": 9}
    proof = d.member_proof(result, 0)
    with pytest.raises(cv.ViewRefused):
        d.verify_member(cv.canonical(result["manifest"]), result["commitment"],
                        cv.canonical({**proof, "sibling": "ab"*32}), context)
    assert calls == {"verify_intent": 1, "_proof": 9}
    # Identical proof and context require fresh verification on another call.
    assert d.verify_member(cv.canonical(result["manifest"]), result["commitment"],
                           cv.canonical(proof), context) == result["members"][0]
    assert calls == {"verify_intent": 2, "_proof": 18}
    c = context.capsule
    wrong = replace(c.binaries, verifier_sha256="ff"*32)
    with pytest.raises(cv.ViewRefused):
        d.build(replace(context, capsule=replace(c, binaries=wrong)))
    assert calls["verify_intent"] == 3
