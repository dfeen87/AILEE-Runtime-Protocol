"""V50H tests first: native continuity and L1 inclusion are distinct signals."""
import hashlib
import json
from dataclasses import replace
from pathlib import Path

import pytest

from pilots.mainnet import chain_view as cv, observatory as o, upstream as u, anchor_set as s
from pilots.mainnet.tests.test_continuity_runtime import clock, run, SCOPE
from pilots.mainnet.tests.test_upstream import bridge,binaries,FIXTURE
from pilots.mainnet.tests.test_anchor_set import INTENT,COMMITMENT

def sample(doc,at,meta=None):
    raw=cv.canonical(doc)
    return o.NativeSample(raw,cv.sha(raw),at,meta)

@pytest.fixture(scope="module")
def samples(clock,tmp_path_factory):
    state=tmp_path_factory.mktemp("native-observatory")/"runtime"
    args=("--mode","SIMULATED","--continuity-scope",SCOPE,"--state-dir",state)
    offline=run(clock,*args,"--simulate-external-outage","--fast-ticks",600,"--select-continuity-tip")
    first_sample=sample(offline,100,(state/"runtime_meta.json").read_bytes())
    selected=run(clock,*args,"--continuity-state-pin",offline["continuity_snapshot_pin"],
                 "--fast-ticks",100,"--select-continuity-tip")
    selected_sample=sample(selected,110,(state/"runtime_meta.json").read_bytes())
    later=run(clock,*args,"--continuity-state-pin",selected["continuity_snapshot_pin"],
              "--fast-ticks",100,"--simulate-external-outage","--select-continuity-tip")
    later_sample=sample(later,120,(state/"runtime_meta.json").read_bytes())
    stalled=run(clock,*args,"--continuity-state-pin",later["continuity_snapshot_pin"],
                "--fast-ticks",0,"--simulate-external-outage","--select-continuity-tip")
    return [first_sample,selected_sample,later_sample,sample(stalled,180,(state/"runtime_meta.json").read_bytes())]

def projection(prev,current,**opts):
    args=dict(scope=SCOPE,now=current.sampled_at,stall_seconds=30,max_age=20,max_ticks_without_checkpoint=100)
    args.update(opts)
    return o.project(prev,current,**args)

@pytest.fixture(scope="module")
def capsule_context(samples,bridge,binaries):
    pins=json.loads((INTENT/"pins.json").read_bytes());assert pins.pop("commitment")==COMMITMENT
    return o.CapsuleContext(samples[1],SCOPE,(INTENT/"intent.json").read_bytes(),COMMITMENT,
                            bridge,u.read_admin(INTENT),binaries,pins)

def test_healthy_heartbeat_with_lagging_anchor_is_not_stalled(samples):
    result=projection(samples[1],samples[2],selection_origin=samples[1])
    assert result["heartbeat_status"]=="progressing"
    assert result["continuity_status"]=="progressing"
    assert result["l1_status"]=="connectivity_unavailable"
    assert result["last_verified_mainnet_anchor_height"] is None
    # Unlike a fixed timer, the native oscillator committed epoch 14 at
    # tick 699 before the selection at sample tick 700. Report the actual
    # checkpoint age, not the 100 ticks between samples.
    assert result["pending"]["age_ticks_since_checkpoint"]==101
    assert result["pending"]["observed_age_seconds_lower_bound"]==10
    assert result["local_tip"]["count"]==16
    assert result["pending"]["checkpoint_count"]==14
    assert result["pending"]["checkpoints_after_selection"]==2
    assert result["settlement_verified"] is False and result["execution_authorized"] is False

def test_stalled_and_stale_samples_do_not_look_healthy(samples):
    stalled=projection(samples[2],samples[3],selection_origin=samples[1])
    assert stalled["heartbeat_status"]=="stalled" and stalled["continuity_status"]=="stalled"
    assert stalled["l1_status"]=="connectivity_unavailable"
    first=projection(None,samples[2]);assert first["heartbeat_status"]=="unknown"
    stale=projection(samples[1],samples[2],now=150)
    assert stale["heartbeat_status"]=="sample_stale" and stale["continuity_status"]=="sample_stale"

def test_regressing_or_tampered_native_sample_refuses(samples):
    with pytest.raises(cv.ViewRefused):
        projection(samples[2],replace(samples[1],sampled_at=130))
    doc=json.loads(samples[2].raw);doc["checkpoints"][0]["local_state_root"]="0x"+"ab"*32
    with pytest.raises(cv.ViewRefused):
        o.inspect_sample(sample(doc,120),SCOPE)
    doc=json.loads(samples[2].raw);doc["continuity"]["selected"]["root"]="ab"*32
    with pytest.raises(cv.ViewRefused):
        o.inspect_sample(sample(doc,120),SCOPE)
    with pytest.raises(cv.ViewRefused):
        o.inspect_sample(replace(samples[2],sha256="00"*32),SCOPE)

def test_observed_external_height_is_not_verified_l1_anchor(samples):
    result=projection(samples[0],samples[1])
    assert result["observed_external_tip"]["network"]=="simulated"
    assert result["last_verified_mainnet_anchor_height"] is None
    assert result["current_verified_anchor"] is None
    assert result["l1_status"]=="awaiting_verified_inclusion"

def test_cumulative_capsule_binds_verified_first_epoch_not_every_later_execution(capsule_context):
    result=o.build_capsule(capsule_context)
    capsule=result["capsule"]
    assert capsule["upstream_commitment"]==COMMITMENT
    assert capsule["selected_checkpoint_count"]==14
    assert capsule["independently_replayed_epoch_count"]==1
    assert capsule["local_only_checkpoint_count"]==13
    assert result["commitment"]==hashlib.sha256(b"ailee-runtime-continuity-capsule-1/manifest\0"+
                                             cv.canonical(capsule)).hexdigest()
    assert result["commitment"]!=COMMITMENT and result["qualification_only"]
    assert not result["settlement_verified"] and not result["broadcast_authorized"]
    assert o.verify_capsule(cv.canonical(capsule),result["commitment"],capsule_context)==result

def test_unselected_or_substituted_native_context_cannot_be_anchored(capsule_context,samples):
    with pytest.raises(cv.ViewRefused):
        o.build_capsule(replace(capsule_context,selected=samples[0]))
    doc=json.loads(samples[1].raw);doc["continuity"]["selection_persisted"]=False
    with pytest.raises(cv.ViewRefused):
        o.build_capsule(replace(capsule_context,selected=sample(doc,110)))
    out=o.build_capsule(capsule_context)
    mutated={**out["capsule"],"selected_checkpoint_count":1}
    with pytest.raises(cv.ViewRefused):
        o.verify_capsule(cv.canonical(mutated),out["commitment"],capsule_context)


def test_persisted_claim_requires_exact_retained_snapshot_metadata(capsule_context):
    original=capsule_context.selected
    doc=json.loads(original.raw)
    doc["continuity_snapshot_pin"]="ab"*32
    with pytest.raises(cv.ViewRefused):
        o.build_capsule(replace(capsule_context,selected=sample(doc,110,original.snapshot_meta)))
    with pytest.raises(cv.ViewRefused):
        o.build_capsule(replace(capsule_context,selected=replace(original,snapshot_meta=None)))
    with pytest.raises(cv.ViewRefused):
        o.inspect_sample(replace(original,snapshot_meta=original.snapshot_meta+b" "),SCOPE)


def test_retained_metadata_requires_strict_json_types_and_unique_keys(samples):
    native=samples[1]
    doc=json.loads(native.raw)
    meta=json.loads(native.snapshot_meta)
    meta["continuity"]["selected"]["external_tip_height"] = True
    raw=cv.canonical(meta)
    doc["continuity_snapshot_pin"]=cv.sha(raw)
    with pytest.raises(cv.ViewRefused):
        o.inspect_sample(sample(doc,110,raw),SCOPE)
    raw=native.snapshot_meta.rstrip().rstrip(b"}")+b',"format":"AILEE_DUAL_CLOCK_META_V1"}'
    doc["continuity_snapshot_pin"]=cv.sha(raw)
    with pytest.raises(cv.ViewRefused):
        o.inspect_sample(sample(doc,110,raw),SCOPE)


def test_persisted_selection_cannot_regress_to_transient(samples):
    d = json.loads(samples[2].raw)
    d["continuity"]["selection_persisted"] = False
    d.pop("continuity_snapshot_pin")
    with pytest.raises(cv.ViewRefused):
        projection(samples[1], sample(d, 120))


def test_selection_origin_cannot_contradict_later_unselected_sample(samples):
    with pytest.raises(cv.ViewRefused):
        projection(samples[0], samples[2], selection_origin=replace(samples[1], sampled_at=90))
