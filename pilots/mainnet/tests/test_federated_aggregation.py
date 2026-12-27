"""V50L: robust signed-cohort aggregation, exact bounded proposals and holds."""
from itertools import product
import json
import pytest

from pilots.mainnet import chain_view as cv, federation as f, federated_aggregation as a
from pilots.mainnet.tests.test_federation import opened,sign_plan,update,admit,exclusions,NAMES,RUN,NOW

def model(weights=None):
    return cv.canonical({"version":"ailee-anchor-model/1","federation_id":RUN,
        "feature_spec_sha256":f.FEATURE_SPEC_SHA256,"generation":0,"weights_q":[0]*6 if weights is None else weights,
        "parent_model_sha256":None,"origin_round_sha256":None,"admission_state_sha256":None,"aggregation_policy_sha256":None})

def policy(**kw):
    return cv.canonical({"version":"ailee-federation-aggregation-policy/1","federation_id":RUN,
        "feature_spec_sha256":f.FEATURE_SPEC_SHA256,"fault_budget":1,"min_contributors":4,
        "max_trimmed_spread_q":10,"support_radius_q":20,"max_component_step_q":100,
        "max_total_step_q":600,"max_abs_weight_q":1000,"max_total_weight_q":6000,**kw})

def context(values,*,base=None,counts=None):
    baseline=model() if base is None else base
    p=opened()
    plan={**p[3],"baseline_model_sha256":cv.sha(baseline)}
    p=(*p[:2],sign_plan(plan),plan)
    updates=[update(p,n,delta_q=([v]*6 if type(v) is int else v),sample_count=counts[i] if counts else 10)
             for i,(n,v) in enumerate(zip(NAMES,values))]
    admitted=admit(p,updates,expected_model_pin=cv.sha(baseline))
    rounds=[f.RoundMaterial(p[2],cv.sha(p[2]),cv.sha(baseline),NOW,updates)]
    return p[0],rounds,admitted["state_sha256"],baseline

def evaluate(ctx,pr=None,**kw):
    rr,rounds,state_pin,base=ctx
    pr=policy() if pr is None else pr
    args=dict(roster_pin=cv.sha(rr),exclusions_raw=exclusions(),exclusions_pin=cv.sha(exclusions()),
              terminal_state_pin=state_pin,baseline_raw=base,baseline_pin=cv.sha(base),policy_raw=pr,policy_pin=cv.sha(pr))
    args.update(kw)
    return a.aggregate(rr,rounds,**args)

def test_bounded_outlier_and_claimed_sample_inflation_do_not_dominate():
    ctx=context([10,11,12,13,1000],counts=[1,1,1,1,100])
    r=evaluate(ctx)
    assert r["status"]=="propose_shadow_model"
    assert r["median_delta_q"]==[12]*6
    assert r["trimmed_spread_q"]==[2]*6
    assert r["joint_support_count"]==4 and r["required_joint_support"]==4
    assert r["proposal"]["weights_q"]==[12]*6 and r["claimed_sample_count"]==104
    assert r["proposal_sha256"]==cv.sha(cv.canonical(r["proposal"]))
    assert r["proposal"]["parent_model_sha256"]==cv.sha(ctx[3])
    for key in ("model_activated","training_data_verified","byzantine_assumption_verified",
                "predictive_value_verified","execution_authorized","broadcast_authorized","settlement_verified"):
        assert r[key] is False

def test_even_cohort_uses_lower_median_and_dropout_has_explicit_gate():
    r=evaluate(context([10,11,12,1000]))
    assert r["status"]=="propose_shadow_model" and r["median_delta_q"]==[11]*6
    r=evaluate(context([10,11,12]))
    assert r["status"]=="hold_cohort_coverage" and r["proposal"] is None

def test_disagreement_and_cross_coordinate_frankenstein_abstain():
    r=evaluate(context([0,100,200,300,1000]))
    assert r["status"]=="hold_dispersion" and r["proposal"] is None
    vectors=[[100 if j==i else 0 for j in range(6)] for i in range(5)]
    r=evaluate(context(vectors))
    assert r["status"]=="hold_joint_support" and r["proposal"] is None
    assert r["trimmed_spread_q"]==[0]*6 and r["joint_support_count"]==0

def test_component_total_and_model_norm_caps_never_clip_silently():
    for values,ctx_policy in (([150]*5,policy()),([90]*5,policy(max_total_step_q=300))):
        r=evaluate(context(values),ctx_policy)
        assert r["status"]=="hold_step_bound" and r["proposal"] is None
    r=evaluate(context([10]*5,base=model([995]*6)))
    assert r["status"]=="hold_model_bound" and r["proposal"] is None

def test_exact_pins_and_full_admission_replay_required():
    ctx=context([10,11,12,13,1000]);r=evaluate(ctx)
    for override in ({"baseline_pin":"ff"*32},{"policy_pin":"ff"*32},
                     {"terminal_state_pin":"ff"*32},{"baseline_raw":model([1]*6),"baseline_pin":cv.sha(model([1]*6))}):
        with pytest.raises(cv.ViewRefused):evaluate(ctx,**override)
    rr,rounds,pin,base=ctx
    raw=rounds[0].updates[0];bad=json.loads(raw);bad["body"]["delta_q"][0]=999
    changed=f.RoundMaterial(rounds[0].raw,rounds[0].pin,rounds[0].model_pin,rounds[0].closed_at,
                           [cv.canonical(bad),*rounds[0].updates[1:]])
    with pytest.raises(cv.ViewRefused):evaluate((rr,[changed],pin,base))
    assert r["proposal"]["admission_state_sha256"]==pin

def test_resigning_and_permutation_preserve_candidate_hash():
    from pilots.mainnet.tests.test_federation import sign_update
    ctx=context([10,11,12,13,1000]);r=evaluate(ctx)
    rr,rounds,pin,base=ctx;item=rounds[0]
    same=sign_update(json.loads(item.updates[0])["body"],"operator-a")
    changed=f.RoundMaterial(item.raw,item.pin,item.model_pin,item.closed_at,
                            list(reversed([same,*item.updates[1:]])))
    assert evaluate((rr,[changed],pin,base))["proposal_sha256"]==r["proposal_sha256"]

def test_integer_median_honest_interval_conditional_exhaustive():
    # 3 honest one malicious; the lower median of 4 never exits the honest
    # coordinate range. This does not establish honest-data truth.
    for honest in product((-2,0,2),repeat=3):
        for bad in (-100,-1,0,1,100):
            result=a.robust_summary([[v]*6 for v in (*honest,bad)],1,1000)
            assert all(min(honest)<=m<=max(honest) for m in result["median_delta_q"])

@pytest.mark.parametrize("kw",[{"fault_budget":True},{"fault_budget":2},{"min_contributors":3},
                               {"support_radius_q":True},{"max_component_step_q":0},
                               {"max_total_step_q":601}])
def test_policy_impossible_or_malformed_rejects(kw):
    with pytest.raises(cv.ViewRefused):evaluate(context([10]*5),policy(**kw))

def test_zero_delta_does_not_create_empty_model_generation():
    r=evaluate(context([0]*5))
    assert r["status"]=="hold_no_change" and r["proposal"] is None

def test_proposal_verification_reconstructs_from_raw_admissions():
    ctx=context([10,11,12,13,1000]);r=evaluate(ctx)
    rr,rounds,state_pin,base=ctx;pr=policy()
    kw=dict(roster_pin=cv.sha(rr),exclusions_raw=exclusions(),exclusions_pin=cv.sha(exclusions()),
            terminal_state_pin=state_pin,baseline_raw=base,baseline_pin=cv.sha(base),
            policy_raw=pr,policy_pin=cv.sha(pr))
    raw=cv.canonical(r["proposal"])
    assert a.verify_proposal(raw,cv.sha(raw),rr,rounds,**kw)==r
    mutated={**r["proposal"],"weights_q":[13]*6}
    raw=cv.canonical(mutated)
    with pytest.raises(cv.ViewRefused):a.verify_proposal(raw,cv.sha(raw),rr,rounds,**kw)

def test_multiple_agreeing_bad_nodes_not_claimed_as_detected():
    r=evaluate(context([0,0,30,30,30]))
    # A fabricated, correlated majority can pass or fail diagnostics; even
    # a hold is not proof that the malicious operators were identified.
    assert r["byzantine_assumption_verified"] is False
    assert r["training_data_verified"] is False
    assert r["predictive_value_verified"] is False
    assert r["model_activated"] is False

def test_candidate_depends_on_actual_model_weights_not_cached_advisory():
    r=evaluate(context([10]*5,base=model([2,-3,4,-5,6,-7])))
    assert r["proposal"]["weights_q"]==[12,7,14,5,16,3]


@pytest.mark.parametrize("field", ["origin_round_sha256", "admission_state_sha256", "parent_model_sha256"])
def test_reselected_non_genesis_model_must_match_replayed_origin(field):
    ctx = context([10]*5)
    rr, rounds, _, _ = ctx
    first = evaluate(ctx)
    state = f.replay_rounds(rr, cv.sha(rr), exclusions(), cv.sha(exclusions()), rounds, ctx[2])["state"]
    prior = cv.canonical({**first["proposal"], field: "ba"*32})
    p = opened(NOW+300, 2, cv.canonical(state), rr)
    plan = {**p[3], "baseline_model_sha256": cv.sha(prior)}
    p = (*p[:2], sign_plan(plan), plan)
    updates = [update(p, name, delta_q=[10]*6) for name in NAMES]
    last = admit(p, updates, expected_model_pin=cv.sha(prior))
    history = rounds + [f.RoundMaterial(p[2], cv.sha(p[2]), cv.sha(prior), NOW+300, updates)]
    with pytest.raises(cv.ViewRefused):
        evaluate((rr, history, last["state_sha256"], prior))
