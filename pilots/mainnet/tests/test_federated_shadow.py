"""V50M tests first: causal features, bounded local learning, shadow authority."""
from dataclasses import replace
import pytest
from pilots.mainnet import chain_view as cv, federated_shadow as s, federation as f, fee_policy
from pilots.mainnet.tests.test_federated_aggregation import context,evaluate,policy,model
from pilots.mainnet.tests.test_federation import exclusions,NOW
from pilots.mainnet.tests.test_fee_policy import policy as fee_policy_fixture, quote, NONCE, unselected, clock

T=10_000_000
def example(rate=3000,prior=2000,label=2000,t=T):
    return s.Example(t,s.Quote(t-1000,rate),s.Quote(t-s.HORIZON_MS-1000,prior),t+1000,label)

def test_features_causal_and_missing_features_explicit():
    e=example();x=s.features(e.current,e.prior,e.decision_ms)
    assert x==[1_000_000,150_000,50_000,0,0,0]
    for bad in (s.Quote(T+1,3000),s.Quote(T-600_001,3000)):
        with pytest.raises(cv.ViewRefused):s.features(bad,e.prior,T)
    with pytest.raises(cv.ViewRefused):s.features(e.current,s.Quote(T-1,2000),T)
    with pytest.raises(cv.ViewRefused):s.features(s.Quote(T-1,True),e.prior,T)

def test_local_exact_gradient_direction_and_no_lookahead():
    e=example();w=[0,1_000_000,0,0,0,0]
    assert s.predict_rate(w,s.features(e.current,e.prior,T))==3000
    r=s.train_local(w,[e],cutoff_ms=T+1000,max_delta=100000)
    assert r["delta_q"]==[-25000,-3750,-1250,0,0,0]
    assert s.predict_rate([u+v for u,v in zip(w,r["delta_q"])],s.features(e.current,e.prior,T))<3000
    for bad in (replace(e,label_observed_ms=T),replace(e,label_observed_ms=T+s.HORIZON_MS+1),
                replace(e,label_msat=True)):
        with pytest.raises(cv.ViewRefused):s.train_local(w,[bad],cutoff_ms=T+s.HORIZON_MS,max_delta=100000)
    with pytest.raises(cv.ViewRefused):s.train_local(w,[e],cutoff_ms=T,max_delta=100000)
    with pytest.raises(cv.ViewRefused):s.train_local(w,[e,e],cutoff_ms=T+1000,max_delta=100000)

def test_shadow_target_is_bounded_respects_risk_and_actual_price():
    raw,pin=fee_policy_fixture();p=fee_policy.verify_policy(raw,pin,"49"*32)
    assert s.shadow_target(p,200,1000,2000)==100
    assert s.shadow_target(p,200,1000,100)==400
    assert s.shadow_target(p,50,1000,10000)==50
    assert s.shadow_target(p,2000,10000,1)==2000

def model_evidence():
    ctx=context([10,11,12,13,1000]);r=evaluate(ctx)
    rr,rounds,state_pin,base=ctx;pr=policy()
    return s.ModelEvidence(cv.canonical(r["proposal"]),r["proposal_sha256"],rr,cv.sha(rr),
        exclusions(),cv.sha(exclusions()),rounds,state_pin,base,cv.sha(base),pr,cv.sha(pr),s.FEATURE_PROFILE_SHA256)

def shadow(pair,*,evidence=None,now=NOW+1800,rate=1,prior_rate=1,pr=None):
    first,last=pair
    first=replace(first,sampled_at=now-10);last=replace(last,sampled_at=now)
    raw,pin=pr or fee_policy_fixture()
    q=quote(rate,at=now);old=quote(prior_rate,at=now-1800,nonce="cd"*32)
    return s.shadow_native(first,last,scope="49"*32,now=now,policy_raw=raw,policy_pin=pin,
        quote_raw=q,quote_pin=cv.sha(q),nonce=NONCE,prior_quote_raw=old,prior_quote_pin=cv.sha(old),
        prior_nonce="cd"*32,model_evidence=evidence)

def test_shadow_replays_model_has_no_authority_and_baseline_remains_exact(unselected):
    ev=model_evidence();r=shadow(unselected,evidence=ev)
    assert r["model_status"]=="qualified_shadow_only"
    assert r["baseline"]["status"]=="recommend_cumulative_selection"
    assert r["baseline"]["candidate"]["root"]==__import__("json").loads(unselected[1].raw)["continuity"]["root"]
    assert r["model_activated"] is False and r["broadcast_authorized"] is False
    assert r["transaction_created"] is False
    assert r["proposal_sha256"]==ev.proposal_pin

def test_invalid_stale_or_absent_proposal_returns_unchanged_baseline(unselected):
    ev=model_evidence()
    for e in (None,replace(ev,proposal_pin="ff"*32),replace(ev,evaluation_profile_pin="ff"*32)):
        r=shadow(unselected,evidence=e)
        assert r["model_status"]!="qualified_shadow_only"
        assert r["shadow_status"]==r["baseline"]["status"]
    r=shadow(unselected,evidence=ev,now=NOW+s.MAX_MODEL_AGE_SECONDS+1)
    assert r["model_status"]=="hold_model_stale"

def test_actual_fee_cap_wins_and_risk_cannot_be_postponed(unselected):
    ev=model_evidence()
    r=shadow(unselected,evidence=ev,rate=10,pr=fee_policy_fixture(max_fee_sats=10))
    assert r["shadow_status"]==r["baseline"]["status"]=="hold_fee_budget"
    r=shadow(unselected,evidence=ev,rate=10,pr=fee_policy_fixture(max_unanchored_ticks=400))
    assert r["baseline"]["risk_limit_reached"]
    assert r["shadow_status"]=="recommend_cumulative_selection"

def test_benchmark_common_observations_no_claim_of_inclusion():
    rows=[example(3000+i*100,2000,2500,T+i*s.HORIZON_MS) for i in range(12)]
    p_raw,p_pin=fee_policy_fixture();p=fee_policy.verify_policy(p_raw,p_pin,"49"*32)
    result=s.benchmark(rows,[0,1_000_000,0,0,0,0],[0,900_000,0,0,0,0],p)
    assert result["label_count"]==12 and result["decision_count"]==12
    assert set(result["strategies"])=={"deterministic_50i_proxy","single_node","federated"}
    assert result["miner_inclusion_verified"] is False and result["actual_fees_paid"] is False
    for metrics in result["strategies"].values():
        assert metrics["anchored_checkpoints"]+metrics["unanchored_end"]==12
        assert metrics["simulated_fee_sats"]>=0

def test_missing_grid_records_are_not_free_risk_exposure():
    rows=[example(3000,2000,2500,T),example(3000,2000,2500,T+4*s.HORIZON_MS)]
    raw,pin=fee_policy_fixture(max_unanchored_ticks=100,max_fee_sats=1)
    p=fee_policy.verify_policy(raw,pin,"49"*32)
    r=s.benchmark(rows,[0,1_000_000,0,0,0,0],[0,1_000_000,0,0,0,0],p)
    assert r["grid_checkpoints"]==5 and r["missing_grid_decisions"]==3
    for z in r["strategies"].values():
        assert z["risk_exceeded_steps"]==3 and z["unanchored_end"]==5

def test_label_changes_cannot_change_schedule_or_anchored_count():
    rows=[example(3000+i*100,2000,2500,T+i*s.HORIZON_MS) for i in range(20)]
    other=[replace(e,label_msat=5000) for e in rows]
    raw,pin=fee_policy_fixture();p=fee_policy.verify_policy(raw,pin,"49"*32)
    a=s.benchmark(rows,[0,1_000_000,0,0,0,0],[0,900_000,0,0,0,0],p)
    b=s.benchmark(other,[0,1_000_000,0,0,0,0],[0,900_000,0,0,0,0],p)
    for method in a["strategies"]:
        ignore="absolute_prediction_error_msat_sum"
        assert {k:v for k,v in a["strategies"][method].items() if k!=ignore}=={k:v for k,v in b["strategies"][method].items() if k!=ignore}

def test_holdout_never_uses_a_model_before_round_close():
    rows=[example(t=T),example(t=T+s.HORIZON_MS)]
    raw,pin=fee_policy_fixture();p=fee_policy.verify_policy(raw,pin,"49"*32)
    with pytest.raises(cv.ViewRefused,match="ERR_SHADOW_MODEL_NOT_READY"):
        s.benchmark(rows,[0,1_000_000,0,0,0,0],[0,900_000,0,0,0,0],p,model_ready_ms=T+60_000)
    assert s.benchmark(rows[1:],[0,1_000_000,0,0,0,0],[0,900_000,0,0,0,0],p,
                       model_ready_ms=T+60_000)["decision_count"]==1


def test_admission_delay_must_not_extend_model_freshness(unselected):
    ev = model_evidence()
    ev = replace(ev, rounds=[replace(ev.rounds[0], closed_at=NOW + 60)])
    r = shadow(unselected, evidence=ev, now=NOW + s.MAX_MODEL_AGE_SECONDS + 1)
    assert r["model_status"] == "hold_model_stale"
    assert r["shadow_status"] == r["baseline"]["status"]


def test_malformed_model_context_preserves_baseline(unselected):
    ev = replace(model_evidence(), rounds=[None])
    r = shadow(unselected, evidence=ev)
    assert r["model_status"] == "hold_model_or_feature_evidence"
    assert r["shadow_status"] == r["baseline"]["status"] and not r["model_activated"]
