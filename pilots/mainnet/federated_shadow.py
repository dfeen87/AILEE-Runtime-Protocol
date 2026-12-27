"""V50M: causal fixed-point forecasting and read-only 50I shadow comparison."""
from dataclasses import dataclass

from . import chain_view as cv, federation as f, federated_aggregation as a, fee_policy as fee

SCALE=1_000_000
RATE_NORM_MSAT_VB=20_000
HORIZON_MS=30*60*1000
MAX_QUOTE_LAG_MS=10*60*1000
MAX_MODEL_AGE_SECONDS=24*3600
MAX_TIMESTAMP_MS=(1<<63)-1
FEATURE_PROFILE={"version":"ailee-anchor-shadow-normalization/1","feature_spec_sha256":f.FEATURE_SPEC_SHA256,
    "scale":SCALE,"rate_normalization_msat_vb":RATE_NORM_MSAT_VB,"horizon_ms":HORIZON_MS,
    "maximum_quote_lag_ms":MAX_QUOTE_LAG_MS,"active_coordinates":["intercept","hour_fee","fee_trend"],
    "unavailable_coordinates_zeroed":["mempool_pressure","confirmation_delay","connectivity_outage_fraction"],
    "label":"first_observed_block_p50_in_next_fixed_horizon_proxy","qualification_only":True}
FEATURE_PROFILE_SHA256=cv.sha(cv.canonical(FEATURE_PROFILE))

@dataclass(frozen=True)
class Quote:
    observed_ms:int
    rate_msat:int

@dataclass(frozen=True)
class Example:
    decision_ms:int
    current:Quote
    prior:Quote
    label_observed_ms:int|None
    label_msat:int|None

@dataclass(frozen=True)
class ModelEvidence:
    proposal_raw:bytes
    proposal_pin:str
    roster_raw:bytes
    roster_pin:str
    exclusions_raw:bytes
    exclusions_pin:str
    rounds:list
    terminal_state_pin:str
    baseline_raw:bytes
    baseline_pin:str
    aggregation_policy_raw:bytes
    aggregation_policy_pin:str
    evaluation_profile_pin:str

def need(ok,code):cv.require(ok,code)

def div0(n,d):
    need(type(n) is int and cv.strict_int(d,1,1<<127),"ERR_SHADOW_DIVISION")
    return n//d if n>=0 else -((-n)//d)

def features(current,prior,decision_ms):
    need(cv.strict_int(decision_ms,HORIZON_MS+MAX_QUOTE_LAG_MS,MAX_TIMESTAMP_MS)
         and type(current) is Quote and type(prior) is Quote,"ERR_SHADOW_FEATURE_CONTEXT")
    for quote,cutoff in ((current,decision_ms),(prior,decision_ms-HORIZON_MS)):
        need(cv.strict_int(quote.observed_ms,cutoff-MAX_QUOTE_LAG_MS,cutoff)
             and cv.strict_int(quote.rate_msat,1,RATE_NORM_MSAT_VB),"ERR_SHADOW_FEATURE_CAUSAL")
    return [SCALE,current.rate_msat*SCALE//RATE_NORM_MSAT_VB,
            div0((current.rate_msat-prior.rate_msat)*SCALE,RATE_NORM_MSAT_VB),0,0,0]

def raw_prediction(weights,x):
    need(type(weights) is list and len(weights)==6 and all(cv.strict_int(v,-a.MAX_WEIGHT,a.MAX_WEIGHT) for v in weights)
         and type(x) is list and len(x)==6 and all(cv.strict_int(v,-SCALE,SCALE) for v in x)
         and x[0]==SCALE and 0<=x[1]<=SCALE and x[3:]==[0,0,0],"ERR_SHADOW_VECTOR")
    return div0(sum(w*v for w,v in zip(weights,x,strict=True)),SCALE)

def predict_rate(weights,x):
    return max(1,min(RATE_NORM_MSAT_VB,div0(raw_prediction(weights,x)*RATE_NORM_MSAT_VB,SCALE)))

def check_label(e,cutoff=None):
    need(type(e) is Example and cv.strict_int(e.label_observed_ms,e.decision_ms+1,e.decision_ms+HORIZON_MS)
         and cv.strict_int(e.label_msat,1,RATE_NORM_MSAT_VB)
         and (cutoff is None or e.label_observed_ms<=cutoff),"ERR_SHADOW_LABEL_CAUSAL")

def train_local(weights,examples,*,cutoff_ms,max_delta):
    """One deterministic batch-gradient step, learning rate 1/2.

    This is the exact local calculation used by the lab, not an assertion
    that arbitrary signed external operators performed honest training.
    """
    need(type(examples) is list and 1<=len(examples)<=f.MAX_SAMPLES
         and cv.strict_int(cutoff_ms,0,MAX_TIMESTAMP_MS)
         and cv.strict_int(max_delta,1,f.MAX_DELTA),"ERR_SHADOW_TRAINING")
    accum=[0]*6;last=-1
    for e in examples:
        need(type(e) is Example and cv.strict_int(e.decision_ms,last+1,cutoff_ms),"ERR_SHADOW_TRAIN_ORDER")
        last=e.decision_ms;check_label(e,cutoff_ms)
        x=features(e.current,e.prior,e.decision_ms)
        y=e.label_msat*SCALE//RATE_NORM_MSAT_VB
        error=raw_prediction(weights,x)-y
        for i,v in enumerate(x):accum[i]+=error*v
    raw=[-div0(v,2*len(examples)*SCALE) for v in accum]
    clipped=[max(-max_delta,min(max_delta,x)) for x in raw]
    return {"delta_q":clipped,"sample_count":len(examples),"clipped":clipped!=raw,
            "feature_profile_sha256":FEATURE_PROFILE_SHA256}

def shadow_target(p,base_target,current,predicted):
    need(cv.strict_int(base_target,p["min_interval_ticks"],p["max_interval_ticks"])
         and cv.strict_int(current,1,fee.MAX_MSAT_VB)
         and cv.strict_int(predicted,1,RATE_NORM_MSAT_VB),"ERR_SHADOW_TARGET")
    low=max(p["min_interval_ticks"],fee.ceildiv(base_target,2))
    high=min(p["max_interval_ticks"],base_target*2)
    return max(low,min(high,fee.ceildiv(base_target*current,predicted)))

def model_result(e):
    need(type(e) is ModelEvidence and e.evaluation_profile_pin==FEATURE_PROFILE_SHA256,"ERR_SHADOW_MODEL_EVIDENCE")
    return a.verify_proposal(e.proposal_raw,e.proposal_pin,e.roster_raw,e.rounds,roster_pin=e.roster_pin,
        exclusions_raw=e.exclusions_raw,exclusions_pin=e.exclusions_pin,terminal_state_pin=e.terminal_state_pin,
        baseline_raw=e.baseline_raw,baseline_pin=e.baseline_pin,policy_raw=e.aggregation_policy_raw,
        policy_pin=e.aggregation_policy_pin)

def shadow_native(previous,current,*,scope,now,policy_raw,policy_pin,quote_raw,quote_pin,nonce,
                  prior_quote_raw,prior_quote_pin,prior_nonce,model_evidence):
    # Keep the existing authoritative advisory byte-for-byte independent.
    base=fee.recommend(previous,current,scope=scope,now=now,policy_raw=policy_raw,policy_pin=policy_pin,
                       quote_raw=quote_raw,quote_pin=quote_pin,nonce=nonce)
    result={"version":"ailee-fed-anchor-shadow/1","baseline":base,"shadow_status":base["status"],
            "model_status":"hold_model_unavailable","proposal_sha256":None,
            "predicted_fee_msat_vb":None,"shadow_target_interval_ticks":None,
            "feature_profile_sha256":FEATURE_PROFILE_SHA256,"domain_transfer_qualified":False,
            "model_activated":False,"broadcast_authorized":False,"transaction_created":False,
            "execution_authorized":False,"settlement_verified":False}
    if base["status"] not in ("recommend_cumulative_selection","defer_fee_window"):
        return {**result,"model_status":"hold_baseline_guard"}
    if model_evidence is None:return result
    try:
        m=model_result(model_evidence)
        # Receipt delay cannot rejuvenate the signed close, and the proposal
        # cannot be used before the receiver's selected admission time.
        if (model_evidence.rounds[-1].closed_at > now or
                not cv.strict_int(m["round_close_time"],max(0,now-MAX_MODEL_AGE_SECONDS),now)):
            return {**result,"model_status":"hold_model_stale"}
        p=fee.verify_policy(policy_raw,policy_pin,scope)
        q=fee.verify_quote(quote_raw,quote_pin,nonce,now,p["max_quote_age_seconds"])
        old=fee.verify_quote(prior_quote_raw,prior_quote_pin,prior_nonce,now,(HORIZON_MS+MAX_QUOTE_LAG_MS)//1000)
        rate=base["fee_msat_vb"]
        previous_rate=max(old["msat_vb"]["hourFee"],old["msat_vb"]["minimumFee"])
        x=features(Quote(q["observed_at"]*1000,rate),Quote(old["observed_at"]*1000,previous_rate),now*1000)
        pred=predict_rate(m["proposal"]["weights_q"],x)
        target=shadow_target(p,base["target_interval_ticks"],rate,pred)
    except cv.ViewRefused:
        return {**result,"model_status":"hold_model_or_feature_evidence"}
    due=base["risk_limit_reached"] or base["oldest_local_checkpoint_age_ticks"]>=target
    return {**result,"model_status":"qualified_shadow_only","proposal_sha256":m["proposal_sha256"],
            "predicted_fee_msat_vb":pred,"shadow_target_interval_ticks":target,
            "shadow_status":"recommend_cumulative_selection" if due else "defer_fee_window"}

def benchmark(examples,single_weights,federated_weights,p,*,model_ready_ms=None):
    """Historical quote proxy, common fixed grid; no actual settlement or spend.

    This model assumes a selected proxy checkpoint retires immediately; the
    real native selection and settlement lifecycle is not changed.
    """
    need(type(examples) is list and 1<=len(examples)<=10_000,"ERR_SHADOW_BENCHMARK")
    methods=("deterministic_50i_proxy","single_node","federated")
    metrics={m:{"simulated_fee_sats":0,"anchor_count":0,"anchored_checkpoints":0,"unanchored_end":0,
                "risk_exceeded_steps":0,"maximum_pending_age_ticks":0,"absolute_prediction_error_msat_sum":0}
             for m in methods}
    cursors={m:{"count":0,"oldest":None} for m in methods}
    last=None;steps=0;labels=0
    for e in examples:
        need(type(e) is Example,"ERR_SHADOW_BENCHMARK_ROW")
        if model_ready_ms is not None:
            need(cv.strict_int(model_ready_ms,max(0,e.decision_ms-MAX_MODEL_AGE_SECONDS*1000),e.decision_ms),
                 "ERR_SHADOW_MODEL_NOT_READY")
        if last is not None:
            need(cv.strict_int(e.decision_ms,last+HORIZON_MS,MAX_TIMESTAMP_MS)
                 and (e.decision_ms-last)%HORIZON_MS==0,"ERR_SHADOW_BENCHMARK_GRID")
        elapsed=1 if last is None else (e.decision_ms-last)//HORIZON_MS
        need(steps+elapsed<=10_000,"ERR_SHADOW_BENCHMARK_GRID")
        # Missing quote periods still accumulate checkpoints and risk. They
        # never select an anchor at an invented or forward-filled price.
        for _ in range(elapsed-1):
            steps+=1
            for m in methods:
                c=cursors[m];z=metrics[m]
                if c["oldest"] is None:c["oldest"]=steps
                c["count"]+=1;age=(steps-c["oldest"])*50
                z["maximum_pending_age_ticks"]=max(z["maximum_pending_age_ticks"],age)
                if age>=p["max_unanchored_ticks"] or c["count"]>=p["max_unanchored_checkpoints"]:
                    z["risk_exceeded_steps"]+=1
        steps+=1
        x=features(e.current,e.prior,e.decision_ms);q=e.current.rate_msat
        predictions={methods[0]:q,methods[1]:predict_rate(single_weights,x),methods[2]:predict_rate(federated_weights,x)}
        if e.label_msat is not None or e.label_observed_ms is not None:
            check_label(e);labels+=1
            for m in methods:metrics[m]["absolute_prediction_error_msat_sum"]+=abs(predictions[m]-e.label_msat)
        for m in methods:
            c=cursors[m];z=metrics[m]
            if c["oldest"] is None:c["oldest"]=steps
            c["count"]+=1;age=(steps-c["oldest"])*50
            z["maximum_pending_age_ticks"]=max(z["maximum_pending_age_ticks"],age)
            risk=(age>=p["max_unanchored_ticks"] or c["count"]>=p["max_unanchored_checkpoints"])
            cost=fee.ceildiv(q*p["estimated_vbytes"],1000)
            target=fee.target_ticks(p,q,c["count"])
            if m!=methods[0]:target=shadow_target(p,target,q,predictions[m])
            if q<=p["max_fee_msat_vb"] and cost<=p["max_fee_sats"] and (risk or age>=target):
                z["simulated_fee_sats"]+=cost;z["anchor_count"]+=1;z["anchored_checkpoints"]+=c["count"]
                c["count"]=0;c["oldest"]=None
            elif risk:z["risk_exceeded_steps"]+=1
        last=e.decision_ms
    for m in methods:
        z=metrics[m];z["unanchored_end"]=cursors[m]["count"]
        need(z["anchored_checkpoints"]+z["unanchored_end"]==steps,"ERR_SHADOW_ACCOUNTING")
    return {"version":"ailee-anchor-shadow-benchmark/1","feature_profile_sha256":FEATURE_PROFILE_SHA256,
            "decision_count":len(examples),"grid_checkpoints":steps,"missing_grid_decisions":steps-len(examples),
            "label_count":labels,"strategies":metrics,"miner_inclusion_verified":False,
            "actual_fees_paid":False,"native_retirement_implemented":False,"model_activated":False}
