"""V50L: bounded coordinate-wise median on fully replayed 50K admissions.

One enrolled operator, one vote. No cached verdict, sample-count weighting,
model activation, prediction guarantee, spending or heartbeat dependency.
"""
from . import chain_view as cv, administration as ad, federation as f

MAX_POLICY=8192
MAX_MODEL=8192
MAX_WEIGHT=1_000_000_000
DIMENSIONS=6
POLICY_FIELDS={"version","federation_id","feature_spec_sha256","fault_budget","min_contributors",
               "max_trimmed_spread_q","support_radius_q","max_component_step_q","max_total_step_q",
               "max_abs_weight_q","max_total_weight_q"}
MODEL_FIELDS={"version","federation_id","feature_spec_sha256","generation","weights_q",
              "parent_model_sha256","origin_round_sha256","admission_state_sha256","aggregation_policy_sha256"}
ORIGIN_FIELDS=("parent_model_sha256","origin_round_sha256","admission_state_sha256","aggregation_policy_sha256")

def need(ok,code):cv.require(ok,code)

def load_policy(raw,pin,federation_id,capacity):
    f.pin(raw,pin,MAX_POLICY,"ERR_AGG_POLICY_PIN")
    p=cv.closed(raw,MAX_POLICY,POLICY_FIELDS)
    need(p["version"]=="ailee-federation-aggregation-policy/1" and ad.digest_pin(federation_id)
         and p["federation_id"]==federation_id and p["feature_spec_sha256"]==f.FEATURE_SPEC_SHA256
         and cv.strict_int(capacity,3,f.MAX_MEMBERS),"ERR_AGG_POLICY_SCOPE")
    k=p["fault_budget"]
    # A conservative operational availability floor, not proof that the
    # participants meet the declared Byzantine assumption.
    need(cv.strict_int(k,1,(capacity-1)//3) and cv.strict_int(p["min_contributors"],3*k+1,capacity),
         "ERR_AGG_POLICY_COHORT")
    need(cv.strict_int(p["max_trimmed_spread_q"],0,2*f.MAX_DELTA)
         and cv.strict_int(p["support_radius_q"],0,2*f.MAX_DELTA)
         and cv.strict_int(p["max_component_step_q"],1,f.MAX_DELTA)
         and cv.strict_int(p["max_total_step_q"],1,DIMENSIONS*p["max_component_step_q"])
         and cv.strict_int(p["max_abs_weight_q"],1,MAX_WEIGHT)
         and cv.strict_int(p["max_total_weight_q"],1,DIMENSIONS*p["max_abs_weight_q"]),
         "ERR_AGG_POLICY_BOUNDS")
    return p

def model_in_bounds(weights,p):
    return (type(weights) is list and len(weights)==DIMENSIONS
            and all(cv.strict_int(x,-p["max_abs_weight_q"],p["max_abs_weight_q"]) for x in weights)
            and sum(abs(x) for x in weights)<=p["max_total_weight_q"])

def load_model(raw,pin,federation_id,p):
    f.pin(raw,pin,MAX_MODEL,"ERR_AGG_MODEL_PIN")
    m=cv.closed(raw,MAX_MODEL,MODEL_FIELDS)
    need(m["version"]=="ailee-anchor-model/1" and m["federation_id"]==federation_id
         and m["feature_spec_sha256"]==f.FEATURE_SPEC_SHA256
         and cv.strict_int(m["generation"],0,f.MAX_ROUNDS) and model_in_bounds(m["weights_q"],p),
         "ERR_AGG_MODEL_SCHEMA")
    if m["generation"]==0:
        need(all(m[k] is None for k in ORIGIN_FIELDS),"ERR_AGG_GENESIS_MODEL")
    else:
        need(all(ad.digest_pin(m[k]) for k in ORIGIN_FIELDS),"ERR_AGG_MODEL_ORIGIN")
    return m

def robust_summary(deltas,fault_budget,radius):
    """Lower median, central trimmed span and whole-vector L-infinity support.

    Conditional result: if no more than f updates are arbitrary and n>2f,
    each coordinate of the median lies in the honest coordinate range.
    This is not a convergence theorem or an honest-majority attestation.
    """
    need(type(deltas) is list and 1<=len(deltas)<=f.MAX_MEMBERS
         and cv.strict_int(fault_budget,1,(len(deltas)-1)//2)
         and cv.strict_int(radius,0,2*f.MAX_DELTA),"ERR_AGG_SUMMARY")
    need(all(type(row) is list and len(row)==DIMENSIONS
             and all(cv.strict_int(x,-f.MAX_DELTA,f.MAX_DELTA) for x in row) for row in deltas),
         "ERR_AGG_VECTOR")
    n=len(deltas);k=fault_budget
    cols=[sorted(row[j] for row in deltas) for j in range(DIMENSIONS)]
    median=[col[(n-1)//2] for col in cols]
    low=[col[k] for col in cols];high=[col[n-1-k] for col in cols]
    spans=[hi-lo for lo,hi in zip(low,high,strict=True)]
    support=[max(abs(x-y) for x,y in zip(row,median,strict=True))<=radius for row in deltas]
    return {"median_delta_q":median,"trimmed_low_q":low,"trimmed_high_q":high,"trimmed_spread_q":spans,
            "joint_support_count":sum(support),"joint_support_mask":support,"required_joint_support":n-k}

def aggregate(roster_raw,rounds,*,roster_pin,exclusions_raw,exclusions_pin,terminal_state_pin,
              baseline_raw,baseline_pin,policy_raw,policy_pin):
    need(type(rounds) is list and 1<=len(rounds)<=f.MAX_ROUNDS and type(rounds[-1]) is f.RoundMaterial,
         "ERR_AGG_HISTORY")
    last=rounds[-1]
    roster,_,_=f.load_roster(roster_raw,roster_pin,exclusions_raw,exclusions_pin,last.closed_at)
    federation_id=roster["federation_id"];capacity=len(roster["members"])
    p=load_policy(policy_raw,policy_pin,federation_id,capacity)
    baseline=load_model(baseline_raw,baseline_pin,federation_id,p)
    need(last.model_pin==baseline_pin,"ERR_AGG_BASELINE_SUBSTITUTION")
    admitted=f.replay_rounds(roster_raw,roster_pin,exclusions_raw,exclusions_pin,rounds,terminal_state_pin)
    ordinal=admitted["state"]["round_number"]
    need(baseline["generation"]<ordinal,"ERR_AGG_MODEL_GENERATION")
    if baseline["generation"]:
        # The weights and historical policy remain independently pinned.
        # Cross-check every origin fact available in the authenticated prefix.
        origin = next((i for i, item in enumerate(rounds[:-1])
                       if item.pin == baseline["origin_round_sha256"]), None)
        need(origin is not None and origin + 1 >= baseline["generation"]
             and rounds[origin].model_pin == baseline["parent_model_sha256"],
             "ERR_AGG_MODEL_ORIGIN")
        successor = cv.closed(rounds[origin + 1].raw, f.MAX_ROUND, f.ROUND_ENV)["body"]
        need(successor["previous_state_sha256"] == baseline["admission_state_sha256"],
             "ERR_AGG_MODEL_ORIGIN")
    accepted=admitted["accepted"];n=len(accepted);k=p["fault_budget"]
    required=max(roster["minimum_contributors"],p["min_contributors"],3*k+1,capacity-k)
    r={"version":"ailee-federation-aggregation-result/1","qualification_only":True,
       "algorithm":"coordinatewise-lower-median-joint-support/1","federation_id":federation_id,
       "roster_sha256":roster_pin,"round_sha256":last.pin,"round_number":ordinal,
       "round_close_time":admitted["state"]["last_closed_at"],"admission_state_sha256":terminal_state_pin,
       "admission_receipt_head":admitted["receipt_head"],"baseline_model_sha256":baseline_pin,
       "aggregation_policy_sha256":policy_pin,"cohort_size":capacity,"admitted_operator_count":n,
       "required_contributors":required,"fault_budget_assumed":k,
       "claimed_sample_count":admitted["claimed_sample_count"],"sample_count_weighting_used":False,
       "median_delta_q":None,"trimmed_low_q":None,"trimmed_high_q":None,"trimmed_spread_q":None,
       "joint_support_count":None,"required_joint_support":None,"joint_support_operator_ids":None,
       "proposal":None,"proposal_sha256":None,
       "training_data_verified":False,"byzantine_assumption_verified":False,"predictive_value_verified":False,
       "real_independent_administration_verified":False,"model_activated":False,"execution_authorized":False,
       "broadcast_authorized":False,"transaction_created":False,"settlement_verified":False}
    def outcome(status):return {**r,"status":status}
    if n<required:return outcome("hold_cohort_coverage")
    summary=robust_summary([a["delta_q"] for a in accepted],k,p["support_radius_q"])
    mask=summary.pop("joint_support_mask")
    r.update(summary,joint_support_operator_ids=[a["operator_id"] for a,inside in zip(accepted,mask,strict=True) if inside])
    if any(span>p["max_trimmed_spread_q"] for span in r["trimmed_spread_q"]):
        return outcome("hold_dispersion")
    if r["joint_support_count"]<r["required_joint_support"]:return outcome("hold_joint_support")
    delta=r["median_delta_q"]
    if any(abs(x)>p["max_component_step_q"] for x in delta) or sum(map(abs,delta))>p["max_total_step_q"]:
        return outcome("hold_step_bound")
    if not any(delta):return outcome("hold_no_change")
    w=[x+y for x,y in zip(baseline["weights_q"],delta,strict=True)]
    if not model_in_bounds(w,p):return outcome("hold_model_bound")
    candidate={"version":"ailee-anchor-model/1","federation_id":federation_id,
        "feature_spec_sha256":f.FEATURE_SPEC_SHA256,"generation":baseline["generation"]+1,
        "weights_q":w,"parent_model_sha256":baseline_pin,"origin_round_sha256":last.pin,
        "admission_state_sha256":terminal_state_pin,"aggregation_policy_sha256":policy_pin}
    r.update(proposal=candidate,proposal_sha256=cv.sha(cv.canonical(candidate)))
    return outcome("propose_shadow_model")

def verify_proposal(raw,proposal_pin,roster_raw,rounds,**pins):
    f.pin(raw,proposal_pin,MAX_MODEL,"ERR_AGG_PROPOSAL_PIN")
    result=aggregate(roster_raw,rounds,**pins)
    need(result["status"]=="propose_shadow_model" and result["proposal_sha256"]==proposal_pin
         and cv.canonical(result["proposal"])==raw,"ERR_AGG_PROPOSAL_REPLAY")
    return result
