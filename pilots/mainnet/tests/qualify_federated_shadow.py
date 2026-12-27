"""V50M: actual locally distributed training on a pinned historical data excerpt.

Four separate subprocesses per nonoverlapping training window receive only
their own provider's historical feature/label rows and return signed updates.
Coordinator and operators use public synthetic qualification keys. No active
model, public listener, wallet or real anchor transaction.
"""
import argparse
import json
import os
import secrets
import socket
import subprocess
import sys
import time
from dataclasses import replace

from pilots.mainnet import chain_view as cv, federation as f,federated_aggregation as a
from pilots.mainnet import federated_shadow as s, historical_fee_replay as h,fee_policy as fee
from pilots.mainnet.tests.test_federation import NAMES,RUN,roster_doc,roster,sign_plan,update
from pilots.mainnet.tests.test_federated_aggregation import model,policy
from pilots.mainnet.tests.qualify_federation import exclusion_material
from pilots.mainnet.tests.test_fee_policy import policy as fee_policy_fixture
from pilots.mainnet.tests.test_continuity_runtime import run,SCOPE
from pilots.mainnet.tests.test_observatory import sample

ACTIVE=tuple(zip(NAMES[:4],h.PROVIDERS,strict=True))
WINDOW_MS=6*3600*1000
INITIAL=[0,s.SCALE,0,0,0,0]
MAX_DELTA=100_000

def export_rows(rows):
    return [[e.decision_ms,e.current.observed_ms,e.current.rate_msat,e.prior.observed_ms,e.prior.rate_msat,
             e.label_observed_ms,e.label_msat] for e in rows]

def import_rows(rows):
    assert type(rows) is list and 1<=len(rows)<=100
    return [s.Example(t,s.Quote(ct,cr),s.Quote(pt,pr),lt,lr) for t,ct,cr,pt,pr,lt,lr in rows]

def worker(name,fd):
    assert name in NAMES[:4]
    data=json.loads(sys.stdin.buffer.read(131072))
    rr,prior,rp,baseline,pr=(bytes.fromhex(data[k]) for k in ("roster","prior","round","baseline","policy"))
    exc=exclusion_material();now=data["closed_at"]
    r,keys,c=f.load_roster(rr,data["roster_pin"],exc,data["exclusions_pin"],now)
    st=f.load_state(prior,data["prior_pin"],r,data["roster_pin"])
    pol=a.load_policy(pr,data["policy_pin"],RUN,len(keys))
    actual=a.load_model(baseline,data["baseline_pin"],RUN,pol)
    plan=f.load_round(rp,data["round_pin"],r,data["roster_pin"],st,data["prior_pin"],c,data["baseline_pin"],now)
    rows=import_rows(data["rows"])
    assert all(plan["training_from"]*1000<=e.decision_ms<=e.label_observed_ms<=plan["training_until"]*1000+999 for e in rows)
    trained=s.train_local(actual["weights_q"],rows,cutoff_ms=plan["training_until"]*1000+999,max_delta=plan["max_abs_delta"])
    raw=update((rr,prior,rp,plan),name,delta_q=trained["delta_q"],sample_count=trained["sample_count"])
    with socket.socket(fileno=fd) as sock:
        sock.settimeout(10)
        sock.sendall(f.frame_update(raw))

def get_update(name,public,rows):
    left,right=socket.socketpair();child=None
    try:
        child=subprocess.Popen([sys.executable,"-B","-m","pilots.mainnet.tests.qualify_federated_shadow",
            "--worker",name,str(right.fileno())],pass_fds=(right.fileno(),),stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,stderr=subprocess.PIPE,env={"PATH":"","PYTHONDONTWRITEBYTECODE":"1"})
        right.close()
        out,err=child.communicate(cv.canonical({**public,"rows":export_rows(rows)}),timeout=30)
        assert child.returncode==0 and not out and not err,err.decode(errors="replace")
        return f.read_update(left,time.monotonic()+10)
    finally:
        left.close();right.close()
        if child and child.poll() is None:child.kill();child.wait(timeout=5)

def bounded_single(weights,rows,cutoff,p):
    local=s.train_local(weights,rows,cutoff_ms=cutoff,max_delta=MAX_DELTA)
    step=local["delta_q"]
    w=[x+y for x,y in zip(weights,step,strict=True)]
    if max(map(abs,step))>p["max_component_step_q"] or sum(map(abs,step))>p["max_total_step_q"] or not a.model_in_bounds(w,p):
        return weights
    return w

def train(data):
    ex=exclusion_material()
    body=roster_doc();body.update(excluded_keys_sha256=cv.sha(ex),valid_from=h.START//1000,
                                 valid_until=(h.TEST_END+s.HORIZON_MS)//1000)
    rr=roster(body);roster_pin=cv.sha(rr)
    pr=policy(max_trimmed_spread_q=100_000,support_radius_q=100_000,max_component_step_q=MAX_DELTA,
              max_total_step_q=300_000,max_abs_weight_q=2_000_000,max_total_weight_q=6_000_000)
    pp=cv.sha(pr);pol=a.load_policy(pr,pp,RUN,5)
    initial=base=model(INITIAL);single=INITIAL.copy();records=[];summary=[];last_evidence=None
    prior=f.genesis_state(rr,roster_pin,ex,cv.sha(ex),now=h.START//1000)
    for start in range(h.START,h.TRAIN_END,WINDOW_MS):
        end=start+WINDOW_MS
        groups={p:[e for e in data[p] if start<=e.decision_ms<end and e.label_msat is not None and e.label_observed_ms<end]
                for p in h.PROVIDERS}
        if min(map(len,groups.values()))==0:raise cv.ViewRefused("ERR_SHADOW_TRAINING_COVERAGE")
        bp=cv.sha(base);now=end//1000+60;n=len(records)+1
        plan={"version":"ailee-federation-round-body/1","federation_id":RUN,"roster_sha256":roster_pin,
              "round_number":n,"request_nonce":cv.sha(cv.canonical({"window":start,"previous_state":cv.sha(prior)})),
              "previous_state_sha256":cv.sha(prior),"baseline_model_sha256":bp,"feature_spec_sha256":f.FEATURE_SPEC_SHA256,
              "training_from":start//1000,"training_until":end//1000-1,"opens_at":end//1000,
              "closes_at":now,"max_abs_delta":MAX_DELTA,"max_samples":100}
        signed=sign_plan(plan);rp=cv.sha(signed)
        public={"roster":rr.hex(),"prior":prior.hex(),"round":signed.hex(),"baseline":base.hex(),"policy":pr.hex(),
                "roster_pin":roster_pin,"prior_pin":cv.sha(prior),"round_pin":rp,"baseline_pin":bp,"policy_pin":pp,
                "exclusions_pin":cv.sha(ex),"closed_at":now}
        updates=[get_update(name,public,groups[p]) for name,p in ACTIVE]
        adm=f.admit_round(rr,prior,signed,updates,roster_pin=roster_pin,exclusions_raw=ex,exclusions_pin=cv.sha(ex),
            prior_state_pin=cv.sha(prior),round_pin=rp,expected_model_pin=bp,now=now)
        prior=cv.canonical(adm["state"])
        records.append(f.RoundMaterial(signed,rp,bp,now,updates))
        pins=dict(roster_pin=roster_pin,exclusions_raw=ex,exclusions_pin=cv.sha(ex),terminal_state_pin=adm["state_sha256"],
                  baseline_raw=base,baseline_pin=bp,policy_raw=pr,policy_pin=pp)
        r=a.aggregate(rr,records,**pins)
        single=bounded_single(single,groups["AUGUR"],end-1,pol)
        if r["proposal"] is not None:
            candidate=cv.canonical(r["proposal"])
            # Replay exact independently selected bytes before the next
            # sandbox training round. No operational activation.
            assert a.verify_proposal(candidate,r["proposal_sha256"],rr,records,**pins)==r
            last_evidence=s.ModelEvidence(candidate,r["proposal_sha256"],rr,roster_pin,ex,cv.sha(ex),list(records),
                adm["state_sha256"],base,bp,pr,pp,s.FEATURE_PROFILE_SHA256)
            base=candidate
        summary.append({"round":n,"start_ms":start,"end_ms":end,"provider_sample_counts":{k:len(v) for k,v in groups.items()},
                        "status":r["status"],"joint_support":r["joint_support_count"],"median_delta_q":r["median_delta_q"],
                        "shadow_model_sha256":cv.sha(base)})
        print("V50M_TRAIN_ROUND",json.dumps(summary[-1],sort_keys=True),flush=True)
    return json.loads(base)["weights_q"],single,last_evidence,summary,cv.sha(initial)

def live_guard(model_evidence):
    path=os.environ.get("V50_CONTINUITY_CLOCK")
    if not path:return {"status":"native_unavailable"}
    nonce=secrets.token_hex(32);q=fee.fetch_isolated(nonce)
    if q is None:return {"status":"live_fee_unavailable"}
    prev=run(path,"--continuity-scope",SCOPE,"--fast-ticks",100)
    curr=run(path,"--continuity-scope",SCOPE,"--fast-ticks",600)
    pr,pp=fee_policy_fixture();now=int(time.time())
    r=s.shadow_native(sample(prev,now-10),sample(curr,now),scope=SCOPE,now=now,policy_raw=pr,policy_pin=pp,
          quote_raw=q,quote_pin=cv.sha(q),nonce=nonce,prior_quote_raw=None,prior_quote_pin=None,
          prior_nonce="ab"*32,model_evidence=model_evidence)
    assert r["shadow_status"]==r["baseline"]["status"] and r["model_activated"] is False
    return {"status":r["model_status"],"unchanged_50i_status":r["baseline"]["status"],
            "fee_msat_vb":r["baseline"]["fee_msat_vb"],"shadow_matches_baseline":True}

def main():
    if len(sys.argv)==4 and sys.argv[1]=="--worker":
        worker(sys.argv[2],int(sys.argv[3]));return
    parser=argparse.ArgumentParser();parser.add_argument("--archive-dir",required=True);args=parser.parse_args()
    data,meta=h.extract(args.archive_dir)
    # Freeze common decision windows before training. All strategies receive
    # the same one source's decision features and observed-label availability.
    heldout=[e for e in data["AUGUR"] if h.TEST_START<=e.decision_ms<=h.TEST_END]
    # Interior gaps accrue risk in benchmark(). Missing endpoints would
    # instead shorten the fixed exposure interval, so refuse that run.
    cv.require(heldout and heldout[0].decision_ms == h.TEST_START
               and heldout[-1].decision_ms == h.TEST_END, "ERR_SHADOW_HOLDOUT_COVERAGE")
    fed,single,evidence,summary,initial_pin=train(data)
    pr,pp=fee_policy_fixture(max_unanchored_ticks=600,max_unanchored_checkpoints=12)
    p=fee.verify_policy(pr,pp,SCOPE)
    metrics=s.benchmark(heldout,single,fed,p,model_ready_ms=h.TRAIN_END+60_000)
    d=metrics["strategies"]["deterministic_50i_proxy"];one=metrics["strategies"]["single_node"];m=metrics["strategies"]["federated"]
    # Promotion is deliberately stricter than a single cheaper total.
    same_coverage=(m["anchored_checkpoints"]==d["anchored_checkpoints"]==one["anchored_checkpoints"]
                   and m["unanchored_end"]==d["unanchored_end"]==one["unanchored_end"])
    no_worse_risk=(m["risk_exceeded_steps"]<=min(d["risk_exceeded_steps"],one["risk_exceeded_steps"])
                   and m["maximum_pending_age_ticks"]<=min(d["maximum_pending_age_ticks"],one["maximum_pending_age_ticks"]))
    better_cost=m["simulated_fee_sats"]<min(d["simulated_fee_sats"],one["simulated_fee_sats"])
    better_forecast=m["absolute_prediction_error_msat_sum"]<min(d["absolute_prediction_error_msat_sum"],one["absolute_prediction_error_msat_sum"])
    qualified=same_coverage and no_worse_risk and better_cost and better_forecast and metrics["label_count"]>0
    print("V50M_HISTORICAL_SHADOW_GATE_PASS",json.dumps({"archive":meta,"initial_model_sha256":initial_pin,
          "local_training_rounds":len(summary),"proposed_model_rounds":sum(r["status"]=="propose_shadow_model" for r in summary),
          "single_weights_q":single,"federated_weights_q":fed,"common_holdout":metrics,
          "comparison":{"same_coverage":same_coverage,"no_worse_risk":no_worse_risk,
                        "strictly_lower_cost":better_cost,"strictly_lower_forecast_error":better_forecast,
                        "promotion_eligible_under_proxy":qualified},
          "live_50i_guard":live_guard(evidence),"model_activated":False,"transaction_created":False,
          "real_independent_administration_verified":False},sort_keys=True),flush=True)

if __name__=="__main__":main()
