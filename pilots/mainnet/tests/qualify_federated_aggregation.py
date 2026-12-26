"""V50L: five actual synthetic operator processes, one extreme contributor.

Each sends its independently signed bounded synthetic update over a socketpair.
No training data, external network, activation or Bitcoin writes.
"""
import json
import socket
import subprocess
import sys
import time

from pilots.mainnet import chain_view as cv, federation as f, federated_aggregation as a
from pilots.mainnet.tests.test_federation import NAMES,NOW,RUN,NONCE,roster_doc,roster,sign_plan,update
from pilots.mainnet.tests.test_federated_aggregation import model,policy
from pilots.mainnet.tests.qualify_federation import exclusion_material

def worker(name,fd):
    assert name in NAMES
    data=json.loads(sys.stdin.buffer.read(65536))
    rr,prior,rp,baseline,pr=(bytes.fromhex(data[k]) for k in ("roster","prior","round","baseline","policy"))
    ex=exclusion_material()
    r,keys,c=f.load_roster(rr,data["roster_pin"],ex,data["exclusions_pin"],NOW)
    st=f.load_state(prior,data["prior_pin"],r,data["roster_pin"])
    pol=a.load_policy(pr,data["policy_pin"],RUN,len(keys))
    a.load_model(baseline,data["baseline_pin"],RUN,pol)
    plan=f.load_round(rp,data["round_pin"],r,data["roster_pin"],st,data["prior_pin"],c,data["baseline_pin"],NOW)
    assert plan["baseline_model_sha256"]==cv.sha(baseline)
    i=NAMES.index(name)
    value=(10+i) if i<4 else 1000
    raw=update((rr,prior,rp,plan),name,delta_q=[value]*6,sample_count=1 if i<4 else 100)
    with socket.socket(fileno=fd) as sock:
        sock.settimeout(5);sock.sendall(f.frame_update(raw))

def main():
    if len(sys.argv)==4 and sys.argv[1]=="--worker":
        worker(sys.argv[2],int(sys.argv[3]));return
    assert len(sys.argv)==1
    ex=exclusion_material();body=roster_doc();body["excluded_keys_sha256"]=cv.sha(ex)
    rr=roster(body);roster_pin=cv.sha(rr);br=model();bp=cv.sha(br);pr=policy();pp=cv.sha(pr)
    prior=f.genesis_state(rr,roster_pin,ex,cv.sha(ex),now=NOW)
    plan={"version":"ailee-federation-round-body/1","federation_id":RUN,"roster_sha256":roster_pin,
          "round_number":1,"request_nonce":NONCE,"previous_state_sha256":cv.sha(prior),
          "baseline_model_sha256":bp,"feature_spec_sha256":f.FEATURE_SPEC_SHA256,
          "training_from":NOW-200,"training_until":NOW-100,"opens_at":NOW-50,"closes_at":NOW,
          "max_abs_delta":1000,"max_samples":100}
    signed=sign_plan(plan);rp=cv.sha(signed)
    public=cv.canonical({"roster":rr.hex(),"prior":prior.hex(),"round":signed.hex(),"baseline":br.hex(),
                         "policy":pr.hex(),"roster_pin":roster_pin,"prior_pin":cv.sha(prior),"round_pin":rp,
                         "baseline_pin":bp,"policy_pin":pp,"exclusions_pin":cv.sha(ex)})
    updates=[]
    for name in NAMES:
        left,right=socket.socketpair();child=None
        try:
            child=subprocess.Popen([sys.executable,"-B","-m","pilots.mainnet.tests.qualify_federated_aggregation",
                "--worker",name,str(right.fileno())],pass_fds=(right.fileno(),),stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,stderr=subprocess.PIPE,env={"PATH":"","PYTHONDONTWRITEBYTECODE":"1"})
            right.close();out,err=child.communicate(public,timeout=10)
            assert child.returncode==0 and not out and not err,err.decode(errors="replace")
            updates.append(f.read_update(left,time.monotonic()+5))
        finally:
            left.close();right.close()
            if child and child.poll() is None:child.kill();child.wait(timeout=5)
    def calc(packets):
        admitted=f.admit_round(rr,prior,signed,packets,roster_pin=roster_pin,exclusions_raw=ex,
                               exclusions_pin=cv.sha(ex),prior_state_pin=cv.sha(prior),round_pin=rp,
                               expected_model_pin=bp,now=NOW)
        records=[f.RoundMaterial(signed,rp,bp,NOW,packets)]
        kw=dict(roster_pin=roster_pin,exclusions_raw=ex,exclusions_pin=cv.sha(ex),
                terminal_state_pin=admitted["state_sha256"],baseline_raw=br,baseline_pin=bp,policy_raw=pr,policy_pin=pp)
        r=a.aggregate(rr,records,**kw)
        if r["proposal"]:
            assert a.verify_proposal(cv.canonical(r["proposal"]),r["proposal_sha256"],rr,records,**kw)==r
        return r
    robust=calc(updates)
    assert robust["status"]=="propose_shadow_model" and robust["median_delta_q"]==[12]*6
    assert robust["joint_support_count"]==4 and robust["claimed_sample_count"]==104
    assert calc(updates[:3])["status"]=="hold_cohort_coverage"
    assert calc(list(reversed(updates)))["proposal_sha256"]==robust["proposal_sha256"]
    assert robust["model_activated"] is robust["broadcast_authorized"] is False
    print("V50L_FIVE_PROCESS_ROBUST_AGGREGATION_GATE_PASS",json.dumps({
          "workers":5,"synthetic_extreme_updates":1,"joint_support":robust["joint_support_count"],
          "unweighted_coordinate_median_q":robust["median_delta_q"],"claimed_sample_count":104,
          "sample_weighted_mean_q_rational":{"numerator":10+11+12+13+100*1000,"denominator":104},
          "dropout_result":"hold_cohort_coverage","proposal_sha256":robust["proposal_sha256"],
          "model_activated":False,"real_independent_administration_verified":False},sort_keys=True))

if __name__=="__main__":main()
