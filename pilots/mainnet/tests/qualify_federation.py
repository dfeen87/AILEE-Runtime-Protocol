"""V50K three actual local worker processes with bounded socket frames.

Every learning key is synthetic. No public listener, external peer, real
operator credential or wallet. Exclude known 50C/F role keys from admission.
"""
import json
import os
import socket
import subprocess
import sys
import time

from pilots.mainnet import chain_view as cv, administration as ad, federation as f, peer_exchange as pe
from pilots.mainnet.tests.test_federation import NAMES,NOW,MODEL,NONCE,RUN,roster_doc,roster,sign_plan,update
from pilots.mainnet.tests.qualify_peer_exchange import load,INTENT

def exclusion_material():
    raw=(INTENT/"pins.json").read_bytes()
    assert cv.sha(raw)=="983f76b074759803245cfb3daed744285ca6b20e46076323b4346b4d243fec99"
    p=json.loads(raw)
    admin,_=ad.load_enrollment((INTENT/"enrollment.json").read_bytes(),p["enrollment_sha256"],p["now"],p["minimum_generation"])
    peer_pins,trust=load()
    exchange,_=pe.load_trust(trust,peer_pins["trust_sha256"])
    keys={admin[side][role] for side in ("a","b") for role in ad.KEY_FIELDS}
    keys.update(exchange[side]["public_key"] for side in ("a","b"))
    assert len(keys)==8
    return cv.canonical({"version":"ailee-federation-key-exclusions/1","keys":sorted(keys)})

def worker(name,fd):
    assert name in NAMES[:3]
    data=json.loads(sys.stdin.buffer.read(65536))
    rr,prior,rp=(bytes.fromhex(data[k]) for k in ("roster","prior","round"))
    exc=exclusion_material()
    assert cv.sha(exc)==data["exclusions_pin"]
    r,keys,c=f.load_roster(rr,data["roster_pin"],exc,data["exclusions_pin"],NOW)
    st=f.load_state(prior,data["prior_pin"],r,data["roster_pin"])
    plan=f.load_round(rp,data["round_pin"],r,data["roster_pin"],st,data["prior_pin"],c,MODEL,NOW)
    n=NAMES.index(name)+1
    raw=update((rr,prior,rp,plan),name,delta_q=[n,2*n,-3*n,4*n,-5*n,6*n],sample_count=n*10)
    with socket.socket(fileno=fd) as sock:
        sock.settimeout(5)
        sock.sendall(f.frame_update(raw))

def main():
    if len(sys.argv)==4 and sys.argv[1]=="--worker":
        worker(sys.argv[2],int(sys.argv[3]));return
    assert len(sys.argv)==1
    exc=exclusion_material()
    body=roster_doc();body["excluded_keys_sha256"]=cv.sha(exc)
    rr=roster(body);rp_pin=cv.sha(rr)
    prior=f.genesis_state(rr,rp_pin,exc,cv.sha(exc),now=NOW)
    plan={"version":"ailee-federation-round-body/1","federation_id":RUN,"roster_sha256":rp_pin,
          "round_number":1,"request_nonce":NONCE,"previous_state_sha256":cv.sha(prior),
          "baseline_model_sha256":MODEL,"feature_spec_sha256":f.FEATURE_SPEC_SHA256,
          "training_from":NOW-200,"training_until":NOW-100,"opens_at":NOW-50,"closes_at":NOW,
          "max_abs_delta":1000,"max_samples":100}
    signed=sign_plan(plan)
    public=cv.canonical({"roster":rr.hex(),"prior":prior.hex(),"round":signed.hex(),"roster_pin":rp_pin,
                         "prior_pin":cv.sha(prior),"round_pin":cv.sha(signed),"exclusions_pin":cv.sha(exc)})
    updates=[]
    for name in NAMES[:3]:
        left,right=socket.socketpair()
        child=None
        try:
            child=subprocess.Popen([sys.executable,"-B","-m","pilots.mainnet.tests.qualify_federation",
                "--worker",name,str(right.fileno())],pass_fds=(right.fileno(),),stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,stderr=subprocess.PIPE,env={"PATH":"","PYTHONDONTWRITEBYTECODE":"1"})
            right.close()
            out,err=child.communicate(public,timeout=10)
            assert child.returncode==0 and not out and not err,err.decode(errors="replace")
            updates.append(f.read_update(left,time.monotonic()+5))
        finally:
            left.close();right.close()
            if child and child.poll() is None:child.kill();child.wait(timeout=5)
    result=f.admit_round(rr,prior,signed,updates,roster_pin=rp_pin,exclusions_raw=exc,exclusions_pin=cv.sha(exc),
                        prior_state_pin=cv.sha(prior),round_pin=cv.sha(signed),expected_model_pin=MODEL,now=NOW)
    replay=f.replay_rounds(rr,rp_pin,exc,cv.sha(exc),[f.RoundMaterial(signed,cv.sha(signed),MODEL,NOW,updates)],
                           result["state_sha256"])
    assert replay["state_sha256"]==result["state_sha256"]
    assert result["admitted_operator_count"]==3 and result["claimed_sample_count"]==60
    assert not result["model_activated"] and not result["execution_authorized"] and not result["broadcast_authorized"]
    print("V50K_THREE_PROCESS_SIGNED_ADMISSION_GATE_PASS",json.dumps({
        "synthetic_enrolled_members":5,"separate_local_workers":3,"prior_role_keys_excluded":8,
        "admitted_operators":3,"claimed_sample_count":60,"state_sha256":result["state_sha256"],
        "model_activated":False,"real_independent_administration_verified":False,"broadcast_authorized":False},sort_keys=True))

if __name__=="__main__":main()
