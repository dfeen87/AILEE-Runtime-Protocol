"""V50K admission contract. Public synthetic keys, no learner or money movement."""
from copy import deepcopy
import json
import pytest
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec,utils

from pilots.mainnet import chain_view as cv, administration as ad, federation as f

KEYS={name:ec.derive_private_key(i,ec.SECP256R1()) for i,name in enumerate(
    ["registrar","coordinator","operator-a","operator-b","operator-c","operator-d","operator-e","reserved"],100)}
NAMES=["operator-a","operator-b","operator-c","operator-d","operator-e"]
NOW=2000
MODEL="12"*32
RUN="34"*32
NONCE="56"*32

def public(name):
    return KEYS[name].public_key().public_bytes(serialization.Encoding.X962,serialization.PublicFormat.CompressedPoint).hex()

def signature(name,domain,body):
    r,s=utils.decode_dss_signature(KEYS[name].sign(domain+cv.canonical(body),ec.ECDSA(hashes.SHA256())))
    return (r.to_bytes(32,"big")+min(s,ad.ORDER-s).to_bytes(32,"big")).hex()

def exclusions():
    return cv.canonical({"version":"ailee-federation-key-exclusions/1","keys":[public("reserved")]})

def roster_doc():
    return {"version":"ailee-federation-roster-body/1","profile":"synthetic_qualification","federation_id":RUN,
        "generation":1,"valid_from":1000,"valid_until":10000,"feature_spec_sha256":f.FEATURE_SPEC_SHA256,
        "excluded_keys_sha256":cv.sha(exclusions()),"registrar_key":public("registrar"),
        "coordinator_key":public("coordinator"),"minimum_contributors":3,
        "members":[{"operator_id":name,"learning_key":public(name)} for name in NAMES]}

def roster(body=None):
    b=roster_doc() if body is None else body
    return cv.canonical({"version":"ailee-federation-roster/1","body":b,
        "registrar_signature":signature("registrar",f.ROSTER_SIGN_DOMAIN,b),
        "member_signatures":[{"operator_id":name,"signature":signature(name,f.ROSTER_MEMBER_DOMAIN,b)} for name in NAMES]})

def opened(now=NOW,number=1,prior=None,roster_raw=None,nonce=NONCE):
    rr=roster() if roster_raw is None else roster_raw
    previous=f.genesis_state(rr,cv.sha(rr),exclusions(),cv.sha(exclusions()),now=now) if prior is None else prior
    plan={"version":"ailee-federation-round-body/1","federation_id":RUN,"roster_sha256":cv.sha(rr),
        "round_number":number,"request_nonce":nonce,"previous_state_sha256":cv.sha(previous),
        "baseline_model_sha256":MODEL,"feature_spec_sha256":f.FEATURE_SPEC_SHA256,
        "training_from":now-200,"training_until":now-100,"opens_at":now-50,"closes_at":now,
        "max_abs_delta":1000,"max_samples":100}
    rp=sign_plan(plan)
    return rr,previous,rp,plan

def sign_plan(plan):
    return cv.canonical({"version":"ailee-federation-round/1","body":plan,
                         "coordinator_signature":signature("coordinator",f.ROUND_SIGN_DOMAIN,plan)})

def update(parts,member,**changes):
    rr,prior,rp,plan=parts
    ps=json.loads(prior)["operators"][member]
    body={"version":"ailee-federation-update-body/1","operator_id":member,"round_sha256":cv.sha(rp),
        "sequence":ps["sequence"]+1,"previous_update_digest":ps["head"],"issued_at":plan["closes_at"]-10,
        "sample_count":10,"delta_q":[10,-20,30,-40,50,-60],**changes}
    return sign_update(body,member)

def sign_update(body,member):
    return cv.canonical({"version":"ailee-federation-update/1","body":body,
                         "learning_signature":signature(member,f.UPDATE_SIGN_DOMAIN,body)})

def admit(parts,raws,**kw):
    rr,prior,rp,plan=parts
    args=dict(roster_pin=cv.sha(rr),exclusions_raw=exclusions(),exclusions_pin=cv.sha(exclusions()),
              prior_state_pin=cv.sha(prior),round_pin=cv.sha(rp),expected_model_pin=MODEL,now=plan["closes_at"])
    args.update(kw)
    return f.admit_round(rr,prior,rp,raws,**args)

def test_valid_updates_canonical_order_and_non_authority():
    p=opened();updates=[update(p,n) for n in NAMES[:3]]
    a=admit(p,updates);b=admit(p,list(reversed(updates)))
    assert a==b and a["status"]=="round_admitted"
    assert a["admitted_operator_count"]==3 and a["claimed_sample_count"]==30
    assert a["equal_operator_weight_required"] is True
    assert len(a["accepted"])==3 and a["accepted"][0]["operator_id"]=="operator-a"
    for key in ("training_data_verified","real_independent_administration_verified","model_activated",
                "execution_authorized","broadcast_authorized","transaction_created","settlement_verified"):
        assert a[key] is False
    assert a["state_sha256"]==cv.sha(cv.canonical(a["state"]))

def test_round_replay_and_stale_operator_cursor_rejected():
    p=opened();u=[update(p,n) for n in NAMES[:3]];result=admit(p,u)
    state=cv.canonical(result["state"]);p2=opened(NOW+300,2,state,p[0],nonce="78"*32)
    u2=[update(p2,n) for n in NAMES[1:4]]
    r2=admit(p2,u2)
    assert r2["state"]["operators"]["operator-a"]["sequence"]==1
    assert r2["state"]["operators"]["operator-b"]["sequence"]==2
    assert r2["state"]["operators"]["operator-d"]["sequence"]==1
    with pytest.raises(cv.ViewRefused):admit(p2,u)
    with pytest.raises(cv.ViewRefused):admit(p2,[update(p2,"operator-b",sequence=1),*u2[1:]])
    with pytest.raises(cv.ViewRefused):admit(p2,u2,prior_state_pin=cv.sha(p[1]))
    with pytest.raises(cv.ViewRefused):admit((p[0],state,p[2],p[3]),u)

@pytest.mark.parametrize("change",[
    {"delta_q":[1,2,3,4,5,True]},{"delta_q":[1,2,3,4,5,1001]},
    {"delta_q":[1,2,3]}, {"delta_q":[1,2,3,4,5,1.0]},
    {"sample_count":101},{"sample_count":True},{"sequence":True},
    {"issued_at":NOW+1},{"previous_update_digest":"ab"*32},
    {"round_sha256":"aa"*32},{"operator_id":"operator-d"},{"raw_history":"private"},
])
def test_even_correctly_signed_malformed_update_refuses(change):
    p=opened();u=[update(p,"operator-a",**change),update(p,"operator-b"),update(p,"operator-c")]
    with pytest.raises(cv.ViewRefused):admit(p,u)

def test_duplicate_and_below_quorum_no_partial_admission():
    p=opened();a=update(p,"operator-a");b=update(p,"operator-b");c=update(p,"operator-c")
    with pytest.raises(cv.ViewRefused):admit(p,[a,b])
    with pytest.raises(cv.ViewRefused):admit(p,[a,a,b,c])
    with pytest.raises(cv.ViewRefused):admit(p,[a,b,c,update(p,"operator-a",sample_count=99)])

def test_pinned_round_model_expiry_and_tampering_refuse():
    p=opened();u=[update(p,n) for n in NAMES[:3]]
    for args in ({"round_pin":"ff"*32},{"expected_model_pin":"ff"*32},{"now":NOW-1},
                 {"now":NOW+61},{"roster_pin":"ff"*32},{"exclusions_pin":"ff"*32}):
        with pytest.raises(cv.ViewRefused):admit(p,u,**args)
    bad=json.loads(u[0]);bad["body"]["delta_q"][0]=999
    with pytest.raises(cv.ViewRefused):admit(p,[cv.canonical(bad),*u[1:]])

def test_roster_duplicate_role_and_reserved_keys_refuse():
    for mutation in ("duplicate","coordinator","reserved"):
        body=roster_doc()
        body["members"][0]["learning_key"]=public({"duplicate":"operator-b","coordinator":"coordinator","reserved":"reserved"}[mutation])
        rr=roster(body)
        with pytest.raises(cv.ViewRefused):f.genesis_state(rr,cv.sha(rr),exclusions(),cv.sha(exclusions()),now=NOW)
    body=roster_doc();body["members"][1]["operator_id"]="operator-a"
    rr=roster(body)
    with pytest.raises(cv.ViewRefused):f.genesis_state(rr,cv.sha(rr),exclusions(),cv.sha(exclusions()),now=NOW)

def test_signed_round_cannot_overlap_previous_training_window():
    p=opened();r=admit(p,[update(p,n) for n in NAMES[:3]])
    state=cv.canonical(r["state"]);p2=opened(NOW+300,2,state,p[0],nonce="78"*32)
    plan=deepcopy(p2[3]);plan["training_from"]=p[3]["training_until"]
    p2=(*p2[:2],sign_plan(plan),plan)
    with pytest.raises(cv.ViewRefused):admit(p2,[update(p2,n) for n in NAMES[:3]])
