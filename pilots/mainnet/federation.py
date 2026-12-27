"""V50K: independently pinned, signed federated learning admission.

Fixed synthetic cohort, one bounded update per operator per closed round.
No model training, aggregation, activation, runtime writes, Bitcoin authority
or assumption that signatures prove honest data or physical independence.
"""
from dataclasses import dataclass
from hashlib import sha256
import socket
import struct
import time

from . import chain_view as cv, administration as ad

MAX_TIME=(1<<63)-1
MAX_ROUNDS=1024
MAX_MEMBERS=32
MAX_ROSTER=32_768
MAX_STATE=16_384
MAX_ROUND=8192
MAX_UPDATE=4096
MAX_EXCLUSIONS=16_384
MAX_DELTA=1_000_000
MAX_SAMPLES=10_000
MAX_WINDOW=86_400
MAX_ROUND_DURATION=600
MAX_CLOSE_DELAY=60
ZERO="0"*64

FEATURE_SPEC={"version":"ailee-anchor-learning-features/1",
              "coefficient_order":["intercept","hour_fee","fee_trend","mempool_pressure",
                                   "confirmation_delay","connectivity_outage_fraction"],
              "delta_scale":1_000_000,"dimensions":6,"purpose":"fee_window_advisory_only"}
FEATURE_SPEC_SHA256=cv.sha(cv.canonical(FEATURE_SPEC))
ROSTER_SIGN_DOMAIN=b"ailee-federation-roster-1/registrar\0"
ROSTER_MEMBER_DOMAIN=b"ailee-federation-roster-1/member-consent\0"
ROUND_SIGN_DOMAIN=b"ailee-federation-round-1/coordinator\0"
UPDATE_SIGN_DOMAIN=b"ailee-federation-update-1/learning\0"
UPDATE_BODY_DOMAIN=b"ailee-federation-update-1/body\0"
RECEIPT_DOMAIN=b"ailee-federation-receipt-1/body\0"

ROSTER_ENV={"version","body","registrar_signature","member_signatures"}
ROSTER_BODY={"version","profile","federation_id","generation","valid_from","valid_until",
             "feature_spec_sha256","excluded_keys_sha256","registrar_key","coordinator_key",
             "minimum_contributors","members"}
ROSTER_MEMBER={"operator_id","learning_key"}
STATE_FIELDS={"version","profile","federation_id","roster_sha256","round_number","head",
              "last_round_sha256","last_closed_at","last_training_until","operators"}
CURSOR_FIELDS={"sequence","head"}
ROUND_ENV={"version","body","coordinator_signature"}
ROUND_BODY={"version","federation_id","roster_sha256","round_number","request_nonce",
            "previous_state_sha256","baseline_model_sha256","feature_spec_sha256","training_from",
            "training_until","opens_at","closes_at","max_abs_delta","max_samples"}
UPDATE_ENV={"version","body","learning_signature"}
UPDATE_BODY={"version","operator_id","round_sha256","sequence","previous_update_digest",
             "issued_at","sample_count","delta_q"}


def need(ok,code):cv.require(ok,code)

def fields(obj,expected,code):
    need(type(obj) is dict and obj.keys()==expected,code)

def pin(raw,expected,limit,code):
    need(type(raw) is bytes and 0<len(raw)<=limit and ad.digest_pin(expected) and cv.sha(raw)==expected,code)

def digest(domain,body):
    return sha256(domain+cv.canonical(body)).hexdigest()


def load_roster(raw,roster_pin,exclude_raw,exclude_pin,now):
    need(cv.strict_int(now,0,MAX_TIME),"ERR_FED_TIME")
    pin(exclude_raw,exclude_pin,MAX_EXCLUSIONS,"ERR_FED_EXCLUSIONS_PIN")
    exclusions=cv.closed(exclude_raw,MAX_EXCLUSIONS,{"version","keys"})
    excluded=exclusions["keys"]
    need(exclusions["version"]=="ailee-federation-key-exclusions/1" and type(excluded) is list
         and 1<=len(excluded)<=128 and all(type(x) is str for x in excluded)
         and excluded==sorted(set(excluded)),"ERR_FED_EXCLUSIONS")
    for k in excluded:ad.public_key(k)
    pin(raw,roster_pin,MAX_ROSTER,"ERR_FED_ROSTER_PIN")
    env=cv.closed(raw,MAX_ROSTER,ROSTER_ENV)
    body=env["body"];fields(body,ROSTER_BODY,"ERR_FED_ROSTER")
    need(env["version"]=="ailee-federation-roster/1" and body["version"]=="ailee-federation-roster-body/1"
         and body["profile"]=="synthetic_qualification" and ad.digest_pin(body["federation_id"])
         and cv.strict_int(body["generation"],1,MAX_ROUNDS) and body["feature_spec_sha256"]==FEATURE_SPEC_SHA256
         and body["excluded_keys_sha256"]==exclude_pin,"ERR_FED_ROSTER_SCOPE")
    start,end=body["valid_from"],body["valid_until"]
    need(cv.strict_int(start,0,now) and cv.strict_int(end,now,MAX_TIME)
         and 0<end-start<=31*MAX_WINDOW,"ERR_FED_ROSTER_TIME")
    members=body["members"];consents=env["member_signatures"]
    need(type(members) is list and 3<=len(members)<=MAX_MEMBERS and type(consents) is list
         and len(consents)==len(members) and cv.strict_int(body["minimum_contributors"],3,len(members)),
         "ERR_FED_COHORT")
    role_keys=[body["registrar_key"],body["coordinator_key"]]
    registrar=ad.public_key(role_keys[0]);coordinator=ad.public_key(role_keys[1])
    keys={};last=""
    for member,consent in zip(members,consents,strict=True):
        fields(member,ROSTER_MEMBER,"ERR_FED_MEMBER")
        fields(consent,{"operator_id","signature"},"ERR_FED_MEMBER_CONSENT")
        who=member["operator_id"]
        need(cv.source_id(who) and who>last and consent["operator_id"]==who,"ERR_FED_MEMBER_ORDER")
        k=member["learning_key"];key=ad.public_key(k)
        keys[who]=key;role_keys.append(k);last=who
        ad.verify_sig(key,consent["signature"],ROSTER_MEMBER_DOMAIN,body)
    need(len(set(role_keys))==len(role_keys) and not set(role_keys).intersection(excluded),
         "ERR_FED_ROLE_KEY_REUSE")
    ad.verify_sig(registrar,env["registrar_signature"],ROSTER_SIGN_DOMAIN,body)
    return body,keys,coordinator


def initial(roster,roster_pin):
    return {"version":"ailee-federation-state/1","profile":"synthetic_qualification",
            "federation_id":roster["federation_id"],"roster_sha256":roster_pin,"round_number":0,
            "head":ZERO,"last_round_sha256":ZERO,"last_closed_at":0,"last_training_until":0,
            "operators":{m["operator_id"]:{"sequence":0,"head":ZERO} for m in roster["members"]}}


def genesis_state(roster_raw,roster_pin,exclusions_raw,exclusions_pin,*,now):
    roster,_,_=load_roster(roster_raw,roster_pin,exclusions_raw,exclusions_pin,now)
    return cv.canonical(initial(roster,roster_pin))


def load_state(raw,state_pin,roster,roster_pin):
    pin(raw,state_pin,MAX_STATE,"ERR_FED_STATE_PIN")
    st=cv.closed(raw,MAX_STATE,STATE_FIELDS)
    expected=initial(roster,roster_pin)
    need(all(st[k]==expected[k] for k in ("version","profile","federation_id","roster_sha256"))
         and cv.strict_int(st["round_number"],0,MAX_ROUNDS),"ERR_FED_STATE_SCOPE")
    if st["round_number"]==0:
        need(raw==cv.canonical(expected),"ERR_FED_GENESIS_STATE")
        return st
    need(ad.digest_pin(st["head"]) and ad.digest_pin(st["last_round_sha256"])
         and cv.strict_int(st["last_training_until"],roster["valid_from"],roster["valid_until"])
         and cv.strict_int(st["last_closed_at"],st["last_training_until"]+1,roster["valid_until"]),
         "ERR_FED_STATE_CURSOR")
    fields(st["operators"],set(expected["operators"]),"ERR_FED_STATE_OPERATORS")
    for cur in st["operators"].values():
        fields(cur,CURSOR_FIELDS,"ERR_FED_OPERATOR_CURSOR")
        n=cur["sequence"]
        need(cv.strict_int(n,0,st["round_number"])
             and (cur["head"]==ZERO if n==0 else ad.digest_pin(cur["head"])),"ERR_FED_OPERATOR_CURSOR")
    need(sum(c["sequence"] for c in st["operators"].values()) >=
         st["round_number"] * roster["minimum_contributors"], "ERR_FED_STATE_QUORUM")
    return st


def load_round(raw,round_pin,roster,roster_pin,prior,prior_pin,coordinator,model_pin,now):
    pin(raw,round_pin,MAX_ROUND,"ERR_FED_ROUND_PIN")
    env=cv.closed(raw,MAX_ROUND,ROUND_ENV);r=env["body"];fields(r,ROUND_BODY,"ERR_FED_ROUND_SCHEMA")
    need(env["version"]=="ailee-federation-round/1" and r["version"]=="ailee-federation-round-body/1"
         and r["federation_id"]==roster["federation_id"] and r["roster_sha256"]==roster_pin
         and r["previous_state_sha256"]==prior_pin and ad.digest_pin(r["request_nonce"])
         and cv.strict_int(r["round_number"],prior["round_number"]+1,MAX_ROUNDS)
         and r["round_number"]==prior["round_number"]+1 and ad.digest_pin(model_pin)
         and r["baseline_model_sha256"]==model_pin and r["feature_spec_sha256"]==FEATURE_SPEC_SHA256,
         "ERR_FED_ROUND_SCOPE")
    a,b,open_at,close_at=(r[k] for k in ("training_from","training_until","opens_at","closes_at"))
    need(cv.strict_int(a,max(roster["valid_from"],prior["last_training_until"]+1),roster["valid_until"])
         and cv.strict_int(b,a+1,min(a+MAX_WINDOW,roster["valid_until"]))
         and cv.strict_int(open_at,max(b+1,prior["last_closed_at"]+1),roster["valid_until"])
         and cv.strict_int(close_at,open_at+1,min(open_at+MAX_ROUND_DURATION,roster["valid_until"]))
         and cv.strict_int(now,close_at,min(close_at+MAX_CLOSE_DELAY,roster["valid_until"])),
         "ERR_FED_ROUND_TIME")
    need(cv.strict_int(r["max_abs_delta"],1,MAX_DELTA) and cv.strict_int(r["max_samples"],1,MAX_SAMPLES),
         "ERR_FED_ROUND_BOUNDS")
    ad.verify_sig(coordinator,env["coordinator_signature"],ROUND_SIGN_DOMAIN,r)
    return r


def verify_update(raw,round_pin,round_body,keys,prior):
    env=cv.closed(raw,MAX_UPDATE,UPDATE_ENV);u=env["body"];fields(u,UPDATE_BODY,"ERR_FED_UPDATE_SCHEMA")
    who=u["operator_id"]
    need(env["version"]=="ailee-federation-update/1" and u["version"]=="ailee-federation-update-body/1"
         and cv.source_id(who) and who in keys and u["round_sha256"]==round_pin,"ERR_FED_UPDATE_SCOPE")
    cur=prior["operators"][who]
    need(cv.strict_int(u["sequence"],cur["sequence"]+1,cur["sequence"]+1)
         and u["previous_update_digest"]==cur["head"],"ERR_FED_UPDATE_CURSOR")
    need(cv.strict_int(u["issued_at"],round_body["opens_at"],round_body["closes_at"])
         and cv.strict_int(u["sample_count"],1,round_body["max_samples"]),"ERR_FED_UPDATE_TIME_COUNT")
    delta=u["delta_q"];cap=round_body["max_abs_delta"]
    need(type(delta) is list and len(delta)==6 and all(cv.strict_int(x,-cap,cap) for x in delta),"ERR_FED_DELTA")
    ad.verify_sig(keys[who],env["learning_signature"],UPDATE_SIGN_DOMAIN,u)
    return {"operator_id":who,"sequence":u["sequence"],"body_digest":digest(UPDATE_BODY_DOMAIN,u),
            "envelope_sha256":cv.sha(raw),"sample_count":u["sample_count"],"delta_q":list(delta)}


def admit_round(roster_raw,prior_state_raw,round_raw,updates,*,roster_pin,exclusions_raw,exclusions_pin,
                prior_state_pin,round_pin,expected_model_pin,now):
    roster,keys,coordinator=load_roster(roster_raw,roster_pin,exclusions_raw,exclusions_pin,now)
    prior=load_state(prior_state_raw,prior_state_pin,roster,roster_pin)
    return _admit(roster, keys, coordinator, roster_pin, prior, prior_state_pin, round_raw,
                  round_pin, expected_model_pin, updates, now)


def _admit(roster, keys, coordinator, roster_pin, prior, prior_state_pin, round_raw,
           round_pin, expected_model_pin, updates, now, previous_ready=None):
    r=load_round(round_raw,round_pin,roster,roster_pin,prior,prior_state_pin,coordinator,expected_model_pin,now)
    if previous_ready is not None:
        need(r["opens_at"] > previous_ready, "ERR_FED_ROUND_NOT_READY")
    need(type(updates) is list and roster["minimum_contributors"]<=len(updates)<=len(keys),"ERR_FED_QUORUM")
    accepted={}
    for raw in updates:
        a=verify_update(raw,round_pin,r,keys,prior);who=a["operator_id"]
        need(who not in accepted,"ERR_FED_DUPLICATE_UPDATE")
        accepted[who]=a
    accepted=[accepted[k] for k in sorted(accepted)]
    receipt={"version":"ailee-federation-admission-receipt/1","federation_id":roster["federation_id"],
             "roster_sha256":roster_pin,"round_number":r["round_number"],"round_sha256":round_pin,
             "prior_state_sha256":prior_state_pin,"previous_receipt_head":prior["head"],
             "baseline_model_sha256":expected_model_pin,
             "accepted":[{k:a[k] for k in ("operator_id","sequence","body_digest")} for a in accepted]}
    head=digest(RECEIPT_DOMAIN,receipt)
    operators={k:dict(v) for k,v in prior["operators"].items()}
    for a in accepted:operators[a["operator_id"]]={"sequence":a["sequence"],"head":a["body_digest"]}
    state={**prior,"round_number":r["round_number"],"head":head,"last_round_sha256":round_pin,
           "last_closed_at":r["closes_at"],"last_training_until":r["training_until"],"operators":operators}
    return {"version":"ailee-federation-admission-result/1","status":"round_admitted","qualification_only":True,
            "receipt":receipt,"receipt_head":head,"state":state,"state_sha256":cv.sha(cv.canonical(state)),
            "admitted_operator_count":len(accepted),"claimed_sample_count":sum(a["sample_count"] for a in accepted),
            "accepted":accepted,"equal_operator_weight_required":True,"training_data_verified":False,
            "physical_host_control_verified":False,"real_independent_administration_verified":False,
            "global_non_equivocation_proven":False,"durable_rollback_resistance_proven":False,
            "model_activated":False,"execution_authorized":False,"broadcast_authorized":False,
            "transaction_created":False,"settlement_verified":False}


@dataclass(frozen=True)
class RoundMaterial:
    raw: bytes
    pin: str
    model_pin: str
    closed_at: int
    updates: list


def replay_rounds(roster_raw,roster_pin,exclusions_raw,exclusions_pin,rounds,terminal_state_pin):
    """Full replay from the independently pinned roster to the selected head.

    Historical clock/model/round pins are selected by the caller, not by a
    publisher's cached positive report. Incremental admit_round separately
    supports receiver-retained state; storage CAS is outside this pure gate.
    """
    need(type(rounds) is list and 1<=len(rounds)<=MAX_ROUNDS and ad.digest_pin(terminal_state_pin),
         "ERR_FED_HISTORY")
    total=0
    for item in rounds:
        need(type(item) is RoundMaterial and type(item.raw) is bytes and 0<len(item.raw)<=MAX_ROUND
             and type(item.updates) is list and 1<=len(item.updates)<=MAX_MEMBERS
             and all(type(u) is bytes and 0<len(u)<=MAX_UPDATE for u in item.updates),"ERR_FED_HISTORY_SIZE")
        total+=len(item.raw)+sum(map(len,item.updates))
        need(total<=16*1024*1024,"ERR_FED_HISTORY_SIZE")
    # The roster is immutable over this request. Each signed round still
    # checks its own time policy, roster validity, cursor and model pin.
    roster, keys, coordinator = load_roster(roster_raw, roster_pin, exclusions_raw,
                                            exclusions_pin, rounds[0].closed_at)
    state = initial(roster, roster_pin)
    state_pin = cv.sha(cv.canonical(state))
    heads=[]
    previous_ready = None
    for item in rounds:
        need(cv.strict_int(item.closed_at, roster["valid_from"], roster["valid_until"]), "ERR_FED_TIME")
        result = _admit(roster, keys, coordinator, roster_pin, state, state_pin, item.raw,
                        item.pin, item.model_pin, item.updates, item.closed_at, previous_ready)
        previous_ready = item.closed_at
        state, state_pin = result["state"], result["state_sha256"]
        heads.append(result["receipt_head"])
    need(state_pin==terminal_state_pin,"ERR_FED_TERMINAL_STATE_PIN")
    return {**result,"replayed_rounds":len(rounds),"receipt_heads":heads}


def frame_update(raw):
    need(type(raw) is bytes and 0<len(raw)<=MAX_UPDATE,"ERR_FED_FRAME_SIZE")
    return struct.pack(">I",len(raw))+raw


def read_update(sock,deadline):
    """Bounded transport on an already supplied connected socket; no listener."""
    need(type(deadline) in (int,float) and deadline-time.monotonic()>0 and deadline-time.monotonic()<=60,
         "ERR_FED_FRAME_DEADLINE")
    previous=sock.gettimeout()
    def exact(n):
        data=bytearray()
        while len(data)<n:
            elapsed=deadline-time.monotonic()
            need(elapsed>0,"ERR_FED_FRAME_DEADLINE")
            sock.settimeout(elapsed)
            try:chunk=sock.recv(n-len(data))
            except (TimeoutError,OSError):raise cv.ViewRefused("ERR_FED_FRAME_IO") from None
            need(bool(chunk),"ERR_FED_FRAME_TRUNCATED")
            data.extend(chunk)
        return bytes(data)
    try:
        n=struct.unpack(">I",exact(4))[0]
        need(0<n<=MAX_UPDATE,"ERR_FED_FRAME_SIZE")
        data=exact(n)
        need(time.monotonic()<=deadline,"ERR_FED_FRAME_DEADLINE")
        return data
    finally:sock.settimeout(previous)


def compare_updates(roster_raw,prior_state_raw,round_raw,first,second,*,roster_pin,exclusions_raw,exclusions_pin,
                    prior_state_pin,round_pin,expected_model_pin,now):
    """Only conflicting valid signed bodies at one admitted scope/cursor count."""
    roster,keys,coordinator=load_roster(roster_raw,roster_pin,exclusions_raw,exclusions_pin,now)
    prior=load_state(prior_state_raw,prior_state_pin,roster,roster_pin)
    r=load_round(round_raw,round_pin,roster,roster_pin,prior,prior_state_pin,coordinator,expected_model_pin,now)
    a=verify_update(first,round_pin,r,keys,prior);b=verify_update(second,round_pin,r,keys,prior)
    conflict=(a["operator_id"]==b["operator_id"] and a["sequence"]==b["sequence"]
              and a["body_digest"]!=b["body_digest"])
    return {"version":"ailee-federation-conflict-result/1","equivocation_detected":conflict,
            "operator_id":a["operator_id"] if conflict else None,"round_sha256":round_pin,
            "first_body_digest":a["body_digest"],"second_body_digest":b["body_digest"],
            "first_envelope_sha256":a["envelope_sha256"],"second_envelope_sha256":b["envelope_sha256"],
            "training_data_verified":False,"global_non_equivocation_proven":False,
            "model_activated":False,"execution_authorized":False}
