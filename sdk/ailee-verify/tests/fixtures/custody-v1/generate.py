"""Optional fixture generator: run from repository root with PYTHONPATH=. and SDK dependencies installed. Public test key only."""
from pathlib import Path
from copy import deepcopy
import json, hashlib
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pilots.network import custodian as c

# Public test-only key and deterministic synthetic digests.
key=Ed25519PrivateKey.from_private_bytes(bytes([0x42])*32)
pub=key.public_key().public_bytes_raw().hex()
d=lambda s: hashlib.sha256(s.encode('ascii')).hexdigest()
w={"count":0,"head":c.ZERO32,"checkpoint_digest":d("genesis checkpoint"),"envelope_sha256":d("genesis witness envelope")}
a={"version":0,"count":0,"head":c.ZERO32,"checkpoint_digest":None,"package_sha256":None,"decision_sha256":None,"policy":d("local policy")}
record={"version":c.RECORD_VERSION,"custodian_id":"cust-fixture","custodian_pub_hex":pub,"run_id":d("run"),
        "peer_id":"a","history_id":"0123456789abcdef0123456789abcdef","trust_sha256":d("trust"),
        "policy_digest":d("policy"),"enrollment_digest":d("enrollment"), "config_sha256":d("config"),
        "config_generation":1,"peer_generation":1,"seq":1,"predecessor_digest":c.ZERO32,"transition":"enroll",
        "request_id":d("request 1"),"request_digest":d("request digest 1"),"prior_state_sha256":c.ZERO32,"new_state_sha256":c.ZERO32,
        "prior_witness_head":w,"new_witness_head":w,"prior_accepted_head":a,"new_accepted_head":a,
        "round":0,"attempts_consumed":0,"pending_intent_digest":None,"package_sha256":None,"decision_sha256":None,"reason_sha256":None}
receipts=[]
def emit(r):
    c._validate_record_shape(r)
    body={"version":c.RECEIPT_VERSION,"record":deepcopy(r),"record_digest":c._record_digest(r)}
    rec={**body,"signature":c._sign_ed(key,c._RECEIPT_DOMAIN,body)}
    assert c.verify_receipt(rec,expected_pub_hex=pub)==r
    if receipts:c._check_step_monotonic(receipts[-1]["record"],r)
    receipts.append(rec)
emit(record)
record=deepcopy(record)
record.update(seq=2,predecessor_digest=receipts[-1]["record_digest"],transition="state_sync",request_id=d("request 2"),request_digest=d("request digest 2"),new_state_sha256=d("state 2"))
emit(record)
record=deepcopy(record)
record.update(seq=3,predecessor_digest=receipts[-1]["record_digest"],transition="reserve_attempt",request_id=d("request 3"),request_digest=d("request digest 3"),prior_state_sha256=d("state 2"),new_state_sha256=d("state 3"),round=1,attempts_consumed=1)
emit(record)
dir=Path(__file__).resolve().parent
dir.mkdir(parents=True,exist_ok=True)
(dir/"chain.json").write_text(json.dumps(receipts,sort_keys=True,indent=2)+"\n")
pins={"custodian_key":pub,"custodian_id":record["custodian_id"],"run_id":record["run_id"],"peer_id":record["peer_id"],
      "enrollment_digest":record["enrollment_digest"],"retained_seq":1,"retained_digest":receipts[0]["record_digest"],
      "expected_head_seq":3,"expected_head_digest":receipts[-1]["record_digest"]}
(dir/"fixture-pins.json").write_text(json.dumps(pins,sort_keys=True,indent=2)+"\n")
print(json.dumps(pins,indent=2))
