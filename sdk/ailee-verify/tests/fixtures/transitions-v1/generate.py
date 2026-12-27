"""Rebuild the captured public trace. Run under the v48 Python test environment.

The source preserves the original signatures, public enrollment, witness, row
and scheduler observations. There is no signing capability here.
"""
import hashlib
import json
import sys
from pathlib import Path
from pilots.network import custodian as c

source = Path(__file__).with_name("observations.json")
obs = json.loads(source.read_bytes())
enrollment = obs["enrollment"]
inventory = enrollment["inventory"]
peer = inventory["topology"]["peers"][0]
w = c._verify_witness_envelope(peer, bytes.fromhex(obs["signed"]))
head = c._witness_head(bytes.fromhex(obs["signed"]), w)
target = obs["target"]
run = enrollment["run_id"]
pid = peer["peer_id"]
sha = lambda b: hashlib.sha256(b).hexdigest()
approval = sha(c.c.encode_canonical_json(inventory))
assert approval == enrollment["approval_sha256"]
eid = c._dom_sha(c._ENROLL_DOMAIN, enrollment)
row = dict(version=0, count=0, head=c.ZERO32, checkpoint="", checkpoint_digest=None,
           policy=c.c._expected_local_policy_sha(peer), package=None, decision=None)
s = dict(version="ailee-local-pull-state/1", peer=pid, run_id=run,
         approval=approval, config_sha256=inventory["config_sha256"],
         config_generation=inventory["generation"], generation=peer["generation"],
         enabled=True, revision=0, round=0, selected=None, cursor="", phase="idle",
         intent=None, attempts=0, remaining={}, exhausted=0, hold=None, accepted=row,
         signed=obs["signed"], signed_count=head["count"], signed_digest=head["checkpoint_digest"],
         retained=[], audit=[], controls=[], eligible_ns=0, deadline_ns=0)
receipts, snapshots = [], []
prior = prev = c.ZERO32
accepted = c._accepted_from_row(row)
labels = ("enroll", "state_sync", "disable", "reenable", "state_sync", "reserve_attempt",
          "reserve_attempt", "intent", "state_sync", "state_sync", "commit_complete")
for i, label in enumerate(labels):
    s["revision"] = i
    reason = None
    if i in (2, 3):
        control = obs["controls"][i-2]
        reason = c.reason_digest(control["reason"])
        s["controls"].append(control)
        s.update(enabled=i == 3, generation=control["generation"])
    if i in (4, 9):
        n = 1 + inventory["topology"]["max_retries"] if i == 4 else 0
        s.update(round=s["round"]+1, phase="poll" if i == 4 else "recover", errors=[],
                 deadline_ns=obs["deadlines"][i == 9], remaining=dict(index=n, package=n))
    if i in (5, 6):
        s["attempts"] += 1
        s["remaining"]["index" if i == 5 else "package"] -= 1
        if i == 6:
            s["selected"] = target["package"]
    if i == 7:
        s.update(intent=dict(digest=target["package"], target=target),
                 phase="commit", retained=[target["package"]])
    if i == 10:
        s.update(accepted=target, cursor=target["package"], intent=None)
    if i in (8, 10):
        s["audit"].append(dict(attempts=2, decision=s["accepted"]["decision"], error=None,
            generation=s["generation"], retries=[], round=s["round"], selected=s["selected"],
            signed_digest=head["checkpoint_digest"], status=obs["status"][i == 10],
            version=s["accepted"]["version"]))
        s.update(eligible_ns=obs["eligible"][i == 10], phase="idle")
    pkg = target["package"] if i in (7, 10) else None
    decision = target["decision"] if pkg else None
    if i:
        raw = c.c.encode_canonical_json(s)
        snapshots.append(raw.decode("ascii"))
        new = sha(raw)
        request = c._state_request_digest(transition=label, expected_seq=i,
            expected_record_digest=prev, old_state_sha256=prior, new_state_sha256=new,
            package_sha256=pkg, decision_sha256=decision, reason_sha256=reason)
    else:
        new = c.ZERO32
        request = c._dom_sha(c._REQUEST_DOMAIN, dict(enrollment_digest=eid, peer_id=pid, w_head=head))
    record = dict(version=c.RECORD_VERSION, run_id=run, peer_id=pid,
        custodian_id=enrollment["custodian_id"], custodian_pub_hex=enrollment["custodian_pub_hex"],
        history_id=peer["history_id"], trust_sha256=peer["trust_sha256"],
        policy_digest=peer["policy_digest"], enrollment_digest=eid,
        config_sha256=s["config_sha256"], config_generation=s["config_generation"],
        peer_generation=s["generation"], seq=i+1, predecessor_digest=prev, transition=label,
        request_id=c.make_request_id(run,pid,label,i,new), request_digest=request,
        prior_state_sha256=prior, new_state_sha256=new, prior_witness_head=head,
        new_witness_head=head, prior_accepted_head=accepted,
        new_accepted_head=c._accepted_from_row(s["accepted"]), round=s["round"],
        attempts_consumed=s["attempts"], pending_intent_digest=c.intent_digest(s["intent"]),
        package_sha256=pkg, decision_sha256=decision, reason_sha256=reason)
    prior, prev, accepted = new, c._record_digest(record), record["new_accepted_head"]
    rec = dict(version=c.RECEIPT_VERSION,record=record,record_digest=prev,signature=obs["signatures"][i])
    c.verify_receipt(rec, expected_pub_hex=enrollment["custodian_pub_hex"])
    receipts.append(rec)

out = Path(sys.argv[1])
out.mkdir()
(out/"evidence.json").write_bytes(c._canon(dict(version="ailee-custody-transitions/1",
    enrollment=enrollment, receipts=receipts, snapshots=snapshots)))
pins = dict(custodian_key=enrollment["custodian_pub_hex"], custodian_id=enrollment["custodian_id"],
    run_id=run, peer_id=pid, enrollment_digest=eid, retained_seq=1,
    retained_digest=receipts[0]["record_digest"], expected_head_seq=len(receipts),
    expected_head_digest=prev, target_sha256=sha(c._canon(target)))
(out/"pins.json").write_text(json.dumps(pins,indent=2)+"\n")
