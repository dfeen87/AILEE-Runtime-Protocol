"""Independent Python/OpenSSL replay of the frozen producer/witness journal."""
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

HERE=Path(__file__).resolve().parent
PIN="7a549cd7d57252b6866e304a07f071cbaa503ae7450517e1a6dfdf8ab01eca46"
SCOPE="OFFLINE_AUTHENTICATED_PRODUCER_CONTINUITY_LAB_ONLY"
BOUNDARY=dict(external_execution_authorized=False,bitcoin_settlement=False,vcp_authorized=False,physical_execution_attested=False)
KEYS={
"authority":"302a300506032b65700321004f5965595c088941f12d6cdf8554df2b90da27ab6668d3bcbf75bfe7ef132224",
"producer_a":"302a300506032b6570032100820ebdecb18cb9b519d94fa52576fb96e5e17f38d756b05ddcdd40f75ca02473",
"producer_b":"302a300506032b6570032100979aeab23b61044408a6b73a6da1c3ecf208738740dd07973588cd68ef09c463",
"witness":"302a300506032b657003210001fa79342a375aaa4e9d77dea4e13c1b43ded9c0908ef3bca1f9c0d52341500e"}
def need(x,m):
    if not x:raise ValueError(m)
def raw(x):return (json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()
def dh(x):return hashlib.sha256(x).hexdigest()
def sha(x):return dh(raw(x))
def exact(a,b,m):need(raw(a)==raw(b),m)
def sig(e,schema,key,expected):
    need(set(e)=={"schema","body","signature"} and e["schema"]==schema,"signed envelope shape")
    exact(e["body"],expected,"semantic body mismatch")
    with tempfile.TemporaryDirectory() as d:
        p=Path(d);(p/"pub.der").write_bytes(bytes.fromhex(key));(p/"input").write_bytes(raw({"schema":schema,"body":expected}));(p/"sig").write_bytes(bytes.fromhex(e["signature"]))
        r=subprocess.run(["openssl","pkeyutl","-verify","-pubin","-keyform","DER","-inkey",str(p/"pub.der"),"-rawin","-in",str(p/"input"),"-sigfile",str(p/"sig")],capture_output=True,timeout=5)
        need(r.returncode==0,"invalid signature")
NAMES=['wrong_producer_key','wrong_policy','wrong_parent','wrong_initial_epoch','skipped_run_number','false_evidence_digest','signed_false_authority','invalid_logical_time','tampered_producer_signature','wrong_retained_checkpoint','first_process_run','witness_reopen_retained_checkpoint','exact_producer_replay','authoritative_run_reuse_evidence','signed_fork_enters_hold','hold_survives_witness_restart','next_run_blocked_while_held','compromised_old_producer_cannot_authorize_recovery','wrong_new_key_possession','recovery_wrong_held_checkpoint','recovery_wrong_fork_digest','recovery_skipped_epoch','recovery_stale_time','recovery_false_authority','independent_authority_and_new_key_recover','recovery_replay','retired_producer_key_after_rotation','stale_epoch_after_rotation','run_without_recovery_checkpoint','already_consumed_evidence_after_recovery','second_process_after_rotation','final_reopened_witness','second_run_replay','valid_witness_signature_false_semantics','actual_database_rollback_detected_by_retained_anchor','old_database_with_old_anchor_is_indistinguishable']
SPECIAL={'first_process_run':'RUN_ACCEPTED_LOCAL_EVIDENCE_ONLY','second_process_after_rotation':'RUN_ACCEPTED_LOCAL_EVIDENCE_ONLY','signed_fork_enters_hold':'HOLD_SIGNED_RUN_FORK','independent_authority_and_new_key_recover':'GOVERNED_RECOVERY_ROTATED_NO_RUN','witness_reopen_retained_checkpoint':'VERIFIED_IDENTICAL_CHECKPOINT','hold_survives_witness_restart':'VERIFIED_IDENTICAL_CHECKPOINT','final_reopened_witness':'VERIFIED_IDENTICAL_CHECKPOINT','old_database_with_old_anchor_is_indistinguishable':'LIMITATION_CONFIRMED'}
def verify(q):
    source=(HERE.parent/'phase40h'/'qualification.json').read_bytes();need(dh(source)==PIN,'source pin')
    s=json.loads(source)
    evidence=[dict(scope='HISTORICAL_LOCAL_EVIDENCE_ONLY',source_40h_sha256=PIN,
                   statement_sha256=dh(bytes.fromhex(s['registered_statements'][i])),
                   transparent_sha256=dh(bytes.fromhex(s['transparent_statements'][i])),reported_height=h)
              for i,h in enumerate([981454,981455])]
    need(q['schema']=='ailee-40i-qualification-v1' and q['scope']==SCOPE and q['source_40h_sha256']==PIN and q['key_scope']=='FIXTURE_EVIDENCE_PLUS_FRESH_EPHEMERAL_KEYS_NO_DEPLOYMENT','scope')
    f=q['fixture_campaign']
    roles={k:dict(id=dh(bytes.fromhex(v)),public_spki=v) for k,v in KEYS.items()}
    p=dict(schema='ailee-40i-policy-v1',scope=SCOPE,roles=roles,source_sha256=PIN,initial_epoch=1,max_entries=32,max_runs=2,operator_rotation_only=True,authority_transfer=False)
    exact(f['policy'],p,'policy and keys')
    ph=sha(p);head=sha(dict(schema='ailee-40i-witness-genesis-v1',policy_sha256=ph))
    need(f['genesis']==head,'genesis')
    initial=head;state=dict(epoch=1,active_key=roles['producer_a']['id'],run_count=0,used_evidence=[],hold=False,hold_digest=None,clock=0)
    need(len(f['journal'])==4,'journal length')
    for i,e in enumerate(f['journal']):
        event=e['body']['event']
        if i in (0,1,3):
            role='producer_b' if i==3 else 'producer_a';clock=[1000,1100,0,1400][i]
            n=2 if i==3 else 1;prior=initial if i==1 else head;ev=evidence[0 if i==0 else 1]
            b=dict(scope=SCOPE,policy_sha256=ph,kind='RUN',producer_id='urn:ailee:lab:producer',producer_key_id=roles[role]['id'],epoch=state['epoch'],run_number=n,prior_checkpoint=prior,logical_ms=clock,evidence=ev,boundary=BOUNDARY)
            sig(event,'ailee-40i-producer-run-v1',KEYS[role],b)
            state['clock']=clock
            if i==1:
                state.update(hold=True,hold_digest=sha(event));verdict='HOLD_SIGNED_RUN_FORK'
            else:
                state['run_count']+=1;state['used_evidence'].append(ev['statement_sha256']);verdict='RUN_ACCEPTED_LOCAL_EVIDENCE_ONLY'
        else:
            need(event['schema']=='ailee-40i-governed-recovery-v1' and set(event)=={'schema','authority','new_producer'} and state['hold'],'recovery shape')
            b=dict(scope=SCOPE,policy_sha256=ph,kind='RECOVERY',prior_checkpoint=head,hold_digest=state['hold_digest'],
                   old_key_id=roles['producer_a']['id'],new_key_id=roles['producer_b']['id'],old_epoch=1,new_epoch=2,logical_ms=1300,boundary=BOUNDARY)
            sig(event['authority'],'ailee-40i-recovery-authority-v1',KEYS['authority'],b)
            sig(event['new_producer'],'ailee-40i-recovery-possession-v1',KEYS['producer_b'],b)
            state.update(epoch=2,active_key=roles['producer_b']['id'],hold=False,hold_digest=None,clock=1300)
            verdict='GOVERNED_RECOVERY_ROTATED_NO_RUN'
        body=dict(scope=SCOPE,policy_sha256=ph,sequence=i+1,previous_checkpoint=head,event=event,verdict=verdict,state=copy.deepcopy(state),boundary=BOUNDARY)
        sig(e,'ailee-40i-witness-checkpoint-v1',KEYS['witness'],body)
        head=sha(e)
        if i==0:need(f['first_checkpoint']==head,'first checkpoint')
        if i==2:need(f['recovery_checkpoint']==head,'recovery checkpoint')
    need(f['final_checkpoint']==head,'terminal checkpoint')
    exact(f['state'],state,'terminal state')
    expected_cases=[dict(name=n,observed=SPECIAL.get(n,'REJECTED_NO_CHECKPOINT_CHANGE')) for n in NAMES]
    exact(f['cases'],expected_cases,'case inventory')
    counts=dict(accepted_runs=2,rejected_attempts=28,held_forks=1,governed_recoveries=1,reopened_checkpoint_controls=3,limitation_controls=1)
    exact(f['counts'],counts,'fixture denominator')
    need(f['producer_child_processes']==3,'producer process inventory')
    exact(q['ephemeral_campaign'],dict(counts=counts,producer_child_processes=3,identical_outcomes=True,separately_generated_distinct_keys=True),'ephemeral outcome inventory')
    exact(q['limits'],dict(production_identity_provisioned=False,global_non_equivocation=False,independent_anchor_required=True,
         protects_against_all_keys_compromised=False,wall_clock_attested=False,physical_execution_attested=False,
         external_execution_authorized=False,bitcoin_settlement=False),'assurance limits')
    return dict(verified_witness_checkpoints=4,verified_producer_signatures=3,verified_recovery_signatures=2,fixture_case_inventory=len(NAMES),
                final_epoch=state['epoch'],final_run_count=state['run_count'])
def run():
    q=json.loads((HERE/'qualification.json').read_bytes());res=verify(q)
    def change_body(x,i,k,v):x['fixture_campaign']['journal'][i]['body'][k]=v
    tests=[
      ('forged_authority_key',lambda x:x['fixture_campaign']['policy']['roles']['authority'].update(public_spki=KEYS['producer_a'])),
      ('dropped_fork_checkpoint',lambda x:x['fixture_campaign']['journal'].pop(1)),
      ('false_fork_verdict',lambda x:change_body(x,1,'verdict','RUN_ACCEPTED_LOCAL_EVIDENCE_ONLY')),
      ('invalid_recovery_signature',lambda x:x['fixture_campaign']['journal'][2]['body']['event']['authority'].update(signature='0'*128)),
      ('wrong_producer_signature',lambda x:x['fixture_campaign']['journal'][3]['body']['event'].update(signature='0'*128)),
      ('wrong_prior_checkpoint',lambda x:change_body(x,3,'previous_checkpoint','0'*64)),
      ('false_final_checkpoint',lambda x:x['fixture_campaign'].update(final_checkpoint='0'*64)),
      ('false_final_epoch',lambda x:x['fixture_campaign']['state'].update(epoch=99)),
      ('false_production_identity',lambda x:x['limits'].update(production_identity_provisioned=True)),
      ('wrong_case_total',lambda x:x['fixture_campaign']['counts'].update(rejected_attempts=99))]
    rejected=[]
    for name,mutate in tests:
        bad=copy.deepcopy(q);mutate(bad)
        try:verify(bad)
        except (ValueError,KeyError,TypeError,IndexError):rejected.append(name)
        else:raise AssertionError(name+' accepted')
    return dict(schema='ailee-40i-independent-replay-v1',scope=SCOPE,**res,independent_evidence_mutations_rejected=rejected)
if __name__=='__main__':print(raw(run()).decode(),end='')
