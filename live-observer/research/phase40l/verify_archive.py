"""Independent replay of frozen continuity envelopes and qualification records.
Actual disk truth is separately exercised by verify_disk.py during qualification.
"""
import json
from pathlib import Path
from verify_disk import chain,parse_statement,raw,need,exact,sha,SCOPE,SUBJECT,PIN,KPIN,BOUNDARY
HERE=Path(__file__).resolve().parent
NAMES=['pre_switch_bad_source','post_switch_corruption_actual_rollback','clean_verified_switch','CRASH_BEFORE_SIGN','CRASH_MID_STATEMENT_TEMP','CRASH_AFTER_SIGN_BEFORE_CLEAR','CRASH_BEFORE_STAGE','CRASH_AFTER_STAGE','CRASH_AFTER_JOURNAL','CRASH_AFTER_SWITCH','CRASH_AFTER_VERIFY','CRASH_AFTER_CLEAR','rollback_failure_remains_quarantined']
OUT=['failed','recovered-degraded','switched','recovered-degraded','recovered-degraded','switched','recovered-degraded','recovered-degraded','recovered-degraded','recovered-degraded','recovered-degraded','switched','failed']
ACTIONS=['UNCHANGED_VERIFIED','ROLLED_BACK_VERIFIED','SWITCHED_VERIFIED','SWITCHED_VERIFIED','SWITCHED_VERIFIED','SWITCHED_VERIFIED','UNCHANGED_VERIFIED','UNCHANGED_VERIFIED','UNCHANGED_VERIFIED','ROLLED_BACK_VERIFIED','ROLLED_BACK_VERIFIED','SWITCHED_VERIFIED','QUARANTINED']
MUTATIONS=['actual_live_byte_changed_after_sign','deleted_intermediate_failure','resigned_split_subject','resigned_omitted_freshness','resigned_false_live_digest','self_consistent_resigned_inventory_lie','fabricated_unprotected_receipt','actual_signed_same_index_fork','unexpected_live_file','unexpected_live_symlink','truncated_log_tail']
def verify(q):
    need(q['schema']=='ailee-40l-signed-continuity-qualification-v1' and q['scope']==SCOPE and q['subject']==SUBJECT
         and q['source_40d_implementation_sha256']==PIN and q['source_40k_evidence_sha256']==KPIN
         and q['key_scope']=='PUBLIC_DETERMINISTIC_FIXTURE_ED25519','source or scope')
    exact(q['boundary'],BOUNDARY,'boundary')
    r=[(x['filename'],bytes.fromhex(x['statement'])) for x in q['statements']]
    parsed=chain(r,q['retained_head'],14)
    need([x['tx_id'] for x in parsed]==[f'tx-{i:04d}' for i in range(14)],'attempt inventory')
    for n,(case,b) in enumerate(zip(q['cases'],parsed[1:])):
        name=NAMES[n];kill=name.startswith('CRASH_')
        already=name=='CRASH_AFTER_SIGN_BEFORE_CLEAR';cleared=name=='CRASH_AFTER_CLEAR'
        recovery='ALREADY_SIGNED_CLEARED' if already else 'NO_PENDING_SIGNED_TRANSACTION' if cleared else 'RECOVERED_AND_SIGNED' if kill else None
        expected=dict(case=name,outcome=OUT[n],disk_action=ACTIONS[n],interrupted=kill and not (already or cleared),
                      orphan_tmp_removed=name=='CRASH_MID_STATEMENT_TEMP',actual_child_returncode=-9 if kill else None,
                      pending_at_exit=not cleared if kill else None,fresh_recovery_status=recovery,signed_once_after_reopen=already or cleared,
                      quarantined=n==12,actual_disk_verifier=dict(signed_entries=n+2,head=sha(r[n+1][1]),
                      actual_live_inventory_sha256=b['recomputed_live']['inventory']['sha256'],quarantined=n==12,local_receipts_registered=0,external_execution_authorized=False))
        exact(case,expected,'incorrect on-disk/interrupt case inventory')
        need(b['outcome']==OUT[n] and b['disk_action']==ACTIONS[n] and b['interrupted']==expected['interrupted'],'statement outcome mismatch')
    need(len(q['cases'])==13,'case count')
    exact(q['terminal_independent_disk'],q['cases'][-1]['actual_disk_verifier'],'terminal disk report')
    exact(q['negative_disk_log_mutations'],MUTATIONS,'mutation inventory')
    need(q['bare_statement_digest_invariant_under_receipt_attachment'] is True,'bare statement linkage')
    f=q['fork_evidence'];a,b=parse_statement(bytes.fromhex(f['first_statement'])),parse_statement(bytes.fromhex(f['second_statement']))
    need(f['index']==14 and a['sequence']==b['sequence']==14 and a['prev_event']==b['prev_event'] and a['tx_id']!=b['tx_id']
         and bytes.fromhex(f['first_statement'])==r[-1][1],'contradictory signed fork not preserved')
    exact(q['counts'],dict(attempts=13,signed_entries=14,sigkill_children=9,mock_ts_unavailable=13,registered_receipts=0,blocked_pending_new_writer_attempts=8,mutation_rejections=11),'counts')
    exact(q['limitations'],dict(power_loss_qualified=False,production_identity_provisioned=False,network_registration_attempted=False,
                                independent_retained_head_required=True,key_rotation_qualified_here=False,quarantine_exit_qualified_here=False),'limitations')
    return dict(schema='ailee-40l-independent-archive-replay-v1',scope=SCOPE,**q['counts'],verified_bare_signed_entries=14,
                verified_same_index_signed_conflict_pair=True,terminal_quarantine_visible=True,physical_power_loss_qualified=False)
def run():
    q=json.loads((HERE/'qualification.json').read_bytes());r=verify(q);return r
if __name__=='__main__':print(raw(run()).decode(),end='')
