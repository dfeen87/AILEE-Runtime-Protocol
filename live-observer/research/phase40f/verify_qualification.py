"""Independent 40F evidence reconciliation, not a second executing implementation."""
import copy
import hashlib
import json
from pathlib import Path
from collections import Counter

HERE=Path(__file__).resolve().parent

def canonical(x):return (json.dumps(x,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()
def sha(x):return hashlib.sha256(canonical(x)).hexdigest()
def need(condition,msg):
    if not condition:raise ValueError(msg)

EXPECTED=[
('baseline','BASELINE_RECORDED_NO_WORK'),('same_reported_tip','NO_NEW_REPORTED_BLOCK'),('first_direct_extension','ADMITTED_LOCAL_HASH_RECEIPT'),
('exact_duplicate','DUPLICATE_NO_WRITE'),('persistent_restart','UNCHANGED_VERIFIED_EXPORT'),('partial_source','DEFER_SOURCE_EVIDENCE'),
('direct_reported_parent_after_partial','ADMITTED_LOCAL_HASH_RECEIPT'),('unknown_ancestry','HOLD_UNKNOWN_REPORTED_ANCESTRY'),
('hold_survives_agreement','DEFER_GOVERNED_HOLD'),('wrong_journal_root','REJECTED_NO_WRITE'),('missing_ack','REJECTED_NO_WRITE'),
('explicit_rebaseline_gap','LOCAL_REBASELINED_NO_WORK'),('post_rebaseline_extension','ADMITTED_LOCAL_HASH_RECEIPT'),
('missing_bucket_hold','HOLD_OBSERVATION_GAP'),('gap_hold_persists','DEFER_GOVERNED_HOLD'),
('explicit_rebaseline_missing_slot','LOCAL_REBASELINED_NO_WORK'),('possible_reorg','HOLD_POSSIBLE_REORGANIZATION_OR_METADATA_CONFLICT'),
('reorg_hold_persists','DEFER_GOVERNED_HOLD'),('explicit_rebaseline_reorg','LOCAL_REBASELINED_NO_WORK'),
('extension_after_reorg_rebaseline','ADMITTED_LOCAL_HASH_RECEIPT'),('conflicting_observation_slot','HOLD_CONFLICTING_SLOT'),
('rebaseline_disputed_slot','REJECTED_NO_WRITE'),('new_agreement_while_held','DEFER_GOVERNED_HOLD'),
('explicit_rebaseline_after_conflict','LOCAL_REBASELINED_NO_WORK'),('next_direct_extension','ADMITTED_LOCAL_HASH_RECEIPT'),
('late_missing_slot_audit_only','REJECT_LATE_SLOT_NO_BACKFILL'),('stale_observation_no_work','DEFER_STALE'),
('fabricated_authority','REJECTED_NO_WRITE'),('false_reported_transition','REJECTED_NO_WRITE'),('future_observation','REJECTED_NO_WRITE')]
ACTUAL=['DEFER_SOURCE_EVIDENCE']*5+['BASELINE_RECORDED_NO_WORK','NO_NEW_REPORTED_BLOCK','DEFER_SOURCE_EVIDENCE','DEFER_SOURCE_EVIDENCE','ADMITTED_LOCAL_HASH_RECEIPT','ADMITTED_LOCAL_HASH_RECEIPT','HOLD_UNKNOWN_REPORTED_ANCESTRY']
NON_ENTRY={'DUPLICATE_NO_WRITE','UNCHANGED_VERIFIED_EXPORT','REJECTED_NO_WRITE'}
POLICY={'id':'AILEE_40F_LOCAL_HASH_ONLY_V1','scope':'OFFLINE_GOVERNED_REPORTED_BLOCK_REPLAY_ONLY',
        'allowed_action':'APPEND_LOCAL_HASH_RECEIPT','max_observation_age_ms':900000,'max_entries':512,'max_receipts':128}
PH=sha(POLICY)
BOUNDARY={'bitcoin_node_validated':False,'settlement':False,'external_execution_authorized':False,
          'producer_authenticated':False,'physical_execution_attested':False,'policy_scope':'LOCAL_HASH_RECEIPT_ONLY'}

def verify_journal(j,expected,heights):
    need(j['schema']=='ailee-40f-local-journal-export-v1' and j['scope']==POLICY['scope']
         and j['policy']==POLICY and j['policy_sha256']==PH and j['boundary']==BOUNDARY,'wrong policy or boundary')
    root=sha({'schema':'ailee-40f-journal-genesis-v1','policy_sha256':PH})
    work=sha({'schema':'ailee-40f-receipt-genesis-v1','policy_sha256':PH})
    entries=j['entries'];need(len(entries)==len(expected)<=512,'wrong journal count')
    nodes=[{'id':'local:policy:'+PH,'kind':'LOCAL_POLICY','policy':POLICY}];edges=[]
    priorhead=None;priorhold=False;previous_eval=0;receipts=[];seen=set()
    for n,(e,verdict) in enumerate(zip(entries,expected),1):
        p=e['payload'];need(e['entry_sha256']==sha(p) and p['sequence']==n and p['previous_hash']==root and p['decision']==verdict
                           and p['policy_sha256']==PH and p['scope']==POLICY['scope'] and p['boundary']==BOUNDARY,'false journal link or verdict')
        event=p['event'];t=event['evaluated_at_ms'];need(type(t) is int and t>=previous_eval and event['policy_sha256']==PH,'invalid evaluation clock')
        previous_eval=t;eid='local:event:'+e['entry_sha256']
        nodes.append({'id':eid,'kind':'LOCAL_JOURNAL_ENTRY','decision':verdict,'sequence':n})
        edges.append({'source':eid,'target':nodes[0]['id'],'type':'RECORDED_UNDER_LOCAL_POLICY'})
        if n>1:edges.append({'source':eid,'target':'local:event:'+root,'type':'FOLLOWS_LOCAL_JOURNAL_ENTRY'})
        if event['type']=='OBSERVATION':
            r=event['record'];obs=sha(r);need(obs not in seen,'duplicate record appended');seen.add(obs)
            rid='local:report:'+obs
            nodes.append({'id':rid,'kind':'REPORTED_OBSERVATION_DIGEST','scope':'THIRD_PARTY_REPORT_NOT_NODE_VALIDATION'})
            edges.append({'source':eid,'target':rid,'type':'RECORDS_CANDIDATE_REPORT'})
        else:
            need(event['type']=='LOCAL_REBASELINE' and event['expected_journal_root']==root and event['acknowledgement']=='ACKNOWLEDGE_REPORTED_DISCONTINUITY_LOCAL_REBASELINE_ONLY' and priorhold,'unbound rebaseline')
        receipt=p['receipt']
        if verdict=='ADMITTED_LOCAL_HASH_RECEIPT':
            need(event['type']=='OBSERVATION' and not priorhold and priorhead is not None,'unjustified local receipt')
            r=event['record'];a,b=r['reports'];block=a['block']
            need(a['ok'] is True and b['ok'] is True and block==b['block'] and r['agreement']=='TWO_SOURCES_AGREE'
                 and r['completed_at_ms']<=t and t-r['slot_ms']<=900000
                 and block['height']==priorhead['height']+1 and block['previous_hash']==priorhead['hash']
                 and p['state']['head']==block,'reported direct-parent criterion failed')
            need(receipt is not None,'missing receipt')
            expected_receipt={'schema':'ailee-40f-local-work-receipt-v1','policy_sha256':PH,'action':'APPEND_LOCAL_HASH_RECEIPT',
                              'previous_receipt_root':work,'reported_block_hash':block['hash'],'reported_height':block['height'],
                              'observation_sha256':obs,'prior_journal_root':root,'boundary':BOUNDARY}
            expected_receipt['receipt_sha256']=sha(expected_receipt)
            need(receipt==expected_receipt and all(x['reported_block_hash']!=block['hash'] for x in receipts),'receipt mismatch or repetition')
            rid='local:receipt:'+receipt['receipt_sha256'];nodes.append({'id':rid,'kind':'LOCAL_HASH_WORK_RECEIPT','receipt':receipt})
            edges.append({'source':rid,'target':eid,'type':'DERIVED_BY_LOCAL_POLICY'})
            if receipts:edges.append({'source':rid,'target':'local:receipt:'+work,'type':'FOLLOWS_LOCAL_WORK_RECEIPT'})
            receipts.append(receipt);work=receipt['receipt_sha256']
        else:need(receipt is None,'nonadmitted event received work')
        need(p['state']['receipt_root']==work and p['state']['receipt_count']==len(receipts),'false receipt state')
        if verdict.startswith('HOLD_'):need(p['state']['hold'] is True,'hold lost')
        if verdict=='LOCAL_REBASELINED_NO_WORK':need(p['state']['hold'] is False,'rebaseline did not clear hold')
        priorhead=p['state']['head'];priorhold=p['state']['hold'];root=e['entry_sha256']
    need(j['journal_root']==root and j['state']==entries[-1]['payload']['state'],'false final state')
    need([r['reported_height'] for r in receipts]==heights,'unexpected receipt heights')
    need(j['graph']=={'nodes':nodes,'edges':edges},'false graph expansion')
    return {'entries':len(entries),'receipts':len(receipts),'vertices':len(nodes),'edges':len(edges)}

def validate(q):
    need(q['schema']=='ailee-40f-qualification-v1' and q['scope']==POLICY['scope'] and q['policy_sha256']==PH,'wrong qualification')
    s=q['synthetic'];need(s['count']==len(EXPECTED)==len(s['checks']),'wrong count')
    need([(x['case'],x['expected']) for x in s['checks']]==EXPECTED and all(x['expected']==x['observed'] for x in s['checks']),'synthetic outcomes mismatch')
    synthetic=verify_journal(s['journal'],[v for _,v in EXPECTED if v not in NON_ENTRY],[101,102,106,107,108])
    a=q['genuine_report_replay'];prior=HERE.parent/'phase40d'
    raw=(prior/'candidate-state.json').read_bytes();cap=(prior/'candidate-capture.json').read_bytes()
    need(a['source_capture_sha256']==hashlib.sha256(cap).hexdigest() and a['raw_observation_sha256']==hashlib.sha256(raw).hexdigest()
         and a['mode']=='HISTORICAL_REPLAY_OF_FROZEN_GENUINE_THIRD_PARTY_REPORTS_NOT_LIVE_ACTIVATION','actual capture provenance mismatch')
    rows=list(reversed(json.loads(raw)['history']))
    need([e['payload']['event']['record'] for e in a['export']['entries']]==rows and all(e['payload']['event']['evaluated_at_ms']==r['completed_at_ms'] for e,r in zip(a['export']['entries'],rows)),'changed observed inputs')
    genuine=verify_journal(a['export'],ACTUAL,[981454,981455])
    need(a['export']['state']['hold_reason']=='HOLD_UNKNOWN_REPORTED_ANCESTRY','unknown ancestry not held')
    d=q['repeated_block_control'];need(d['expected']==d['observed']=='HOLD_DUPLICATE_BLOCK_RECEIPT','repeated block receipt not excluded')
    repeated=verify_journal(d['export'],['BASELINE_RECORDED_NO_WORK','ADMITTED_LOCAL_HASH_RECEIPT','HOLD_POSSIBLE_REORGANIZATION_OR_METADATA_CONFLICT','LOCAL_REBASELINED_NO_WORK','HOLD_DUPLICATE_BLOCK_RECEIPT'],[101])
    need(q['tamper_control']=={'case':'rehashed_false_settlement','expected':'REJECTED_SEMANTIC_REPLAY','observed':'REJECTED_SEMANTIC_REPLAY','subsequent_append':'REJECTED_NO_WRITE'},'false tamper result')
    return {'synthetic':synthetic,'genuine_report_replay':genuine,'repeated_block':repeated}

def main():
    q=json.loads((HERE/'qualification.json').read_text());r=validate(q);rejected=[]
    for m in ('missing_check','false_decision','false_authority_rehashed','duplicate_receipt','false_graph_edge','false_capture_pin','alter_real_report','false_hold','false_reported_count'):
        x=copy.deepcopy(q)
        if m=='missing_check':x['synthetic']['checks'].pop()
        elif m=='false_decision':x['synthetic']['checks'][0]['expected']=x['synthetic']['checks'][0]['observed']='ADMITTED_LOCAL_HASH_RECEIPT'
        elif m=='false_authority_rehashed':
            e=x['genuine_report_replay']['export']['entries'][-1];e['payload']['boundary']['external_execution_authorized']=True;e['entry_sha256']=sha(e['payload']);x['genuine_report_replay']['export']['journal_root']=e['entry_sha256']
        elif m=='duplicate_receipt':
            j=x['synthetic']['journal'];j['entries'][-1]['payload']['receipt']=next(e['payload']['receipt'] for e in j['entries'] if e['payload']['receipt'])
        elif m=='false_graph_edge':x['genuine_report_replay']['export']['graph']['edges'].append({'source':'bitcoin','target':'local:policy:'+PH,'type':'AUTHORIZED_BY'})
        elif m=='false_capture_pin':x['genuine_report_replay']['source_capture_sha256']='0'*64
        elif m=='alter_real_report':x['genuine_report_replay']['export']['entries'][0]['payload']['event']['record']['slot_ms']+=300000
        elif m=='false_hold':x['genuine_report_replay']['export']['state']['hold']=False
        elif m=='false_reported_count':x['synthetic']['count']=999
        try:validate(x)
        except (ValueError,KeyError,TypeError,IndexError):rejected.append(m)
        else:raise AssertionError('negative control accepted: '+m)
    print(json.dumps({'scope':POLICY['scope'],'independent_reconciliation':r,'rejected_mutations':rejected},sort_keys=True,indent=2))

if __name__=='__main__':main()
