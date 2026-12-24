"""Execute synthetic and frozen genuine-report event replays in disposable SQLite journals."""
import argparse
from collections import Counter
import copy
import hashlib
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
from engine import Journal,POLICY,POLICY_HASH,SCOPE,ACK,GENESIS,sha,canonical,decode,INTERVAL,MAX_AGE
HERE=Path(__file__).resolve().parent
S=1800000000000

def block(let,h,parent):
    return {'hash':let*64,'height':h,'previous_hash':parent*64,'block_timestamp_s':1700000000+h}
def sample(step,blk,transition,ok=(True,True)):
    slot=S+step*INTERVAL
    reports=[{'source':n,'observed_at_ms':slot+55001,'ok':success,**({'block':blk} if success else {'error':'TIMEOUT_OR_NETWORK'})}
             for n,success in zip(('mempool.space','blockstream.info'),ok)]
    return {'schema':'ailee-live-observation-v1','scope':'THIRD_PARTY_REPORTED_MAINNET_OBSERVATION_ONLY',
            'slot_ms':slot,'trigger_scheduled_at_ms':slot+55000,'started_at_ms':slot+55001,'completed_at_ms':slot+55002,
            'reports':reports,'agreement':'TWO_SOURCES_AGREE' if all(ok) else 'ONE_SOURCE_ONLY' if any(ok) else 'UNAVAILABLE',
            'transition':transition}
def decision(result):return result['entry']['payload']['decision']
def need(condition,message):
    if not condition:raise AssertionError(message)

def synthetic(path):
    j=Journal(path);checks=[]
    a,b,c,g,h,i,z,k=(block('a',100,'f'),block('b',101,'a'),block('c',102,'b'),block('d',105,'e'),
                       block('e',106,'d'),block('1',106,'d'),block('2',107,'1'),block('3',108,'2'))
    prev_eval=0
    def report(label,rec,expected,now=None):
        nonlocal prev_eval
        t=max(rec['completed_at_ms'],prev_eval) if now is None else now
        result=j.observation(rec,t);actual=decision(result);prev_eval=t
        need(result['status']=='APPENDED' and actual==expected,label)
        checks.append({'case':label,'expected':expected,'observed':actual,'status':result['status']})
        return rec,result
    def rebase(label,rec):
        snapshot=j.export();r=j.rebaseline(snapshot['journal_root'],sha(rec),prev_eval,ACK)
        need(decision(r)=='LOCAL_REBASELINED_NO_WORK',label)
        checks.append({'case':label,'expected':'LOCAL_REBASELINED_NO_WORK','observed':decision(r),'status':r['status']})
    def reject(label,fn):
        old=j.export()
        try:fn()
        except ValueError:actual='REJECTED_NO_WRITE'
        else:raise AssertionError(label+' accepted')
        need(j.export()==old,label+' changed journal')
        checks.append({'case':label,'expected':'REJECTED_NO_WRITE','observed':actual,'status':'REJECTED'})
    try:
        report('baseline',sample(0,a,'NO_COMPARABLE_PREVIOUS'),'BASELINE_RECORDED_NO_WORK')
        report('same_reported_tip',sample(1,a,'SAME_REPORTED_TIP'),'NO_NEW_REPORTED_BLOCK')
        r,res=report('first_direct_extension',sample(2,b,'REPORTED_DIRECT_EXTENSION'),'ADMITTED_LOCAL_HASH_RECEIPT')
        old=j.export();retry=j.observation(r,prev_eval)
        need(retry['status']=='DUPLICATE_NO_WRITE' and retry['entry']==res['entry'] and j.export()==old,'duplicate reissued')
        checks.append({'case':'exact_duplicate','expected':'DUPLICATE_NO_WRITE','observed':retry['status'],'status':retry['status']})
        # Actual close/reopen of the persistent database.
        j.close();j=Journal(path);need(j.export()==old,'restart replay mismatch')
        checks.append({'case':'persistent_restart','expected':'UNCHANGED_VERIFIED_EXPORT','observed':'UNCHANGED_VERIFIED_EXPORT','status':'REOPENED'})
        report('partial_source',sample(3,b,'UNCLASSIFIED',(True,False)),'DEFER_SOURCE_EVIDENCE')
        report('direct_reported_parent_after_partial',sample(4,c,'NO_COMPARABLE_PREVIOUS'),'ADMITTED_LOCAL_HASH_RECEIPT')
        report('unknown_ancestry',sample(5,g,'GAP_OR_NONADJACENT_SAMPLE'),'HOLD_UNKNOWN_REPORTED_ANCESTRY')
        r,_=report('hold_survives_agreement',sample(6,g,'SAME_REPORTED_TIP'),'DEFER_GOVERNED_HOLD')
        reject('wrong_journal_root',lambda:j.rebaseline('0'*64,sha(r),prev_eval,ACK))
        reject('missing_ack',lambda:j.rebaseline(j.export()['journal_root'],sha(r),prev_eval,''))
        rebase('explicit_rebaseline_gap',r)
        report('post_rebaseline_extension',sample(7,h,'REPORTED_DIRECT_EXTENSION'),'ADMITTED_LOCAL_HASH_RECEIPT')
        report('missing_bucket_hold',sample(9,h,'NO_COMPARABLE_PREVIOUS'),'HOLD_OBSERVATION_GAP')
        r,_=report('gap_hold_persists',sample(10,h,'SAME_REPORTED_TIP'),'DEFER_GOVERNED_HOLD')
        rebase('explicit_rebaseline_missing_slot',r)
        report('possible_reorg',sample(11,i,'POSSIBLE_REORGANIZATION'),'HOLD_POSSIBLE_REORGANIZATION_OR_METADATA_CONFLICT')
        r,_=report('reorg_hold_persists',sample(12,i,'SAME_REPORTED_TIP'),'DEFER_GOVERNED_HOLD')
        rebase('explicit_rebaseline_reorg',r)
        r,_=report('extension_after_reorg_rebaseline',sample(13,z,'REPORTED_DIRECT_EXTENSION'),'ADMITTED_LOCAL_HASH_RECEIPT')
        alternative=sample(13,block('4',107,'1'),'REPORTED_DIRECT_EXTENSION')
        report('conflicting_observation_slot',alternative,'HOLD_CONFLICTING_SLOT')
        reject('rebaseline_disputed_slot',lambda:j.rebaseline(j.export()['journal_root'],sha(r),prev_eval,ACK))
        r,_=report('new_agreement_while_held',sample(14,z,'SAME_REPORTED_TIP'),'DEFER_GOVERNED_HOLD')
        rebase('explicit_rebaseline_after_conflict',r)
        report('next_direct_extension',sample(15,k,'REPORTED_DIRECT_EXTENSION'),'ADMITTED_LOCAL_HASH_RECEIPT')
        report('late_missing_slot_audit_only',sample(8,h,'SAME_REPORTED_TIP'),'REJECT_LATE_SLOT_NO_BACKFILL')
        latest=sample(16,k,'SAME_REPORTED_TIP')
        report('stale_observation_no_work',latest,'DEFER_STALE',now=latest['slot_ms']+MAX_AGE+1)
        bad=sample(17,k,'SAME_REPORTED_TIP');bad['authority']=True
        reject('fabricated_authority',lambda:j.observation(bad,prev_eval))
        malformed=sample(17,k,'REPORTED_DIRECT_EXTENSION')
        reject('false_reported_transition',lambda:j.observation(malformed,prev_eval))
        future=sample(30,k,'SAME_REPORTED_TIP')
        reject('future_observation',lambda:j.observation(future,prev_eval))
        result=j.export();need(result['state']['receipt_count']==5,'unexpected work count')
        return result,checks
    finally:j.close()

def actual(path):
    # Frozen genuine client-side capture made during 40D; not live execution.
    prior=HERE.parent/'phase40d';cap=(prior/'candidate-capture.json').read_bytes();data=(prior/'candidate-state.json').read_bytes()
    pins=decode((prior/'catalog.json').read_bytes());key=next(x['capture_pin'] for x in pins['releases'] if x['sequence']==2)
    need(hashlib.sha256(cap).hexdigest()==key,'capture pin mismatch')
    capture=decode(cap);need(hashlib.sha256(data).hexdigest()==capture['sha256']['live-state.json'],'state digest mismatch')
    raw=decode(data);need(raw['scope']=='THIRD_PARTY_REPORTED_MAINNET_OBSERVATION_ONLY' and all(raw[k] is False for k in ('authority','settlement','node_validated','verified_execution')),'false report scope')
    j=Journal(path)
    try:
        for rec in reversed(raw['history']):
            # Virtual evaluation at the recorded completion instant for deterministic historical replay.
            j.observation(rec,rec['completed_at_ms'])
        export=j.export()
        return {'source_capture_sha256':key,'raw_observation_sha256':capture['sha256']['live-state.json'],
                'mode':'HISTORICAL_REPLAY_OF_FROZEN_GENUINE_THIRD_PARTY_REPORTS_NOT_LIVE_ACTIVATION','export':export}
    finally:j.close()

def additional(path):
    """Rebaseline back to a prior head, then reject a hash that already earned a receipt."""
    j=Journal(path)
    a=block('a',100,'f');b=block('b',101,'a')
    try:
        for rec in (sample(0,a,'NO_COMPARABLE_PREVIOUS'),sample(1,b,'REPORTED_DIRECT_EXTENSION'),sample(2,a,'POSSIBLE_REORGANIZATION')):
            j.observation(rec,rec['completed_at_ms'])
        r=sample(2,a,'POSSIBLE_REORGANIZATION');snap=j.export()
        j.rebaseline(snap['journal_root'],sha(r),r['completed_at_ms'],ACK)
        rec=sample(3,b,'REPORTED_DIRECT_EXTENSION')
        observed=decision(j.observation(rec,rec['completed_at_ms']))
        need(observed=='HOLD_DUPLICATE_BLOCK_RECEIPT','already issued block received again')
        need(j.export()['state']['receipt_count']==1,'duplicate work issued')
        return {'case':'repeated_block_after_rebaseline','expected':'HOLD_DUPLICATE_BLOCK_RECEIPT','observed':observed,'export':j.export()}
    finally:j.close()

def tamper(path):
    j=Journal(path)
    try:
        j.observation(sample(0,block('a',100,'f'),'NO_COMPARABLE_PREVIOUS'),S+55002)
        j.observation(sample(1,block('b',101,'a'),'REPORTED_DIRECT_EXTENSION'),S+INTERVAL+55002)
        # Rehash a false semantic claim. Even the terminal hash is self-consistent.
        raw=j.db.execute('SELECT body FROM journal WHERE seq=2').fetchone()[0];e=decode(raw)
        e['payload']['boundary']['settlement']=True;e['entry_sha256']=sha(e['payload'])
        j.db.execute('UPDATE journal SET body=?,entry_sha256=? WHERE seq=2',(canonical(e),e['entry_sha256']))
        try:j.export()
        except ValueError:actual='REJECTED_SEMANTIC_REPLAY'
        else:raise AssertionError('tampered journal accepted')
        before=j.db.execute('SELECT count(*) FROM journal').fetchone()[0]
        try:j.observation(sample(2,block('c',102,'b'),'REPORTED_DIRECT_EXTENSION'),S+2*INTERVAL+55002)
        except ValueError:retry='REJECTED_NO_WRITE'
        else:raise AssertionError('tampered journal accepted append')
        need(j.db.execute('SELECT count(*) FROM journal').fetchone()[0]==before,'tampered append wrote')
        return {'case':'rehashed_false_settlement','expected':'REJECTED_SEMANTIC_REPLAY','observed':actual,'subsequent_append':retry}
    finally:j.close()

def execute():
    with tempfile.TemporaryDirectory(prefix='ailee-40f-') as tmp:
        d=Path(tmp)
        synth,tests=synthetic(d/'synthetic.sqlite');genuine=actual(d/'actual.sqlite');dup=additional(d/'duplicate.sqlite');bad=tamper(d/'tamper.sqlite')
        return {'schema':'ailee-40f-qualification-v1','scope':SCOPE,'policy_sha256':POLICY_HASH,
                'synthetic':{'checks':tests,'count':len(tests),'journal':synth},
                'genuine_report_replay':genuine,'repeated_block_control':dup,'tamper_control':bad}

def main():
    p=argparse.ArgumentParser();p.add_argument('--write',action='store_true');p.add_argument('--check',action='store_true');a=p.parse_args()
    result=execute();raw=canonical(result)
    if a.write:(HERE/'qualification.json').write_bytes(raw)
    if a.check:need(raw==(HERE/'qualification.json').read_bytes(),'evidence differs')
    synth=result['synthetic']['journal'];actual=result['genuine_report_replay']['export']
    print(json.dumps({'synthetic_checks':result['synthetic']['count'],'synthetic_receipts':synth['state']['receipt_count'],
                      'synthetic_graph':[len(synth['graph']['nodes']),len(synth['graph']['edges'])],
                      'genuine_reports':len(actual['entries']),'genuine_replay_receipts':actual['state']['receipt_count'],
                      'genuine_hold':actual['state']['hold_reason'],
                      'genuine_graph':[len(actual['graph']['nodes']),len(actual['graph']['edges'])],
                      'genuine_decisions':dict(Counter(e['payload']['decision'] for e in actual['entries']))},sort_keys=True))
if __name__=='__main__':main()
