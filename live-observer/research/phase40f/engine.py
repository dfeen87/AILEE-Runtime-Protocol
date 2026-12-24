"""40F: offline event-driven append-only research graph.

Third-party reports are candidate evidence, never Bitcoin or external action
authority. A locally declared policy permits only deterministic hash receipts
and local journal/graph growth. The virtual evaluation clock is explicit.
"""
import copy
import hashlib
import json
from pathlib import Path
import sqlite3
import sys

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from evidence_export import (canonical,decode,validate_record,expected_transition,integer,require,INTERVAL,MAX_AGE)

SCOPE='OFFLINE_GOVERNED_REPORTED_BLOCK_REPLAY_ONLY'
POLICY={'id':'AILEE_40F_LOCAL_HASH_ONLY_V1','scope':SCOPE,'allowed_action':'APPEND_LOCAL_HASH_RECEIPT',
        'max_observation_age_ms':MAX_AGE,'max_entries':512,'max_receipts':128}
BOUNDARY={'bitcoin_node_validated':False,'settlement':False,'external_execution_authorized':False,
          'producer_authenticated':False,'physical_execution_attested':False,'policy_scope':'LOCAL_HASH_RECEIPT_ONLY'}
def sha(data):return hashlib.sha256(canonical(data)).hexdigest()
POLICY_HASH=sha(POLICY)
GENESIS=sha({'schema':'ailee-40f-journal-genesis-v1','policy_sha256':POLICY_HASH})
RECEIPT_GENESIS=sha({'schema':'ailee-40f-receipt-genesis-v1','policy_sha256':POLICY_HASH})
ACK='ACKNOWLEDGE_REPORTED_DISCONTINUITY_LOCAL_REBASELINE_ONLY'
MAX_ENTRY=32768

def initial():
    return {'head':None,'hold':False,'hold_reason':None,'last_slot':None,'last_record':None,
            'evaluation_ms':0,'receipt_root':RECEIPT_GENESIS,'receipt_count':0}

def public_state(state):
    return {k:v for k,v in state.items() if k!='last_record'}

def decide(state,event,seen_by_slot,seen_digests,issued,journal_root):
    """Deterministic transition. Input context is frozen/local, not an external signature."""
    require(isinstance(event,dict) and event.get('policy_sha256')==POLICY_HASH,'policy context mismatch')
    t=event.get('evaluated_at_ms')
    require(integer(t) and t>=state['evaluation_ms'],'invalid or regressive evaluation time')
    out=copy.deepcopy(state);out['evaluation_ms']=t;receipt=None
    def hold(reason):
        out['hold']=True;out['hold_reason']=reason
        return reason
    if event.get('type')=='LOCAL_REBASELINE':
        require(set(event)=={'type','policy_sha256','evaluated_at_ms','acknowledgement','expected_journal_root','record_sha256'},'unexpected rebaseline fields')
        r=state['last_record']
        require(state['hold'] and r is not None and r['agreement']=='TWO_SOURCES_AGREE','no qualifying held report')
        require(event['acknowledgement']==ACK and event['expected_journal_root']==journal_root
                and event['record_sha256']==sha(r) and t-r['slot_ms']<=MAX_AGE and t-r['completed_at_ms']<=MAX_AGE,
                'stale or unbound local rebaseline')
        require(not any(e['payload']['event']['record']['slot_ms']==r['slot_ms'] and key!=sha(r) for key,e in seen_digests.items()), 'cannot rebaseline to a disputed slot')
        out['head']=copy.deepcopy(r['reports'][0]['block']);out['hold']=False;out['hold_reason']=None
        return out,'LOCAL_REBASELINED_NO_WORK',None
    require(event.get('type')=='OBSERVATION' and set(event)=={'type','policy_sha256','evaluated_at_ms','record'},'unknown or extra event fields')
    r=event['record'];require(isinstance(r,dict) and integer(r.get('slot_ms')),'invalid observation slot')
    validate_record(r,r['slot_ms'],t)
    slot=r['slot_ms'];rid=sha(r);require(rid not in seen_digests,'duplicate must not be appended')
    if slot in seen_by_slot:
        return out,hold('HOLD_CONFLICTING_SLOT'),None
    last=state['last_slot'];prior=state['last_record']
    if last is not None and slot<last:
        return out,'REJECT_LATE_SLOT_NO_BACKFILL',None
    if prior is not None:
        require(r['transition']==expected_transition(prior,r),'false reported transition in supplied history')
    out['last_slot']=slot;out['last_record']=copy.deepcopy(r)
    if last is not None and slot-last!=INTERVAL:
        return out,hold('HOLD_OBSERVATION_GAP'),None
    if t-slot>MAX_AGE or t-r['completed_at_ms']>MAX_AGE:
        return out,'DEFER_STALE',None
    if r['agreement']!='TWO_SOURCES_AGREE':
        return out,'DEFER_SOURCE_EVIDENCE',None
    if state['hold']:
        return out,'DEFER_GOVERNED_HOLD',None
    block=r['reports'][0]['block'];head=state['head']
    if head is None:
        out['head']=copy.deepcopy(block);return out,'BASELINE_RECORDED_NO_WORK',None
    if block==head:
        return out,'NO_NEW_REPORTED_BLOCK',None
    if block['hash']==head['hash'] or block['height']<=head['height'] or (block['height']==head['height']+1 and block['previous_hash']!=head['hash']):
        return out,hold('HOLD_POSSIBLE_REORGANIZATION_OR_METADATA_CONFLICT'),None
    if block['height']!=head['height']+1:
        return out,hold('HOLD_UNKNOWN_REPORTED_ANCESTRY'),None
    if block['hash'] in issued:
        return out,hold('HOLD_DUPLICATE_BLOCK_RECEIPT'),None
    if state['receipt_count']>=POLICY['max_receipts']:
        return out,hold('HOLD_RECEIPT_BUDGET'),None
    # The entire bounded work function is a deterministic hash commitment;
    # it never signs, broadcasts, evaluates arbitrary code or contacts a service.
    receipt={'schema':'ailee-40f-local-work-receipt-v1','policy_sha256':POLICY_HASH,
             'action':POLICY['allowed_action'],'previous_receipt_root':state['receipt_root'],
             'reported_block_hash':block['hash'],'reported_height':block['height'],
             'observation_sha256':rid,'prior_journal_root':journal_root,'boundary':BOUNDARY}
    receipt['receipt_sha256']=sha(receipt)
    out['receipt_root']=receipt['receipt_sha256'];out['receipt_count']+=1
    out['head']=copy.deepcopy(block)
    return out,'ADMITTED_LOCAL_HASH_RECEIPT',receipt

def entry(seq,root,event,result,state,receipt):
    body={'schema':'ailee-40f-journal-entry-v1','scope':SCOPE,'sequence':seq,'previous_hash':root,
          'policy_sha256':POLICY_HASH,'event':event,'decision':result,'state':public_state(state),
          'receipt':receipt,'boundary':BOUNDARY}
    return {'payload':body,'entry_sha256':sha(body)}

class Journal:
    def __init__(self,path):
        self.db=sqlite3.connect(path,isolation_level=None,timeout=5)
        self.db.execute('PRAGMA synchronous=FULL')
        self.db.execute('CREATE TABLE IF NOT EXISTS metadata (policy_sha256 TEXT PRIMARY KEY, scope TEXT NOT NULL)')
        self.db.execute('CREATE TABLE IF NOT EXISTS journal (seq INTEGER PRIMARY KEY, body BLOB NOT NULL, entry_sha256 TEXT NOT NULL UNIQUE)')
        self.db.execute('BEGIN IMMEDIATE')
        try:
            m=self.db.execute('SELECT policy_sha256,scope FROM metadata').fetchall()
            if not m:
                require(self.db.execute('SELECT count(*) FROM journal').fetchone()[0]==0,'missing policy for existing journal')
                self.db.execute('INSERT INTO metadata VALUES (?,?)',(POLICY_HASH,SCOPE))
            else:require(m==[(POLICY_HASH,SCOPE)],'journal policy mismatch')
            self.db.commit()
        except BaseException:self.db.rollback();self.db.close();raise
    def close(self):self.db.close()
    def _replay(self):
        require(self.db.execute('SELECT policy_sha256,scope FROM metadata').fetchall()==[(POLICY_HASH,SCOPE)],'journal policy mismatch')
        rows=self.db.execute('SELECT seq, body, entry_sha256 FROM journal ORDER BY seq LIMIT 513').fetchall()
        require(len(rows)<=POLICY['max_entries'],'journal exceeds finite domain')
        state=initial();root=GENESIS;events=[];by_slot={};by_digest={};issued=set()
        for i,(seq,raw,stored_hash) in enumerate(rows,1):
            require(type(raw) is bytes and len(raw)<=MAX_ENTRY and seq==i,'invalid journal row count/order')
            e=decode(raw);p=e['payload'];event=p['event']
            new,decision,receipt=decide(state,event,by_slot,by_digest,issued,root)
            expected=entry(i,root,event,decision,new,receipt)
            require(canonical(expected)==raw and e['entry_sha256']==stored_hash,'journal semantic or byte/hash mismatch')
            if event['type']=='OBSERVATION':
                rec=event['record'];rid=sha(rec);by_digest[rid]=e
                if rec['slot_ms'] not in by_slot:by_slot[rec['slot_ms']]=rid
            if receipt:issued.add(receipt['reported_block_hash'])
            state=new;root=stored_hash;events.append(e)
        return state,root,events,by_slot,by_digest,issued
    def append(self,event):
        self.db.execute('BEGIN IMMEDIATE')
        try:
            state,root,events,by_slot,by_digest,issued=self._replay()
            require(isinstance(event,dict) and event.get('policy_sha256')==POLICY_HASH,'policy context mismatch')
            # Idempotent identical input; no entry and no work on retry. Validate shape before treating as duplicate.
            if event.get('type')=='OBSERVATION':
                require(set(event)=={'type','policy_sha256','evaluated_at_ms','record'} and integer(event.get('evaluated_at_ms')),'invalid observation event')
                r=event['record'];require(isinstance(r,dict) and integer(r.get('slot_ms')),'invalid observation slot')
                validate_record(r,r['slot_ms'],event['evaluated_at_ms'])
                rid=sha(r)
                if rid in by_digest:
                    self.db.rollback()
                    return {'status':'DUPLICATE_NO_WRITE','entry':by_digest[rid]}
            require(len(events)<POLICY['max_entries'],'journal capacity exhausted; no writes')
            new,decision,receipt=decide(state,event,by_slot,by_digest,issued,root)
            e=entry(len(events)+1,root,event,decision,new,receipt);raw=canonical(e)
            require(len(raw)<=MAX_ENTRY,'entry too large')
            self.db.execute('INSERT INTO journal VALUES (?,?,?)',(len(events)+1,raw,e['entry_sha256']))
            # Semantic replay before committing; recovery sees only complete SQLite transactions.
            check=self._replay();require(check[1]==e['entry_sha256'],'post-append replay mismatch')
            self.db.commit();return {'status':'APPENDED','entry':e}
        except BaseException:self.db.rollback();raise
    def observation(self,record,evaluated_at_ms):
        return self.append({'type':'OBSERVATION','policy_sha256':POLICY_HASH,'evaluated_at_ms':evaluated_at_ms,'record':record})
    def rebaseline(self,expected_root,record_sha256,evaluated_at_ms,acknowledgement):
        return self.append({'type':'LOCAL_REBASELINE','policy_sha256':POLICY_HASH,'evaluated_at_ms':evaluated_at_ms,
                           'acknowledgement':acknowledgement,'expected_journal_root':expected_root,'record_sha256':record_sha256})
    def export(self):
        # A single read transaction keeps export consistent under a cooperating writer.
        self.db.execute('BEGIN')
        try:
            state,root,entries,*_=self._replay()
            nodes=[{'id':'local:policy:'+POLICY_HASH,'kind':'LOCAL_POLICY','policy':POLICY}];edges=[]
            for e in entries:
                p=e['payload'];eid='local:event:'+e['entry_sha256'];nodes.append({'id':eid,'kind':'LOCAL_JOURNAL_ENTRY','decision':p['decision'],'sequence':p['sequence']})
                edges.append({'source':eid,'target':nodes[0]['id'],'type':'RECORDED_UNDER_LOCAL_POLICY'})
                if p['sequence']>1:edges.append({'source':eid,'target':'local:event:'+p['previous_hash'],'type':'FOLLOWS_LOCAL_JOURNAL_ENTRY'})
                if p['event']['type']=='OBSERVATION':
                    rid='local:report:'+sha(p['event']['record']);nodes.append({'id':rid,'kind':'REPORTED_OBSERVATION_DIGEST','scope':'THIRD_PARTY_REPORT_NOT_NODE_VALIDATION'})
                    edges.append({'source':eid,'target':rid,'type':'RECORDS_CANDIDATE_REPORT'})
                if p['receipt']:
                    receipt=p['receipt'];rid='local:receipt:'+receipt['receipt_sha256']
                    nodes.append({'id':rid,'kind':'LOCAL_HASH_WORK_RECEIPT','receipt':receipt})
                    edges.append({'source':rid,'target':eid,'type':'DERIVED_BY_LOCAL_POLICY'})
                    if receipt['previous_receipt_root']!=RECEIPT_GENESIS:edges.append({'source':rid,'target':'local:receipt:'+receipt['previous_receipt_root'],'type':'FOLLOWS_LOCAL_WORK_RECEIPT'})
            ids={n['id'] for n in nodes}
            require(len(ids)==len(nodes) and all(e['source'] in ids and e['target'] in ids for e in edges),'invalid graph identities')
            result={'schema':'ailee-40f-local-journal-export-v1','scope':SCOPE,'policy':POLICY,
                    'policy_sha256':POLICY_HASH,'journal_root':root,'state':public_state(state),
                    'boundary':BOUNDARY,'entries':entries,'graph':{'nodes':nodes,'edges':edges}}
            self.db.commit();return result
        except BaseException:self.db.rollback();raise
