"""Independent verifier and persistent local audit view for competing witness histories.

Uses Python canonical JSON and OpenSSL signatures, never imports the Node generator.
A trusted policy and retained root are required outside presented histories.
"""
import copy
import json
import os
from pathlib import Path
import re
import tempfile
from verify import HERE, PIN, SCOPE, BOUNDARY, KEYS, need, raw, dh, sha, exact, sig

AUDIT_SCOPE='OFFLINE_WITNESS_EQUIVOCATION_AND_MONOTONICITY_AUDIT_ONLY'
EVIDENCE_CLASS='40I_SIGNED_WITNESS_HISTORY_NOT_40H_TRANSPARENCY_RECEIPT'
PIN_40I='c9da938941fbd8428ea54302a5f9d9e1c161b0ec7fe4cc5f28cd08c360f736c7'
PINNED_ROLES={role:dict(id=dh(bytes.fromhex(key)),public_spki=key) for role,key in KEYS.items()}
POLICY=dict(schema='ailee-40i-policy-v1',scope=SCOPE,roles=PINNED_ROLES,source_sha256=PIN,initial_epoch=1,max_entries=32,max_runs=2,operator_rotation_only=True,authority_transfer=False)
PH=sha(POLICY)
GENESIS=sha(dict(schema='ailee-40i-witness-genesis-v1',policy_sha256=PH))
def roles_valid(roles):
    need(type(roles) is dict and set(roles)==set(KEYS),'invalid role inventory')
    eligible=set()
    for role in roles.values():
        need(type(role) is dict and set(role)=={'id','public_spki'} and type(role['public_spki']) is str
             and re.fullmatch('302a300506032b6570032100[0-9a-f]{64}',role['public_spki']),'invalid canonical Ed25519 SPKI')
        underlying=bytes.fromhex(role['public_spki'])[-32:]
        need(underlying not in eligible,'duplicate underlying Ed25519 public key');eligible.add(underlying)
    for role in roles.values():
        need(role['id']==dh(bytes.fromhex(role['public_spki'])),'non-derived key identifier')
    return True
roles_valid(PINNED_ROLES)
source=(HERE.parent/'phase40h'/'qualification.json').read_bytes()
need(dh(source)==PIN,'40H source pin mismatch')
q=json.loads(source)
EVIDENCE=[dict(scope='HISTORICAL_LOCAL_EVIDENCE_ONLY',source_40h_sha256=PIN,
               statement_sha256=dh(bytes.fromhex(q['registered_statements'][i])),
               transparent_sha256=dh(bytes.fromhex(q['transparent_statements'][i])),reported_height=h)
          for i,h in enumerate([981454,981455])]
def clock_valid(v,st):return type(v) is int and st['clock']<v<=1_000_000
def replay(entries):
    need(type(entries) is list and len(entries)<=POLICY['max_entries'],'journal bound')
    st=dict(epoch=1,active_key=PINNED_ROLES['producer_a']['id'],run_count=0,used_evidence=[],hold=False,hold_digest=None,clock=0)
    head=GENESIS;past=[]
    for i,e in enumerate(entries,1):
        need(type(e) is dict and len(raw(e))<=32768,'entry bound')
        b=e['body'];sig(e,'ailee-40i-witness-checkpoint-v1',KEYS['witness'],b)
        need(type(b['sequence']) is int and b['sequence']==i and b['previous_checkpoint']==head,
             'signed witness sequence regression/gap or parent mismatch')
        event=b['event']
        if event['schema']=='ailee-40i-producer-run-v1':
            need(not st['hold'],'work on held history')
            r=event['body'];role='producer_a' if st['epoch']==1 else 'producer_b'
            sig(event,'ailee-40i-producer-run-v1',KEYS[role],r)
            need(type(r['run_number']) is int and 1<=r['run_number']<=POLICY['max_runs'] and clock_valid(r['logical_ms'],st)
                 and any(raw(ev)==raw(r['evidence']) for ev in EVIDENCE),'nonmonotonic run number/time or unknown evidence')
            expected=dict(scope=SCOPE,policy_sha256=PH,kind='RUN',producer_id='urn:ailee:lab:producer',
                          producer_key_id=st['active_key'],epoch=st['epoch'],run_number=r['run_number'],
                          prior_checkpoint=r['prior_checkpoint'],logical_ms=r['logical_ms'],evidence=r['evidence'],boundary=BOUNDARY)
            exact(r,expected,'producer run context')
            if r['run_number']<=st['run_count']:
                original=next((p['body']['event']['body'] for p in past if p['body']['verdict']=='RUN_ACCEPTED_LOCAL_EVIDENCE_ONLY'
                               and p['body']['event']['body']['run_number']==r['run_number']),None)
                need(original is not None and original['prior_checkpoint']==r['prior_checkpoint']
                     and original['epoch']==r['epoch'] and original['producer_key_id']==r['producer_key_id']
                     and raw(original['evidence'])!=raw(r['evidence']),'invalid signed producer conflict')
                st.update(hold=True,hold_digest=sha(event),clock=r['logical_ms']);verdict='HOLD_SIGNED_RUN_FORK'
            else:
                need(r['run_number']==st['run_count']+1 and r['prior_checkpoint']==head
                     and r['evidence']['statement_sha256'] not in st['used_evidence'],'unbound/duplicate run')
                st['run_count']+=1;st['used_evidence'].append(r['evidence']['statement_sha256']);st['clock']=r['logical_ms']
                verdict='RUN_ACCEPTED_LOCAL_EVIDENCE_ONLY'
        elif event['schema']=='ailee-40i-governed-recovery-v1':
            need(set(event)=={'schema','authority','new_producer'} and st['hold'] and st['active_key']==PINNED_ROLES['producer_a']['id'],'unbound recovery')
            r=event['authority']['body'];need(clock_valid(r['logical_ms'],st),'recovery clock regression')
            expected=dict(scope=SCOPE,policy_sha256=PH,kind='RECOVERY',prior_checkpoint=head,hold_digest=st['hold_digest'],
                          old_key_id=st['active_key'],new_key_id=PINNED_ROLES['producer_b']['id'],old_epoch=st['epoch'],
                          new_epoch=st['epoch']+1,logical_ms=r['logical_ms'],boundary=BOUNDARY)
            sig(event['authority'],'ailee-40i-recovery-authority-v1',KEYS['authority'],expected)
            sig(event['new_producer'],'ailee-40i-recovery-possession-v1',KEYS['producer_b'],expected)
            st.update(epoch=st['epoch']+1,active_key=PINNED_ROLES['producer_b']['id'],hold=False,hold_digest=None,clock=r['logical_ms'])
            verdict='GOVERNED_RECOVERY_ROTATED_NO_RUN'
        else:raise ValueError('unknown journal event')
        exact(b,dict(scope=SCOPE,policy_sha256=PH,sequence=i,previous_checkpoint=head,event=event,verdict=verdict,state=copy.deepcopy(st),boundary=BOUNDARY),'witness semantic mismatch')
        head=sha(e);past.append(e)
    return head
def compare(retained,candidate,trusted_head):
    rhead=replay(retained);need(rhead==trusted_head,'retained history anchor mismatch')
    chead=replay(candidate)
    common=0
    for a,b in zip(retained,candidate):
        if raw(a)!=raw(b):break
        common+=1
    out=dict(evidence_class=EVIDENCE_CLASS,retained_head=rhead,presented_head=chead,retained_size=len(retained),presented_size=len(candidate),
             advance=False,external_execution_authorized=False)
    if common<min(len(retained),len(candidate)):
        a,b=retained[common],candidate[common]
        need(a['body']['sequence']==b['body']['sequence']==common+1 and a['body']['previous_checkpoint']==b['body']['previous_checkpoint'],'not a common-index fork')
        out.update(verdict='HOLD_WITNESS_EQUIVOCATION',conflict_index=common+1,common_parent=a['body']['previous_checkpoint'],
                   signed_records=[copy.deepcopy(a),copy.deepcopy(b)],record_sha256=[sha(a),sha(b)])
    elif len(candidate)<len(retained):
        out.update(verdict='HOLD_WITNESS_SEQUENCE_REGRESSION',signed_records=[retained[-1]]+([candidate[-1]] if candidate else []))
    elif len(candidate)==len(retained):
        out.update(verdict='UNCHANGED_RETAINED_HISTORY',signed_records=[])
    else:
        out.update(verdict='VERIFIED_EXTENSION_EVIDENCE_ONLY',advance=True,signed_records=[])
    return out
class AuditView:
    """Cooperating local file view. Retention outside this file remains required."""
    def __init__(self,path,retained,trusted_head,trusted_audit_digest=None):
        self.path=Path(path)
        if self.path.exists():
            self.state=json.loads(self.path.read_bytes());self.check(trusted_head,trusted_audit_digest)
        else:
            need(trusted_audit_digest is None,'retained audit exists but file missing')
            need(replay(retained)==trusted_head,'bad initial anchor')
            self.state={'retained':retained,'head':trusted_head,'quarantine':None};self.save()
    def check(self,trusted_head,trusted_audit_digest):
        need(type(trusted_audit_digest) is str and sha(self.state)==trusted_audit_digest,'retained audit state digest mismatch')
        need(self.state['head']==trusted_head and replay(self.state['retained'])==trusted_head,'audit anchor mismatch')
        if self.state['quarantine'] is not None:
            q=self.state['quarantine'];result=compare(self.state['retained'],q['candidate'],trusted_head)
            need(result['verdict'].startswith('HOLD_'),'corrupt quarantine')
            exact(q['evidence'],result,'quarantine evidence mismatch')
    def save(self):
        tmp=self.path.with_suffix('.tmp')
        with tmp.open('wb') as f:f.write(raw(self.state));f.flush();os.fsync(f.fileno())
        os.replace(tmp,self.path)
    def observe(self,candidate,trusted_head,trusted_audit_digest):
        self.check(trusted_head,trusted_audit_digest)
        if self.state['quarantine'] is not None:
            return {'verdict':'HELD_NO_ADVANCE','evidence':copy.deepcopy(self.state['quarantine']['evidence'])}
        outcome=compare(self.state['retained'],candidate,trusted_head)
        if outcome['verdict'].startswith('HOLD_'):
            self.state['quarantine']={'candidate':candidate,'evidence':outcome};self.save()
        elif outcome['advance']:
            self.state['retained']=candidate;self.state['head']=outcome['presented_head'];self.save()
        return outcome
def run():
    fixture_raw=(HERE/'qualification.json').read_bytes();need(dh(fixture_raw)==PIN_40I,'40I source changed')
    source_j=json.loads(fixture_raw)['fixture_campaign']
    f=json.loads((HERE/'witness-audit-input.json').read_bytes())
    need(f['schema']=='ailee-40i-witness-audit-input-v1' and f['scope']==AUDIT_SCOPE and f['evidence_class']==EVIDENCE_CLASS and f['source_40i_sha256']==PIN_40I,'audit source context')
    exact(f['primary'],source_j,'wrong primary fixture')
    primary=source_j['journal'];need(replay(primary)==source_j['final_checkpoint'],'primary head')
    c1=f['alternate_witness_histories']['firstFork'];c2=f['alternate_witness_histories']['secondFork']
    need(replay(c1)!=replay(primary[:1]) and replay(c2)!=replay(primary[:2]),'not genuine alternatives')
    results=[]
    for name,retained,candidate,index in [('first_index_witness_equivocation',primary[:1],c1,1),('second_index_witness_equivocation',primary[:2],c2,2),('valid_prefix_checkpoint_regression',primary,primary[:2],None),('valid_empty_checkpoint_regression',primary,[],None)]:
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'observer.json';head=replay(retained);view=AuditView(path,retained,head)
            before_hold=path.read_bytes(); initial_audit=sha(view.state)
            outcome=view.observe(candidate,head,initial_audit);need(outcome['verdict']==('HOLD_WITNESS_EQUIVOCATION' if index else 'HOLD_WITNESS_SEQUENCE_REGRESSION'),'wrong hold class')
            if index:need(outcome['conflict_index']==index and len(outcome['signed_records'])==2,'both signed conflicts not preserved')
            # Actual reopen, and later valid candidate cannot erase the recorded hold.
            held_audit=sha(view.state);reopened=AuditView(path,None,head,held_audit)
            blocked=reopened.observe(primary,head,held_audit)
            need(blocked['verdict']=='HELD_NO_ADVANCE' and reopened.state['head']==head,'hold not persistent')
            exact(blocked['evidence'],outcome,'quarantine lost signed records')
            # Real local file rollback with the independently retained latest audit digest.
            path.write_bytes(before_hold)
            try:AuditView(path,None,head,held_audit)
            except ValueError:pass
            else:raise AssertionError('audit rollback erased hold')
            path.unlink()
            try:AuditView(path,retained,head,held_audit)
            except ValueError:pass
            else:raise AssertionError('deleted audit file recreated clear state')
            results.append(dict(case=name,outcome=outcome,hold_preserved_after_reopen=True,
                                retained_audit_digest=held_audit,audit_file_rollback_rejected=True,audit_file_deletion_rejected=True))
    # A valid monotone extension is accepted only as evidence, exact duplicate unchanged.
    with tempfile.TemporaryDirectory() as d:
        path=Path(d)/'observer.json';h=replay(primary[:1]);v=AuditView(path,primary[:1],h)
        forward=v.observe(primary,h,sha(v.state));need(forward['advance'] is True and v.state['head']==source_j['final_checkpoint'],'valid extension failed')
        same=v.observe(primary,source_j['final_checkpoint'],sha(v.state));need(same['verdict']=='UNCHANGED_RETAINED_HISTORY' and same['advance'] is False,'duplicate changed history')
        controls=[dict(case='valid_extension',observed=forward['verdict']),dict(case='exact_duplicate',observed=same['verdict'])]
    rejections=[]
    for n in ['seqRegression','seqSkip','timeRegression','wrongParent','invalidSig']:
        with tempfile.TemporaryDirectory() as d:
            h=replay(primary[:1]);v=AuditView(Path(d)/'observer.json',primary[:1],h)
            original=copy.deepcopy(v.state)
            try:v.observe(f['invalid_histories'][n],h,sha(v.state))
            except (ValueError,KeyError,TypeError,IndexError):
                exact(v.state,original,'invalid history modified retained state');rejections.append(n)
            else:raise AssertionError(n+' accepted')
    keys=[]
    for variant in f['raw_key_mutations']:
        try:roles_valid(variant['roles'])
        except ValueError as e:keys.append(dict(case=variant['name'],reason=str(e)))
        else:raise AssertionError(variant['name']+' accepted')
    need(len(keys)==5 and all(x['reason']=='duplicate underlying Ed25519 public key' for x in keys[:2]),'raw key alias test failure')
    return dict(schema='ailee-40i-independent-witness-audit-v1',scope=AUDIT_SCOPE,evidence_class=EVIDENCE_CLASS,
                source_40i_sha256=PIN_40I,hold_cases=results,positive_controls=controls,invalid_history_rejections=rejections,
                raw_key_rejections=keys,limitations=dict(independent_external_witness_nodes=0,threshold_quorum_implemented=False,
                physical_execution_attested=False,retained_anchor_required=True,joint_observer_file_and_retained_digest_rollback_unqualified=True,external_execution_authorized=False))
if __name__=='__main__':print(raw(run()).decode(),end='')
