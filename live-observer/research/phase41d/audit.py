"""Independent Python/OpenSSL replay of native VCP and AILEE raw signature profiles."""
import argparse
import copy
import functools
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import struct
from cryptography.hazmat.primitives.asymmetric import ed25519,mldsa
from cryptography.exceptions import InvalidSignature

HERE=Path(__file__).resolve().parent
def load(name,path):
    s=importlib.util.spec_from_file_location(name,HERE.parent/path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
b=load('independent_41b','phase41b/audit.py');j=b.j
raw,H,need,exact=j.raw,j.H,j.need,j.exact
SOURCE='4950452707d6fba51f1f0c91bd5e427d5dda2b52c59ecd01cbd1b1c6047acc34';WIRE='9b928eab981d80161aaff58f4d15c4e90ee7714728880ef0b4be62363891ceab'
VCP='3a194bb34ab5f3aa2e2a36e6d30b1ff919594047';EPOCH=7
SUB='urn:ailee:41d:restricted-lab';TARGET='urn:ambient-vcp:41d:loopback-fixture';SCOPE='RESTRICTED_LOCAL_PINNED_VCP_EXECUTION_ONLY'
BOUNDARY=dict(external_execution_authorized=False,public_service=False,bitcoin_settlement=False,production_identity_provisioned=False,physical_execution_attested=False,production_vcp_authorized=False)
CTX=b'ambient-vcp-v4-hybrid-auth'
MODULES={'add':'0061736d0100000001070160027f7f017f030201000707010361646400000a09010700200020016a0b',
         'trap':'0061736d010000000105016000017f03020100070801047472617000000a05010300000b',
         'spin':'0061736d010000000105016000017f03020100070801047370696e00000a0b01090003400c000b41000b'}
def sha(x):return H(x).hex()
def decode(x):
    need(type(x) is str and len(x)<=524288 and re.fullmatch('(?:[0-9a-f]{2})*',x) is not None,'hex bytes');return bytes.fromhex(x)
def canonical(x):
    y=json.loads(x);need(raw(y)==x,'noncanonical signed bytes');return y
def shape(x,s):return type(x) is dict and set(x)==set(s.split())
def gd(blob):return sha(b'ailee-vcp-grant-v1\0'+blob)
def pd(pair):
    need(type(pair) is list and len(pair)==2,'ordered COSE pair')
    x,y=map(decode,pair);return sha(b'ailee-vcp-cose-pair-v1\0'+len(x).to_bytes(4,'big')+x+len(y).to_bytes(4,'big')+y)
def lp(x):return len(x).to_bytes(4,'little')+x
def native_preimage(v,payload):
    return b''.join([lp(b'AMBIENT-VCP-V4-SIG-ENVELOPE-V1'),lp({'hybrid_ed25519_ml_dsa65':b'hybrid_ed25519_mldsa65'}[v['algorithm']]),lp(v['signer_key_id'].encode()),int(v['epoch']).to_bytes(8,'little'),
                     lp(v['nonce'].encode()),int(v['expires_at']).to_bytes(8,'little'),lp(payload)])
def native_valid(v,payload,public,role,context=CTX):
    try:
        need(shape(v,'algorithm signer_key_id epoch nonce expires_at ed25519_sig mldsa65_sig') and v['algorithm']=='hybrid_ed25519_ml_dsa65' and v['signer_key_id']==role and type(v['epoch']) is int and v['epoch']==EPOCH and type(v['expires_at']) is int and v['expires_at']>0 and type(v['nonce']) is str and v['nonce'],'native envelope metadata')
        edsig,pqsig=bytes(v['ed25519_sig']),bytes(v['mldsa65_sig']);need(len(edsig)==64 and len(pqsig)==3309,'native signature sizes')
        msg=native_preimage(v,payload)
        ed25519.Ed25519PublicKey.from_public_bytes(public['ed']).verify(edsig,msg)
        mldsa.MLDSA65PublicKey.from_public_bytes(public['pq']).verify(pqsig,msg,context=context)
        return True
    except (ValueError,TypeError,KeyError,OverflowError,InvalidSignature):return False
def keys(q):
    result={}
    for role in ('issuer','continuity'):
        name='ailee_'+role;encoded={k:decode(v) for k,v in q[name].items()}
        ed,_=j.key(encoded['ed'],j.ED);pq,_=j.key(encoded['pq'],j.PQ)
        need(ed==ed25519.Ed25519PrivateKey.from_private_bytes(H(('AILEE-40H-PUBLIC-TEST-KEY:40J-41D-'+role).encode())).public_key().public_bytes_raw(),'issuer fixture Ed key')
        need(pq==mldsa.MLDSA65PrivateKey.from_seed_bytes(H(('AILEE-40J-PUBLIC-FIXTURE-PQ:41D-'+role).encode())).public_key().public_bytes_raw(),'issuer fixture PQ key')
        result[name]=dict(ed=ed,pq=pq,encoded=encoded)
    for role,a,c in [('vcp_operator',0x31,0x32),('vcp_executor',0x41,0x42)]:
        x=q[role];ed=bytes(x['ed25519_public_key']);pq=bytes(x['mldsa65_public_key'])
        need(ed==ed25519.Ed25519PrivateKey.from_private_bytes(bytes([a])*32).public_key().public_bytes_raw(),'VCP Ed fixture identity')
        need(pq==mldsa.MLDSA65PrivateKey.from_seed_bytes(bytes([c])*32).public_key().public_bytes_raw(),'VCP PQ fixture identity')
        result[role]=dict(ed=ed,pq=pq)
    need(all(len({v[k] for v in result.values()})==4 for k in ('ed','pq')),'raw keys collide across roles')
    return result
@functools.lru_cache(maxsize=1)
def src():
    archive=(HERE.parent/'phase41b'/'qualification.json').read_bytes()
    need(sha(archive)==SOURCE and sha((HERE.parent/'phase41c'/'hardening-independent.json').read_bytes())==WIRE,'frozen source changes')
    q=json.loads(archive);return {r['sequence']:r for r in b.gate(q)},q['publication']['signed_head']
def expected(g):
    row=src()[0][g['source_sequence']];fn=g['function'];inp=bytes.fromhex('1100000019000000') if fn=='add' else b''
    need(type(g['grant_id']) is str and re.fullmatch('[0-9a-f]{32}',g['grant_id']) is not None and type(g['expires_at']) is int,'grant identity')
    return dict(schema='ailee-vcp-grant-v1',scope=SCOPE,grant_id=g['grant_id'],subject=SUB,target=TARGET,epoch=EPOCH,
        source_bundle_sha256=SOURCE,source_sequence=g['source_sequence'],source_checkpoint_sha256=row['checkpoint_sha256'],source_entry_sha256=row['entry_sha256'],
        operation='EXECUTE_PINNED_LOCAL_FIXTURE_ONLY',function=fn,module_sha256=sha(bytes.fromhex(MODULES[fn])),input_hex=inp.hex(),input_sha256=sha(inp),
        instruction_limit=1000000000 if fn=='spin' else 500,memory_limit_bytes=1048576,timeout_ms=1400 if fn=='spin' else 4000,
        expires_at=g['expires_at'],boundary=BOUNDARY)
def payload_binding(blob,pair):
    g=canonical(blob)
    return raw(dict(schema='ailee-vcp-native-grant-binding-v1',grant_digest=gd(blob),ailee_grant_pair_digest=pd(pair),subject=g['subject'],target=g['target'],epoch=g['epoch']))
def grant_valid(e,ks,now=None,policy=True):
    need(shape(e,'grant_bytes ailee_pair vcp_grant_bundle'),'grant shape')
    blob=decode(e['grant_bytes']);g=canonical(blob);need(blob==raw(expected(g)),'grant body mismatch')
    p=e['ailee_pair'];r=j.pair_check([decode(x) for x in p],ks['ailee_issuer']['encoded'],'issuer',blob,EPOCH,'ailee-vcp-grant-v1')
    need(r['hybrid_admitted'] and not r['authorization_granted'],'AILEE native COSE')
    n=e['vcp_grant_bundle'];need(n['nonce']==g['grant_id'] and n['expires_at']==g['expires_at'] and native_valid(n,payload_binding(blob,p),ks['vcp_operator'],'vcp-operator'),'VCP native grant')
    if now is not None:need(now<g['expires_at']<=now+300,'local expiration')
    if policy:need(src()[0][g['source_sequence']]['verdict']=='LOCAL_EVIDENCE_PUBLICATION_ELIGIBLE','upstream hold')
    return g,gd(blob),pd(p)
def receipt_axes(e,r,ks):
    try:
        blob=decode(e['grant_bytes']);g=canonical(blob);gid=gd(blob);pidd=pd(e['ailee_pair'])
        a=j.pair_check([decode(y) for y in e['ailee_pair']],ks['ailee_issuer']['encoded'],'issuer',blob,EPOCH,'ailee-vcp-grant-v1')['hybrid_admitted']
    except (ValueError,KeyError,TypeError):return dict(ailee_native_cose_valid=False,vcp_native_bundle_valid=False,raw_key_roles_distinct=True,shared_context_binding_valid=False)
    blob=decode(r['body_bytes']);x=canonical(blob);v=r['bundle']
    native=native_valid(v,blob,ks['vcp_executor'],'vcp-executor')
    roles=all(len({z[k] for z in ks.values()})==4 for k in ('ed','pq'))
    shared=x.get('grant_digest')==gid and x.get('ailee_grant_pair_digest')==pidd and x.get('grant_id')==g['grant_id'] and x.get('wasm_module_sha256')==g['module_sha256'] and x.get('input_digest')==g['input_sha256'] and x.get('source_checkpoint_sha256')==g['source_checkpoint_sha256'] and all(x.get(k)==g[k] for k in ('function','instruction_limit','memory_limit_bytes','timeout_ms','subject','target','epoch')) and x.get('boundary')==BOUNDARY
    return dict(ailee_native_cose_valid=a,vcp_native_bundle_valid=native,raw_key_roles_distinct=roles,shared_context_binding_valid=shared)
def receipt(e,r,ks,case):
    x=canonical(decode(r['body_bytes']));g,gid,pidd=grant_valid(e,ks,x['checked_at'])
    exact(receipt_axes(e,r,ks),dict(ailee_native_cose_valid=True,vcp_native_bundle_valid=True,raw_key_roles_distinct=True,shared_context_binding_valid=True),'dual native and binding verdict')
    need(shape(x,'schema scope subject target epoch grant_id grant_digest ailee_grant_pair_digest source_checkpoint_sha256 wasm_module_sha256 input_digest function instruction_limit memory_limit_bytes timeout_ms checked_at observed_at outcome reason process gas_used output_hex output_digest boundary') and x['schema']=='vcp-exec-receipt-v1' and x['scope']==SCOPE,'receipt shape')
    need(type(x['observed_at']) is int and type(x['checked_at']) is int and x['observed_at']>=x['checked_at'] and r['bundle']['nonce']==gid and r['bundle']['expires_at']==x['observed_at']+3600,'receipt temporal context')
    p=x['process']
    if case in ('add1','add2','socket_drop','independent_recovery'):
        need(x['outcome']=='verified_success' and x['reason']=='completed' and x['output_hex']=='2a000000' and x['output_digest']==sha(bytes.fromhex('2a000000')) and x['gas_used']==4,'deterministic output/cost')
        need(p['exit_status']==0 and p['signal'] is None and p['deadline_met'] and p['reaped'] and p['group_absent'] and p['active_owned_after_reap']==0 and not p['watchdog_kill'] and p['go_sent'],'clean supervisor status')
    elif case=='trap':
        need(x['outcome']=='verified_execution_failure' and x['reason']=='native_trap' and x['gas_used']==1 and p['exit_status']==0 and p['reaped'] and p['group_absent'] and not p['watchdog_kill'],'native trap status')
    elif case=='spin':
        need(x['outcome']=='verified_execution_failure' and x['reason']=='killed_timeout' and x['gas_used'] is None and p['signal']==9 and p['exit_status'] is None and p['watchdog_kill'] and p['reaped'] and p['group_absent'] and p['active_owned_after_reap']==0 and not p['deadline_met'] and p['elapsed_ms']>=g['timeout_ms'],'deadline kill/reap')
    else:
        need(x['outcome']=='indeterminate_termination' and x['gas_used'] is None and p['reaped'] is False and p['active_owned_after_reap'] is None,'false crash result')
        if case=='crash_before_arm':need(x['reason']=='supervisor_crash_before_armed' and p['identity'] is None and p['recovery_probe']=='NOT_ARMED_NO_GO','before-armed crash')
        else:need(x['reason']=='supervisor_crash_unreaped' and p['recovery_probe']=='CONFIRMED_GONE' and p['identity'] is not None,'native crash recovery')
    if x['outcome']!='verified_success':need(x['output_hex'] is None and x['output_digest'] is None,'unqualified partial output')
    return x
def response(e,code,body=None,path=None):
    need(e['status']==code and type(e['elapsed_ms']) is int and e['elapsed_ms']>=0 and e['sent_unix_s']<=e['completed_unix_s'],'actual HTTP exchange')
    if body is not None:need(e['method']=='POST' and e['path']=='/grants' and decode(e['request_hex'])==raw(body),'submitted grant wire')
    if path is not None:need(e['method']=='GET' and e['path']==path and e['request_hex'] is None,'actual lookup wire')
    if code=='SOCKET_LOST':need(e['response_hex'] is None,'socket drop returned bytes');return None
    return canonical(decode(e['response_hex']))
def reject(fn,label):
    try:fn()
    except (ValueError,TypeError,KeyError,IndexError,InvalidSignature):return
    raise ValueError(label+' accepted')
def verify(q):
    need(q['schema']=='ailee-41d-cross-repo-v1' and q['scope']==SCOPE and q['vcp_commit']==VCP and q['source_pin']==SOURCE and q['wire_pin']==WIRE and q['platform'] in ('darwin','linux'),'source/platform')
    exact(q['boundary'],BOUNDARY,'authority boundary')
    need(set(q['binaries'])=={'worker_sha256','auth_sha256'} and all(re.fullmatch('[0-9a-f]{64}',x) for x in q['binaries'].values()),'binary provenance observations')
    ks=keys(q['keys']);names=['add1','add2','trap','spin','socket_drop','crash_before_arm','crash_active','independent_recovery']
    exact(sorted(q['grants']),sorted(names),'issued grant inventory');exact(sorted(q['cases']),sorted(names+['replay']),'case inventory')
    grants=q['grants'];cases=q['cases'];disk=q['disk_records'];events=q['continuity'];aileedisk=q['ailee_disk']
    exact(sorted(disk),sorted(gd(decode(e['grant_bytes'])) for e in grants.values()),'spent grant disk inventory')
    signed={};expected_ailee={};seen_ids=set()
    for name in names:
        e=grants[name];r=cases[name]['receipt'];x=receipt(e,r,ks,name);g,gid,pd_=grant_valid(e,ks,x['checked_at'])
        need(g['grant_id'] not in seen_ids,'reused grant ID');seen_ids.add(g['grant_id']);signed[name]=x
        row=cases[name];post=row['post'];lost=name in ('socket_drop','crash_before_arm','crash_active')
        got=response(post,'SOCKET_LOST' if lost else 200,e)
        if lost:exact(response(row['lookup'],200,path='/receipts/'+gid),r,'durable recovery response')
        else:exact(got,r,'initial signed receipt wire')
        d=disk[gid];exact(d['intent'],dict(envelope=e,checked_at=x['checked_at'],worker_sha256=q['binaries']['worker_sha256']),'durable spent intent')
        exact(d['receipt'],r,'original signed receipt bytes')
        if name=='crash_before_arm':
            need('armed' not in d and 'native-active' not in d and 'worker-result' not in d,'pre-GO native work reached')
        else:
            exact(d['armed'],dict(identity=x['process']['identity'],intent_sha256=sha(raw(d['intent']))),'durably armed predecessor and identity')
            ident=d['armed']['identity'];need(ident['pid']==ident['pgid'] and ident['pid']>1,'worker group')
        if name in ('add1','add2','socket_drop','trap','independent_recovery'):
            w=d['worker-result'];need(w['active_native_executions']==0 and w['result']['gas_used']==x['gas_used'] and w['result']['success']==(x['outcome']=='verified_success'),'actual native result bytes')
            if x['output_hex'] is not None:need(bytes(w['result']['output']).hex()==x['output_hex'],'worker output mismatch')
            else:need(w['result']['output']==[],'trap output')
        if name.startswith('crash_'):
            need(row['supervisor_exit']==-9 and row['observed_probe']=='CONFIRMED_GONE' and type(row['observed_elapsed_ms']) is int and row['observed_elapsed_ms']>=0,'actual supervisor SIGKILL and liveness probe')
            need(row['original_identity']['pid']==row['original_identity']['pgid'],'crash identity')
            if name=='crash_active':exact(row['original_identity'],d['armed']['identity'],'active crash identity');exact(d['native-active'],{'active_native_executions':1},'actual native activity marker')
            need(response(row['replay'],409,e)['error']=='SPENT_GRANT','crash grant revived')
        if name=='socket_drop':need(row['pending_before_lookup'] is True,'socket-drop completion fabricated')
        expected_ailee[gid+'.issued.json']=e;expected_ailee[gid+'.pending.json']=dict(grant_digest=gid,state='DISPATCH_PENDING_RECEIPT')
        expected_ailee[gid+'.terminal.json']=dict(grant_digest=gid,receipt_digest=sha(raw(r)),outcome=x['outcome'],promotion='LOCAL_EXECUTION_EVIDENCE_ONLY' if x['outcome']=='verified_success' else 'TERMINAL_HOLD')
    need(signed['add1']['output_digest']==signed['add2']['output_digest']==signed['independent_recovery']['output_digest'] and len({signed[n]['process']['identity']['pid'] for n in ('add1','add2','independent_recovery')})==3,'distinct deterministic runs')
    replay=cases['replay'];need(response(replay['post'],409,grants['add1'])['error']=='SPENT_GRANT','spent grant replay')
    exact(response(replay['lookup'],200,path='/receipts/'+gd(decode(grants['add1']['grant_bytes']))),cases['add1']['receipt'],'replayed receipt drift')
    reused=replay['same_id_grant'];gr,_,_=grant_valid(reused,ks,replay['same_id_reply']['sent_unix_s'])
    need(gr['grant_id']==signed['add1']['grant_id'] and gr['function']!='add' and response(replay['same_id_reply'],409,reused)['error']=='SPENT_GRANT_ID','same grant ID reexecution')
    expected_neg=['mutated_module','stripped_cose_pq','stripped_native_pq','native_framing_shift','expired','structural_hold','upstream_hold']
    exact(sorted(q['negative']),sorted(expected_neg),'negative inventory')
    for name,n in q['negative'].items():
        e=n['envelope'];need(response(n['response'],403,e)['error']=='GRANT_REJECTED_BEFORE_SPEND','pre-dispatch refusal')
        exact(n['spent_before'],n['spent_after'],'negative created spent entry')
        need(all(z in disk for z in n['spent_before']),'negative inventory not from actual spent set')
        if name in ('structural_hold','upstream_hold'):
            g,_,_=grant_valid(e,ks,n['response']['sent_unix_s'],policy=False)
            need(src()[0][g['source_sequence']]['verdict']==('HELD_STRUCTURAL' if name=='structural_hold' else 'HELD_UPSTREAM'),'false held source')
        elif name=='expired':
            g,_,_=grant_valid(e,ks,policy=False);need(g['expires_at']<=n['response']['sent_unix_s'],'not expired at observed request')
        else:reject(lambda:grant_valid(e,ks,policy=False),name)
    mut=q['receipt_mutations'];axes=receipt_axes(grants['add2'],mut['splice'],ks)
    exact(axes,dict(ailee_native_cose_valid=True,vcp_native_bundle_valid=True,raw_key_roles_distinct=True,shared_context_binding_valid=False),'valid signatures/broken binding')
    wrong=receipt_axes(grants['add2'],mut['wrong_role'],ks);need(not wrong['vcp_native_bundle_valid'] and wrong['shared_context_binding_valid'],'wrong role gate')
    need(native_valid(mut['wrong_role']['bundle'],decode(mut['wrong_role']['body_bytes']),ks['vcp_operator'],'vcp-operator'),'wrong role not cryptographically valid')
    exact(receipt_axes(grants['add1'],mut['false_success'],ks),dict(ailee_native_cose_valid=True,vcp_native_bundle_valid=True,raw_key_roles_distinct=True,shared_context_binding_valid=True),'valid but dishonest outcome control')
    reject(lambda:receipt(grants['add1'],mut['false_success'],ks,'add1'),'late success semantics')
    actual=cases['add1']['receipt'];need(not native_valid(actual['bundle'],decode(actual['body_bytes']),ks['vcp_executor'],'vcp-executor',context=b''),'native context downgrade accepted')
    # Attempt the opposite FIPS204 context on the exact COSE Signature1 preimage.
    ph,_,_,body,sig=j.parse(decode(grants['add1']['ailee_pair'][1]));msg=j.encode(['Signature1',ph,b'',body])
    reject(lambda:mldsa.MLDSA65PublicKey.from_public_bytes(ks['ailee_issuer']['pq']).verify(sig,msg,context=CTX),'COSE context confusion')
    # Verify a same-length shifted native signing-input frame fails cryptographically.
    bundle=actual['bundle'];pre=native_preimage(bundle,decode(actual['body_bytes']));changed=dict(bundle,signer_key_id=bundle['signer_key_id']+bundle['nonce'][0],nonce=bundle['nonce'][1:])
    shifted=native_preimage(changed,decode(actual['body_bytes']));need(len(pre)==len(shifted) and pre!=shifted,'frame mutation shape')
    reject(lambda:ed25519.Ed25519PublicKey.from_public_bytes(ks['vcp_executor']['ed']).verify(bytes(bundle['ed25519_sig']),shifted),'native framing shift')
    order=[('add1',None),('add2',None),('trap',None),('spin',None),('add2','splice'),('add2','wrong_role'),('add1','false_success'),('socket_drop',None),('crash_before_arm',None),('crash_active',None),('independent_recovery',None)]
    need(len(events)==len(order),'continuity event inventory')
    head=None;terminals=set()
    for i,(event,(name,bad)) in enumerate(zip(events,order),1):
        x=signed[name];r=mut[bad] if bad else cases[name]['receipt'];gid=x['grant_digest']
        outcome='REJECTED_RECEIPT' if bad else x['outcome'];promotion='REJECTED_NO_PROMOTION' if bad else 'LOCAL_EXECUTION_EVIDENCE_ONLY' if outcome=='verified_success' else 'TERMINAL_HOLD'
        expected=dict(schema='ailee-41d-external-execution-continuity-v1',node_type='EXTERNAL_VCP_EXECUTION_EVIDENCE',prior_40l_head=src()[1],prev_event=head,
                      sequence=i,grant_digest=gid,receipt_digest=sha(raw(r)),outcome=outcome,promotion=promotion,boundary=BOUNDARY)
        need(decode(event['body_bytes'])==raw(expected),'continuity event semantic mismatch')
        need(j.pair_check(list(map(decode,event['pair'])),ks['ailee_continuity']['encoded'],'continuity',raw(expected),EPOCH,'ailee-vcp-continuity-v1')['hybrid_admitted'],'AILEE continuity signature')
        head=pd(event['pair']);need(event['event_digest']==head,'continuity digest')
        if not bad:need(gid not in terminals,'terminal grant repeated');terminals.add(gid)
        expected_ailee['%04d.event.json'%i]=event
    exact(aileedisk,expected_ailee,'actual AILEE issued/pending/terminal and event files')
    qt=q['quarantine'];need(decode(qt['corrupt_intent_hex'])==b'{truncated' and qt['state']==dict(reason='journal_integrity_or_recovery_unestablished',external_execution_authorized=False),'corrupt state quarantine')
    grant_valid(qt['grant'],ks,qt['response']['sent_unix_s']);need(response(qt['response'],423,qt['grant'])['error']=='GOVERNED_QUARANTINE','quarantine execution escaped')
    matching=q['matching_process_control'];im=matching['intent'];g,mgid,_=grant_valid(matching['envelope'],ks,im['checked_at'])
    need(im['envelope']==matching['envelope'] and im['worker_sha256']==q['binaries']['worker_sha256'] and matching['armed']['intent_sha256']==sha(raw(im)),'matching process control journal')
    mr=response(matching['lookup'],200,path='/receipts/'+mgid);mx=canonical(decode(mr['body_bytes']))
    exact(receipt_axes(matching['envelope'],mr,ks),dict(ailee_native_cose_valid=True,vcp_native_bundle_valid=True,raw_key_roles_distinct=True,shared_context_binding_valid=True),'matching process signed indeterminate')
    need(mx['outcome']=='indeterminate_termination' and mx['reason']=='supervisor_crash_containment_unestablished' and mx['process']['recovery_probe']=='MATCHING_PROCESS' and mx['process']['reaped'] is False and mx['output_hex'] is None and mx['gas_used'] is None and matching['matching_process_after'] is True,'matching process falsely reaped or signaled')
    exact(mx['process']['identity'],matching['armed']['identity'],'matching identity')
    exact(matching['quarantine'],dict(reason='armed_process_containment_unestablished',external_execution_authorized=False),'matching process quarantine')
    ge=canonical(decode(matching['blocked']['request_hex']));grant_valid(ge,ks,matching['blocked']['sent_unix_s'])
    need(response(matching['blocked'],423,ge)['error']=='GOVERNED_QUARANTINE','matching process allowed dispatch')
    return dict(schema='ailee-41d-independent-replay-v1',scope=SCOPE,vcp_commit=VCP,distinct_spent_grants=len(disk),verified_successes=4,
        verified_execution_failures=2,indeterminate_terminal_holds=2,pre_dispatch_denials=len(expected_neg),continuity_entries=len(events),
        signed_receipt_splice_axes=axes,wrong_role_rejected=True,raw_key_roles_distinct=True,native_and_cose_context_mismatch_rejected=True,native_framing_shift_rejected=True,
        replay_after_restart_rejected=True,socket_drop_idempotent_lookup=True,same_grant_id_reuse_rejected=True,false_success_semantics_rejected=True,matching_live_process_not_signaled_quarantine=True,actual_deadline_sigkill_reaped=True,supervisor_sigkill_cases=2,corrupt_journal_quarantined=True,
        external_execution_authorized=False)
def mutate(q):
    changes={
      'incorrect_native_gas':lambda x:x['disk_records'][gd(decode(x['grants']['add1']['grant_bytes']))]['worker-result']['result'].update(gas_used=99),
      'forged_authority':lambda x:x['boundary'].update(external_execution_authorized=True),
      'native_worker_unreaped':lambda x:x['cases']['spin'].update(receipt=x['cases']['add1']['receipt']),
      'raw_key_roles_collide':lambda x:x['keys'].update(vcp_executor=x['keys']['vcp_operator']),
      'receipt_context_splice':lambda x:x['cases']['add2'].update(receipt=x['cases']['add1']['receipt']),
      'delete_spent_grant':lambda x:x['disk_records'].pop(next(iter(x['disk_records']))),
      'crash_liveness_fabricated':lambda x:x['cases']['crash_active'].update(observed_probe='MATCHING_PROCESS'),
      'socket_drop_fabricated_response':lambda x:x['cases']['socket_drop']['post'].update(status=200),
      'terminal_continuity_removed':lambda x:x['continuity'].pop(),
      'quarantine_bypass':lambda x:x['quarantine']['response'].update(status=200),
      'matching_process_falsely_gone':lambda x:x['matching_process_control'].update(matching_process_after=False),
      'armed_predecessor_spliced':lambda x:x['disk_records'][gd(decode(x['grants']['add1']['grant_bytes']))]['armed'].update(intent_sha256='0'*64)}
    out=[]
    for name,fn in changes.items():
        x=copy.deepcopy(q);fn(x);reject(lambda:verify(x),name);out.append(name)
    return out
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--report',default=str(HERE/'qualification.json'));p.add_argument('--mutations',action='store_true');a=p.parse_args()
    q=json.loads(Path(a.report).read_bytes());r=verify(q)
    if a.mutations:r['archive_mutations_rejected']=mutate(q)
    print(raw(r).decode(),end='')
