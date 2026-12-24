"""Restricted 41D adapter contract. Exact raw-byte digests, not translated structs."""
import functools
import importlib.util
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import time
from supervisor import raw,digest,need,FIXTURES

HERE=Path(__file__).resolve().parent
VCP_COMMIT='3a194bb34ab5f3aa2e2a36e6d30b1ff919594047'
SOURCE_PIN='4950452707d6fba51f1f0c91bd5e427d5dda2b52c59ecd01cbd1b1c6047acc34'
WIRE_PIN='9b928eab981d80161aaff58f4d15c4e90ee7714728880ef0b4be62363891ceab'
EPOCH=7
SUB='urn:ailee:41d:restricted-lab'
TARGET='urn:ambient-vcp:41d:loopback-fixture'
SCOPE='RESTRICTED_LOCAL_PINNED_VCP_EXECUTION_ONLY'
BOUNDARY=dict(external_execution_authorized=False,public_service=False,bitcoin_settlement=False,production_identity_provisioned=False,physical_execution_attested=False,production_vcp_authorized=False)
def hexbytes(s,limit=32768):
    need(type(s) is str and len(s)<=2*limit and re.fullmatch('(?:[0-9a-f]{2})*',s) is not None,'hex wire')
    return bytes.fromhex(s)
def exact_keys(x,fields):return type(x) is dict and set(x)==set(fields.split())
def checked_json(b):
    x=json.loads(b);need(raw(x)==b,'noncanonical raw JSON');return x
def grant_digest(body):return digest(b'ailee-vcp-grant-v1\0'+body)
def pair_digest(pair):
    need(type(pair) is list and len(pair)==2,'ordered pair inventory')
    a,b=map(hexbytes,pair)
    return digest(b'ailee-vcp-cose-pair-v1\0'+struct.pack('>I',len(a))+a+struct.pack('>I',len(b))+b)
def tool(cmd,x):
    p=subprocess.run(cmd,input=raw(x),capture_output=True,timeout=30)
    need(p.returncode==0,'native profile tool rejected: '+p.stderr.decode()[-300:]);return json.loads(p.stdout)
def cose(mode,role,**x):return tool(['node',str(HERE/'ailee.mjs')],dict(mode=mode,role=role,**x))
def native(mode,role,**x):return tool([os.environ['AILEE_41D_AUTH']],dict(mode=mode,role=role,**x))
def native_payload(body,pair):
    g=checked_json(body)
    return raw(dict(schema='ailee-vcp-native-grant-binding-v1',grant_digest=grant_digest(body),ailee_grant_pair_digest=pair_digest(pair),subject=g['subject'],target=g['target'],epoch=g['epoch']))
def native_bundle(mode,role,payload,**x):return native(mode,role,payload=list(payload),**x)
@functools.lru_cache(maxsize=1)
def source():
    sourcepath=HERE.parent/'phase41b'/'qualification.json';b=sourcepath.read_bytes()
    need(digest(b)==SOURCE_PIN and digest((HERE.parent/'phase41c'/'hardening-independent.json').read_bytes())==WIRE_PIN,'source evidence pin')
    spec=importlib.util.spec_from_file_location('phase41d_source_oracle',HERE.parent/'phase41b'/'audit.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
    q=json.loads(b);return {r['sequence']:r for r in m.gate(q)}
def grant_body(id,function,sequence,expires):
    need(function in FIXTURES,'fixture function');inputs=bytes.fromhex('1100000019000000') if function=='add' else b''
    r=source()[sequence]
    return dict(schema='ailee-vcp-grant-v1',scope=SCOPE,grant_id=id,subject=SUB,target=TARGET,epoch=EPOCH,
        source_bundle_sha256=SOURCE_PIN,source_sequence=sequence,source_checkpoint_sha256=r['checkpoint_sha256'],source_entry_sha256=r['entry_sha256'],
        operation='EXECUTE_PINNED_LOCAL_FIXTURE_ONLY',function=function,module_sha256=digest(FIXTURES[function]),input_hex=inputs.hex(),input_sha256=digest(inputs),
        instruction_limit=1000000000 if function=='spin' else 500,memory_limit_bytes=1048576,timeout_ms=1400 if function=='spin' else 4000,
        expires_at=expires,boundary=BOUNDARY)
def issue(id,function,sequence,expires):
    g=grant_body(id,function,sequence,expires);b=raw(g);p=cose('sign','issuer',body=b.hex(),epoch=EPOCH)
    n=native_bundle('sign','vcp-operator',native_payload(b,p),epoch=EPOCH,nonce=id,expires_at=expires)
    return dict(grant_bytes=b.hex(),ailee_pair=p,vcp_grant_bundle=n)
def check_grant(envelope,now,*,policy=True):
    need(exact_keys(envelope,'grant_bytes ailee_pair vcp_grant_bundle'),'grant envelope shape')
    b=hexbytes(envelope['grant_bytes'],8192);g=checked_json(b)
    need(type(g.get('grant_id')) is str and re.fullmatch('[0-9a-f]{32}',g['grant_id']) is not None and type(g.get('expires_at')) is int,'grant id/expiry')
    need(type(g.get('source_sequence')) is int and g['source_sequence'] in source() and g.get('function') in FIXTURES,'source/fixture selection')
    expected=grant_body(g['grant_id'],g['function'],g['source_sequence'],g['expires_at'])
    need(b==raw(expected),'grant violates pinned field context')
    pair=envelope['ailee_pair'];pd=pair_digest(pair)
    result=cose('verify','issuer',body=b.hex(),pair=pair,epoch=EPOCH)
    need(result['hybrid_admitted'] and not result['authorization_granted'],'AILEE COSE pair invalid')
    v=envelope['vcp_grant_bundle'];need(exact_keys(v,'algorithm signer_key_id epoch nonce expires_at ed25519_sig mldsa65_sig'),'VCP native grant shape')
    need(v['nonce']==g['grant_id'] and v['epoch']==EPOCH and v['expires_at']==g['expires_at'],'VCP grant metadata mismatch')
    n=native_bundle('verify','vcp-operator',native_payload(b,pair),epoch=EPOCH,now=now,bundle=v);need(n['valid'],'VCP native grant invalid or expired')
    if policy:
        need(now<g['expires_at']<=now+300,'grant outside current local window')
        need(source()[g['source_sequence']]['verdict']=='LOCAL_EVIDENCE_PUBLICATION_ELIGIBLE','source evidence hold')
    return g,grant_digest(b),pd
def make_receipt(env,grant,gid,pd,outcome,checked_at):
    b=dict(schema='vcp-exec-receipt-v1',scope=SCOPE,subject=SUB,target=TARGET,epoch=EPOCH,grant_id=grant['grant_id'],
        grant_digest=gid,ailee_grant_pair_digest=pd,source_checkpoint_sha256=grant['source_checkpoint_sha256'],
        wasm_module_sha256=grant['module_sha256'],input_digest=grant['input_sha256'],function=grant['function'],
        instruction_limit=grant['instruction_limit'],memory_limit_bytes=grant['memory_limit_bytes'],timeout_ms=grant['timeout_ms'],
        checked_at=checked_at,observed_at=int(time.time()),outcome=outcome['outcome'],reason=outcome['reason'],process=outcome['process'],
        gas_used=outcome['gas_used'],output_hex=outcome['output_hex'],output_digest=digest(bytes.fromhex(outcome['output_hex'])) if outcome['output_hex'] is not None else None,boundary=BOUNDARY)
    return sign_receipt(b)
def sign_receipt(b,role='vcp-executor'):
    payload=raw(b)
    return dict(body_bytes=payload.hex(),bundle=native_bundle('sign',role,payload,epoch=EPOCH,nonce=b['grant_digest'],expires_at=b['observed_at']+3600))
def check_receipt(env,receipt):
    g,gid,pd=check_grant(env,checked_json(hexbytes(receipt['body_bytes']))['checked_at'])
    need(exact_keys(receipt,'body_bytes bundle'),'receipt shape')
    b=hexbytes(receipt['body_bytes']);x=checked_json(b);v=receipt['bundle']
    need(v['nonce']==gid and v['epoch']==EPOCH and v['expires_at']==x['observed_at']+3600,'receipt metadata mismatch')
    need(native_bundle('verify','vcp-executor',b,epoch=EPOCH,now=x['observed_at'],bundle=v)['valid'],'native executor signature invalid')
    need(x['grant_digest']==gid and x['ailee_grant_pair_digest']==pd and x['grant_id']==g['grant_id'] and
         x['source_checkpoint_sha256']==g['source_checkpoint_sha256'] and x['wasm_module_sha256']==g['module_sha256'] and x['input_digest']==g['input_sha256'] and
         all(x[k]==g[k] for k in ('function','instruction_limit','memory_limit_bytes','timeout_ms','subject','target','epoch')) and x['boundary']==BOUNDARY,'signed receipt context splice')
    need(x['schema']=='vcp-exec-receipt-v1' and x['scope']==SCOPE and type(x['observed_at']) is int and x['observed_at']>=x['checked_at'],'receipt schema/time')
    need(x['outcome'] in ('verified_success','verified_execution_failure','indeterminate_termination'),'outcome shape')
    p=x['process']
    if x['outcome']=='verified_success':
        need(x['function']=='add' and x['reason']=='completed' and x['output_hex']=='2a000000' and x['output_digest']==digest(bytes.fromhex(x['output_hex'])) and type(x['gas_used']) is int and 0<=x['gas_used']<=g['instruction_limit']
             and p['exit_status']==0 and p['reaped'] and p['group_absent'] and p['active_owned_after_reap']==0 and not p['watchdog_kill'] and p['deadline_met'] and p['go_sent'] and p['elapsed_ms']<=g['timeout_ms'],'false verified success')
    else:
        need(x['output_hex'] is None and x['output_digest'] is None,'failure includes output')
        if x['outcome']=='verified_execution_failure':
            need(p['reaped'] and p['group_absent'] and p['active_owned_after_reap']==0,'unconfirmed failure termination')
            if x['reason']=='killed_timeout':need(p['watchdog_kill'] and p['signal']==9 and p['exit_status'] is None and x['gas_used'] is None and not p['deadline_met'] and p['elapsed_ms']>=g['timeout_ms'],'false deadline kill')
            elif x['reason']=='native_trap':need(not p['watchdog_kill'] and p['exit_status']==0 and p['deadline_met'] and type(x['gas_used']) is int and 0<=x['gas_used']<=g['instruction_limit'],'false native trap')
            else:need(x['reason']=='late_exit' and not p['deadline_met'] and x['gas_used'] is None,'unclassified failure')
        else:need(x['gas_used'] is None,'indeterminate contains gas assertion')
    return x
