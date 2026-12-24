"""Independent Python/OpenSSL signed continuity and actual directory verifier.
Does not import the filesystem transaction engine or Node signer.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re

HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('phase40h_independent',HERE.parent/'phase40h'/'verify.py')
ref=importlib.util.module_from_spec(spec);spec.loader.exec_module(ref)
encode,decode,sigverify,need=ref.encode,ref.decode,ref.sigverify,ref.need
def raw(x):return (json.dumps(x,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()
def sha(b):return hashlib.sha256(b).hexdigest()
def exact(a,b,m):need(raw(a)==raw(b),m)
KEY=bytes.fromhex('302a300506032b6570032100ef303635e69571e0a6df83408e83ee03959aa48ea5e42220ad366698995728e0')
THUMB=hashlib.sha256(encode({1:1,-1:6,-2:KEY[-32:]})).digest()
SCOPE='OFFLINE_LOCAL_SIGNED_FAILURE_CONTINUITY_ONLY'
SUBJECT='urn:ailee:phase40l:local-observatory'
PIN='ff6cae25e931d2857c214ea5d5770d17abf9dacc4b9d9f7bb634f49db96c2425'
KPIN='c4c2f5d0fabebfb0583494c234fdd7f3e866be5310f33d77797abbc2515bb114'
BOUNDARY=dict(external_execution_authorized=False,bitcoin_settlement=False,cloud_rollback_qualified=False,production_identity_provisioned=False,physical_power_loss_qualified=False,vcp_authorized=False)
FIELDS=set('schema scope subject sequence tx_id event_id prev_event outcome disk_action failure_code interrupted orphan_tmp_removed prior_pointer prior_inventory attempted_candidate candidate_source_inventory rejected_candidate_inventory recomputed_live quarantined operational_health local_continuity_signed scitt_transparency_status freshness external_anchor issuer_thumbprint key_epoch prior_key_thumbprint source_40d_implementation_sha256 source_40k_evidence_sha256 boundary'.split())
FILES={'inputs/capture.json','inputs/site-manifest.json','inputs/governed-graph.json','inputs/live-state.json','composite.json','inspection.html','manifest.json'}
ENTRY=re.compile(r'([0-9]{4})-(tx-[0-9]{4})\.cbor')
def parse_statement(wire):
    t=decode(wire);need(type(t) is tuple and t[0]==18 and len(t[1])==4,'not COSE_Sign1')
    protected,unprotected,payload,sig=t[1]
    headers={1:-19,2:['ailee-profile'],3:'application/json',4:THUMB,15:{1:'urn:ailee:phase40l:fixture-producer',2:SUBJECT},'ailee-profile':'AILEE_40L_LOCAL_CONTINUITY_V1'}
    need(protected==encode(headers) and unprotected=={} and type(payload) is bytes,'protected context or fabricated receipt')
    sigverify(KEY,protected,payload,sig)
    b=json.loads(payload);need(raw(b)==payload and set(b)==FIELDS,'statement shape/canonicalization')
    need(b['schema']=='ailee-40l-signed-continuity-v1' and b['scope']==SCOPE and b['subject']==SUBJECT and b['source_40d_implementation_sha256']==PIN and b['source_40k_evidence_sha256']==KPIN,'scope, subject or source')
    need(b['issuer_thumbprint']==THUMB.hex() and b['key_epoch']==1 and b['prior_key_thumbprint'] is None,'key scope')
    need(b['local_continuity_signed'] is True and b['scitt_transparency_status']=='unregistered' and b['freshness'] is None
         and b['external_anchor'] is None and b['operational_health']=='NOT_TESTED','receipt/freshness/health dishonesty')
    need(type(b['interrupted']) is bool and type(b['orphan_tmp_removed']) is bool and type(b['quarantined']) is bool,'invalid disclosure')
    exact(b['boundary'],BOUNDARY,'authority boundary')
    return b
def check_inventory(m,optional=False):
    if m is None:
        need(optional,'missing required inventory');return
    need(set(m)=={'files','sha256'} and set(m['files'])==FILES,'inventory shape')
    for meta in m['files'].values():
        need(set(meta)=={'bytes','sha256'} and type(meta['bytes']) is int and meta['bytes']>=0
             and re.fullmatch('[0-9a-f]{64}',meta['sha256']) is not None,'file digest shape')
    need(m['sha256']==sha(raw(m['files'])),'inventory digest mismatch')
def chain(records,retained_head,retained_count):
    need(type(retained_count) is int and 1<=retained_count<=32 and len(records)==retained_count,'retained count mismatch')
    prev=None;prior=None;ids=set();parsed=[]
    for n,(name,wire) in enumerate(records,1):
        b=parse_statement(wire);match=ENTRY.fullmatch(name)
        need(match and int(match.group(1))==n and match.group(2)==b['tx_id'] and b['tx_id'] not in ids
             and type(b['sequence']) is int and b['sequence']==n and b['prev_event']==prev,'gap, fork, or duplicate transaction')
        need(b['event_id']==sha(raw(dict(subject=SUBJECT,tx_id=b['tx_id'],sequence=n))),'event ID mismatch')
        for m in ('prior_inventory','candidate_source_inventory','rejected_candidate_inventory'):
            check_inventory(b[m],optional=True)
        live=b['recomputed_live'];need(set(live)=={'pointer','inventory','verified_release_bytes'} and type(live['verified_release_bytes']) is bool,'live measurement shape')
        check_inventory(live['inventory'],optional=b['quarantined'])
        if n==1:
            need(b['outcome']=='seeded' and b['disk_action']=='SEEDED_VERIFIED' and b['prior_pointer'] is None and b['prior_inventory'] is None
                 and b['failure_code'] is None and not b['interrupted'] and not b['quarantined'] and live['verified_release_bytes'] is True,'genesis')
        else:
            need(not prior['quarantined'] and b['prior_pointer']==prior['recomputed_live']['pointer'] and b['prior_inventory']==prior['recomputed_live']['inventory'],'prior byte continuity mismatch')
            action=b['disk_action'];out=b['outcome']
            if action=='SWITCHED_VERIFIED':
                need(live['verified_release_bytes'] and live['pointer']==b['attempted_candidate'] and live['inventory']==b['candidate_source_inventory']
                     and b['rejected_candidate_inventory'] is None and not b['quarantined'],'copied metadata or false switch')
                need((out=='switched' and b['failure_code'] is None and not b['interrupted'])
                     or (out=='recovered-degraded' and b['interrupted'] and b['failure_code'] is not None),'false switched outcome')
            elif action in ('ROLLED_BACK_VERIFIED','UNCHANGED_VERIFIED'):
                need(live['verified_release_bytes'] and live['pointer']==b['prior_pointer'] and live['inventory']==b['prior_inventory']
                     and b['rejected_candidate_inventory'] is not None and b['failure_code'] is not None and not b['quarantined'],'false restoration')
                need(out==('recovered-degraded' if action=='ROLLED_BACK_VERIFIED' or b['interrupted'] else 'failed'),'false restoration outcome')
            elif action=='QUARANTINED':
                need(out=='failed' and b['quarantined'] and b['failure_code'] is not None,'false quarantine')
            else:raise ValueError('unknown disk action')
            need(not b['orphan_tmp_removed'] or b['interrupted'],'orphan removed without interruption')
        parsed.append(b);ids.add(b['tx_id']);prev=sha(wire);prior=b
    need(prev==retained_head,'retained signed head mismatch')
    return parsed
def inventory_on_disk(path):
    need(path.is_dir() and not path.is_symlink(),'live directory invalid')
    files={};dirs=set()
    for p in sorted(path.rglob('*')):
        need(not p.is_symlink(),'symlink in active target')
        rel=p.relative_to(path).as_posix()
        if p.is_dir():dirs.add(rel)
        else:
            need(p.is_file(),'not a regular file');b=p.read_bytes();need(len(b)<=32*1024*1024,'file bound');files[rel]={'bytes':len(b),'sha256':sha(b)}
    need(set(files)==FILES and dirs=={'inputs'},'actual disk inventory mismatch')
    return {'files':files,'sha256':sha(raw(files))}
def disk_verification(root,retained_head,count):
    root=Path(root);log=root/'continuity'
    need(log.is_dir() and not log.is_symlink(),'continuity directory absent')
    recs=[]
    for p in sorted(log.iterdir()):
        need(p.is_file() and not p.is_symlink() and ENTRY.fullmatch(p.name),'unexpected log artifact')
        recs.append((p.name,p.read_bytes()))
    parsed=chain(recs,retained_head,count);last=parsed[-1]
    need(not (root/'pending.json').exists() and not (root/'pending.json').is_symlink(),'pending not cleared')
    active=root/'active.json';need(not active.is_symlink(),'active symlink')
    pointer=json.loads(active.read_bytes());need(active.read_bytes()==raw(pointer),'noncanonical live pointer')
    need(pointer==last['recomputed_live']['pointer'] and re.fullmatch('[a-f0-9]{64}',pointer['release_id']),'pointer mismatch')
    path=root/'releases'/pointer['release_id'];actual=inventory_on_disk(path)
    exact(actual,last['recomputed_live']['inventory'],'terminal actual bytes differ from signed statement')
    quarantine=root/'quarantine.json';need(quarantine.exists()==last['quarantined'] and not quarantine.is_symlink(),'quarantine marker mismatch')
    if quarantine.exists():
        marker=json.loads(quarantine.read_bytes());need(marker['schema']=='ailee-40l-quarantine-v1' and marker['tx_id']==last['tx_id'],'quarantine transaction mismatch')
    if last['recomputed_live']['verified_release_bytes']:
        m=json.loads((path/'manifest.json').read_bytes());p=m['payload']
        need(m['release_id']==pointer['release_id']==sha(raw(p)) and p['sequence']==pointer['sequence'],'manifest/pointer identity')
        exact(p['files'],{k:v for k,v in actual['files'].items() if k!='manifest.json'},'manifest bytes differ')
        need(p['authority'] is False and p['settlement'] is False and p['cloud_publication_established'] is False,'false 40D evidence')
    return dict(signed_entries=len(parsed),head=retained_head,actual_live_inventory_sha256=actual['sha256'],quarantined=last['quarantined'],
                local_receipts_registered=0,external_execution_authorized=False)
if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('root');ap.add_argument('head');ap.add_argument('count',type=int);a=ap.parse_args()
    print(raw(disk_verification(a.root,a.head,a.count)).decode(),end='')
