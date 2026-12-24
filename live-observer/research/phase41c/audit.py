"""Independent byte-level audit of an observed loopback wire campaign.

No imports from Node wire/daemon code. Actual monotonic duration observations
and signed timestamps remain in the raw report but not normalized outcomes.
"""
import argparse
import base64
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.exceptions import InvalidSignature

HERE=Path(__file__).resolve().parent
def load(name,path):
    s=importlib.util.spec_from_file_location(name,HERE.parent/path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
l=load('independent_old40l','phase40l/verify_disk.py');h=l.ref
k=load('independent_old40k','phase40k/verify.py');j=k.j
raw,H,sha,need,exact=j.raw,j.H,j.sha,j.need,j.exact
ORIGIN='ailee.invalid/41c-log';TSNAME='urn:ailee:phase41c:ts'
SCOPE='LOOPBACK_WIRE_TRANSPARENCY_AND_WITNESS_ONLY'
BOUNDARY={'external_execution_authorized':False,'production_identity_provisioned':False,'bitcoin_settlement':False,
          'public_service':False,'separate_admin_domains':False,'tls_qualified':False,'vcp_authorized':False}
SPKI=bytes.fromhex('302a300506032b6570032100')
PINS={
 'phase40h/scitt.mjs':'74c31e22cee0464c054cac629e850bdc1801b45e4b52fad04974f8f5fbff27a5',
 'phase40h/verify.py':'e0257f29bf06d99da2ce5cfd332075a83f05194f1595230d6f14b992ead93998',
 'phase40j/hybrid.mjs':'1e40396fd9632c1796553ba5a1b930f31da197b3517c1fd2079bba8cb4c553ce',
 'phase40j/verify.py':'9d5007ed9b6fbbf96f255e9ead8ca2ee6029370caa8dd9d29a35c4309df544ed',
 'phase40k/quorum.mjs':'632ac9d2a81fed3535feb11614a009d5bc96e114e1c7dbd72f8c3ba76bddc34a',
 'phase40k/verify.py':'c70219a3925ddef8d27072544a9cbdd7b787df2496a6aded9d9eda4bab05af3e',
 'phase40k/qualification.json':'c4c2f5d0fabebfb0583494c234fdd7f3e866be5310f33d77797abbc2515bb114',
 'phase40l/continuity.py':'16ff8e71ed64e40cc2c78592a41017a798d7e5645ef12210796b4cf21e8fd356',
 'phase40l/verify_disk.py':'af5cb8d537ac6404b77d70a5768d5e8d843b7f0f9bd1989581503587b43206f7'}
for name,digest in PINS.items():need(H((HERE.parent/name).read_bytes()).hex()==digest,'frozen source changed: '+name)
def fixture_public(name):return ed25519.Ed25519PrivateKey.from_private_bytes(H(('AILEE-40H-PUBLIC-TEST-KEY:'+name).encode())).public_key().public_bytes_raw()
LOG=fixture_public('41C-checkpoint-log');TS=fixture_public('41C-transparency-service');ISS=fixture_public('41C-statement-issuer')
def witness_pub(id):return fixture_public('40J-40K-'+id)
def kid(name,type_byte,pub):return H(name.encode()+b'\n'+bytes([type_byte])+pub)[:4]
def un64(x,n=None):
    b=base64.b64decode(x,validate=True);need(base64.b64encode(b).decode()==x and (n is None or len(b)==n),'base64 format');return b
def sigcheck(pub,signature,message):
    try:ed25519.Ed25519PublicKey.from_public_bytes(pub).verify(signature,message)
    except InvalidSignature:raise ValueError('invalid note signature')
def note(blob,allow_unknown=False):
    text=blob.decode('utf-8');need(text.endswith('\n') and not any(ord(c)<32 and c!='\n' for c in text),'note encoding')
    body,sigs=text.rsplit('\n\n',1);body+='\n'
    fields=body.splitlines();need(len(fields)==3 and re.fullmatch(r'0|[1-9][0-9]*',fields[1]),'note body')
    name,size,root=fields[0],int(fields[1]),un64(fields[2],32)
    need(size<=64 and (allow_unknown or name==ORIGIN),'note origin/size')
    need(body.encode()==name.encode()+b'\n'+str(size).encode()+b'\n'+base64.b64encode(root)+b'\n','noncanonical checkpoint')
    sigs=sigs.splitlines();need(1<=len(sigs)<=16,'signature count')
    ok=False
    for line in sigs:
        match=re.fullmatch(r'— ([^+\s]+) ([A-Za-z0-9+/=]+)',line);need(match is not None,'note signature')
        wire=un64(match[2]);need(len(wire)>=4,'signature length')
        if match[1]==ORIGIN and wire[:4]==kid(ORIGIN,1,LOG):
            need(len(wire)==68,'log signature length');sigcheck(LOG,wire[4:],body.encode());ok=True
    need(ok,'no trusted log signature');return body.encode(),size,root,sigs
def cosig(line,body,id,exchange=None):
    text=line.decode('utf-8');match=re.fullmatch(r'— ([^+\s]+) ([A-Za-z0-9+/=]+)\n',text)
    name='ailee.invalid/witness/'+id;pub=witness_pub(id)
    need(match is not None and match[1]==name,'witness note identity')
    b=un64(match[2],76);need(b[:4]==kid(name,4,pub),'witness key identifier')
    t=int.from_bytes(b[4:12],'big');need(t<=2**63-1,'timestamp bound')
    sigcheck(pub,b[12:],b'cosignature/v1\ntime '+str(t).encode()+b'\n'+body)
    if exchange is not None:
        need(exchange['started_ms']//1000-1<=t<=exchange['ended_ms']//1000+1,'cosignature wall time outside observed request')
    return t
def response(e,status):
    need(e['status']==status and type(e['elapsed_ms']) is int and e['elapsed_ms']>=0
         and e['ended_ms']>=e['started_ms'],'wire status/timing')
    if status=='TIMEOUT':need(e['body_hex'] is None and e['elapsed_ms']>=e['timeout_ms']-100,'unobserved deadline expiry')
    elif status=='CONNECTION_REFUSED':need(e['body_hex'] is None,'refused connection unexpectedly returned bytes')
    else:need(type(e['body_hex']) is str and e['elapsed_ms']<=e['timeout_ms'],'missing or late wire body')
def rb(e):return bytes.fromhex(e['body_hex'])
def rq(e):return bytes.fromhex(e['request_hex'])
def cp_request(blob):
    left,right=blob.split(b'\n\n',1);lines=left.decode().splitlines()
    need(re.fullmatch(r'old (0|[1-9][0-9]*)',lines[0]),'request old size')
    return int(lines[0][4:]),[un64(x,32) for x in lines[1:]],right
def receipt(wire,entry,log,i):
    ph,p,uh,payload,sig=h.parse_cose(wire);der=SPKI+TS
    expected={1:-19,4:H(der)[:16],15:{1:TSNAME,2:ORIGIN},395:1,'ailee-tree-size':len(log)}
    need(p==expected and payload is None and uh=={396:{-1:[h.encode([len(log),i,h.expected_path(log,i)])]}}
         and entry==log[i],'receipt context/path')
    h.sigverify(der,ph,h.root_from_nodes(log),sig)
def quorum(config,votes,cp):
    a=k.structural(config);ids=[]
    for v in votes:
        need(k.shape(v,'witness_id,pair') and v['witness_id'] not in ids,'duplicate wire vote')
        w=next((x for x in config['roster'] if x['id']==v['witness_id']),None)
        need(w is not None and w['available'] and k.vote_valid(config,v,cp,config['epoch']),'ineligible/wrong hybrid vote');ids.append(w['id'])
    d=k.diversity(config,ids)
    verdict='HOLD_UNKNOWN_DEPENDENCIES' if a['unknown_dependencies'] else 'HOLD_STRUCTURAL_THRESHOLD' if not a['structurally_eligible'] else 'HOLD_INSUFFICIENT_DISTINCT_VOTES' if len(ids)<config['q'] else 'HOLD_INSUFFICIENT_DIVERSE_VOTES' if d['eligible_blast_mis']['size']<config['min_independent_votes'] else 'QUALIFIED_LOCAL_CHECKPOINT_EVIDENCE_ONLY'
    return dict(analysis=a,verified_distinct_hybrid_votes=len(ids),vote_diversity=d,verdict=verdict,boundary=k.BOUNDARY)


def verify(q):
    need(set(q)==set('actual_local_disk_verified boundary consistency_response daemon_counts disconnection duplicate_registration final_checkpoint final_receipts growth_witnesses initial_checkpoint initial_receipts initial_witnesses invalid_log_signature invalid_proof invalid_registration late_witness_state legacy_head legacy_prefix local_disk_observation missing_receipt monitor offline_503 registrations regressive_old_size same_checkpoint same_size_fork schema scope third_statement ts_restart unknown_origin vote_rounds witness_restart witness_states wrong_vote_checkpoint'.split())
         and q['schema']=='ailee-41c-wire-qualification-v1' and q['scope']==SCOPE,'scope/report fields');exact(q['boundary'],BOUNDARY,'false authority boundary')
    exact(q['daemon_counts'],{'simultaneous_transparency_processes':1,'simultaneous_witness_processes':7},'daemon inventory')
    prefix=[(x['filename'],bytes.fromhex(x['statement'])) for x in q['legacy_prefix']]
    legacy=l.chain(prefix,q['legacy_head'],2);need(legacy[-1]['outcome']=='recovered-degraded' and legacy[-1]['disk_action']=='ROLLED_BACK_VERIFIED'
          and q['actual_local_disk_verified'] is True,'local rollback evidence')
    disk=q['local_disk_observation']
    need(disk['signed_entries']==2 and disk['head']==q['legacy_head'] and disk['actual_live_inventory_sha256']==legacy[-1]['recomputed_live']['inventory']['sha256'] and disk['quarantined'] is False and disk['external_execution_authorized'] is False,'actual local observation mismatch')
    response(q['offline_503'],503);need(rq(q['offline_503'])==prefix[0][1] and q['offline_503']['content_type']=='application/concise-problem-details+cbor'
         and h.decode(rb(q['offline_503']))=={-1:'Service unavailable'},'offline probe context');response(q['disconnection'],'CONNECTION_REFUSED')
    third=bytes.fromhex(q['third_statement']);ph,p,uh,payload,sig=h.parse_cose(third);der=SPKI+ISS
    need(p==h.headers(der,'urn:ailee:lab:producer',{3:'application/json'}) and uh=={} and payload==raw({'schema':'ailee-41c-signed-false-authority-control-v1','external_execution_authorized':True}),'third control claim')
    h.sigverify(der,ph,payload,sig)
    log=[x[1] for x in prefix]+[third]
    need(len(q['registrations'])==len(log),'registration count')
    for entry,row in zip(log,q['registrations']):
        post=row['post'];pending=row['pending'];response(post,202);response(pending,204)
        need(post['method']=='POST' and post['path']=='/entries' and rq(post)==entry and post['location']=='/entries/'+H(entry).hex()
             and pending['method']=='GET' and pending['path']==post['location'] and rb(pending)==b'','registration/poll context')
    duplicate=q['duplicate_registration'];response(duplicate,202);need(rq(duplicate)==log[0] and duplicate['location']==q['registrations'][0]['post']['location'],'duplicate idempotence')
    response(q['invalid_registration'],400);response(q['missing_receipt'],404)
    for x in ('invalid_registration','missing_receipt'):need(q[x]['content_type']=='application/concise-problem-details+cbor' and type(h.decode(rb(q[x]))) is dict,'problem details response')
    for key,ll in [('initial_receipts',log[:2]),('final_receipts',log)]:
        need(len(q[key])==len(ll),'receipt inventory')
        for i,e in enumerate(q[key]):
            response(e,200);need(e['content_type']=='application/cose' and e['path']=='/entries/'+H(ll[i]).hex(),'receipt retrieval resource')
            receipt(rb(e),ll[i],ll,i)
    response(q['initial_checkpoint'],200);response(q['final_checkpoint'],200);response(q['ts_restart'],200)
    n2=rb(q['initial_checkpoint']);n3=rb(q['final_checkpoint']);b2,s2,r2,_=note(n2);b3,s3,r3,_=note(n3)
    need(s2==2 and s3==3 and r2==h.root_from_nodes(log[:2]) and r3==h.root_from_nodes(log) and rb(q['ts_restart'])==n2,'log checkpoint/restart')
    response(q['consistency_response'],200)
    proof=[un64(x,32) for x in json.loads(rb(q['consistency_response']))];need(proof==h.expected_consistency(log,2),'independent consistency path')
    ids=['w'+str(i) for i in range(7)];timely=ids[:-1]
    need([x['id'] for x in q['initial_witnesses']]==ids and [x['id'] for x in q['growth_witnesses']]==timely,'actual witness responder inventory')
    for name,old_size,proofs,n,body in [('initial_witnesses',0,[],n2,b2),('growth_witnesses',2,proof,n3,b3)]:
        for row in q[name]:
            id=row['id'];e=row['exchange'];expected= 'TIMEOUT' if name=='initial_witnesses' and id=='w6' else 200
            response(e,expected);need(cp_request(rq(e))==(old_size,proofs,n) and e['path']=='/add-checkpoint','witness request binding')
            if expected==200:cosig(rb(e),body,id,e)
    late=q['late_witness_state'];need(late['latest']['size']==2 and late['latest']['root']==r2.hex() and bytes.fromhex(late['latest']['note'])==n2,'late witness persistence');cosig(late['latest']['cosignature'].encode(),b2,'w6')
    need(q['initial_witnesses'][-1]['exchange']['status']=='TIMEOUT','late cosignature counted')
    # Verify actual signed log fork and invalid consistency requests before refusing them.
    invalid=q['invalid_proof'];response(invalid,422);prior,pf,no=cp_request(rq(invalid))
    need(prior==2 and no==n3 and pf!=proof,'invalid proof control')
    fork=q['same_size_fork'];response(fork,422);prior,pf,fork_note=cp_request(rq(fork));_,sz,fr,_=note(fork_note)
    need(prior==sz==3 and pf==[] and fr!=r3,'not genuine same-size validly signed fork')
    oldsize=q['regressive_old_size'];response(oldsize,409);need(rb(oldsize)==b'3\n' and oldsize['content_type']=='text/x.tlog.size' and cp_request(rq(oldsize))[0]==2,'409 latest-size contract')
    again=q['same_checkpoint'];response(again,200);need(cp_request(rq(again))==(3,[],n3),'same checkpoint context');cosig(rb(again),b3,'w0',again)
    unknown=q['unknown_origin'];response(unknown,404);_,_,unknown_note=cp_request(rq(unknown));u,_,_,_=note(unknown_note,allow_unknown=True);need(not u.startswith(ORIGIN.encode()+b'\n'),'not unknown origin')
    bad=q['invalid_log_signature'];response(bad,403)
    try:note(cp_request(rq(bad))[2])
    except ValueError:pass
    else:raise ValueError('invalid log note actually valid')
    mon=q['monitor'];rst=q['witness_restart'];response(mon,200);response(rst,200)
    need(rb(mon)==rb(rst)==n3+rb(again),'witness restart/monitor cosignature persistence')
    monitoring_body,_,_,_=note(rb(mon));need(monitoring_body==b3,'monitor checkpoint')
    states=q['witness_states'];need(set(states)==set(timely),'durable witness inventory')
    for id,st in states.items():
        last=st['latest'];need(last['size']==3 and last['root']==r3.hex() and bytes.fromhex(last['note'])==n3,'persisted witness regression')
        cosig(last['cosignature'].encode(),b3,id)
        if id=='w0':
            expected=[(n3,n2,rq(invalid)),(fork_note,n3,rq(fork))]
            need(len(st['rejected'])==len(expected),'conflict evidence count')
            for actual,(a,b,c) in zip(st['rejected'],expected):
                need(actual==dict(note=a.hex(),old_note=b.hex(),request_sha256=H(c).hex()),'conflict evidence not preserved')
        else:need(st['rejected']==[],'unexpected witness rejection history')
    cp=H(b3).hex()
    configs=json.loads((HERE.parent/'phase40k'/'qualification.json').read_bytes())['cases']
    declared={'clean':configs[0]['config'],'shared':configs[1]['config']}
    expect=[('normal','clean','QUALIFIED_LOCAL_CHECKPOINT_EVIDENCE_ONLY',6),
            ('normal','shared','HOLD_STRUCTURAL_THRESHOLD',6),('timeout','clean','HOLD_INSUFFICIENT_DISTINCT_VOTES',4)]
    results=[]
    need(len(q['vote_rounds'])==len(expect),'wire quorum round count')
    for row,(scenario,config,v,n) in zip(q['vote_rounds'],expect):
        need(row['scenario']==scenario and row['config']==config and [x['id'] for x in row['responses']]==timely,'round context')
        votes=[]
        for vr in row['responses']:
            id=vr['id'];e=vr['exchange'];response(e,'TIMEOUT' if scenario=='timeout' and id in ('w4','w5') else 200)
            exact(json.loads(rq(e)),{'checkpoint':cp,'config':config,'scenario':scenario},'wire vote request')
            if e['status']==200:
                vote=json.loads(rb(e));need(vote['witness_id']==id,'wire responder identity mismatch');votes.append(vote)
        result=quorum(declared[config],votes,cp);exact(result,row['result'],'quorum adapter result')
        need(len(votes)==n and result['verdict']==v and result['boundary']['external_execution_authorized'] is False,'wire vote gate escaped')
        results.append(dict(config=config,scenario=scenario,verdict=v,timely_votes=n,timeouts=len(timely)-n))
    response(q['wrong_vote_checkpoint'],409)
    return {'schema':'ailee-41c-independent-wire-replay-v1','scope':SCOPE,'legacy_signed_entries':2,'actual_local_disk_verified_by_driver':True,
            'registered_entries':3,'verified_receipts':5,'pending_responses':3,'observed_service_503':1,'observed_connection_refusal':1,
            'verified_log_checkpoints':2,'initial_timely_cosignatures':6,'growth_timely_cosignatures':6,'late_cosignature_preserved_not_counted':1,
            'persisted_conflicting_or_inconsistent_requests':2,'wire_quorum_rounds':results,
            'valid_registered_false_authority_claim':True,'external_execution_authorized':False}


def mutate(q):
    changes={
       'alter_registered_statement':lambda x:x.update(third_statement=x['legacy_prefix'][0]['statement']),
       'receipt_splice':lambda x:x['final_receipts'].__setitem__(0,x['final_receipts'][1]),
       'false_receipt_status':lambda x:x['registrations'][0]['pending'].update(status=200),
       'cosignature_splice':lambda x:x['growth_witnesses'][0]['exchange'].update(body_hex=x['growth_witnesses'][1]['exchange']['body_hex']),
       'fork_evidence_deleted':lambda x:x['witness_states']['w0']['rejected'].pop(),
       'late_cosignature_promoted':lambda x:x['initial_witnesses'][-1]['exchange'].update(status=200,body_hex=x['growth_witnesses'][0]['exchange']['body_hex']),
       'timeout_promoted':lambda x:x['vote_rounds'][2]['responses'][4]['exchange'].update(status=200,body_hex=x['vote_rounds'][0]['responses'][4]['exchange']['body_hex']),
       'cross_config_vote_splice':lambda x:x['vote_rounds'][1]['responses'][0]['exchange'].update(body_hex=x['vote_rounds'][0]['responses'][0]['exchange']['body_hex']),
       'false_threshold_verdict':lambda x:x['vote_rounds'][1]['result'].update(verdict='QUALIFIED_LOCAL_CHECKPOINT_EVIDENCE_ONLY'),
       'false_authority':lambda x:x['boundary'].update(external_execution_authorized=True)}
    rejected=[]
    for name,fn in changes.items():
        x=copy.deepcopy(q);fn(x)
        try:verify(x)
        except (ValueError,KeyError,TypeError,IndexError,AttributeError):rejected.append(name)
        else:raise ValueError(name+' accepted')
    return rejected

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--report',default=str(HERE/'qualification.json'));p.add_argument('--mutations',action='store_true');a=p.parse_args()
    q=json.loads(Path(a.report).read_bytes());r=verify(q)
    if a.mutations:r['archive_mutations_rejected']=mutate(q)
    print(raw(r).decode(),end='')
