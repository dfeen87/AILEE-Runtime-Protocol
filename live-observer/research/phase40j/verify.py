"""Independent Python/cryptography (OpenSSL) verifier of real COSE bytes.

The Rust fips204 signer/verification adapter and Node CBOR generator are not imported.
Reuse the Python-only restricted CBOR and iterative Merkle reference from 40H.
"""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ed25519,mldsa
from cryptography.exceptions import InvalidSignature

HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('independent_40h',HERE.parent/'phase40h'/'verify.py')
reference=importlib.util.module_from_spec(spec);spec.loader.exec_module(reference)
encode,decode,need,root_from_nodes,expected_path=reference.encode,reference.decode,reference.need,reference.root_from_nodes,reference.expected_path
def raw(x):return (json.dumps(x,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()
def H(b):return hashlib.sha256(b).digest()
def sha(x):return H(raw(x)).hex()
def exact(a,b,m):need(raw(a)==raw(b),m)
ED,PQ=-19,-49
SCOPE='OFFLINE_HYBRID_COSE_EVIDENCE_QUALIFICATION_ONLY'
PROFILE='AILEE_ED25519_AND_MLDSA65_V1'
BOUNDARY=dict(authorization_granted=False,production_identity_provisioned=False,bitcoin_settlement=False,physical_execution_attested=False,vcp_authorized=False)
PINS=dict(phase40h='7a549cd7d57252b6866e304a07f071cbaa503ae7450517e1a6dfdf8ab01eca46',phase40i='c9da938941fbd8428ea54302a5f9d9e1c161b0ec7fe4cc5f28cd08c360f736c7',audit='816192b9cc2de1d3d4f8a2d9bb5a01e97385f0375996d6da38069c308c671801')
def source(path,pin):
    b=path.read_bytes();need(H(b).hex()==pin,'frozen input mismatch');return json.loads(b)
def expected_claims():
    h=source(HERE.parent/'phase40h'/'qualification.json',PINS['phase40h'])
    i=source(HERE.parent/'phase40i'/'qualification.json',PINS['phase40i'])['fixture_campaign']
    source(HERE.parent/'phase40i'/'witness-audit-report.json',PINS['audit'])
    claims=[dict(schema='ailee-40j-historical-scitt-evidence-v1',scope=SCOPE,profile=PROFILE,evidence_class='40H_HISTORICAL_TRANSPARENCY_EVIDENCE_NEW_LAB_ENDORSEMENT',
                 source_sha256=PINS['phase40h'],prior_transparent_statement_sha256=H(bytes.fromhex(h['transparent_statements'][j])).hex(),
                 reported_height=height,epoch=7,boundary=BOUNDARY) for j,height in enumerate((981454,981455))]
    wc=[dict(schema='ailee-40j-historical-witness-evidence-v1',scope=SCOPE,profile=PROFILE,evidence_class='40I_HISTORICAL_WITNESS_EVIDENCE_NEW_LAB_ENDORSEMENT',
             source_sha256=PINS['phase40i'],witness_audit_sha256=PINS['audit'],checkpoint_sha256=cp,epoch=ep,boundary=BOUNDARY)
        for cp,ep in [(i['first_checkpoint'],1),(i['final_checkpoint'],2)]]
    return claims,wc
def thumb(alg,pub):return H(encode({1:1,-1:6,-2:pub} if alg==ED else {1:7,3:PQ,-1:pub}))
def key(rawkey,alg):
    k=decode(rawkey);need(type(k) is dict,'COSE key map')
    pub=k.get(-2 if alg==ED else -1)
    need(type(pub) is bytes and len(pub)==(32 if alg==ED else 1952),'key lengths')
    kid=thumb(alg,pub)
    expected={1:1,2:kid,3:ED,-1:6,-2:pub} if alg==ED else {1:7,2:kid,3:PQ,-1:pub}
    need(encode(expected)==rawkey,'key profile, algorithm, thumbprint or private field')
    return pub,kid
def role_keys(roles,fixed):
    need(set(roles)=={'issuer','transparency','witness'},'role inventory')
    eds,pqs=set(),set()
    for role,keys in roles.items():
        need(set(keys)=={'ed','pq'},'key inventory')
        ed,edkid=key(keys['ed'],ED);pq,pqkid=key(keys['pq'],PQ)
        need(ed not in eds and pq not in pqs,'raw underlying key reused')
        eds.add(ed);pqs.add(pq)
        if fixed:
            edseed=H(('AILEE-40H-PUBLIC-TEST-KEY:40J-'+role).encode())
            pqseed=H(('AILEE-40J-PUBLIC-FIXTURE-PQ:'+role).encode())
            need(ed25519.Ed25519PrivateKey.from_private_bytes(edseed).public_key().public_bytes_raw()==ed,'independent Ed key derivation')
            need(mldsa.MLDSA65PrivateKey.from_seed_bytes(pqseed).public_key().public_bytes_raw()==pq,'independent ML-DSA public derivation')
    return True
def headers(role_name,role,alg,payload,epoch,kind,extra=None):
    _,ed=key(role['ed'],ED);_,pq=key(role['pq'],PQ)
    pair_id=sha(dict(profile=PROFILE,kind=kind,epoch=epoch,payload_sha256=H(payload).hex(),ed_kid=ed.hex(),pq_kid=pq.hex()))
    critical=['ailee-hybrid-profile','ailee-pair-id','ailee-companion-kid','ailee-epoch']+[k for k in (extra or {}) if type(k) is str]
    return {1:alg,2:critical,4:ed if alg==ED else pq,15:{1:'urn:ailee:40j:'+role_name,2:'urn:ailee:40j:'+kind},
            'ailee-hybrid-profile':PROFILE,'ailee-pair-id':pair_id,'ailee-companion-kid':pq if alg==ED else ed,'ailee-epoch':epoch,**(extra or {})}
def parse(blob):
    t=decode(blob);need(type(t) is tuple and t[0]==18 and type(t[1]) is list and len(t[1])==4,'COSE Sign1 shape')
    ph,uh,payload,sig=t[1];need(type(ph) is bytes and type(uh) is dict and (payload is None or type(payload) is bytes) and type(sig) is bytes,'COSE fields')
    return ph,decode(ph),uh,payload,sig
def verify_crypto(alg,pub,sig,preimage,context=b''):
    need(type(sig) is bytes and len(sig)==(64 if alg==ED else 3309),'signature length')
    if alg==ED:ed25519.Ed25519PublicKey.from_public_bytes(pub).verify(sig,preimage)
    else:mldsa.MLDSA65PublicKey.from_public_bytes(pub).verify(sig,preimage,context=context)
    return True
def envelope(blob,alg,h,payload,keyraw,uh=None,detached=False):
    ph,actual,u,body,sig=parse(blob)
    need(ph==encode(h) and u==(uh or {}) and (body is None if detached else body==payload),'envelope context')
    pub,_=key(keyraw,alg)
    return verify_crypto(alg,pub,sig,encode(['Signature1',ph,b'',payload]))
def safe(fn):
    try:return fn() is True
    except (ValueError,KeyError,TypeError,IndexError,InvalidSignature):return False
def verdict(ed,pq,complete=True):return dict(classical_valid=ed,pq_valid=pq,hybrid_admitted=complete and ed and pq,authorization_granted=False)
def pair_check(blobs,role,name,payload,epoch,kind):
    def one(blob,alg):return safe(lambda:envelope(blob,alg,headers(name,role,alg,payload,epoch,kind,{3:'application/json'}),payload,role['ed' if alg==ED else 'pq']))
    if len(blobs)==2:return verdict(one(blobs[0],ED),one(blobs[1],PQ))
    if len(blobs)==1:return verdict(one(blobs[0],ED),one(blobs[0],PQ),False)
    return verdict(False,False,False)
def receipt_check(blobs,role,entry,log,r,n,index,epoch):
    def one(blob,alg):
        ph,_,uh,_,sig=parse(blob)
        expected={396:{-1:[encode([n,index,expected_path(log,index)])]}}
        need(uh==expected and r==root_from_nodes(log),'receipt path or pinned root')
        context=raw(dict(kind='RFC9162_INCLUSION',entry_sha256=H(entry).hex(),root=r.hex(),size=n,index=index))
        hh=headers('transparency',role,alg,context,epoch,'inclusion',{395:1,'ailee-tree-size':n,'ailee-leaf-index':index})
        return envelope(blob,alg,hh,r,role['ed' if alg==ED else 'pq'],expected,True)
    if len(blobs)==2:return verdict(safe(lambda:one(blobs[0],ED)),safe(lambda:one(blobs[1],PQ)))
    if len(blobs)==1:return verdict(safe(lambda:one(blobs[0],ED)),safe(lambda:one(blobs[0],PQ)),False)
    return verdict(False,False,False)
def transparent_check(envs,roles,payload,log,r,base):
    role_keys(roles,False);need(len(envs)==2,'missing paired statement')
    entries=[];proofs=[]
    for j,b in enumerate(envs):
        ph,_,uh,body,sig=parse(b)
        need(set(uh)=={394} and type(uh[394]) is list,'receipt array')
        entry=encode((18,[ph,{},body,sig]));entries.append(entry)
        proofs.append(receipt_check(uh[394],roles['transparency'],entry,log,r,len(log),base+j,7))
    s=pair_check(entries,roles['issuer'],'issuer',payload,7,'scitt-statement')
    return dict(statements=s,receipts=proofs,hybrid_admitted=s['hybrid_admitted'] and all(x['hybrid_admitted'] for x in proofs),authorization_granted=False)
def mutate(blob,fn):
    t=decode(blob);fn(t[1]);return encode(t)
def flip(b):return bytes([b[0]^1])+b[1:]
def wrap(entry,bundle):
    ph,_,uh,body,sig=parse(entry);need(uh=={},'unclean entry');return encode((18,[ph,{394:bundle},body,sig]))
def verify_case(q,fixed=True):
    exact(q['source_pins'],PINS,'source pins');exact(q['boundary'],BOUNDARY,'boundary')
    need(q['scope']==SCOPE and q['profile']==PROFILE,'scope/profile')
    need(q['schema']==('ailee-40j-qualification-v1' if fixed else 'ailee-40j-fresh-campaign-v1'),'schema')
    f=q['fixture'];need(f['key_scope']==('PUBLIC_DETERMINISTIC_FIXTURE_KEYS_AND_RANDOMIZER' if fixed else 'DISPOSABLE_FRESH_KEYS_AND_HEDGED_SIGNATURES'),'key scope')
    roles={r:{a:bytes.fromhex(v) for a,v in keys.items()} for r,keys in f['roles'].items()};role_keys(roles,fixed)
    claims,wc=expected_claims();exact(f['claims'],claims,'SCITT claims');exact(f['witness_claims'],wc,'witness claims')
    log=list(map(bytes.fromhex,f['registered_statements']));receipts=[list(map(bytes.fromhex,x)) for x in f['inclusion_receipt_pairs']]
    envs=list(map(bytes.fromhex,f['transparent_statements']));w=[list(map(bytes.fromhex,x)) for x in f['witness_pairs']]
    need(len(log)==len(receipts)==len(envs)==4 and all(len(x)==2 for x in receipts) and len(w)==2 and all(len(x)==2 for x in w),'wire inventory')
    r=root_from_nodes(log);need(f['root']==r.hex() and f['size']==4,'root and size')
    for j in range(4):need(envs[j]==wrap(log[j],receipts[j]),'transparent bytes do not bind logged statement/receipts')
    wp=list(map(raw,wc));cp=list(map(raw,claims))
    names=['scitt_pair_0_both_statement_and_receipt_algorithms','scitt_pair_1_both_statement_and_receipt_algorithms',
           'historical_checkpoint_1_dual_endorsement','historical_checkpoint_2_dual_endorsement']
    values=[transparent_check(envs[0:2],roles,cp[0],log,r,0),transparent_check(envs[2:4],roles,cp[1],log,r,2),
            pair_check(w[0],roles['witness'],'witness',wp[0],1,'witness-checkpoint'),pair_check(w[1],roles['witness'],'witness',wp[1],2,'witness-checkpoint')]
    need(all(v['hybrid_admitted'] and not v['authorization_granted'] for v in values),'hybrid control refused or authority granted')
    exact(f['controls'],[dict(name=n,result=v) for n,v in zip(names,values)],'control inventory')
    if not fixed:
        need(f['mutations']==[] and f['negative_wires'] is None,'unexpected fresh campaign result')
        return dict(accepted_controls=len(values),verified_ed_signatures=8,verified_mldsa65_signatures=8)
    need(q['standards']==['RFC9964','RFC9679','RFC9052','RFC9942','RFC9943','RFC9162','RFC9864'],'standards')
    # Rebuild all 33 direct mutation outcomes independently using actual archived bytes.
    neg=[]
    def fail(name,result):
        need(result['hybrid_admitted'] is False and result['authorization_granted'] is False,name+' accepted');neg.append(dict(name=name,result=result))
    def rejected(name,fn):
        try:fn()
        except (ValueError,KeyError,TypeError,IndexError,InvalidSignature):neg.append(dict(name=name,result='REJECTED_PROFILE_OR_KEY'))
        else:raise ValueError(name+' accepted')
    def W(b,ep=1):return pair_check(b,roles['witness'],'witness',wp[0],ep,'witness-checkpoint')
    fail('strip_pq_witness_signature',W([w[0][0]]))
    fail('strip_ed_witness_signature',W([w[0][1]]))
    fail('duplicate_classical_instead_of_pq',W([w[0][0],w[0][0]]))
    fail('splice_valid_pq_from_different_checkpoint',W([w[0][0],w[1][1]]))
    fail('splice_valid_ed_from_different_checkpoint',W([w[1][0],w[0][1]]))
    fail('cross_epoch_replay',W(w[0],2))
    fail('corrupt_pq_signature',W([w[0][0],mutate(w[0][1],lambda a:a.__setitem__(3,flip(a[3])))]))
    fail('corrupt_classical_signature',W([mutate(w[0][0],lambda a:a.__setitem__(3,flip(a[3]))),w[0][1]]))
    fail('truncate_pq_signature',W([w[0][0],mutate(w[0][1],lambda a:a.__setitem__(3,a[3][:-1]))]))
    fail('oversized_pq_envelope',W([w[0][0],b'\0'*65537]))
    fail('trailing_cbor_bytes',W([w[0][0],w[0][1]+b'\0']))
    wires=f['negative_wires'];pub,_=key(roles['witness']['pq'],PQ)
    for name,k,mode in [('actual_nonempty_context_signature','contextPq','context'),('actual_prehashed_message_signature','prehashPq','prehash'),('valid_hash_mldsa_mode_rejected_by_pure_profile','hashModePq','hashmode'),('resigned_wrong_algorithm_label','downgradePq','header'),('resigned_wrong_companion_thumbprint','companionPq','header'),('resigned_missing_critical_hybrid_headers','noCritPq','header')]:
        wire=bytes.fromhex(wires[k]);ph,hh,uh,body,sig=parse(wire)
        pre=encode(['Signature1',ph,b'',wp[0]])
        need(body==wp[0] and uh=={},'wrong negative control wire shape')
        if mode=='context':need(verify_crypto(PQ,pub,sig,pre,b'NONEMPTY-CONTEXT'),'nonempty context control invalid')
        if mode=='prehash':need(verify_crypto(PQ,pub,sig,H(pre)),'prehashed message control invalid')
        if mode=='header':need(verify_crypto(PQ,pub,sig,pre),'re-signed header control invalid')
        # HashML-DSA's positive control was independently executed in Rust; this
        # backend checks rejection in the pure mode only (no HashML-DSA API).
        fail(name,W([w[0][0],wire]))
    fp=list(map(bytes.fromhex,wires['falsePair']))
    false=copy.deepcopy(wc[0]);false['boundary']['authorization_granted']=True
    need(pair_check(fp,roles['witness'],'witness',raw(false),1,'witness-checkpoint')['hybrid_admitted'],'false-claim cryptographic control')
    fail('both_valid_signatures_false_authority_payload',W(fp))
    def T(es,rr=r):return transparent_check(es,roles,cp[0],log,rr,0)
    fail('strip_pq_transparency_receipt',T([wrap(log[0],[receipts[0][0]]),envs[1]]))
    fail('strip_ed_transparency_receipt',T([wrap(log[0],[receipts[0][1]]),envs[1]]))
    fail('cross_entry_pq_receipt_splice',T([wrap(log[0],[receipts[0][0],receipts[1][1]]),envs[1]]))
    fail('corrupted_pq_receipt_signature',T([wrap(log[0],[receipts[0][0],mutate(receipts[0][1],lambda a:a.__setitem__(3,flip(a[3])))]),envs[1]]))
    fail('wrong_retained_root',T(envs[:2],flip(r)))
    rejected('missing_paired_signed_statement',lambda:T(envs[:1]))
    def km(name,change):
        k=decode(roles['witness']['pq']);change(k);rejected(name,lambda:key(encode(k),PQ))
    km('akp_wrong_kty',lambda k:k.update({1:1}))
    km('akp_missing_algorithm',lambda k:k.pop(3))
    km('akp_mismatched_algorithm',lambda k:k.update({3:-48}))
    km('akp_truncated_1952_byte_public_key',lambda k:k.update({-1:k[-1][:-1]}))
    km('akp_expanded_private_key_forbidden',lambda k:k.update({-2:b'\0'*4032}))
    km('akp_seed_private_key_forbidden',lambda k:k.update({-2:b'\0'*32}))
    km('akp_wrong_thumbprint_alias',lambda k:k.update({2:b'\0'*32}))
    rejected('duplicate_underlying_pq_key_across_roles',lambda:role_keys({**roles,'witness':{**roles['witness'],'pq':roles['issuer']['pq']}},False))
    rejected('duplicate_underlying_ed_key_across_roles',lambda:role_keys({**roles,'witness':{**roles['witness'],'ed':roles['issuer']['ed']}},False))
    exact(neg,f['mutations'],'independent mutation outcome mismatch')
    exact(q['counts'],dict(accepted_bounded_controls=4,rejected_mutations=len(neg)),'counts')
    return dict(accepted_controls=4,verified_ed_signatures=8,verified_mldsa65_signatures=8,independent_reexecuted_mutations=len(neg),
                cryptographic_negative_controls_valid_outside_required_profile=6)
def main():
    parser=argparse.ArgumentParser();parser.add_argument('--fresh');args=parser.parse_args()
    q=json.loads((HERE/'qualification.json').read_bytes())
    result=verify_case(q)
    output=dict(schema='ailee-40j-independent-replay-v1',scope=SCOPE,**result)
    if args.fresh:
        fresh=json.loads(Path(args.fresh).read_bytes())
        need(fresh['fixture']['roles']!=q['fixture']['roles'],'fresh keys equal deterministic fixture')
        output['fresh_campaign']=verify_case(fresh,False)
    print(raw(output).decode(),end='')
if __name__=='__main__':main()
