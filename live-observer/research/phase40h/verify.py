"""Independent Python/openssl verifier of Phase 40H exported COSE bytes and evidence.

No import from the Node implementation. Files are public test fixtures.
"""
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
PIN = "75dac75c20d630715acac6d4121dad486b05d6f6761cf99888f4336905c9a71e"
PKEY = bytes.fromhex("302a300506032b6570032100d6367cbf81b07dbfed640ae956b09b10c8732018d0dcc965203c344e892d6cad")
TKEY = bytes.fromhex("302a300506032b6570032100119e03993b697349cf95939cce56cee92db4a3b74da9e1bbd0e8190571800723")
SCOPE = "OFFLINE_SCITT_RECEIPT_LAB_ONLY"
SUB = "urn:ailee:phase40g:evidence"
def need(b,m):
    if not b: raise ValueError(m)
def h(b):return hashlib.sha256(b).digest()
def canon(x):return (json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()

def head(major,value):
    if value<24:return bytes([major*32+value])
    for i,n in enumerate((1,2,4),24):
        if value<1<<(8*n):return bytes([major*32+i])+value.to_bytes(n,'big')
    raise ValueError('unsupported integer')
def encode(x):
    if x is None:return b'\xf6'
    if type(x) is int:return head(0,x) if x>=0 else head(1,-1-x)
    if type(x) is bytes:return head(2,len(x))+x
    if type(x) is str:
        b=x.encode();return head(3,len(b))+b
    if type(x) is list:return head(4,len(x))+b''.join(map(encode,x))
    if type(x) is dict:
        items=sorted((encode(k),encode(v)) for k,v in x.items())
        return head(5,len(items))+b''.join(k+v for k,v in items)
    if type(x) is tuple and x[0]==18:return b'\xd2'+encode(x[1])
    raise ValueError('unsupported CBOR')
def decode(raw):
    need(type(raw) is bytes and len(raw)<=65536,'CBOR bound')
    p=0
    def take(n):
        nonlocal p
        need(p+n<=len(raw),'CBOR truncation')
        b=raw[p:p+n];p+=n;return b
    def obj(depth):
        need(depth<=12,'CBOR depth');b=take(1)[0];major,ai=divmod(b,32)
        if b==246:return None
        if ai<24:n=ai
        elif ai<=26:n=int.from_bytes(take(1<<(ai-24)),'big')
        else:raise ValueError('indefinite or unsupported')
        if major==0:return n
        if major==1:return -1-n
        if major==2:return take(n)
        if major==3:return take(n).decode('utf8')
        need(n<=128,'CBOR container bound')
        if major==4:return [obj(depth+1) for _ in range(n)]
        if major==5:
            m={}
            for _ in range(n):
                k=obj(depth+1);need(type(k) in (str,int) and k not in m,'duplicate/invalid key');m[k]=obj(depth+1)
            return m
        if major==6 and n==18:return (18,obj(depth+1))
        raise ValueError('unsupported type')
    x=obj(0);need(p==len(raw) and encode(x)==raw,'noncanonical or trailing CBOR');return x

def sigverify(key,protected,payload,signature):
    need(type(signature) is bytes and len(signature)==64,'signature shape')
    with tempfile.TemporaryDirectory() as d:
        p=Path(d)
        for name,data in [('pub.der',key),('preimage',encode(['Signature1',protected,b'',payload])),('sig',signature)]:
            (p/name).write_bytes(data)
        r=subprocess.run(['openssl','pkeyutl','-verify','-pubin','-keyform','DER','-inkey',str(p/'pub.der'),
                          '-rawin','-in',str(p/'preimage'),'-sigfile',str(p/'sig')],capture_output=True,timeout=5)
        need(r.returncode==0,'signature verification failed')
def parse_cose(raw):
    t=decode(raw);need(type(t) is tuple and t[0]==18 and type(t[1]) is list and len(t[1])==4,'not tagged COSE')
    ph,uh,payload,sig=t[1];return ph,decode(ph),uh,payload,sig
def headers(key,issuer,extra):
    return {1:-19,4:h(key)[:16],15:{1:issuer,2:SUB},**extra}
def root_from_nodes(values):
    """Iterative forest reduction, not the Node recursive MTH."""
    stack=[]
    for value in values:
        level=0;v=h(b'\0'+value)
        while stack and stack[-1][0]==level:
            v=h(b'\1'+stack.pop()[1]+v);level+=1
        stack.append((level,v))
    if not stack:return h(b'')
    r=stack.pop()[1]
    while stack:r=h(b'\1'+stack.pop()[1]+r)
    return r
def largest(n):return 1<<((n-1).bit_length()-1)
def expected_path(log,i):
    """Identify sibling subtrees top-down; independently hash each by iterative forest."""
    lo,hi=0,len(log);ranges=[]
    while hi-lo>1:
        pivot=lo+largest(hi-lo)
        if i<pivot:ranges.append((pivot,hi));hi=pivot
        else:ranges.append((lo,pivot));lo=pivot
    return [root_from_nodes(log[a:b]) for a,b in reversed(ranges)]
def expected_consistency(log,m):
    lo,hi=0,len(log);ranges=[];complete=True
    while hi-lo!=m:
        step=largest(hi-lo)
        if m<=step:ranges.append((lo+step,hi));hi=lo+step
        else:ranges.append((lo,lo+step));lo+=step;m-=step;complete=False
    if not complete:ranges.append((lo,hi))
    return [root_from_nodes(log[a:b]) for a,b in reversed(ranges)]

NAMES=['first_frozen_local_receipt','second_frozen_local_receipt','valid_registration_false_authority','valid_registration_stale_epoch','valid_registration_false_source_root','valid_registration_revoked_issuer','valid_registration_but_current_source_hold','valid_old_registration_new_epoch','valid_receipt_wrong_retained_checkpoint','wrong_trusted_issuer_key','wrong_trusted_service_key','signature_mutation','altered_payload','missing_receipt','cross_statement_receipt','receipt_signature_mutation','wrong_leaf_index','out_of_range_leaf','wrong_size','altered_inclusion_hash','extra_inclusion_hash','truncated_inclusion_path','non_detached_receipt','wrong_proof_type','trailing_cbor_data','wrong_consistency_anchor','wrong_consistency_sizes','altered_consistency_path','extra_consistency_path','validly_signed_fork_conflicts_with_retained_checkpoint','algorithm_downgrade_even_resigned','duplicate_cbor_map_key','nonminimal_cbor_uint']
OUTCOMES=['VERIFIED_LOCAL_EVIDENCE_ONLY']*2+['REJECT_SEMANTIC_EVIDENCE','HOLD_STALE_EPOCH','REJECT_SEMANTIC_EVIDENCE','HOLD_REVOKED_ISSUER_KEY','HOLD_SOURCE_CONTINUITY','HOLD_STALE_EPOCH']+['CRYPTOGRAPHIC_OR_PROFILE_REJECTION']*25
def verify_report(q):
    source_raw=(HERE.parent/'phase40g'/'qualification.json').read_bytes()
    need(h(source_raw).hex()==PIN and q['source_40g_sha256']==PIN,'source pin')
    source=json.loads(source_raw)
    need(q['schema']=='ailee-40h-qualification-v1' and q['scope']==SCOPE and q['key_scope']=='PUBLIC_DETERMINISTIC_FIXTURE_ONLY','scope')
    need(q['standards']==['RFC9943','RFC9942','RFC9162','RFC9052','RFC9864'],'standards scope')
    need(q['producer_public_spki']==PKEY.hex() and q['service_public_spki']==TKEY.hex(),'pinned public key mismatch')
    claims=[]
    for p,r in zip(source['proposals'],source['local_results']):
        claims.append({'schema':'ailee-40h-evidence-statement-v1','scope':SCOPE,'local_epoch':p['local_epoch'],'source_40g_sha256':PIN,
                       'proposal_sha256':p['proposal_sha256'],'result_sha256':r['result_sha256'],'receipt_sha256':r['receipt_sha256'],
                       'source_root':p['source_journal_root'],'reported_height':p['candidate']['inputs']['reported_height'],
                       'boundary':dict(external_execution_authorized=False,bitcoin_settlement=False,physical_execution_attested=False,vcp_authorized=False)})
    bad=copy.deepcopy(claims[0]);bad['boundary']['external_execution_authorized']=True
    claims += [bad,{**claims[0],'local_epoch':6},{**claims[1],'source_root':'0'*64}]
    entries=list(map(bytes.fromhex,q['registered_statements']));receipts=list(map(bytes.fromhex,q['inclusion_receipts']));transparent=list(map(bytes.fromhex,q['transparent_statements']))
    need(len(entries)==len(receipts)==len(transparent)==5,'inventory')
    prior=root_from_nodes(entries[:2]);current=root_from_nodes(entries)
    need(q['old_size']==2 and q['new_size']==5 and q['old_root']==prior.hex() and q['new_root']==current.hex(),'root mismatch')
    def inclusion_check(receipt,log,i):
        ph,protected,unprotected,payload,sig=parse_cose(receipt)
        need(protected==headers(TKEY,'urn:ailee:lab:transparency-service',{395:1,'ailee-proof-kind':'inclusion','ailee-tree-size':len(log)}) and payload is None,'receipt protected context')
        need(unprotected=={396:{-1:[encode([len(log),i,expected_path(log,i)])]}},'inclusion proof mismatch')
        sigverify(TKEY,ph,root_from_nodes(log),sig)
    for i,entry in enumerate(entries):
        ph,protected,unprotected,payload,sig=parse_cose(entry)
        need(protected==headers(PKEY,'urn:ailee:lab:producer',{3:'application/json'}) and unprotected=={} and payload==canon(claims[i]),'statement claim or protected fields')
        sigverify(PKEY,ph,payload,sig)
        need(transparent[i]==encode((18,[ph,{394:[receipts[i]]},payload,sig])),'transparent statement byte linkage')
        inclusion_check(receipts[i],entries,i)
    inclusion_check(bytes.fromhex(q['old_inclusion_receipt']),entries[:2],0)
    ph,protected,uh,payload,sig=parse_cose(bytes.fromhex(q['consistency_receipt']))
    need(protected==headers(TKEY,'urn:ailee:lab:transparency-service',{395:1,'ailee-proof-kind':'consistency','ailee-tree-size':5}) and payload is None,'consistency protected fields')
    need(uh=={396:{-2:[encode([2,5,expected_consistency(entries,2)])]}},'consistency proof mismatch')
    sigverify(TKEY,ph,current,sig)
    need(q['cases']==[{'name':n,'observed':r} for n,r in zip(NAMES,OUTCOMES)],'case inventory')
    need(q['counts']==dict(evidence_only=2,valid_registration_but_governance_denied=6,malformed_or_crypto_rejected=25),'false case count')
    need(q['proof_matrix']==dict(inclusion=sum(range(2,33)),consistency=sum(range(1,32))),'proof matrix denominator')
    need(q['limitations']==dict(public_service=False,producer_identity_provisioned=False,production_key_security=False,physical_execution_attested=False,bitcoin_settlement=False,external_execution_authorized=False),'false assurance boundary')
    return {'verified_statements':len(entries),'verified_inclusion_receipts':len(receipts)+1,'verified_consistency_receipts':1,
            'reconciled_case_inventory':len(NAMES)}
def run():
    q=json.loads((HERE/'qualification.json').read_bytes());result=verify_report(q)
    def mutate(field,i=None):
        def change(x):
            if i is None:s=x[field];x[field]=('00' if s[:2]!='00' else 'ff')+s[2:]
            else:s=x[field][i];x[field][i]=('00' if s[:2]!='00' else 'ff')+s[2:]
        return change
    cases=[('issuer_pin',mutate('producer_public_spki')),('service_pin',mutate('service_public_spki')),
           ('statement_bytes',mutate('registered_statements',0)),('inclusion_receipt_bytes',mutate('inclusion_receipts',0)),
           ('transparent_bytes',mutate('transparent_statements',1)),('consistency_bytes',mutate('consistency_receipt')),
           ('incorrect_root',mutate('new_root')),('fake_case_count',lambda x:x['counts'].update(evidence_only=8)),
           ('false_execution_authority',lambda x:x['limitations'].update(external_execution_authorized=True)),
           ('false_identity_claim',lambda x:x['limitations'].update(producer_identity_provisioned=True))]
    rejected=[]
    for n,change in cases:
        altered=copy.deepcopy(q);change(altered)
        try:verify_report(altered)
        except (ValueError,KeyError,TypeError,IndexError):rejected.append(n)
        else:raise AssertionError(n+' accepted')
    return {'schema':'ailee-40h-independent-replay-v1','scope':SCOPE,**result,'independent_evidence_mutations_rejected':rejected}
if __name__=='__main__':print(canon(run()).decode(),end='')
