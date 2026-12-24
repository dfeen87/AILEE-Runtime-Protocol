"""Independent archive replay: raw C2SP bytes, monotonic trace and 40K fault oracle."""
import argparse
import base64
import copy
import hashlib
import json
from pathlib import Path
import re
from cryptography.hazmat.primitives.asymmetric import ed25519
import audit as old

HERE=Path(__file__).resolve().parent
h,k,j=old.h,old.k,old.j
need,exact,raw,H=old.need,old.exact,old.raw,old.H
IDS=['w'+str(i) for i in range(7)]
BUDGET=1500
BOUNDARY=dict(external_execution_authorized=False,public_service=False,production_independence_verified=False,tls_qualified=False,vcp_authorized=False)
def fixture_leaves():
    source=(HERE/'qualification.json').read_bytes();need(H(source).hex()=='6e872f6ea5b535d73edfc65e24df1c4e313217f9965eb711b03afade88ddba25','frozen 41C archive source');q=json.loads(source)
    return [x['statement'] for x in q['legacy_prefix']]+[q['third_statement'],b'41C.1 synthetic leaf 4'.hex(),b'41C.1 synthetic leaf 5'.hex()]
def ex(e,code):
    old.response(e,code)
    return old.rb(e)
def timed(row,code):
    need(type(row['start_ns']) is int and type(row['finish_ns']) is int and 0<row['start_ns']<=row['finish_ns'],'monotonic exchange')
    e=row['exchange'];ex(e,code)
    need(row['finish_ns']-row['start_ns']>=e['elapsed_ms']*1_000_000,'elapsed observation contradicts monotonic interval')
    return e
def request(e,n,p,blob):
    need(e['method']=='POST' and e['path']=='/add-checkpoint' and old.cp_request(old.rq(e))==(n,p,blob),'actual witness request')
def no_cosig(e,code):
    b=ex(e,code);need(b and not b.startswith('— '.encode()) and b'\xe2\x80\x94 ' not in b,'rejection emitted cosignature')
    return b
def reject_call(fn,label):
    try:fn()
    except (ValueError,TypeError,KeyError,IndexError,AttributeError):return
    raise ValueError(label+' accepted')
def check_note_cosig_mutations(n3,b3,b5,initial,growth):
    # Raw authentic cosignature from the same witness but a different checkpoint.
    line3=old.rb(initial[0]['exchange']);line5=old.rb(growth)
    old.cosig(line3,b3,'w0');old.cosig(line5,b5,'w0')
    reject_call(lambda:old.cosig(line3,b5,'w0'),'cross-checkpoint splice')
    reject_call(lambda:old.cosig(line5.replace(b'\n',b'\r\n'),b5,'w0'),'cosignature CRLF')
    reject_call(lambda:old.cosig(line5[:-1]+b' \n',b5,'w0'),'cosignature trailing space')
    # Generate signatures with independently derived public fixture key over
    # noncanonical or out-of-range preimages; not random broken signatures.
    name='ailee.invalid/witness/w0';pk=old.witness_pub('w0')
    private=ed25519.Ed25519PrivateKey.from_private_bytes(H(b'AILEE-40H-PUBLIC-TEST-KEY:40J-40K-w0'))
    def make(t,header):
        sig=private.sign(header+b5)
        return ('— '+name+' '+base64.b64encode(old.kid(name,4,pk)+t.to_bytes(8,'big')+sig).decode()+'\n').encode()
    t=1234567890
    reject_call(lambda:old.cosig(make(t,b'cosignature/v1\ntime  '+str(t).encode()+b'\n'),b5,'w0'),'noncanonical timestamp preimage')
    t=2**63
    reject_call(lambda:old.cosig(make(t,b'cosignature/v1\ntime '+str(t).encode()+b'\n'),b5,'w0'),'out-of-range timestamp')
    return ['cross_checkpoint_splice','cosignature_crlf','cosignature_trailing_space','double_space_signed_timestamp','signed_timestamp_overflow']
def derive_configs():
    clean=json.loads((HERE.parent/'phase40k'/'qualification.json').read_bytes())['cases'][0]['config']
    target=copy.deepcopy(clean);target['roster'][6]['available']=True
    target['roster'][1]['roots']=sorted('ADMINISTRATOR:w0' if r=='ADMINISTRATOR:w1' else r for r in target['roster'][1]['roots'])
    return {'clean':clean,'targeted':target}
def round_vote(c,x,e,id):
    need(e['method']=='POST' and e['path']=='/ailee/round-vote' and old.rq(e)==raw(x),'round-bound request bytes')
    v=json.loads(ex(e,200));need(raw(v)==old.rb(e) and k.shape(v,'witness_id,pair') and v['witness_id']==id,'round response identity')
    verify_vote(c,x,v);return v
def verify_vote(c,x,v):
    id=v['witness_id'];w=next((y for y in c['roster'] if y['id']==id),None)
    need(w is not None and w['available'],'unexpected voter')
    body=json.loads(k.vote_body(c,id,x['checkpoint'],c['epoch']))
    body.update(schema='ailee-41c1-round-hybrid-vote-v1',round_id=x['round_id'],round_budget_ms=x['budget_ms'],scenario=x['scenario'])
    r=j.pair_check([bytes.fromhex(y) for y in v['pair']],k.decode_keys(w['keys']),'witness',raw(body),c['epoch'],'wire-round-vote-v1')
    need(r['hybrid_admitted'] and not r['authorization_granted'],'round signature invalid')
def result(c,ids):
    a=k.structural(c);d=k.diversity(c,ids)
    need(len(set(ids))==len(ids),'duplicate voter')
    verdict='HOLD_UNKNOWN_DEPENDENCIES' if a['unknown_dependencies'] else 'HOLD_STRUCTURAL_THRESHOLD' if not a['structurally_eligible'] else 'HOLD_INSUFFICIENT_DISTINCT_VOTES' if len(ids)<c['q'] else 'HOLD_INSUFFICIENT_DIVERSE_VOTES' if d['eligible_blast_mis']['size']<c['min_independent_votes'] else 'QUALIFIED_LOCAL_CHECKPOINT_EVIDENCE_ONLY'
    return dict(analysis=a,verified_distinct_hybrid_votes=len(ids),vote_diversity=d,verdict=verdict,boundary=k.BOUNDARY)
def verify(q):
    need(set(q)==set('schema scope leaves fixture initial race growth monitor restart restart_stale split_view invalid_proof wire_mutations after rounds states restart_corruptions boundary'.split()) and q['schema']=='ailee-41c1-wire-hardening-v1' and q['scope']=='LOOPBACK_WIRE_CONCURRENCY_AND_DEADLINE_ONLY','scope')
    exact(q['boundary'],BOUNDARY,'false authority');exact(q['leaves'],fixture_leaves(),'source leaves')
    log=[bytes.fromhex(y) for y in q['leaves']]
    fixtures=q['fixture'];notes={n:bytes.fromhex(fixtures[str(n)]['note']) for n in (3,4,5)}
    parsed={n:old.note(blob) for n,blob in notes.items()}
    for n,(body,size,root,sigs) in parsed.items():
        need(size==n and root==h.root_from_nodes(log[:n]),'Merkle checkpoint')
        need([old.un64(x,32) for x in fixtures[str(n)]['proof']]==([] if n==3 else h.expected_consistency(log[:n],3)),'exact consistency proof')
    b3,_,r3,_=parsed[3];b5,_,r5,_=parsed[5]
    n3,n4,n5=notes[3],notes[4],notes[5]
    p4=h.expected_consistency(log[:4],3);p5=h.expected_consistency(log,3)
    exact([a['id'] for a in q['initial']],IDS,'initial seven witnesses')
    for a in q['initial']:
        e=a['exchange'];request(e,0,[],n3);old.cosig(ex(e,200),b3,a['id'],e)
    race=q['race'];need(ex(race['waiting'],200)==b'waiting\n' and race['waiting']['path']=='/ailee/test/barrier/race','deterministic proof-to-commit barrier')
    winner=timed(race['winner'],200);request(winner,3,p5,n5);old.cosig(old.rb(winner),b5,'w0',winner)
    durable=race['durable_before_release']['latest']
    need(durable==dict(size=5,root=r5.hex(),note=n5.hex(),cosignature=old.rb(winner).decode()),'winner durable before release')
    release=timed(race['release'],200);need(ex(release,200)==b'released\n' and release['path']=='/ailee/test/barrier/race','race release')
    loser=timed(race['loser'],409);request(loser,3,p4,n4)
    need(ex(loser,409)==b'5\n' and loser['content_type']=='text/x.tlog.size','stale CAS refusal')
    need(race['loser']['start_ns']<race['winner']['start_ns']<race['winner']['finish_ns']<=race['release']['start_ns']<race['loser']['finish_ns'],'actual overlap and commit order')
    exact([x['id'] for x in q['growth']],IDS[1:],'remaining six witnesses')
    for a in q['growth']:
        e=a['exchange'];request(e,3,p5,n5);old.cosig(ex(e,200),b5,a['id'],e)
    mon=ex(q['monitor'],200);need(mon==n5+old.rb(winner)==ex(q['restart'],200)==ex(q['after'],200),'checkpoint persist/negative mutation drift')
    stale=q['restart_stale'];request(stale,3,p5,n5);need(no_cosig(stale,409)==b'5\n' and stale['content_type']=='text/x.tlog.size','post-restart stale size')
    fork=q['split_view'];oldsize,p,forknote=old.cp_request(old.rq(fork));_,fs,fr,_=old.note(forknote)
    need(oldsize==fs==5 and p==[] and fr!=r5,'same-size signed fork');no_cosig(fork,422)
    bad=q['invalid_proof'];oldsize,p,badnote=old.cp_request(old.rq(bad));need(oldsize==5 and p and badnote==n5,'bad proof request');no_cosig(bad,422)
    ext=bytes.fromhex(fixtures['extension']);body,sigs=ext.split(b'\n\n',1);body+=b'\n'
    need(body==b5+b'opaque-extension\n','extension fixture')
    line=re.fullmatch(r'— ([^+\s]+) ([A-Za-z0-9+/=]+)\n',sigs.decode());need(line is not None and line[1]==old.ORIGIN,'signed extension line')
    wire=old.un64(line[2],68);need(wire[:4]==old.kid(old.ORIGIN,1,old.LOG),'extension key ID');old.sigcheck(old.LOG,wire[4:],body)
    reject_call(lambda:old.note(ext),'restricted signed extension')
    def req(blob):return b'old 5\n\n'+blob
    frames={'crlf':req(n5).replace(b'\n',b'\r\n'),'origin_trailing_space':req(n5.replace(old.ORIGIN.encode()+b'\n',old.ORIGIN.encode()+b' \n',1)),
            'size_trailing_space':req(n5.replace(b'\n5\n',b'\n5 \n',1)),'hash_trailing_space':req(n5.replace(b'\n\n',b' \n\n',1)),'signed_extension':req(ext)}
    exact(sorted(q['wire_mutations']),sorted(frames),'wire mutation inventory')
    for name,b in frames.items():
        e=q['wire_mutations'][name];need(old.rq(e)==b and e['status'] in (400,403,404,422),'mutation response');no_cosig(e,e['status'])
    states=q['states'];exact(sorted(states),IDS,'retained roster')
    for id,s in states.items():
        l=s['latest'];need(l['size']==5 and l['root']==r5.hex() and l['note']==n5.hex(),'persisted regression')
        old.cosig(l['cosignature'].encode(),b5,id)
        expected=[] if id not in ('w0','w1') else [dict(note=(forknote if id=='w0' else n5).hex(),old_note=n5.hex(),request_sha256=H(old.rq(fork if id=='w0' else bad)).hex())]
        exact(s['rejected'],expected,'persistent fork/proof records')
    corruptions=q['restart_corruptions'];exact(sorted(corruptions),['cosignature','unsigned_size'],'restart state corruption inventory')
    for name,z in corruptions.items():
        need(type(z['returncode']) is int and z['returncode']!=0 and z['ready_output_hex']=='','corrupted state served readiness')
        expected=copy.deepcopy(states['w0'])
        if name=='unsigned_size':
            expected['latest']['size']=4
            need(z['diagnostic']=='retained checkpoint metadata mismatch','size corruption diagnostic')
        else:
            line=expected['latest']['cosignature'].strip().rsplit(' ',1);b=bytearray(base64.b64decode(line[1]));b[-1]^=1
            expected['latest']['cosignature']=line[0]+' '+base64.b64encode(b).decode()+'\n'
            reject_call(lambda:old.cosig(expected['latest']['cosignature'].encode(),b5,'w0'),'corrupted retained signature')
            need(z['diagnostic']=='retained cosignature invalid','cosignature corruption diagnostic')
        exact(z['state'],expected,'actual restart mutation state')
    direct=check_note_cosig_mutations(n3,b3,b5,q['initial'],winner)
    cp=H(b5).hex();configs=derive_configs();seen_rounds=set();summary=[]
    need(len(q['rounds'])==2,'round inventory')
    for row,(config,scenario,eligible,delay,verdict,divn) in zip(q['rounds'],[
            ('clean','count',IDS[:-1],['w4','w5'],'HOLD_INSUFFICIENT_DISTINCT_VOTES',4),
            ('targeted','diversity',IDS,['w5','w6'],'HOLD_INSUFFICIENT_DIVERSE_VOTES',4)]):
        x=row['request'];need(set(x)=={'checkpoint','config','scenario','round_id','budget_ms'} and x['checkpoint']==cp and x['scenario']==scenario and x['config']==config and x['budget_ms']==BUDGET
             and re.fullmatch('[0-9a-f]{32}',x['round_id']) and x['round_id'] not in seen_rounds,'round context');seen_rounds.add(x['round_id'])
        start,deadline,freeze,decision=(row[y] for y in ('start_ns','deadline_ns','frozen_at_ns','decision_at_ns'))
        need(deadline-start==BUDGET*1_000_000 and start<deadline<=freeze<=decision,'absolute round cutoff')
        early=[z for z in eligible if z not in delay];exact([z['id'] for z in row['timely']],early,'frozen timely set');exact([z['id'] for z in row['late']],delay,'late archive')
        c=configs[config];pairs={}
        for label in ('timely','late'):
            for v in row[label]:
                id=v['id'];e=timed(v,200)
                need(start<=v['start_ns']<=v['finish_ns']<=v['arrival_ns'] and (v['arrival_ns']<=deadline)==(label=='timely'),'actual arrival classified against absolute deadline')
                pairs[id]=round_vote(c,x,e,id)
        exact([z['id'] for z in row['barrier_releases']],delay,'late releases')
        for z in row['barrier_releases']:
            need(ex(z['waiting'],200)==b'waiting\n' and z['waiting']['path']=='/ailee/test/barrier/'+x['round_id'],'late worker actual wait')
            e=timed(z['release'],200);need(ex(e,200)==b'released\n' and e['path']=='/ailee/test/barrier/'+x['round_id']
                 and decision<=z['release']['start_ns']<=next(v['arrival_ns'] for v in row['late'] if v['id']==z['id']),'release occurred only after frozen decision')
        d=result(c,early);allr=result(c,eligible)
        exact(d,row['frozen_decision'],'deadline frozen decision');exact(allr,row['all_arrivals_counterfactual'],'counterfactual late votes')
        need(d['analysis']['structurally_eligible'] and d['verdict']==verdict and d['vote_diversity']['eligible_blast_mis']['size']==divn and allr['verdict']=='QUALIFIED_LOCAL_CHECKPOINT_EVIDENCE_ONLY','exact structural gate')
        if scenario=='diversity':need(len(early)==c['q'] and d['vote_diversity']['eligible_blast_mis']['size']<c['min_independent_votes'],'numeric pass/diversity hold')
        replay=dict(x,round_id=('0'*32 if x['round_id']!='0'*32 else '1'*32))
        reject_call(lambda:verify_vote(c,replay,pairs[early[0]]),'cross-round signature replay')
        summary.append(dict(scenario=scenario,configured_q=c['q'],timely=len(early),late=len(delay),eligible_independent=divn,
                            frozen_verdict=verdict,all_arrivals_counterfactual=allr['verdict'],structurally_eligible=True))
    return dict(schema='ailee-41c1-independent-replay-v1',scope=q['scope'],initial_verified_cosignatures=7,final_verified_cosignatures=7,
                stale_inflight_rejected=True,post_restart_stale_rejected=True,corrupt_restart_states_rejected=2,same_size_fork_rejected=True,invalid_proof_rejected=True,
                raw_wire_mutations_rejected=sorted(frames),independent_cosignature_mutations_rejected=direct,rounds=summary,
                cross_round_replay_rejected=True,external_execution_authorized=False)
def mutate(q):
    transforms={
       'stale_race_promoted':lambda x:x['race']['loser']['exchange'].update(status=200),
       'race_order_fabricated':lambda x:x['race']['release'].update(start_ns=x['race']['winner']['start_ns']),
       'restart_stale_promoted':lambda x:x['restart_stale'].update(status=200),
       'persisted_checkpoint_regresses':lambda x:x['states']['w0']['latest'].update(size=4),
       'corrupt_restart_claimed_ready':lambda x:x['restart_corruptions']['unsigned_size'].update(returncode=0),
       'signed_extension_accepted':lambda x:x['wire_mutations']['signed_extension'].update(status=200),
       'late_arrival_promoted':lambda x:x['rounds'][0]['late'][0].update(arrival_ns=x['rounds'][0]['start_ns']),
       'deadline_shifted':lambda x:x['rounds'][0].update(deadline_ns=x['rounds'][0]['deadline_ns']+1),
       'frozen_hold_flipped':lambda x:x['rounds'][1]['frozen_decision'].update(verdict='QUALIFIED_LOCAL_CHECKPOINT_EVIDENCE_ONLY'),
       'cross_round_vote_spliced':lambda x:x['rounds'][1]['timely'][0]['exchange'].update(body_hex=x['rounds'][0]['timely'][0]['exchange']['body_hex']),
       'false_execution_authority':lambda x:x['boundary'].update(external_execution_authorized=True)}
    rejected=[]
    for name,fn in transforms.items():
        x=copy.deepcopy(q);fn(x);reject_call(lambda:verify(x),name);rejected.append(name)
    return rejected
if __name__=='__main__':
    a=argparse.ArgumentParser();a.add_argument('--report',default=str(HERE/'hardening-qualification.json'));a.add_argument('--mutations',action='store_true');o=a.parse_args()
    q=json.loads(Path(o.report).read_bytes());r=verify(q)
    if o.mutations:r['archive_mutations_rejected']=mutate(q)
    print(raw(r).decode(),end='')
