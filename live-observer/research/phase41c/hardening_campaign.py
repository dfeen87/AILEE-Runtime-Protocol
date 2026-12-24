"""Actual opt-in 41C.1 wire race and immutable deadline qualification."""
import argparse
import concurrent.futures
import json
import os
from pathlib import Path
import secrets
import copy
import subprocess
import sys
import tempfile
import threading
import time
from campaign import Daemon,cli,http,status,rb,checkpoint_request,batch,canonical,require,sha,ORIGIN

HERE=Path(__file__).resolve().parent
BUDGET=1500
IDS=['w'+str(i) for i in range(7)]
SCOPE='LOOPBACK_WIRE_CONCURRENCY_AND_DEADLINE_ONLY'
# Old raw archive remains frozen. The two appended leaves are synthetic, not
# additional TS receipts; the witness validates actual signed Merkle checkpoints.
def fixture_leaves():
    old=json.loads((HERE/'qualification.json').read_bytes())
    return [x['statement'] for x in old['legacy_prefix']]+[old['third_statement'],b'41C.1 synthetic leaf 4'.hex(),b'41C.1 synthetic leaf 5'.hex()]

def barrier(peer,id):
    path='/ailee/test/barrier/'+id;deadline=time.monotonic()+4
    while time.monotonic()<deadline:
        r=http(peer.port,'GET',path,timeout=.5)
        if r['status']==200:
            require(rb(r)==b'waiting\n','barrier status');return r
        time.sleep(.025)
    raise ValueError('test barrier not reached: '+id)

def timed_http(peer,method,path,body=None,ctype=None,timeout=8):
    start=time.monotonic_ns()
    e=http(peer.port,method,path,body,ctype,timeout)
    finish=time.monotonic_ns()
    return dict(start_ns=start,finish_ns=finish,exchange=e)

def round_capture(peers,checkpoint,config,scenario,ids,delayed,expected):
    x=dict(checkpoint=checkpoint,config=config,scenario=scenario,round_id=secrets.token_hex(16),budget_ms=BUDGET)
    payload=canonical(x);cv=threading.Condition();observed={}
    start=time.monotonic_ns();deadline=start+BUDGET*1_000_000
    def receive(id):
        entry=timed_http(peers[id],'POST','/ailee/round-vote',payload,'application/json')
        # Define arrival as the time complete bytes are delivered to the collector
        # under the same lock as the immutable decision snapshot.
        with cv:
            entry['arrival_ns']=time.monotonic_ns()
            observed[id]=entry
            cv.notify_all()
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(ids)) as pool:
        fs=[pool.submit(receive,id) for id in ids]
        with cv:
            while time.monotonic_ns()<deadline:
                cv.wait(timeout=max(0,(deadline-time.monotonic_ns())/1e9))
            frozen_at=time.monotonic_ns()
            early=tuple(id for id in ids if id in observed and observed[id]['arrival_ns']<=deadline)
            frozen_votes=[json.loads(rb(observed[id]['exchange'])) for id in early if observed[id]['exchange']['status']==200]
        # Commit a detached canonical decision before releasing delayed peers.
        result=json.loads(cli(mode='round_gate',round=x,votes=frozen_votes));frozen=canonical(result);decision_at=time.monotonic_ns()
        require(list(early)==[id for id in ids if id not in delayed] and len(frozen_votes)==len(early),'wrong timely vote inventory')
        require(result['verdict']==expected,'wrong cutoff verdict')
        release=[]
        for id in delayed:
            ready=barrier(peers[id],x['round_id'])
            r=timed_http(peers[id],'POST','/ailee/test/barrier/'+x['round_id'])
            status(r['exchange'],200);require(rb(r['exchange'])==b'released\n','failed release')
            release.append(dict(id=id,waiting=ready,release=r))
        for f in fs:f.result(timeout=9)
    require(set(observed)==set(ids),'missing actual packets')
    late=[id for id in ids if id not in early]
    for id in ids:
        status(observed[id]['exchange'],200)
        require((observed[id]['arrival_ns']<=deadline)==(id in early),'cutoff changed after release')
    require(set(late)==set(delayed),'wrong delayed inventory')
    all_votes=[json.loads(rb(observed[id]['exchange'])) for id in ids]
    counter=json.loads(cli(mode='round_gate',round=x,votes=all_votes))
    require(counter['verdict']=='QUALIFIED_LOCAL_CHECKPOINT_EVIDENCE_ONLY' and canonical(result)==frozen,'late packet changed frozen decision')
    return dict(request=x,start_ns=start,deadline_ns=deadline,frozen_at_ns=frozen_at,decision_at_ns=decision_at,
                timely=[dict(id=id,**observed[id]) for id in early],late=[dict(id=id,**observed[id]) for id in late],
                barrier_releases=release,frozen_decision=result,all_arrivals_counterfactual=counter)

def execute():
    os.environ['AILEE_41C1']='1'
    leaves=fixture_leaves();fixture=json.loads(cli(mode='checkpoint_fixture',leaves=leaves))
    n=lambda i:bytes.fromhex(fixture[str(i)]['note'])
    proof=lambda i:fixture[str(i)]['proof']
    daemons=[]
    def start(d,id):
        p=Daemon('witness',d/(id+'.json'),id);daemons.append(p);return p
    with tempfile.TemporaryDirectory(prefix='ailee-41c1-') as tmp:
        d=Path(tmp)
        try:
            peers={id:start(d,id) for id in IDS}
            require(len({p.p.pid for p in peers.values()})==7 and len({p.port for p in peers.values()})==7,'distinct live witnesses')
            r3=checkpoint_request(0,n(3));initial=batch(peers,IDS,lambda port:http(port,'POST','/add-checkpoint',r3,'text/plain',3))
            for a in initial:status(a['exchange'],200)
            r4=checkpoint_request(3,n(4),proof(4));r5=checkpoint_request(3,n(5),proof(5))
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                a=pool.submit(timed_http,peers['w0'],'POST','/add-checkpoint',r4,'text/plain',10)
                waiting=barrier(peers['w0'],'race')
                b=timed_http(peers['w0'],'POST','/add-checkpoint',r5,'text/plain',3)
                status(b['exchange'],200)
                committed=json.loads((d/'w0.json').read_bytes());require(committed['latest']['size']==5,'B not durable before release')
                release=timed_http(peers['w0'],'POST','/ailee/test/barrier/race')
                status(release['exchange'],200)
                stale=a.result(timeout=12);status(stale['exchange'],409);require(rb(stale['exchange'])==b'5\n','stale CAS failed')
            later=batch(peers,IDS[1:],lambda port:http(port,'POST','/add-checkpoint',r5,'text/plain',3))
            for a in later:status(a['exchange'],200)
            monitor_path='/'+sha(ORIGIN.encode())+'/checkpoint'
            mon=http(peers['w0'].port,'GET',monitor_path);status(mon,200)
            peers['w0'].stop();peers['w0']=start(d,'w0')
            restarted=http(peers['w0'].port,'GET',monitor_path);status(restarted,200);require(rb(mon)==rb(restarted),'restart drift')
            restale=http(peers['w0'].port,'POST','/add-checkpoint',r5,'text/plain');status(restale,409);require(rb(restale)==b'5\n','restart stale accepted')
            fork=bytes.fromhex(cli(mode='note',size=5,root='1'*64));split=http(peers['w0'].port,'POST','/add-checkpoint',checkpoint_request(5,fork),'text/plain');status(split,422)
            invalid_proof=http(peers['w1'].port,'POST','/add-checkpoint',checkpoint_request(5,n(5),['AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=']),'text/plain');status(invalid_proof,422)
            # A genuine signed extension is rejected by the bounded 3-line profile.
            n5=n(5)
            frames={
                'crlf':checkpoint_request(5,n5).replace(b'\n',b'\r\n'),
                'origin_trailing_space':checkpoint_request(5,n5.replace(ORIGIN.encode()+b'\n',ORIGIN.encode()+b' \n',1)),
                'size_trailing_space':checkpoint_request(5,n5.replace(b'\n5\n',b'\n5 \n',1)),
                'hash_trailing_space':checkpoint_request(5,n5.replace(b'\n\n',b' \n\n',1)),
                'signed_extension':checkpoint_request(5,bytes.fromhex(fixture['extension']))}
            mutations={}
            for name,r in frames.items():
                m=http(peers['w0'].port,'POST','/add-checkpoint',r,'text/plain')
                require(m['status'] in (400,403,404,422),'wire mutation accepted');mutations[name]=m
            after=http(peers['w0'].port,'GET',monitor_path);status(after,200);require(rb(after)==rb(restarted),'negative request altered checkpoint')
            cp=sha(n5.split(b'\n\n',1)[0]+b'\n')
            rounds=[round_capture(peers,cp,'clean','count',IDS[:-1],['w4','w5'],'HOLD_INSUFFICIENT_DISTINCT_VOTES'),
                    round_capture(peers,cp,'targeted','diversity',IDS,['w5','w6'],'HOLD_INSUFFICIENT_DIVERSE_VOTES')]
            states={id:json.loads((d/(id+'.json')).read_bytes()) for id in IDS}
            corruptions={}
            for name,diagnostic in [('unsigned_size','retained checkpoint metadata mismatch'),('cosignature','retained cosignature invalid')]:
                x=copy.deepcopy(states['w0']);badpath=d/(name+'.json')
                if name=='unsigned_size':x['latest']['size']=4
                else:
                    import base64
                    line=x['latest']['cosignature'].strip().rsplit(' ',1);sigbytes=bytearray(base64.b64decode(line[1]));sigbytes[-1]^=1
                    x['latest']['cosignature']=line[0]+' '+base64.b64encode(sigbytes).decode()+'\n'
                badpath.write_bytes(canonical(x))
                failed=subprocess.run(['node',str(HERE/'server.mjs'),'witness',str(badpath),'w0'],capture_output=True,timeout=5)
                require(failed.returncode!=0 and failed.stdout==b'' and diagnostic in failed.stderr.decode(),'tampered state started serving')
                corruptions[name]=dict(state=x,returncode=failed.returncode,ready_output_hex=failed.stdout.hex(),diagnostic=diagnostic)
            return dict(schema='ailee-41c1-wire-hardening-v1',scope=SCOPE,leaves=leaves,fixture=fixture,initial=initial,
                        race=dict(waiting=waiting,winner=b,durable_before_release=committed,release=release,loser=stale),
                        growth=later,monitor=mon,restart=restarted,restart_stale=restale,split_view=split,invalid_proof=invalid_proof,
                        wire_mutations=mutations,after=after,rounds=rounds,states=states,restart_corruptions=corruptions,
                        boundary=dict(external_execution_authorized=False,public_service=False,production_independence_verified=False,tls_qualified=False,vcp_authorized=False))
        finally:
            for p in reversed(daemons):p.stop()

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');opts=p.parse_args()
    import hardening_audit as independent
    report=execute();normalized=independent.verify(report);normalized['archive_mutations_rejected']=independent.mutate(report)
    if opts.check:require((HERE/'hardening-independent.json').read_bytes()==canonical(normalized),'normalized 41C.1 outcome drift')
    else:
        (HERE/'hardening-qualification.json').write_bytes(canonical(report))
        (HERE/'hardening-independent.json').write_bytes(canonical(normalized))
    print(canonical(normalized).decode(),end='')
