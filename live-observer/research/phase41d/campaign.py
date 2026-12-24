"""Live restricted AILEE/VCP socket, native worker and signed receipt campaign."""
import argparse
import concurrent.futures
import copy
from http.client import HTTPConnection,RemoteDisconnected
import json
import os
from pathlib import Path
import selectors
import signal
import subprocess
import sys
import tempfile
import time
from contract import *
from supervisor import read_json,jsonfile,wait_gone,probe,identity,syncdir
HERE=Path(__file__).resolve().parent
def make_id(n):return f'{n:032x}'
class Daemon:
    def __init__(self,root,*args):
        self.p=subprocess.Popen([sys.executable,str(HERE/'vcp_service.py'),str(root),*args],stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
        try:
            with selectors.DefaultSelector() as s:
                s.register(self.p.stdout,selectors.EVENT_READ);need(s.select(timeout=30),'VCP startup deadline')
                line=self.p.stdout.readline()
            need(bool(line),'VCP startup failed')
            meta=json.loads(line);need(meta['pid']==self.p.pid and 0<meta['port']<65536,'VCP readiness');self.port=meta['port']
        except BaseException:self.stop();raise
    def stop(self,sig=signal.SIGTERM):
        if self.p.poll() is None:self.p.send_signal(sig)
        try:self.p.communicate(timeout=5)
        except subprocess.TimeoutExpired:self.p.kill();self.p.communicate(timeout=5)
        return self.p.returncode
def rpc(daemon,method,path,body=None):
    request=raw(body) if body is not None else None;conn=HTTPConnection('127.0.0.1',daemon.port,timeout=30);start=time.monotonic_ns();sent=int(time.time())
    try:
        conn.request(method,path,request,{'Content-Type':'application/json'} if request else {})
        response=conn.getresponse();b=response.read(262145);need(len(b)<=262144,'response bound');result=dict(status=response.status,response_hex=b.hex())
    except (RemoteDisconnected,ConnectionResetError,BrokenPipeError,ConnectionRefusedError):result=dict(status='SOCKET_LOST',response_hex=None)
    finally:conn.close()
    return dict(method=method,path=path,request_hex=request.hex() if request is not None else None,sent_unix_s=sent,completed_unix_s=int(time.time()),elapsed_ms=(time.monotonic_ns()-start)//1000000,**result)
def rb(e):return checked_json(bytes.fromhex(e['response_hex']))
def gid(env):return grant_digest(bytes.fromhex(env['grant_bytes']))
def submit(p,e,code):
    r=rpc(p,'POST','/grants',e);need(r['status']==code,'unexpected grant response: '+str(r['status']));return r
def lookup(p,e,code=200):
    r=rpc(p,'GET','/receipts/'+gid(e));need(r['status']==code,'unexpected lookup');return r
def waitfile(p,deadline=8):
    t=time.monotonic()+deadline
    while not p.exists() and time.monotonic()<t:time.sleep(.01)
    need(p.exists(),'expected seam marker not observed: '+p.name)
def current_snapshot(root):
    d=root/'grants';return sorted(x.name for x in d.iterdir()) if d.exists() else []
class Ingest:
    def __init__(self,root):
        self.root=root;root.mkdir();self.issued={};self.entries=[];self.terminal=set()
        self.prior_40l_head=json.loads((HERE.parent/'phase41b'/'qualification.json').read_bytes())['publication']['signed_head']
    def issue(self,e):
        g=gid(e);need(g not in self.issued,'duplicate AILEE issue')
        jsonfile(self.root/(g+'.issued.json'),e);self.issued[g]=e
        jsonfile(self.root/(g+'.pending.json'),dict(grant_digest=g,state='DISPATCH_PENDING_RECEIPT'))
    def add(self,e,r,expect=True):
        g=gid(e);need(self.issued[g]==e,'not issued by AILEE')
        try:x=check_receipt(e,r)
        except (ValueError,KeyError,TypeError):x=None
        need(bool(x)==expect,'receipt gate mismatch')
        if x:need(g not in self.terminal,'terminal grant already ingested');self.terminal.add(g)
        prior=self.entries[-1]['event_digest'] if self.entries else None
        b=dict(schema='ailee-41d-external-execution-continuity-v1',node_type='EXTERNAL_VCP_EXECUTION_EVIDENCE',
            prior_40l_head=self.prior_40l_head,prev_event=prior,sequence=len(self.entries)+1,grant_digest=g,
            receipt_digest=digest(raw(r)),outcome=x['outcome'] if x else 'REJECTED_RECEIPT',
            promotion='LOCAL_EXECUTION_EVIDENCE_ONLY' if x and x['outcome']=='verified_success' else 'TERMINAL_HOLD' if x else 'REJECTED_NO_PROMOTION',boundary=BOUNDARY)
        pair=cose('sign','continuity',body=raw(b).hex(),epoch=EPOCH)
        event=dict(body_bytes=raw(b).hex(),pair=pair,event_digest=pair_digest(pair))
        jsonfile(self.root/('%04d.event.json'%b['sequence']),event);self.entries.append(event)
        if x:jsonfile(self.root/(g+'.terminal.json'),dict(grant_digest=g,receipt_digest=b['receipt_digest'],outcome=x['outcome'],promotion=b['promotion']))
        return event
def inspect(root):
    records={}
    for d in sorted((root/'grants').iterdir()):
        if not d.is_dir():continue
        records[d.name]={key:read_json(d/(key+'.json')) for key in ('intent','armed','receipt') if (d/(key+'.json')).exists()}
        scratch=d/'scratch'
        if scratch.exists():
            for key in ('native-active','worker-result'):
                path=scratch/(key+'.json')
                if path.exists():
                    # Native diagnostics are separate from signed claims.
                    records[d.name][key]=json.loads(path.read_bytes())
    return records
def execute():
    daemons=[]
    with tempfile.TemporaryDirectory(prefix='ailee-41d-') as tmp:
        root=Path(tmp)/'vcp';ingest=Ingest(Path(tmp)/'ailee')
        def start(*args):
            p=Daemon(root,*args);daemons.append(p);return p
        def grant(n,function='add',sequence=10,expired=False):
            return issue(make_id(n),function,sequence,int(time.time())+(-1 if expired else 240))
        cases={};grants={};neg={}
        def good(name,n,function='add',p=None,drop=False):
            e=grant(n,function);grants[name]=e;ingest.issue(e);r=submit(p or services[0],e,'SOCKET_LOST' if drop else 200)
            if drop:
                # AILEE has only the durable issued/pending record at this point.
                need(not (ingest.root/(gid(e)+'.terminal.json')).exists(),'fabricated completion')
                recovered=lookup(p or services[0],e);receipt=rb(recovered)
                need(receipt==read_json(root/'grants'/gid(e)/'receipt.json'),'lookup not exact persisted receipt')
                cases[name]=dict(post=r,lookup=recovered,pending_before_lookup=True,receipt=receipt)
            else:
                receipt=rb(r);cases[name]=dict(post=r,receipt=receipt)
            ingest.add(e,receipt);return e,receipt
        try:
            p=start();services=[p]
            # Genuine two separately authorized native executions.
            e1,r1=good('add1',1);e2,r2=good('add2',2)
            out1,out2=check_receipt(e1,r1),check_receipt(e2,r2)
            need(out1['outcome']==out2['outcome']=='verified_success' and out1['output_digest']==out2['output_digest'] and out1['gas_used']==out2['gas_used'],'deterministic run mismatch')
            e3,r3=good('trap',3,'trap');need(check_receipt(e3,r3)['outcome']=='verified_execution_failure','trap not failure')
            e4,r4=good('spin',4,'spin');need(check_receipt(e4,r4)['reason']=='killed_timeout' and check_receipt(e4,r4)['process']['signal']==9,'external hard deadline kill not observed')
            base=grant(20);bad=copy.deepcopy(base);b=json.loads(bytes.fromhex(bad['grant_bytes']));b['module_sha256']='0'*64;bad['grant_bytes']=raw(b).hex()
            strip=copy.deepcopy(base);strip['ailee_pair'].pop()
            native_strip=copy.deepcopy(base);native_strip['vcp_grant_bundle']['mldsa65_sig']=None
            framing=copy.deepcopy(base);v=framing['vcp_grant_bundle'];v['signer_key_id']+=v['nonce'][0];v['nonce']=v['nonce'][1:]
            for name,e in [('mutated_module',bad),('stripped_cose_pq',strip),('stripped_native_pq',native_strip),('native_framing_shift',framing),('expired',grant(21,expired=True)),('structural_hold',grant(22,sequence=11)),('upstream_hold',grant(23,sequence=12))]:
                before=current_snapshot(root);res=submit(p,e,403);need(current_snapshot(root)==before,'denial spent grant or created child')
                neg[name]=dict(envelope=e,response=res,spent_before=before,spent_after=current_snapshot(root))
            # Signed receipt splice and distinct role forgery must fail ingestion,
            # even if receipt signatures from their native role are valid.
            ingest.add(e2,r1,False)
            forged=sign_receipt(check_receipt(e2,r2),'vcp-operator')
            ingest.add(e2,forged,False)
            false_body=copy.deepcopy(check_receipt(e1,r1));false_body['process']['deadline_met']=False
            false_success=sign_receipt(false_body);ingest.add(e1,false_success,False)
            p.stop();p=start('--drop-id',make_id(5));services[0]=p
            replay=submit(p,e1,409);original=lookup(p,e1);need(rb(original)==r1,'replay changed persisted receipt')
            sameid=issue(make_id(1),'trap',10,int(time.time())+240);sameid_reply=submit(p,sameid,409)
            need(rb(sameid_reply)['error']=='SPENT_GRANT_ID','reused grant ID escaped')
            cases['replay']=dict(post=replay,lookup=original,same_id_grant=sameid,same_id_reply=sameid_reply)
            e5,r5=good('socket_drop',5,p=p,drop=True)
            need(lookup(p,e5)['response_hex']==cases['socket_drop']['lookup']['response_hex'],'idempotent return receipt bytes changed')
            p.stop()
            # Actual supervisor death before the child receives GO.
            for name,n,before_arm in [('crash_before_arm',6,True),('crash_active',7,False)]:
                p=start(*(['--before-arm'] if before_arm else []));e=grant(n,'add' if before_arm else 'spin');grants[name]=e;ingest.issue(e);d=root/'grants'/gid(e)
                with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                    future=pool.submit(rpc,p,'POST','/grants',e)
                    marker=d/'test-before-arm.json' if before_arm else d/'scratch'/'native-active.json'
                    waitfile(marker)
                    ident=read_json(marker) if before_arm else read_json(d/'armed.json')['identity']
                    need(probe(ident)=='MATCHING_PROCESS','worker not alive at crash')
                    observed_before=time.monotonic_ns();exitcode=p.stop(signal.SIGKILL);need(exitcode==-9,'supervisor was not killed by OS SIGKILL')
                    post=future.result(timeout=10);need(post['status']=='SOCKET_LOST','crashed process fabricated response')
                    gone=wait_gone(ident,4);elapsed=(time.monotonic_ns()-observed_before)//1_000_000
                    need(gone=='CONFIRMED_GONE','orphan not gone without recovery signal')
                p=start();res=lookup(p,e);receipt=rb(res);x=check_receipt(e,receipt)
                need(x['outcome']=='indeterminate_termination' and x['process']['reaped'] is False,'fabricated crash status')
                again=submit(p,e,409);need(not (root/'quarantine.json').exists(),'contained crash quarantined independent work')
                cases[name]=dict(post=post,lookup=res,receipt=receipt,supervisor_exit=exitcode,original_identity=ident,observed_probe=gone,observed_elapsed_ms=elapsed,replay=again)
                if before_arm:need(not (d/'armed.json').exists() and not (d/'scratch'/'native-active.json').exists(),'pre-GO guest was activated')
                ingest.add(e,receipt);p.stop()
            p=start();services[0]=p;e8,r8=good('independent_recovery',8,p=p)
            need(check_receipt(e8,r8)['outcome']=='verified_success','independent work did not recover')
            # Retain actual disk records before testing corruption in a separate store.
            final=inspect(root);p.stop()
            root2=Path(tmp)/'corrupt';(root2/'grants'/('f'*64)).mkdir(parents=True)
            (root2/'grants'/('f'*64)/'intent.json').write_bytes(b'{truncated')
            p=Daemon(root2);daemons.append(p)
            e9=grant(30);blocked=submit(p,e9,423)
            quarantine=read_json(root2/'quarantine.json');p.stop()
            need(len(current_snapshot(root2))==1,'quarantine dispatched another grant')
            # Deliberately inject a matching still-live owned harmless process
            # into a separate armed journal. Recovery must never signal it.
            root3=Path(tmp)/'matching';gmatch=grant(31,'spin');dmatch=root3/'grants'/gid(gmatch);dmatch.mkdir(parents=True)
            imatch=dict(envelope=gmatch,checked_at=int(time.time()),worker_sha256=digest(Path(os.environ['AILEE_41D_WORKER']).read_bytes()))
            jsonfile(dmatch/'intent.json',imatch)
            harmless=subprocess.Popen([sys.executable,'-c','import time;time.sleep(60)'],start_new_session=True,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            try:
                ident=identity(harmless.pid);jsonfile(dmatch/'armed.json',dict(identity=ident,intent_sha256=digest(raw(imatch))))
                p=Daemon(root3);daemons.append(p);rmatch=lookup(p,gmatch);xmatch=check_receipt(gmatch,rb(rmatch))
                need(harmless.poll() is None and probe(ident)=='MATCHING_PROCESS' and xmatch['reason']=='supervisor_crash_containment_unestablished','recovery signaled matching process or misclassified')
                qmatch=read_json(root3/'quarantine.json');blockedmatch=submit(p,grant(32),423);p.stop()
                matching=dict(envelope=gmatch,intent=imatch,armed=read_json(dmatch/'armed.json'),lookup=rmatch,matching_process_after=True,quarantine=qmatch,blocked=blockedmatch)
            finally:
                if harmless.poll() is None:harmless.terminate();harmless.wait(timeout=5)
            return dict(schema='ailee-41d-cross-repo-v1',scope=SCOPE,vcp_commit=VCP_COMMIT,
                source_pin=SOURCE_PIN,wire_pin=WIRE_PIN,platform=sys.platform,
                binaries=dict(worker_sha256=digest(Path(os.environ['AILEE_41D_WORKER']).read_bytes()),auth_sha256=digest(Path(os.environ['AILEE_41D_AUTH']).read_bytes())),
                keys=dict(ailee_issuer=cose('keys','issuer'),ailee_continuity=cose('keys','continuity'),vcp_operator=native('keys','vcp-operator'),vcp_executor=native('keys','vcp-executor')),
                grants=grants,cases=cases,negative=neg,receipt_mutations=dict(splice=r1,wrong_role=forged,false_success=false_success),disk_records=final,
                continuity=ingest.entries,ailee_disk={p.name:read_json(p) for p in sorted(ingest.root.iterdir())},quarantine=dict(corrupt_intent_hex=b'{truncated'.hex(),grant=e9,response=blocked,state=quarantine),matching_process_control=matching,boundary=BOUNDARY)
        finally:
            for p in reversed(daemons):p.stop()

if __name__=='__main__':
    a=argparse.ArgumentParser();a.add_argument('--check',action='store_true');a.add_argument('--raw-only',action='store_true');o=a.parse_args()
    q=execute()
    if o.raw_only:
        (HERE/'qualification.json').write_bytes(raw(q));print('actual campaign captured')
    else:
        import audit as verifier
        r=verifier.verify(q);r['archive_mutations_rejected']=verifier.mutate(q)
        if o.check:need((HERE/'independent-replay.json').read_bytes()==raw(r),'normalized replay drift')
        else:(HERE/'qualification.json').write_bytes(raw(q));(HERE/'independent-replay.json').write_bytes(raw(r))
        print(raw(r).decode(),end='')
