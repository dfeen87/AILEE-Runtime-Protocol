"""Real restricted loopback VCP adapter, dedicated owned worker per spent grant."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import fcntl
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import threading
import time
from contract import check_grant,check_receipt,make_receipt,source,cose,native,BOUNDARY
from supervisor import raw,digest,need,read_json,jsonfile,syncdir,run_worker,wait_gone

MAX=262144
class Store:
    def __init__(self,root,before_arm=False,drop_id=None):
        self.root=Path(root);self.root.mkdir(parents=True,exist_ok=True)
        self.lockfile=(self.root/'writer.lock').open('a+b');fcntl.flock(self.lockfile,fcntl.LOCK_EX|fcntl.LOCK_NB)
        self.grants=self.root/'grants';self.grants.mkdir(exist_ok=True);syncdir(self.root)
        self.guard=threading.Lock();self.pool=ThreadPoolExecutor(max_workers=1)
        self.before_arm=before_arm;self.drop_id=drop_id
        self.worker_digest=digest(Path(os.environ['AILEE_41D_WORKER']).read_bytes());source()
        issuer=cose('raw_keys','issuer');cont=cose('raw_keys','continuity')
        vkeys=[native('keys',role) for role in ('vcp-operator','vcp-executor')]
        for a,field in [('ed','ed25519_public_key'),('pq','mldsa65_public_key')]:
            need(len({issuer[a],cont[a],*(bytes(k[field]).hex() for k in vkeys)})==4,'raw-key roles not distinct')
        self.recover()
    def quarantine(self,reason):
        p=self.root/'quarantine.json'
        if not p.exists():jsonfile(p,dict(reason=reason,external_execution_authorized=False))
    def receipt_path(self,gid):
        need(re.fullmatch('[0-9a-f]{64}',gid) is not None,'lookup digest')
        return self.grants/gid/'receipt.json'
    def seal(self,d,intent,out):
        env,checked=intent['envelope'],intent['checked_at']
        g,gid,pd=check_grant(env,checked)
        receipt=make_receipt(env,g,gid,pd,out,checked)
        check_receipt(env,receipt);jsonfile(d/'receipt.json',receipt)
        return receipt
    def recover(self):
        for d in sorted(self.grants.iterdir()):
            try:
                need(d.is_dir() and not d.is_symlink() and re.fullmatch('[0-9a-f]{64}',d.name) is not None,'spent directory')
                intent=read_json(d/'intent.json');g,gid,pd=check_grant(intent['envelope'],intent['checked_at'])
                need(gid==d.name and intent['worker_sha256']==self.worker_digest,'intent digest or executable drift')
                armed=read_json(d/'armed.json') if (d/'armed.json').exists() else None
                if armed is not None:
                    need(set(armed)=={'identity','intent_sha256'} and armed['intent_sha256']==digest(raw(intent)),'armed predecessor mismatch')
                if (d/'receipt.json').exists():
                    r=check_receipt(intent['envelope'],read_json(d/'receipt.json'))
                    if r['process'].get('identity') is not None:need(armed is not None and r['process']['identity']==armed['identity'],'receipt/armed identity mismatch')
                    continue
                if armed is not None:
                    ident=armed['identity'];pr=wait_gone(ident)
                    if pr!='CONFIRMED_GONE':self.quarantine('armed_process_containment_unestablished')
                    reason='supervisor_crash_unreaped' if pr=='CONFIRMED_GONE' else 'supervisor_crash_containment_unestablished'
                    process=dict(identity=ident,recovery_probe=pr,reaped=False,active_owned_after_reap=None)
                else:
                    reason='supervisor_crash_before_armed'
                    process=dict(identity=None,recovery_probe='NOT_ARMED_NO_GO',reaped=False,active_owned_after_reap=None)
                self.seal(d,intent,dict(outcome='indeterminate_termination',reason=reason,process=process,gas_used=None,output_hex=None))
            except (ValueError,OSError,KeyError,TypeError,RuntimeError):
                self.quarantine('journal_integrity_or_recovery_unestablished')
    def submit(self,envelope):
        now=int(time.time())
        try:g,gid,pd=check_grant(envelope,now)
        except (ValueError,KeyError,TypeError,RuntimeError,subprocess.SubprocessError):return 403,dict(error='GRANT_REJECTED_BEFORE_SPEND'),None
        with self.guard:
            if (self.root/'quarantine.json').exists():return 423,dict(error='GOVERNED_QUARANTINE'),None
            d=self.grants/gid
            if d.exists():return 409,dict(error='SPENT_GRANT',grant_digest=gid),None
            for entry in self.grants.iterdir():
                try:
                    prior=read_json(entry/'intent.json')
                    old=json.loads(bytes.fromhex(prior['envelope']['grant_bytes']))
                    if old['grant_id']==g['grant_id']:return 409,dict(error='SPENT_GRANT_ID'),None
                except (ValueError,OSError,KeyError):
                    self.quarantine('journal_integrity');return 423,dict(error='GOVERNED_QUARANTINE'),None
            # Durable spent intent before spawning any worker.
            d.mkdir(mode=0o700);syncdir(self.grants)
            intent=dict(envelope=envelope,checked_at=now,worker_sha256=self.worker_digest)
            jsonfile(d/'intent.json',intent)
            future=self.pool.submit(self.work,d,intent,g)
        return 200,None,future
    def work(self,d,intent,g):
        try:
            out=run_worker(d,g,self.worker_digest,before_arm=self.before_arm)
        except BaseException:
            self.quarantine('worker_or_continuity_integrity_unestablished')
            out=dict(outcome='indeterminate_termination',reason='worker_or_continuity_integrity_unestablished',process=dict(reaped=False,active_owned_after_reap=None),output_hex=None,gas_used=None)
        if out['reason']=='group_containment_unestablished':self.quarantine(out['reason'])
        return self.seal(d,intent,out)
class Handler(BaseHTTPRequestHandler):
    protocol_version='HTTP/1.0'
    def log_message(self,*a):pass
    def send(self,status,obj):
        data=raw(obj);self.send_response(status);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(data)));self.end_headers();self.wfile.write(data)
    def do_GET(self):
        m=re.fullmatch('/receipts/([0-9a-f]{64})',self.path)
        if not m:self.send(404,dict(error='NOT_FOUND'));return
        p=self.server.store.receipt_path(m[1])
        if p.exists():self.send(200,read_json(p))
        elif p.parent.exists():self.send(202,dict(status='DISPATCH_PENDING_RECEIPT'))
        else:self.send(404,dict(error='NOT_FOUND'))
    def do_POST(self):
        if self.path!='/grants':self.send(404,dict(error='NOT_FOUND'));return
        try:
            n=int(self.headers.get('Content-Length','-1'));need(0<n<=MAX and self.headers.get('Content-Type')=='application/json','request bound')
            b=self.rfile.read(n);e=json.loads(b);need(raw(e)==b,'canonical request')
        except (ValueError,TypeError):self.send(400,dict(error='MALFORMED'));return
        code,reply,f=self.server.store.submit(e)
        if f is None:self.send(code,reply);return
        receipt=f.result(timeout=30)
        body=json.loads(bytes.fromhex(receipt['body_bytes']))
        if body['grant_id']==self.server.store.drop_id:
            # The owned task and receipt are already durable, but no response
            # bytes reach the client. This is an explicit laboratory fault.
            self.close_connection=True
            try:self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:pass
            return
        self.send(200,receipt)
def main():
    p=argparse.ArgumentParser();p.add_argument('root');p.add_argument('--before-arm',action='store_true');p.add_argument('--drop-id');a=p.parse_args()
    store=Store(a.root,a.before_arm,a.drop_id)
    with ThreadingHTTPServer(('127.0.0.1',0),Handler) as server:
        server.store=store;print(json.dumps(dict(port=server.server_address[1],pid=os.getpid())),flush=True);server.serve_forever()
if __name__=='__main__':main()
