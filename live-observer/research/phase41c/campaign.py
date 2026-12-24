"""Actual multi-process loopback HTTP qualification. No public sockets."""
import argparse
import base64
import concurrent.futures
import hashlib
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import selectors
import socket
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'phase40l'))
import continuity as old
from continuity import canonical,sha,SignedPublisher
from publication_lab import pointer,verify_package,require
ORIGIN='ailee.invalid/41c-log'
SCOPE='LOOPBACK_WIRE_TRANSPARENCY_AND_WITNESS_ONLY'
MAX=131072


def cli(**request):
    p=subprocess.run(['node',str(HERE/'cli.mjs')],input=canonical(request),capture_output=True,timeout=30)
    require(p.returncode==0,'wire fixture helper: '+p.stderr.decode()[:1000]);return p.stdout.decode()


class Daemon:
    def __init__(self,mode,path,option=''):
        self.p=subprocess.Popen(['node',str(HERE/'server.mjs'),mode,str(path),option],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        try:
            with selectors.DefaultSelector() as s:
                s.register(self.p.stdout,selectors.EVENT_READ);require(s.select(timeout=20),'daemon startup timeout')
                meta=json.loads(self.p.stdout.readline())
            require(meta['pid']==self.p.pid and 0<meta['port']<65536,'daemon readiness')
            self.port=meta['port'];self.mode=mode;self.option=option
        except BaseException:
            self.stop();raise
    def stop(self):
        if self.p.poll() is None:self.p.terminate()
        try:self.p.communicate(timeout=5)
        except subprocess.TimeoutExpired:self.p.kill();self.p.communicate(timeout=5)


def http(port,method,path,body=None,ctype=None,timeout=1.5):
    require(path.startswith('/') and not path.startswith('//'),'fixed local resource')
    start=time.monotonic_ns();wall_start=time.time_ns()//1000000
    conn=HTTPConnection('127.0.0.1',port,timeout=timeout)
    result={'method':method,'path':path,'request_hex':body.hex() if body is not None else None,'timeout_ms':int(timeout*1000)}
    try:
        conn.request(method,path,body=body,headers={'Content-Type':ctype} if ctype else {})
        response=conn.getresponse();data=response.read(MAX+1);require(len(data)<=MAX,'response bound')
        loc=response.getheader('Location')
        if loc:
            url=urlsplit(loc);require(url.scheme=='http' and url.hostname=='127.0.0.1' and url.port==port and not url.query and not url.fragment,'unexpected Location origin')
            loc=url.path
        result.update(status=response.status,body_hex=data.hex(),content_type=response.getheader('Content-Type'),location=loc)
    except (TimeoutError,socket.timeout):result.update(status='TIMEOUT',body_hex=None,content_type=None,location=None)
    except ConnectionRefusedError:result.update(status='CONNECTION_REFUSED',body_hex=None,content_type=None,location=None)
    finally:conn.close()
    result.update(elapsed_ms=(time.monotonic_ns()-start)//1000000,started_ms=wall_start,ended_ms=time.time_ns()//1000000)
    return result


def status(record,expected):
    require(record['status']==expected,f'{record["path"]}: expected {expected}, got {record["status"]}')
    if type(expected) is int:
        require(record['elapsed_ms']<=record['timeout_ms'], 'response missed measured deadline')


def rb(record):return bytes.fromhex(record['body_hex'])
def checkpoint_request(old_size,note,proofs=()):
    return ('old '+str(old_size)+'\n'+''.join(x+'\n' for x in proofs)+'\n').encode()+note


def batch(peers,ids,fn):
    # Concurrent real sockets with the same configured per-request deadline.
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(ids)) as pool:
        futures={id:pool.submit(fn,peers[id].port) for id in ids}
        return [{'id':id,'exchange':futures[id].result()} for id in ids]


def register(ts,wire):
    p=http(ts.port,'POST','/entries',wire,'application/cose');status(p,202)
    require(p['location']=='/entries/'+sha(wire),'registration locator')
    poll=http(ts.port,'GET',p['location']);status(poll,204);require(rb(poll)==b'','pending response body')
    return {'post':p,'pending':poll}


def execute():
    daemons=[]
    def start(mode,path,option=''):p=Daemon(mode,path,option);daemons.append(p);return p
    with tempfile.TemporaryDirectory(prefix='ailee-41c-') as tmp:
        try:
            d=Path(tmp);state=d/'ts.json';lab=SignedPublisher(d/'publication');cat=old.trusted()
            p1=d/'p1';p2=d/'p2';old.build_package(p1,1,cat);m=old.build_package(p2,2,cat);now=m['payload']['acquired_at_ms']+1000
            lab.seed_signed(p1);genesis=lab.entries()[0][1]
            off=start('ts',state,'offline')
            unavailable=http(off.port,'POST','/entries',genesis,'application/cose');status(unavailable,503)
            lab.publish_signed(p2,pointer(m),'tx-0001',now,'CORRUPT_CANDIDATE_AFTER_SWITCH')
            entries=lab.entries();need=entries[-1][2]
            require(need['outcome']=='recovered-degraded' and need['disk_action']=='ROLLED_BACK_VERIFIED' and len(entries)==2,'actual rollback failed during 503')
            head=sha(entries[-1][1]);verify=subprocess.run([sys.executable,str(HERE.parent/'phase40l'/'verify_disk.py'),str(lab.root),head,'2'],capture_output=True,timeout=20)
            require(verify.returncode==0,'actual disk verifier failed');local_disk=json.loads(verify.stdout)
            off.stop();refused=http(off.port,'GET','/ailee/checkpoint',timeout=.5);status(refused,'CONNECTION_REFUSED')
            ts=start('ts',state);logs=[e[1] for e in entries]
            registrations=[register(ts,w) for w in logs]
            invalid=http(ts.port,'POST','/entries',b'\x00','application/cose');status(invalid,400)
            # HTTP duplicate is idempotent; the service-provided location is stable.
            duplicate=http(ts.port,'POST','/entries',logs[0],'application/cose');status(duplicate,202)
            require(duplicate['location']==registrations[0]['post']['location'],'duplicate locator drift')
            first_receipts=[http(ts.port,'GET',r['post']['location']) for r in registrations]
            for r in first_receipts:status(r,200)
            note2=http(ts.port,'GET','/ailee/checkpoint');status(note2,200)
            # TS restart before the next leaf verifies that registration is persistent.
            ts.stop();ts=start('ts',state)
            restart=http(ts.port,'GET','/ailee/checkpoint');status(restart,200);require(rb(restart)==rb(note2),'TS checkpoint lost on restart')
            peers={id:start('witness',d/(id+'.json'),id) for id in ['w'+str(i) for i in range(7)]}
            ids=list(peers);timely=ids[:-1]
            require(len({p.p.pid for p in peers.values()}|{ts.p.pid})==8 and len({p.port for p in peers.values()}|{ts.port})==8 and all(p.p.poll() is None for p in [ts,*peers.values()]),'distinct live process/socket inventory')
            r2=checkpoint_request(0,rb(note2))
            initial=batch(peers,ids,lambda port:http(port,'POST','/add-checkpoint',r2,'text/plain',1.5))
            for row in initial:status(row['exchange'],'TIMEOUT' if row['id']=='w6' else 200)
            # Observe the actually persisted late cosignature separately. It
            # must never contribute to the timely arrival set.
            late_path=d/'w6.json';deadline=time.monotonic()+4
            while not late_path.exists() and time.monotonic()<deadline:time.sleep(.025)
            require(late_path.exists(),'late witness never persisted')
            late_state=json.loads(late_path.read_bytes());require(late_state['latest']['size']==2,'unexpected late checkpoint')
            third=bytes.fromhex(cli(mode='third'));logs.append(third);registrations.append(register(ts,third))
            new_receipts=[http(ts.port,'GET',r['post']['location']) for r in registrations]
            for r in new_receipts:status(r,200)
            not_found=http(ts.port,'GET','/entries/'+'0'*64);status(not_found,404)
            note3=http(ts.port,'GET','/ailee/checkpoint');status(note3,200)
            proof=http(ts.port,'GET','/ailee/consistency/2');status(proof,200);proofs=json.loads(rb(proof))
            require(proofs,'missing nonempty consistency proof')
            bad=base64.b64encode(b'\0'*32).decode()
            invalid_proof=http(peers['w0'].port,'POST','/add-checkpoint',checkpoint_request(2,rb(note3),[bad]),'text/plain');status(invalid_proof,422)
            r3=checkpoint_request(2,rb(note3),proofs)
            growth=batch(peers,timely,lambda port:http(port,'POST','/add-checkpoint',r3,'text/plain',1.5))
            for row in growth:status(row['exchange'],200)
            fork_note=bytes.fromhex(cli(mode='note',size=3,root='1'*64))
            fork=http(peers['w0'].port,'POST','/add-checkpoint',checkpoint_request(3,fork_note),'text/plain');status(fork,422)
            regressive=http(peers['w0'].port,'POST','/add-checkpoint',r3,'text/plain');status(regressive,409);require(rb(regressive)==b'3\n','wrong conflict size')
            again=http(peers['w0'].port,'POST','/add-checkpoint',checkpoint_request(3,rb(note3)),'text/plain');status(again,200)
            unknown=bytes.fromhex(cli(mode='note',size=3,root='1'*64,origin='unknown.invalid/log'))
            unknown_result=http(peers['w0'].port,'POST','/add-checkpoint',checkpoint_request(3,unknown),'text/plain');status(unknown_result,404)
            lines=rb(note3).decode().splitlines();name,encoded=lines[-1].rsplit(' ',1);sig=bytearray(base64.b64decode(encoded));sig[-1]^=1
            lines[-1]=name+' '+base64.b64encode(sig).decode();bad_note=('\n'.join(lines)+'\n').encode()
            bad_signature=http(peers['w0'].port,'POST','/add-checkpoint',checkpoint_request(3,bad_note),'text/plain');status(bad_signature,403)
            monitor_path='/'+hashlib.sha256(ORIGIN.encode()).hexdigest()+'/checkpoint'
            monitor=http(peers['w0'].port,'GET',monitor_path);status(monitor,200)
            peers['w0'].stop();peers['w0']=start('witness',d/'w0.json','w0')
            w_restart=http(peers['w0'].port,'GET',monitor_path);status(w_restart,200);require(rb(w_restart)==rb(monitor),'witness restart lost checkpoint')
            state0=json.loads((d/'w0.json').read_bytes())
            require(len(state0['rejected'])==2,'fork/proof evidence not retained')
            # Bind each actual timely cosignature's exact checkpoint body to a
            # separate hybrid vote. C2SP cosigning itself is not 40K admission.
            cp=sha(rb(note3).split(b'\n\n',1)[0]+b'\n')
            rounds=[]
            for scenario,config,expected,n_votes in [('normal','clean','QUALIFIED_LOCAL_CHECKPOINT_EVIDENCE_ONLY',6),
                                                       ('normal','shared','HOLD_STRUCTURAL_THRESHOLD',6),
                                                       ('timeout','clean','HOLD_INSUFFICIENT_DISTINCT_VOTES',4)]:
                request=canonical(dict(checkpoint=cp,config=config,scenario=scenario))
                responses=batch(peers,timely,lambda port:http(port,'POST','/ailee/vote',request,'application/json',1.5))
                for row in responses:status(row['exchange'],'TIMEOUT' if scenario=='timeout' and row['id'] in ('w4','w5') else 200)
                votes=[json.loads(rb(x['exchange'])) for x in responses if x['exchange']['status']==200]
                require(len(votes)==n_votes,'unexpected timely vote inventory')
                result=json.loads(cli(mode='gate',config=config,checkpoint=cp,votes=votes));require(result['verdict']==expected,'wire quorum verdict')
                rounds.append({'scenario':scenario,'config':config,'responses':responses,'result':result})
            wrong=http(peers['w0'].port,'POST','/ailee/vote',canonical(dict(checkpoint='0'*64,config='clean',scenario='normal')),'application/json');status(wrong,409)
            states={id:json.loads((d/(id+'.json')).read_bytes()) for id in timely}
            report={'schema':'ailee-41c-wire-qualification-v1','scope':SCOPE,
                    'legacy_prefix':[{'filename':p.name,'statement':wire.hex()} for p,wire,_ in entries],
                    'legacy_head':head,'actual_local_disk_verified':True,'local_disk_observation':local_disk,'offline_503':unavailable,'disconnection':refused,
                    'registrations':registrations,'duplicate_registration':duplicate,'invalid_registration':invalid,'missing_receipt':not_found,
                    'initial_receipts':first_receipts,'final_receipts':new_receipts,'initial_checkpoint':note2,'final_checkpoint':note3,
                    'ts_restart':restart,'consistency_response':proof,'third_statement':third.hex(),
                    'initial_witnesses':initial,'late_witness_state':late_state,'growth_witnesses':growth,
                    'invalid_proof':invalid_proof,'same_size_fork':fork,'regressive_old_size':regressive,'same_checkpoint':again,
                    'unknown_origin':unknown_result,'invalid_log_signature':bad_signature,'monitor':monitor,'witness_restart':w_restart,
                    'witness_states':states,'vote_rounds':rounds,'wrong_vote_checkpoint':wrong,
                    'boundary':{'external_execution_authorized':False,'production_identity_provisioned':False,'bitcoin_settlement':False,
                                'public_service':False,'separate_admin_domains':False,'tls_qualified':False,'vcp_authorized':False},
                    'daemon_counts':{'simultaneous_witness_processes':len({p.p.pid for p in peers.values()}),'simultaneous_transparency_processes':int(ts.p.poll() is None)}}
            return report
        finally:
            for p in reversed(daemons):p.stop()


if __name__=='__main__':
    a=argparse.ArgumentParser();a.add_argument('--check',action='store_true');opts=a.parse_args()
    q=execute()
    with tempfile.TemporaryDirectory(prefix='ailee-41c-audit-') as d:
        path=Path(d)/'report.json';path.write_bytes(canonical(q))
        p=subprocess.run([sys.executable,str(HERE/'audit.py'),'--report',str(path),'--mutations'],capture_output=True,timeout=120)
        require(p.returncode==0,'independent raw wire audit: '+p.stderr.decode()[-2000:]);normalized=json.loads(p.stdout)
        if opts.check:require((HERE/'independent-replay.json').read_bytes()==canonical(normalized),'normalized wire outcome drift')
        else:
            (HERE/'qualification.json').write_bytes(canonical(q))
            (HERE/'independent-replay.json').write_bytes(canonical(normalized))
        print(canonical(normalized).decode(),end='')
