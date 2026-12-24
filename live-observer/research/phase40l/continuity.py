"""Actual local 40D-derived publication/rollback with signed continuity and POSIX crash seams."""
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'phase40d'))
from publication_lab import (LocalPublisher,Quarantined,MAX_AGE,FILES,canonical,decode,atomic_json,sync_dir,
                             catalog,build_package,verify_package,pointer,read,require)
SCOPE='OFFLINE_LOCAL_SIGNED_FAILURE_CONTINUITY_ONLY'
SUBJECT='urn:ailee:phase40l:local-observatory'
PIN='ff6cae25e931d2857c214ea5d5770d17abf9dacc4b9d9f7bb634f49db96c2425'
KPIN='c4c2f5d0fabebfb0583494c234fdd7f3e866be5310f33d77797abbc2515bb114'
BOUNDARY=dict(external_execution_authorized=False,bitcoin_settlement=False,cloud_rollback_qualified=False,
              production_identity_provisioned=False,physical_power_loss_qualified=False,vcp_authorized=False)
def sha(b):return hashlib.sha256(b).hexdigest()
require(sha((HERE.parent/'phase40d'/'publication_lab.py').read_bytes())==PIN,'40D implementation pin')
require(sha((HERE.parent/'phase40k'/'qualification.json').read_bytes())==KPIN,'40K evidence pin')
HEX=re.compile(r'[a-f0-9]{64}')
TX=re.compile(r'tx-[0-9]{4}')
ENTRY=re.compile(r'([0-9]{4})-(tx-[0-9]{4})\.cbor')
EXPECTED=set(FILES)|{'manifest.json'}
def signer(mode,**fields):
    p=subprocess.run(['node',str(HERE/'signer.mjs')],input=canonical(dict(mode=mode,**fields)),capture_output=True,timeout=10)
    require(p.returncode==0,'local COSE signer/verifier failure')
    return p.stdout
def fixture_key():return json.loads(signer('key'))
def trusted():
    original=catalog()
    # Distinct artificial local sequence numbers reuse the same pinned 40D
    # candidate capture; they are not new Bitcoin observations.
    return {1:original[1],**{i:original[2] for i in range(2,12)}}
def measure(directory):
    directory=Path(directory)
    require(directory.is_dir() and not directory.is_symlink(),'invalid release directory')
    files={};dirs=set()
    for p in directory.rglob('*'):
        require(not p.is_symlink(),'symlink forbidden in measured tree')
        rel=p.relative_to(directory).as_posix()
        if p.is_dir():dirs.add(rel)
        else:
            require(p.is_file(),'nonregular release file')
            content=read(p);files[rel]={'bytes':len(content),'sha256':sha(content)}
    require(set(files)==EXPECTED and dirs=={'inputs'},'measured inventory mismatch')
    return {'files':files,'sha256':sha(canonical(files))}
def atomic_statement(directory,filename,statement,crash_tmp=False):
    target=directory/filename;tmp=directory/('.tmp-'+filename)
    require(not target.exists() and not target.is_symlink() and not tmp.exists() and not tmp.is_symlink(),'existing continuity entry or temp')
    fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f:
        if crash_tmp:
            f.write(statement[:17]);f.flush();os.fsync(f.fileno());sync_dir(directory)
            os.kill(os.getpid(),signal.SIGKILL)
        f.write(statement);f.flush();os.fsync(f.fileno())
    os.replace(tmp,target);sync_dir(directory)
def crash(mode,step):
    if mode==step:os.kill(os.getpid(),signal.SIGKILL)
def exact(a,b,m):require(canonical(a)==canonical(b),m)
class SignedPublisher(LocalPublisher):
    def __init__(self,path):
        super().__init__(path,trusted());self.log=self.root/'continuity';self.log.mkdir(exist_ok=True)
        require(self.log.is_dir() and not self.log.is_symlink(),'invalid continuity directory')
        self.quarantine=self.root/'quarantine.json';self.key=fixture_key()
    def read_active(self):
        with self.lock(False):
            if self.pending.exists() or self.pending.is_symlink() or self.quarantine.exists() or self.quarantine.is_symlink():
                raise Quarantined('pending or signed quarantine')
            p=decode(read(self.active));self.load_release(p)
            log=self.entries();require(log and log[-1][2]['recomputed_live']==self.disk() and log[-1][2]['quarantined'] is False,'active bytes lack signed continuity')
            return p
    def entries(self,allow_temp=None):
        result=[];prev=None;ids=set()
        for p in sorted(self.log.iterdir()):
            require(p.is_file() and not p.is_symlink(),'nonregular continuity entry')
            if p.name.startswith('.tmp-'):
                require(allow_temp is not None and p.name=='.tmp-'+allow_temp,'unbound orphan temp')
                continue
            match=ENTRY.fullmatch(p.name);require(match is not None,'unexpected continuity file')
            seq=int(match.group(1));tx=match.group(2);wire=read(p);body=json.loads(signer('verify',statement=wire.hex()))
            require(seq==len(result)+1 and tx not in ids and body['sequence']==seq and body['tx_id']==tx
                    and body['subject']==SUBJECT and body['scope']==SCOPE and body['prev_event']==prev
                    and body['event_id']==sha(canonical({'subject':SUBJECT,'tx_id':tx,'sequence':seq})),'continuity gap/fork or wrong identity')
            require(body['scitt_transparency_status']=='unregistered' and body['local_continuity_signed'] is True
                    and body['freshness'] is None and body['external_anchor'] is None and body['boundary']==BOUNDARY,'false continuity assurance')
            result.append((p,wire,body));ids.add(tx);prev=sha(wire)
        return result
    def disk(self):
        try:
            p=self.check_pointer(decode(read(self.active)));m=measure(self.releases/p['release_id'])
            try:self.load_release(p);valid=True
            except (ValueError,OSError,KeyError,TypeError):valid=False
            return {'pointer':p,'inventory':m,'verified_release_bytes':valid}
        except (ValueError,OSError,KeyError,TypeError):
            return {'pointer':None,'inventory':None,'verified_release_bytes':False}
    def seed_signed(self,source):
        old=super().seed(source)
        with self.lock():
            require(not self.entries(),'continuity already seeded');disk=self.disk();require(disk['verified_release_bytes'],'bad seed')
            body=self.body({'tx_id':'tx-0000','event_seq':1,'prev_event':None,'previous':None,'previous_inventory':None,
                            'candidate':old,'candidate_source_inventory':disk['inventory'],'orphan_tmp_removed':False,'recovery_started':False},
                           'seeded','SEEDED_VERIFIED',None,False,disk)
            self.commit(body,'normal')
        return old
    def body(self,j,outcome,action,failure,interrupted,disk):
        rejected=None
        if outcome in ('failed','recovered-degraded') and action!='SWITCHED_VERIFIED':
            try:
                dst=self.releases/j['candidate']['release_id']
                rejected=measure(dst) if dst.exists() else j['candidate_source_inventory']
            except (ValueError,OSError,KeyError,TypeError):rejected=None
        return {'schema':'ailee-40l-signed-continuity-v1','scope':SCOPE,'subject':SUBJECT,'sequence':j['event_seq'],
                'tx_id':j['tx_id'],'event_id':sha(canonical({'subject':SUBJECT,'tx_id':j['tx_id'],'sequence':j['event_seq']})),
                'prev_event':j['prev_event'],'outcome':outcome,'disk_action':action,'failure_code':failure,
                'interrupted':interrupted,'orphan_tmp_removed':j['orphan_tmp_removed'],
                'prior_pointer':j['previous'],'prior_inventory':j['previous_inventory'],
                'attempted_candidate':j['candidate'],'candidate_source_inventory':j['candidate_source_inventory'],'rejected_candidate_inventory':rejected,
                'recomputed_live':disk,'quarantined':self.quarantine.exists(),'operational_health':'NOT_TESTED',
                'local_continuity_signed':True,'scitt_transparency_status':'unregistered','freshness':None,'external_anchor':None,
                'issuer_thumbprint':self.key['thumbprint'],'key_epoch':1,'prior_key_thumbprint':None,
                'source_40d_implementation_sha256':PIN,'source_40k_evidence_sha256':KPIN,'boundary':BOUNDARY}
    def commit(self,body,mode):
        wire=bytes.fromhex(signer('sign',body=body).decode());fname=f"{body['sequence']:04d}-{body['tx_id']}.cbor"
        exact(json.loads(signer('verify',statement=wire.hex())),body,'signed bytes mismatch')
        atomic_statement(self.log,fname,wire,mode=='CRASH_MID_STATEMENT_TEMP')
        crash(mode,'CRASH_AFTER_SIGN_BEFORE_CLEAR')
        return wire
    def clear_pending(self):
        self.pending.unlink();sync_dir(self.root)
    def update(self,j,step):
        j['step']=step;atomic_json(self.pending,j)
    def mark_terminal(self,j,outcome,action,failure):
        j.update(stage='COMMITTED_AWAITING_STATEMENT',outcome=outcome,action=action,failure=failure)
        self.update(j,'COMMITTED_AWAITING_STATEMENT')
    def rollback(self,j,reason,was_switched):
        try:
            self.load_release(j['previous'])
            atomic_json(self.active,j['previous']);self.load_release(j['previous'])
            if was_switched:self.mark_terminal(j,'recovered-degraded','ROLLED_BACK_VERIFIED',reason)
            else:self.mark_terminal(j,'failed','UNCHANGED_VERIFIED',reason)
        except (ValueError,TypeError,KeyError,OSError):
            atomic_json(self.quarantine,{'schema':'ailee-40l-quarantine-v1','tx_id':j['tx_id'],'reason':'PREVIOUS_RELEASE_INVALID'})
            self.mark_terminal(j,'failed','QUARANTINED','ROLLBACK_FAILED_PREVIOUS_INVALID')
    def finish(self,j,mode,interrupted):
        # Live bytes are recomputed after the action. Never take inventory from staged metadata.
        disk=self.disk();outcome,action,failure=j['outcome'],j['action'],j['failure']
        if not disk['verified_release_bytes'] and action!='QUARANTINED':
            atomic_json(self.quarantine,{'schema':'ailee-40l-quarantine-v1','tx_id':j['tx_id'],'reason':'LIVE_BYTES_UNVERIFIED'})
            outcome,action,failure='failed','QUARANTINED','LIVE_BYTES_UNVERIFIED'
            self.mark_terminal(j,outcome,action,failure)
        elif interrupted and outcome!='failed':
            outcome='recovered-degraded';failure=failure or 'PROCESS_INTERRUPTED_BEFORE_STATEMENT'
        body=self.body(j,outcome,action,failure,interrupted,disk)
        self.commit(body,mode);self.clear_pending();crash(mode,'CRASH_AFTER_CLEAR')
        return body
    def publish_signed(self,source,candidate,tx,now,mode='normal'):
        with self.lock():
            require(not self.pending.exists() and not self.quarantine.exists(),'hold: pending or quarantined')
            require(TX.fullmatch(tx),'transaction identifier')
            log=self.entries();require(log and tx not in [e[2]['tx_id'] for e in log],'duplicate transaction')
            prev=self.check_pointer(decode(read(self.active)));prior=self.load_release(prev)
            require(now>=0 and self.check_pointer(candidate)['sequence']>prev['sequence'],'invalid candidate sequencing')
            before=self.disk();require(before['verified_release_bytes'],'previous not verified')
            try:src=measure(source)
            except (ValueError,OSError):src=None
            j={'schema':'ailee-40l-pending-v1','subject':SUBJECT,'tx_id':tx,'event_seq':len(log)+1,'prev_event':sha(log[-1][1]),
               'previous':prev,'previous_inventory':before['inventory'],'candidate':candidate,'candidate_source_inventory':src,
               'stage':'MUTATION_PENDING','step':'BEFORE_STAGE','outcome':None,'action':None,'failure':None,'orphan_tmp_removed':False,'recovery_started':False}
            atomic_json(self.pending,j);crash(mode,'CRASH_BEFORE_STAGE')
            switched=False
            try:
                m=verify_package(source,self.trusted);require(pointer(m)==candidate,'source candidate mismatch')
                age=m['payload']['acquired_at_ms'];require(0<=now-age<=MAX_AGE and age>=prior['payload']['acquired_at_ms'],'source freshness')
                self.stage(source,m);self.update(j,'AFTER_STAGE');crash(mode,'CRASH_AFTER_STAGE')
                self.load_release(candidate);self.update(j,'AFTER_JOURNAL');crash(mode,'CRASH_AFTER_JOURNAL')
                atomic_json(self.active,candidate);switched=True;self.update(j,'AFTER_SWITCH');crash(mode,'CRASH_AFTER_SWITCH')
                if mode=='CORRUPT_CANDIDATE_AFTER_SWITCH':
                    (self.releases/candidate['release_id']/'inspection.html').write_bytes(b'corrupt candidate')
                    raise ValueError('post-switch corruption injected')
                if mode=='ROLLBACK_FAILURE':
                    (self.releases/prev['release_id']/'inspection.html').write_bytes(b'corrupt previous')
                    raise ValueError('rollback failure injected')
                self.load_release(candidate);self.update(j,'AFTER_VERIFY');crash(mode,'CRASH_AFTER_VERIFY')
                self.mark_terminal(j,'switched','SWITCHED_VERIFIED',None)
            except (ValueError,OSError,KeyError,TypeError):
                self.rollback(j,'POST_SWITCH_FAILURE' if switched else 'PRE_SWITCH_REJECTION',switched)
            crash(mode,'CRASH_BEFORE_SIGN')
            return self.finish(j,mode,False)
    def recover_signed(self):
        with self.lock():
            if not self.pending.exists():
                self.entries();return {'status':'NO_PENDING_SIGNED_TRANSACTION'}
            j=decode(read(self.pending))
            require(set(j)=={'schema','subject','tx_id','event_seq','prev_event','previous','previous_inventory','candidate','candidate_source_inventory',
                             'stage','step','outcome','action','failure','orphan_tmp_removed','recovery_started'} and j['schema']=='ailee-40l-pending-v1' and j['subject']==SUBJECT
                    and TX.fullmatch(j['tx_id']) and type(j['event_seq']) is int and j['stage'] in ('MUTATION_PENDING','COMMITTED_AWAITING_STATEMENT'),'invalid pending')
            self.check_pointer(j['previous']);self.check_pointer(j['candidate'])
            fname=f"{j['event_seq']:04d}-{j['tx_id']}.cbor";tmp=self.log/('.tmp-'+fname)
            log=self.entries(allow_temp=fname)
            if log and log[-1][2]['tx_id']==j['tx_id']:
                # Signed entry already committed: validate identity, claimed disk,
                # subject and bound predecessor; only then clear pending, never re-sign.
                b=log[-1][2]
                require(j['stage']=='COMMITTED_AWAITING_STATEMENT' and b['sequence']==j['event_seq'] and b['prev_event']==j['prev_event']
                        and b['prior_pointer']==j['previous'] and b['attempted_candidate']==j['candidate']
                        and b['prior_inventory']==j['previous_inventory'] and b['candidate_source_inventory']==j['candidate_source_inventory']
                        and b['disk_action']==j['action'] and b['recomputed_live']==self.disk() and not tmp.exists(),'pending/committed statement mismatch')
                outcome, failure = j['outcome'], j['failure']
                if j['recovery_started'] and outcome!='failed':
                    outcome='recovered-degraded';failure=failure or 'PROCESS_INTERRUPTED_BEFORE_STATEMENT'
                exact(b,self.body(j,outcome,j['action'],failure,j['recovery_started'],self.disk()),'existing signed statement inconsistent with pending outcome')
                self.clear_pending();return {'status':'ALREADY_SIGNED_CLEARED','event_id':b['event_id']}
            require(len(log)+1==j['event_seq'] and sha(log[-1][1])==j['prev_event'] and j['tx_id'] not in [e[2]['tx_id'] for e in log],'pending chain context mismatch')
            if tmp.exists():
                require(tmp.is_file() and not tmp.is_symlink(),'invalid orphan file')
                j['orphan_tmp_removed']=True;atomic_json(self.pending,j);tmp.unlink();sync_dir(self.log)
            if j['stage']=='MUTATION_PENDING':
                # Action may have changed pointer before commit seam; conservatively restore.
                try:
                    present=self.check_pointer(decode(read(self.active)))
                    require(present in (j['previous'],j['candidate']),'unexpected pointer')
                    self.load_release(j['previous']);atomic_json(self.active,j['previous']);self.load_release(j['previous'])
                    self.mark_terminal(j,'recovered-degraded','ROLLED_BACK_VERIFIED' if present==j['candidate'] else 'UNCHANGED_VERIFIED','INTERRUPTED_MUTATION')
                except (ValueError,TypeError,KeyError,OSError):
                    atomic_json(self.quarantine,{'schema':'ailee-40l-quarantine-v1','tx_id':j['tx_id'],'reason':'RECOVERY_EVIDENCE_INVALID'})
                    self.mark_terminal(j,'failed','QUARANTINED','RECOVERY_EVIDENCE_INVALID')
            j['recovery_started']=True;atomic_json(self.pending,j)
            return {'status':'RECOVERED_AND_SIGNED','body':self.finish(j,'normal',True)}
