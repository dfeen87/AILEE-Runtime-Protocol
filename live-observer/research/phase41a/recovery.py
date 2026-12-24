"""Phase 41A local-only, two-key quarantine exit and signed succession.

Extends the released 40L laboratory without changing it. All callers are
fixture-only; trust keys, historical head/count and logical clock are explicit
out-of-band inputs. The local lock guards both old and new admission paths.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'phase40l'))
import continuity as old
from continuity import SignedPublisher, canonical, sha, measure, atomic_statement, atomic_json, sync_dir, require
from publication_lab import verify_package, pointer, MAX_AGE, read

SUB='urn:ailee:phase40l:local-observatory'
SCOPE='OFFLINE_41A_GOVERNED_LOCAL_CONTINUITY_ONLY'
AUTH='recovery-authority'; PROD='replacement-producer'; TS='transparency-service'
ROLES={AUTH,PROD,TS}
BOUNDARY=dict(external_execution_authorized=False,bitcoin_settlement=False,production_identity_provisioned=False,
              cloud_rollback_qualified=False,physical_power_loss_qualified=False,vcp_authorized=False)
RELEASE='a48d1cbc8f2295895fc4fec31a829018cee80ea3'
TX='tx-4101'
HEX=re.compile(r'[0-9a-f]{64}')
SPKI=re.compile(r'302a300506032b6570032100[0-9a-f]{64}')


def node(mode,**kw):
    p=subprocess.run(['node',str(HERE/'roles.mjs')],input=canonical(dict(mode=mode,**kw)),capture_output=True,timeout=20)
    require(p.returncode==0,'41A role operation failed: '+p.stderr.decode()[:1000])
    return p.stdout.decode()


def keys(directory,campaign):
    directory.mkdir(mode=0o700)
    return json.loads(node('keygen',keydir=str(directory),campaign=campaign))


def validate_keys(context,legacy_key):
    require(set(context)=={'keys','legacy_head','legacy_count','clock_ms','campaign','source_commit'}
            and context['source_commit']==RELEASE and context['campaign'] in ('fixture','fresh')
            and HEX.fullmatch(context['legacy_head']) and type(context['legacy_count']) is int
            and 1<=context['legacy_count']<=32 and type(context['clock_ms']) is int,'trusted context shape')
    k=context['keys'];require(set(k)==ROLES,'trusted role inventory')
    pubs=[legacy_key];thumbs=[]
    for v in k.values():
        require(set(v)=={'public_spki','thumbprint'} and SPKI.fullmatch(v['public_spki']) and HEX.fullmatch(v['thumbprint']),'role key shape')
        require(sha(bytes.fromhex('a301012006215820'+v['public_spki'][-64:]))==v['thumbprint'],'role thumbprint mismatch')
        pubs.append(v['public_spki']);thumbs.append(v['thumbprint'])
    require(len(set(pubs))==len(pubs) and len(set(thumbs))==len(thumbs),'duplicate role key')


def sign_body(keydir,role,kind,body):
    return node('sign',keydir=str(keydir),role=role,kind=kind,body=body)


def verify_body(context,role,kind,wire):
    return json.loads(node('verify',public_spki=context['keys'][role]['public_spki'],role=role,kind=kind,wire=wire))


def exact(a,b,msg):require(canonical(a)==canonical(b),msg)


def load_json(path):
    require(path.is_file() and not path.is_symlink(),'missing or nonregular evidence file')
    data=read(path);j=json.loads(data);require(canonical(j)==data,'noncanonical JSON');return j


class GovernedExit:
    def __init__(self,root,context,keydir):
        self.lab=SignedPublisher(root);self.ctx=context;self.keydir=keydir
        validate_keys(context,self.lab.key['public_spki'])
        self.dir=self.lab.root/'phase41a';self.dir.mkdir(exist_ok=True)
        require(self.dir.is_dir() and not self.dir.is_symlink(),'unsafe 41A directory')
        self.approval=self.dir/'approval.json';self.marker=self.dir/'quarantine-evidence.json'
        self.pending=self.dir/'pending.json';self.log=self.dir/'suffix';self.log.mkdir(exist_ok=True)
        require(self.log.is_dir() and not self.log.is_symlink(),'unsafe suffix directory')

    def legacy(self):
        entries=self.lab.entries()
        require(len(entries)==self.ctx['legacy_count'] and sha(entries[-1][1])==self.ctx['legacy_head'],'retained legacy head/count mismatch')
        tail=entries[-1][2]
        require(tail['quarantined'] and tail['outcome']=='failed' and tail['disk_action']=='QUARANTINED'
                and tail['subject']==SUB and tail['key_epoch']==1,'legacy quarantine not established')
        require(not self.lab.pending.exists() and not self.lab.pending.is_symlink(),'legacy pending unresolved')
        return entries,tail

    def check_marker(self,tail,marker):
        require(marker=={'schema':'ailee-40l-quarantine-v1','tx_id':tail['tx_id'],'reason':'PREVIOUS_RELEASE_INVALID'},'quarantine marker/context mismatch')
        return sha(canonical(marker))

    def expected(self,target,inventory,tail,marker):
        return {'schema':'ailee-41a-exit-request-v1','scope':SCOPE,'subject':SUB,'tx_id':TX,
                'prev_event':self.ctx['legacy_head'],'prior_count':self.ctx['legacy_count'],
                'quarantine_marker_sha256':self.check_marker(tail,marker),
                'prior_disk':tail['recomputed_live'],'candidate':target,'candidate_inventory':inventory,
                'old_key_epoch':1,'new_key_epoch':2,'old_key_thumbprint':self.lab.key['thumbprint'],
                'new_key_thumbprint':self.ctx['keys'][PROD]['thumbprint'],
                'recovery_key_thumbprint':self.ctx['keys'][AUTH]['thumbprint'],
                'logical_not_before_ms':self.ctx['clock_ms'],'logical_expires_ms':self.ctx['clock_ms']+1000,
                'boundary':BOUNDARY}

    def request(self,source):
        with self.lab.lock(False):
            _,tail=self.legacy();require(not self.pending.exists() and not self.approval.exists(),'exit already initiated')
            marker=load_json(self.lab.quarantine)
            exact(self.lab.disk(),tail['recomputed_live'],'quarantined disk no longer matches signed tail')
            m=verify_package(source,self.lab.trusted);target=pointer(m)
            require(target['sequence']>tail['attempted_candidate']['sequence']
                    and 0<=self.ctx['clock_ms']-m['payload']['acquired_at_ms']<=MAX_AGE,'candidate context')
            return self.expected(target,measure(source),tail,marker)

    def grants(self,bundle,expected):
        require(set(bundle)=={'request','authority','possession'},'approval envelope fields')
        exact(bundle['request'],expected,'exit request/context mismatch')
        exact(verify_body(self.ctx,AUTH,'exit-authorization',bundle['authority']),expected,'recovery authorization mismatch')
        exact(verify_body(self.ctx,PROD,'proof-of-possession',bundle['possession']),expected,'new-key possession mismatch')

    def exit_body(self,bundle,actual,tail):
        return {'schema':'ailee-41a-continuity-v1','scope':SCOPE,'subject':SUB,'sequence':self.ctx['legacy_count']+1,
                'tx_id':TX,'prev_event':self.ctx['legacy_head'],'outcome':'quarantine-exit',
                'prior_quarantined':True,'quarantined':False,'key_epoch':2,'prior_key_thumbprint':tail['issuer_thumbprint'],
                'issuer_thumbprint':self.ctx['keys'][PROD]['thumbprint'],'approval_sha256':sha(canonical(bundle)),
                'recomputed_live':actual,'scitt_transparency_status':'unregistered','freshness':None,'external_anchor':None,
                'operational_health':'NOT_TESTED','boundary':BOUNDARY}

    def begin(self,source,bundle,crash=None):
        with self.lab.lock():
            _,tail=self.legacy()
            require(not self.approval.exists() and not self.pending.exists() and not list(self.log.iterdir()),'exit already initiated')
            marker=load_json(self.lab.quarantine)
            exact(self.lab.disk(),tail['recomputed_live'],'quarantined disk no longer matches signed tail')
            m=verify_package(source,self.lab.trusted);target=pointer(m)
            require(target['sequence']>tail['attempted_candidate']['sequence'] and 0<=self.ctx['clock_ms']-m['payload']['acquired_at_ms']<=MAX_AGE,'candidate context')
            expected=self.expected(target,measure(source),tail,marker);self.grants(bundle,expected)
            # No pointer change until the signed request has passed and the
            # candidate has been staged and independently remeasured. An
            # interrupted approval without pending remains held in quarantine.
            self.lab.stage(source,m);self.lab.load_release(target)
            exact(measure(self.lab.releases/target['release_id']),expected['candidate_inventory'],'staged bytes not authorized')
            atomic_json(self.marker,marker);atomic_json(self.approval,bundle)
            atomic_json(self.pending,{'schema':'ailee-41a-pending-v1','approval_sha256':sha(canonical(bundle))})
            return self.resume_locked(crash)

    def authorized_target(self):
        _,tail=self.legacy();marker=load_json(self.marker);bundle=load_json(self.approval)
        target=self.lab.check_pointer(bundle['request']['candidate'])
        m=self.lab.load_release(target)
        require(target['sequence']>tail['attempted_candidate']['sequence'] and 0<=self.ctx['clock_ms']-m['payload']['acquired_at_ms']<=MAX_AGE,'staged candidate context')
        inventory=measure(self.lab.releases/target['release_id'])
        expected=self.expected(target,inventory,tail,marker);self.grants(bundle,expected)
        return tail,marker,bundle,target,inventory

    def crash(self,mode,seam):
        if mode==seam:os.kill(os.getpid(),signal.SIGKILL)

    def resume_locked(self,crash=None):
        tail,marker,bundle,target,inventory=self.authorized_target()
        exact(load_json(self.pending),{'schema':'ailee-41a-pending-v1','approval_sha256':sha(canonical(bundle))},'pending context mismatch')
        first=self.log/'exit.cbor'
        require({p.name for p in self.log.iterdir()} in (set(),{'exit.cbor'}),'unexpected unresolved suffix artifacts')
        present=self.lab.disk()
        if self.lab.quarantine.exists():
            exact(load_json(self.lab.quarantine),marker,'live quarantine changed')
        else:
            require(first.is_file() and not first.is_symlink(),'quarantine cleared without exit signature')
        if present['pointer']==tail['recomputed_live']['pointer']:
            exact(present,tail['recomputed_live'],'prior quarantine disk changed')
            require(self.lab.quarantine.exists() and not first.exists(),'unexpected signed state before switch')
            atomic_json(self.lab.active,target)
        else:
            require(present['pointer']==target,'unexpected active pointer')
        self.crash(crash,'AFTER_SWITCH')
        actual=self.lab.disk()
        exact(actual,{'pointer':target,'inventory':inventory,'verified_release_bytes':True},'target disk truth mismatch')
        body=self.exit_body(bundle,actual,tail)
        if first.exists():
            require(first.is_file() and not first.is_symlink(),'invalid exit entry')
            exact(verify_body(self.ctx,PROD,'quarantine-exit',read(first).hex()),body,'existing signed exit mismatch')
            status='ALREADY_SIGNED_CLEARED'
        else:
            require(not list(self.log.iterdir()),'unexpected suffix artifacts')
            wire=bytes.fromhex(sign_body(self.keydir,PROD,'quarantine-exit',body))
            exact(verify_body(self.ctx,PROD,'quarantine-exit',wire.hex()),body,'signed exit mismatch')
            atomic_statement(self.log,'exit.cbor',wire)
            status='EXIT_SIGNED'
        self.crash(crash,'AFTER_SIGN')
        if self.lab.quarantine.exists():
            self.lab.quarantine.unlink();sync_dir(self.lab.root)
        self.crash(crash,'AFTER_QUARANTINE_CLEAR')
        self.pending.unlink();sync_dir(self.dir)
        return status

    def resume(self):
        with self.lab.lock():
            if not self.pending.exists():
                self.active_locked();return 'NO_PENDING'
            return self.resume_locked()

    def active_locked(self):
        require(not self.pending.exists() and not self.pending.is_symlink()
                and not self.lab.quarantine.exists() and not self.lab.quarantine.is_symlink(),'41A remains held')
        tail,marker,bundle,target,inventory=self.authorized_target()
        actual=self.lab.disk();exact(actual,{'pointer':target,'inventory':inventory,'verified_release_bytes':True},'active disk truth')
        names={p.name for p in self.log.iterdir()}
        require(names in ({'exit.cbor'},{'exit.cbor','checkpoint.cbor'}),'suffix inventory')
        for p in self.log.iterdir():require(p.is_file() and not p.is_symlink(),'suffix file type')
        exit_wire=read(self.log/'exit.cbor')
        exact(verify_body(self.ctx,PROD,'quarantine-exit',exit_wire.hex()),self.exit_body(bundle,actual,tail),'exit invalid')
        if 'checkpoint.cbor' in names:
            wire=read(self.log/'checkpoint.cbor')
            exact(verify_body(self.ctx,PROD,'active-checkpoint',wire.hex()),self.checkpoint_body(actual,exit_wire),'checkpoint invalid')
        return target

    def read_active(self):
        with self.lab.lock(False):return self.active_locked()

    def checkpoint_body(self,actual,exit_wire):
        return {'schema':'ailee-41a-continuity-v1','scope':SCOPE,'subject':SUB,'sequence':self.ctx['legacy_count']+2,
                'tx_id':'tx-4102','prev_event':sha(exit_wire),'outcome':'active-checkpoint','quarantined':False,
                'issuer_thumbprint':self.ctx['keys'][PROD]['thumbprint'],'key_epoch':2,'recomputed_live':actual,
                'scitt_transparency_status':'unregistered','freshness':None,'external_anchor':None,'operational_health':'NOT_TESTED','boundary':BOUNDARY}

    def append_checkpoint(self):
        with self.lab.lock():
            self.active_locked();require(not (self.log/'checkpoint.cbor').exists(),'checkpoint already appended')
            body=self.checkpoint_body(self.lab.disk(),read(self.log/'exit.cbor'))
            wire=bytes.fromhex(sign_body(self.keydir,PROD,'active-checkpoint',body))
            exact(verify_body(self.ctx,PROD,'active-checkpoint',wire.hex()),body,'checkpoint signature')
            atomic_statement(self.log,'checkpoint.cbor',wire)

    def bare_entries(self):
        with self.lab.lock(False):
            self.active_locked();prefix,_=self.legacy()
            require((self.log/'checkpoint.cbor').is_file(),'complete fixture checkpoint missing')
            return [e[1] for e in prefix]+[read(self.log/'exit.cbor'),read(self.log/'checkpoint.cbor')]
