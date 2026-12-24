"""Phase 40D offline local filesystem publication protocol.

No network/cloud calls. The catalog is a trusted local input, not a signature.
Cooperative readers use read_active(), never direct release paths.
"""
from contextlib import contextmanager
from datetime import datetime
import fcntl
import hashlib
from pathlib import Path
import os
import re
import shutil
import sys
import tempfile

HERE=Path(__file__).resolve().parent
SOURCE=HERE.parent/'phase40c'
sys.path.insert(0,str(SOURCE))
from adapter import build, verify, render, canonical, decode, digest, read, require

FILES=('inputs/capture.json','inputs/site-manifest.json','inputs/governed-graph.json','inputs/live-state.json','composite.json','inspection.html')
MAX_AGE=48*3600*1000
SCHEMA='ailee-40d-local-release-v1'
POINTER='ailee-40d-local-pointer-v1'
JOURNAL='ailee-40d-local-journal-v1'
SCOPE='OFFLINE_LOCAL_PUBLICATION_LAB_ONLY'
HEX=re.compile(r'[0-9a-f]{64}')

class Rejected(ValueError):pass
class Quarantined(RuntimeError):pass
class InjectedCrash(BaseException):pass

def utc_ms(value):
    require(isinstance(value,str) and value.endswith('Z'),'invalid capture time')
    return int(datetime.fromisoformat(value.replace('Z','+00:00')).timestamp()*1000)

def sync_dir(path):
    fd=os.open(path,os.O_RDONLY)
    try:os.fsync(fd)
    finally:os.close(fd)

def sync_file(path):
    with path.open('rb') as f:os.fsync(f.fileno())

def atomic_json(path,value):
    # The temporary is on the same filesystem as the pointer.
    fd,temp=tempfile.mkstemp(prefix='.'+path.name+'-',dir=path.parent)
    try:
        with os.fdopen(fd,'wb') as f:f.write(canonical(value));f.flush();os.fsync(f.fileno())
        os.replace(temp,path);sync_dir(path.parent)
    finally:
        if os.path.exists(temp):os.unlink(temp)

def catalog():
    data=decode(read(HERE/'catalog.json'))
    require(data['schema']=='ailee-40d-local-catalog-v1' and len(data['releases'])==2,'invalid catalog')
    result={}
    for item in data['releases']:
        require(set(item)=={'sequence','capture_pin'} and type(item['sequence']) is int and HEX.fullmatch(item['capture_pin']),'invalid catalog entry')
        require(item['sequence'] not in result,'duplicate release sequence')
        result[item['sequence']]=item['capture_pin']
    require(set(result)=={1,2} and len(set(result.values()))==2,'unexpected catalog versions')
    return result

def manifest_payload(directory,sequence,pin):
    capture=decode(read(directory/'inputs/capture.json'))
    return {'schema':SCHEMA,'scope':SCOPE,'sequence':sequence,'capture_pin':pin,
            'acquired_at_ms':utc_ms(capture['acquired_at_utc']),
            'files':{f:{'bytes':len(raw),'sha256':digest(raw)} for f in FILES for raw in (read(directory/f),)},
            'authority':False,'settlement':False,'producer_authenticated':False,'cloud_publication_established':False}

def inventory(directory):
    require(directory.is_dir() and not directory.is_symlink(),'invalid package directory')
    expected=set(FILES)|{'manifest.json','inputs'}
    actual=set()
    for p in directory.rglob('*'):
        require(not p.is_symlink(),'symlink not allowed in package')
        actual.add(p.relative_to(directory).as_posix())
    require(actual==expected,'package inventory mismatch')

def verify_package(directory,trusted):
    inventory(directory)
    m=decode(read(directory/'manifest.json'))
    require(set(m)=={'payload','release_id'} and HEX.fullmatch(m['release_id']),'invalid release manifest')
    p=m['payload'];seq=p['sequence'];pin=p['capture_pin']
    require(type(seq) is int and trusted.get(seq)==pin,'capture is not in trusted catalog')
    expected=manifest_payload(directory,seq,pin)
    require(canonical(expected)==canonical(p) and digest(canonical(p))==m['release_id'],'release digest or manifest mismatch')
    bundle=decode(read(directory/'composite.json'))
    verify(directory/'inputs',pin,bundle)
    require(read(directory/'inspection.html')==render(bundle).encode('utf-8'),'inspection bytes differ from verified view')
    return m

def build_package(directory,sequence,trusted):
    require(not directory.exists(),'refuse to overwrite package')
    directory.mkdir();inputs=directory/'inputs';inputs.mkdir()
    for name in ('site-manifest.json','governed-graph.json'):
        shutil.copyfile(SOURCE/'inputs'/name,inputs/name)
    for name in ('capture.json','live-state.json'):
        src=SOURCE/'inputs'/name if sequence==1 else HERE/('candidate-capture.json' if name=='capture.json' else 'candidate-state.json')
        shutil.copyfile(src,inputs/name)
    pin=trusted[sequence];bundle=build(inputs,pin)
    (directory/'composite.json').write_bytes(canonical(bundle));(directory/'inspection.html').write_text(render(bundle),encoding='utf-8')
    payload=manifest_payload(directory,sequence,pin)
    atomic_json(directory/'manifest.json',{'payload':payload,'release_id':digest(canonical(payload))})
    return verify_package(directory,trusted)

def pointer(manifest):
    return {'schema':POINTER,'release_id':manifest['release_id'],'sequence':manifest['payload']['sequence']}

class LocalPublisher:
    def __init__(self,root,trusted):
        self.root=Path(root);self.trusted=dict(trusted)
        self.root.mkdir(parents=False,exist_ok=True)
        require(self.root.is_dir() and not self.root.is_symlink(),'invalid local lab root')
        self.releases=self.root/'releases';self.releases.mkdir(exist_ok=True)
        require(self.releases.is_dir() and not self.releases.is_symlink(),'invalid release directory')
        self.active=self.root/'active.json';self.pending=self.root/'pending.json';self.lockfile=self.root/'lock'
    @contextmanager
    def lock(self,exclusive=True):
        fd=os.open(self.lockfile,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
        try:
            try:fcntl.flock(fd,(fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)|fcntl.LOCK_NB)
            except BlockingIOError as e:raise Rejected('publisher busy') from e
            yield
        finally:os.close(fd)
    def check_pointer(self,p):
        require(isinstance(p,dict) and set(p)=={'schema','release_id','sequence'} and p['schema']==POINTER
                and isinstance(p['release_id'],str) and HEX.fullmatch(p['release_id'])
                and type(p['sequence']) is int and p['sequence'] in self.trusted,'invalid pointer')
        return p
    def load_release(self,p):
        p=self.check_pointer(p)
        m=verify_package(self.releases/p['release_id'],self.trusted)
        require(pointer(m)==p,'pointer and package mismatch')
        return m
    def read_active(self):
        with self.lock(False):
            if self.pending.exists() or self.pending.is_symlink():raise Quarantined('pending release unresolved')
            if not self.active.exists():raise Quarantined('no qualifying active release')
            p=decode(read(self.active))
            self.load_release(p)
            return p
    def stage(self,source,m):
        dest=self.releases/m['release_id']
        if dest.exists() or dest.is_symlink():
            require(verify_package(dest,self.trusted)==m,'existing immutable release mismatch')
            return
        # Unique staging directory; never delete or overwrite an existing release.
        with tempfile.TemporaryDirectory(prefix='.stage-',dir=self.releases) as t:
            stage=Path(t)/'package';shutil.copytree(source,stage)
            require(verify_package(stage,self.trusted)==m,'staged bytes differ')
            for f in stage.rglob('*'):
                if f.is_file():sync_file(f)
            sync_dir(stage/'inputs');sync_dir(stage)
            os.rename(stage,dest);sync_dir(self.releases)
    def seed(self,source):
        with self.lock():
            require(not self.active.exists() and not self.pending.exists(),'already initialized')
            m=verify_package(source,self.trusted);self.stage(source,m);self.load_release(pointer(m))
            atomic_json(self.active,pointer(m))
            return pointer(m)
    def recover_locked(self):
        if not self.pending.exists() and not self.pending.is_symlink():
            p=decode(read(self.active));self.load_release(p);return 'NO_PENDING_RELEASE'
        try:
            j=decode(read(self.pending))
            require(set(j)=={'schema','previous','candidate'} and j['schema']==JOURNAL,'invalid pending journal')
            before=self.check_pointer(j['previous']);after=self.check_pointer(j['candidate'])
            require(after['sequence']>before['sequence'],'invalid pending succession')
            present=self.check_pointer(decode(read(self.active)))
            require(present in (before,after),'active pointer conflicts with pending journal')
            self.load_release(before) # if corrupt, keep journal and deny all readers
            atomic_json(self.active,before);self.load_release(before)
            self.pending.unlink();sync_dir(self.root)
            return 'RESTORED_PREVIOUS'
        except (ValueError,TypeError,KeyError,OSError,AttributeError,IndexError,RecursionError) as e:
            raise Quarantined('recovery evidence failed; pending retained') from e
    def recover(self):
        with self.lock():return self.recover_locked()
    def publish(self,source,now_ms,fault=lambda phase,lab,previous,candidate:None):
        with self.lock():
            if self.pending.exists() or self.pending.is_symlink():raise Quarantined('recover first')
            before=self.check_pointer(decode(read(self.active)))
            prior=self.load_release(before)
            m=verify_package(source,self.trusted);after=pointer(m)
            if after==before:return 'NOOP_IDENTICAL'
            acquired=m['payload']['acquired_at_ms']
            require(type(now_ms) is int and 0<=now_ms-acquired<=MAX_AGE,'stale or future capture')
            require(after['sequence']>before['sequence'] and acquired>=prior['payload']['acquired_at_ms'],'superseded release')
            fault('before_stage',self,before,after)
            self.stage(source,m)
            fault('after_stage',self,before,after)
            self.load_release(after)
            atomic_json(self.pending,{'schema':JOURNAL,'previous':before,'candidate':after})
            try:
                fault('after_journal',self,before,after)
                self.load_release(after)
                atomic_json(self.active,after)
                fault('after_switch',self,before,after)
                self.load_release(after)
                fault('after_verify',self,before,after)
                # Pending marker is the reader admission barrier; removing it commits the verified pointer.
                self.pending.unlink();sync_dir(self.root)
            except Exception:
                if self.pending.exists():return self.recover_locked()
                raise
            fault('after_commit',self,before,after)
            return 'PUBLISHED_VERIFIED'
