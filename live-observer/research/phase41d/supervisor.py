"""Bounded owned-process supervisor. No public network or arbitrary guest execution."""
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path
import platform
import signal
import stat
import subprocess
import threading
import time

SPAWN=threading.Lock()
FIXTURES={
 'add':bytes.fromhex('0061736d0100000001070160027f7f017f030201000707010361646400000a09010700200020016a0b'),
 'trap':bytes.fromhex('0061736d010000000105016000017f03020100070801047472617000000a05010300000b'),
 'spin':bytes.fromhex('0061736d010000000105016000017f03020100070801047370696e00000a0b01090003400c000b41000b')}
def need(b,m):
    if not b:raise ValueError(m)
def raw(x):return (json.dumps(x,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()
def digest(b):return hashlib.sha256(b).hexdigest()
def syncdir(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
def atomic(path,data):
    path=Path(path);need(not path.exists() and not path.is_symlink(),'immutable file already exists')
    tmp=path.with_name(path.name+'.tmp')
    with tmp.open('xb') as f:f.write(data);f.flush();os.fsync(f.fileno())
    os.rename(tmp,path);syncdir(path.parent)
def bounded_file(path,limit=65536):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        s=os.fstat(fd);need(stat.S_ISREG(s.st_mode) and s.st_size<=limit,'file shape or size')
        data=b''
        while True:
            b=os.read(fd,min(8192,limit+1-len(data)))
            if not b:break
            data+=b;need(len(data)<=limit,'file bound')
        need(len(data)==s.st_size,'file changed during read');return data
    finally:os.close(fd)
def read_json(path):
    b=bounded_file(path,262144);v=json.loads(b);need(raw(v)==b,'noncanonical durable JSON');return v
def jsonfile(path,val):atomic(path,raw(val))
class BsdInfo(ctypes.Structure):
    _fields_=[('prefix',ctypes.c_uint32*12),('comm',ctypes.c_char*16),('name',ctypes.c_char*32),
              ('nfiles',ctypes.c_uint32),('pgid',ctypes.c_uint32),('pjobc',ctypes.c_uint32),
              ('tdev',ctypes.c_uint32),('tpgid',ctypes.c_uint32),('nice',ctypes.c_int32),
              ('start_sec',ctypes.c_uint64),('start_usec',ctypes.c_uint64)]
def identity(pid):
    need(type(pid) is int and pid>1,'process identity pid')
    if platform.system()=='Darwin':
        lib=ctypes.CDLL('/usr/lib/libproc.dylib',use_errno=True)
        fn=lib.proc_pidinfo;fn.argtypes=[ctypes.c_int,ctypes.c_int,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_int];fn.restype=ctypes.c_int
        info=BsdInfo();ctypes.set_errno(0);n=fn(pid,3,0,ctypes.byref(info),ctypes.sizeof(info))
        if n!=ctypes.sizeof(info):raise OSError(ctypes.get_errno() or errno.EIO,'proc_pidinfo short/error')
        need(info.prefix[3]==pid,'proc identity pid mismatch')
        return dict(platform='Darwin',pid=pid,pgid=info.pgid,start_sec=info.start_sec,start_usec=info.start_usec)
    if platform.system()=='Linux':
        s=Path('/proc')/str(pid)/'stat'
        text=s.read_text();fields=text.rsplit(')',1)[1].strip().split()
        return dict(platform='Linux',pid=pid,pgid=int(fields[2]),start_ticks=int(fields[19]),boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip())
    raise RuntimeError('unsupported process identity platform')
def probe(prior):
    try:cur=identity(prior['pid'])
    except (FileNotFoundError,ProcessLookupError):return 'CONFIRMED_GONE'
    except OSError as e:return 'CONFIRMED_GONE' if e.errno==errno.ESRCH else 'INCONCLUSIVE'
    except (ValueError,RuntimeError,KeyError):return 'INCONCLUSIVE'
    if cur['platform']!=prior['platform']:return 'INCONCLUSIVE'
    keys=('start_sec','start_usec') if cur['platform']=='Darwin' else ('start_ticks','boot_id')
    if any(cur.get(k)!=prior.get(k) for k in keys):return 'CONFIRMED_GONE'
    return 'MATCHING_PROCESS' # Never signal this PID from recovery.
def group_gone(pgid):
    try:os.killpg(pgid,0);return False
    except ProcessLookupError:return True
    except PermissionError:return False
def wait_gone(record,seconds=3):
    end=time.monotonic()+seconds
    while True:
        p=probe(record)
        if p!='MATCHING_PROCESS' or time.monotonic()>=end:return p
        time.sleep(.02)
def worker_env(scratch):
    # Deliberate allowlist; never inherit caller/credential environment.
    e={'WASM_ALLOWED_ROOTS':str(scratch),'LANG':'C'}
    lib=os.environ.get('AILEE_41D_WASMEDGE_LIB')
    if lib:
        e['DYLD_LIBRARY_PATH' if platform.system()=='Darwin' else 'LD_LIBRARY_PATH']=str(Path(lib).resolve())
    return e
def run_worker(d,grant,worker_digest,*,before_arm=False):
    d=Path(d).resolve();g=grant;fixture=g['function'];module=FIXTURES[fixture];inputs=bytes.fromhex(g['input_hex'])
    need(digest(module)==g['module_sha256'] and digest(inputs)==g['input_sha256'],'fixture digest mismatch')
    worker=Path(os.environ['AILEE_41D_WORKER']).resolve();need(digest(worker.read_bytes())==worker_digest,'worker executable changed')
    scratch=d/'scratch';scratch.mkdir(mode=0o700);syncdir(d)
    atomic(scratch/'module.wasm',module);os.chmod(scratch/'module.wasm',0o400)
    jsonfile(scratch/'worker-input.json',dict(function=fixture,input=list(inputs),gas=g['instruction_limit']))
    p=None;go=False;kill=False;ident=None;start=None
    try:
        with (scratch/'stdout.log').open('xb') as out,(scratch/'stderr.log').open('xb') as err:
            with SPAWN:
                p=subprocess.Popen([str(worker)],cwd=scratch,env=worker_env(scratch),stdin=subprocess.PIPE,stdout=out,stderr=err,start_new_session=True,close_fds=True)
            ident=identity(p.pid);need(ident['pgid']==p.pid,'worker not group leader')
            # Test-only marker outside the normative journal, for the external
            # driver to observe a child created before it is armed.
            if before_arm:
                jsonfile(d/'test-before-arm.json',ident)
                while True:time.sleep(1)
            jsonfile(d/'armed.json',dict(identity=ident,intent_sha256=digest(bounded_file(d/'intent.json',262144))))
            start=time.monotonic_ns();deadline=start+g['timeout_ms']*1_000_000
            p.stdin.write(b'\x01');p.stdin.flush();go=True
            while p.poll() is None and time.monotonic_ns()<deadline:
                time.sleep(min(.01,max(0,(deadline-time.monotonic_ns())/1e9)))
            if p.poll() is None:
                # Direct owned child, not an arbitrary recovered PID. Its PID is
                # not reused before wait, and there are no guest process imports.
                try:os.killpg(p.pid,signal.SIGKILL);kill=True
                except ProcessLookupError:pass
            exitcode=p.wait(timeout=5)
            end=time.monotonic_ns()
        absent=group_gone(ident['pgid'])
        base=dict(identity=ident,go_sent=go,watchdog_kill=kill,exit_status=exitcode if exitcode>=0 else None,
                  signal=-exitcode if exitcode<0 else None,reaped=True,group_absent=absent,active_owned_after_reap=0 if absent else None,
                  elapsed_ms=(end-start)//1_000_000,deadline_met=end<=deadline)
        if not absent:return dict(outcome='indeterminate_termination',reason='group_containment_unestablished',process=base,output_hex=None,gas_used=None)
        if kill:
            need(exitcode==-signal.SIGKILL,'deadline kill not confirmed')
            return dict(outcome='verified_execution_failure',reason='killed_timeout',process=base,output_hex=None,gas_used=None)
        if not base['deadline_met']:return dict(outcome='verified_execution_failure',reason='late_exit',process=base,output_hex=None,gas_used=None)
        if exitcode!=0:return dict(outcome='indeterminate_termination',reason='nonclean_unclassified_exit',process=base,output_hex=None,gas_used=None)
        b=bounded_file(scratch/'worker-result.json',16384);result=json.loads(b)
        need(set(result)=={'result','active_native_executions'} and result['active_native_executions']==0 and isinstance(result['result'],dict),'incomplete worker result')
        r=result['result'];need(set(r)=={'output','execution_time_ms','gas_used','success','error'} and type(r['success']) is bool and type(r['gas_used']) is int and 0<=r['gas_used']<=g['instruction_limit'],'invalid worker cost/result')
        output=bytes(r['output']);need(len(output)<=4,'output limit')
        if r['success']:
            need(r['error'] is None and fixture=='add' and output==sum(int.from_bytes(inputs[i:i+4],'little',signed=True) for i in range(0,len(inputs),4)).to_bytes(4,'little',signed=True),'unexpected deterministic output')
            return dict(outcome='verified_success',reason='completed',process=base,output_hex=output.hex(),gas_used=r['gas_used'])
        need(not output and isinstance(r['error'],str),'failure cannot carry output')
        return dict(outcome='verified_execution_failure',reason='native_trap',process=base,output_hex=None,gas_used=r['gas_used'])
    finally:
        if p is not None:
            # For a live direct child only; never signal a PID obtained from a
            # restored journal. Closing stdin also invokes the child watchdog.
            if p.poll() is None:
                try:os.killpg(p.pid,signal.SIGKILL)
                except ProcessLookupError:pass
                p.wait(timeout=5)
            if p.stdin:p.stdin.close()
