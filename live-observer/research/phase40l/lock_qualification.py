"""40L.1: qualify the real inherited advisory lock at the commit-to-sign seam.

Only disposable directories and child processes created by this harness are used.
PID, fd, device/inode values are checked live, not stored in deterministic evidence.
"""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import selectors
import signal
import subprocess
import sys
import tempfile
from unittest.mock import patch

import continuity
from continuity import SignedPublisher, HERE, canonical, trusted, build_package, pointer, sha
from publication_lab import LocalPublisher, Rejected
def need(ok, message):
    if not ok:
        raise AssertionError(message)


def independent(root, head, count):
    p = subprocess.run([sys.executable, str(HERE/'verify_disk.py'), str(root), head, str(count)],
                       capture_output=True, timeout=20, close_fds=True)
    need(p.returncode == 0, 'independent disk verifier failed: '+p.stderr.decode()[-1000:])
    return json.loads(p.stdout)

TX = 'tx-0001'
SELF = Path(__file__).resolve()
REPORT = HERE / 'lock-qualification.json'
BASE = HERE / 'qualification.json'
SCOPE = 'LOCAL_ADVISORY_LOCK_PROCESS_TERMINATION_ONLY'


def identity(st):
    return [st.st_dev, st.st_ino]


def emit(obj):
    print(canonical(obj).decode(), flush=True)


def call(*args):
    p = subprocess.run([sys.executable, str(SELF), *map(str,args)],
                       capture_output=True, timeout=40, close_fds=True)
    need(p.returncode == 0, f'{args[0]} failed: {p.returncode} {p.stderr.decode()[-1000:]}')
    return json.loads(p.stdout)


def probe_fd(fd, key, inherit):
    # Deliberately disable subprocess close_fds for the negative probe so
    # this tests the actual descriptor close-on-exec property. The explicit
    # pass_fds control validates the probe against the same open inode.
    argv = [sys.executable, str(SELF), '--fd-probe', str(fd), *map(str,key)]
    kwargs = {'pass_fds': (fd,)} if inherit else {'close_fds': False}
    p = subprocess.run(argv, capture_output=True, timeout=10, **kwargs)
    need(p.returncode == 0, 'exec descriptor probe failed')
    return json.loads(p.stdout)['same_inode']


def fd_probe(fd, key):
    try:
        same = identity(os.fstat(fd)) == key
    except OSError:
        same = False
    emit({'same_inode':same})


def observe_lock(lab, actor, action):
    """Observe the actual descriptor after the inherited flock succeeds.

    The wrapper calls the real OS function first; it cannot manufacture a
    successful lock. No production source, lock path or algorithm is altered.
    """
    original = fcntl.flock
    observations = {}
    def observed(fd, operation):
        result = original(fd, operation)
        need(operation == (fcntl.LOCK_EX | fcntl.LOCK_NB), 'unexpected lock mode')
        key = identity(os.fstat(fd))
        need(key == identity(lab.lockfile.stat()), 'descriptor/path inode mismatch')
        need(not observations, 'unexpected repeated acquisition')
        noninherit = not os.get_inheritable(fd)
        need(noninherit, 'writer descriptor inheritable')
        observations.update(inode=key, exclusive_nonblocking=True, noninheritable=noninherit,
                            actor_pid=os.getpid())
        if actor == 'holder':
            marker = f'pid={os.getpid()} tx_id={TX}\n'.encode('ascii')
            # Diagnostics deliberately remain stale; they play no role in admission.
            os.ftruncate(fd,0)
            os.lseek(fd,0,os.SEEK_SET)
            need(os.write(fd,marker)==len(marker),'short diagnostic write')
            os.fsync(fd)
            # Open and close another descriptor in this same process;
            # classic process-owned record-lock semantics could drop the
            # lock here. The later cross-process contention must still fail.
            aux=os.open(lab.lockfile,os.O_RDONLY|os.O_NOFOLLOW)
            try:
                observations['same_process_auxiliary_inode']=identity(os.fstat(aux))==key
                need(observations['same_process_auxiliary_inode'],'auxiliary inode mismatch')
            finally:
                os.close(aux)
            observations.update(exec_probe_inherited=probe_fd(fd,key,False),
                                explicit_pass_fd_control=probe_fd(fd,key,True))
            need(not observations['exec_probe_inherited'] and
                 observations['explicit_pass_fd_control'], 'descriptor probe failed')
        return result
    with patch.object(fcntl,'flock',side_effect=observed):
        result = action(observations)
    return result, observations


def holder(root, source, candidate, now):
    lab = SignedPublisher(root)
    actual_crash = continuity.crash
    def publish(obs):
        def park(mode, step):
            if mode == 'CRASH_BEFORE_SIGN' and step == 'CRASH_BEFORE_SIGN':
                pending = json.loads(lab.pending.read_bytes())
                need(pending['stage']=='COMMITTED_AWAITING_STATEMENT' and pending['tx_id']==TX,
                     'not at actual durable commit-to-sign seam')
                need(lab.disk()['verified_release_bytes'],'candidate disk not verified')
                need(len(lab.entries())==1,'continuity already signed')
                emit(dict(obs, ready=True, pending_stage=pending['stage']))
                # Parent alone injects SIGKILL after checking the separate
                # contender. No normal exit or exception can pass as SIGKILL.
                while True:
                    signal.pause()
            return actual_crash(mode,step)
        with patch.object(continuity,'crash',side_effect=park):
            return lab.publish_signed(source,candidate,TX,now,'CRASH_BEFORE_SIGN')
    observe_lock(lab,'holder',publish)
    raise AssertionError('holder unexpectedly returned')


def contend(root, exclusive):
    # Use the actual inherited lock directly. Journal checks do not
    # participate, so a pending-transaction rejection cannot masquerade as
    # an OS-lock contention result.
    lab = LocalPublisher(root,trusted())
    try:
        with lab.lock(exclusive):
            emit({'lock':'ACQUIRED'})
    except Rejected as exc:
        need(str(exc)=='publisher busy','unexpected contention reason')
        emit({'lock':'REJECTED_BUSY'})


def recover(root):
    lab = SignedPublisher(root)
    result, obs = observe_lock(lab,'recovery',lambda _:lab.recover_signed())
    emit(dict(obs, status=result['status']))


def await_ready(child):
    with selectors.DefaultSelector() as sel:
        sel.register(child.stdout,selectors.EVENT_READ)
        need(bool(sel.select(timeout=40)), 'holder did not reach seam')
        line = child.stdout.readline()
    need(bool(line), 'holder exited before seam')
    return json.loads(line)


def execute():
    with tempfile.TemporaryDirectory(prefix='ailee-40l1-') as tmp:
        root=Path(tmp); source1=root/'package-1'; source2=root/'package-2'
        cat=trusted(); build_package(source1,1,cat); candidate=build_package(source2,2,cat)
        lab=SignedPublisher(root/'publication'); lab.seed_signed(source1)
        lock_inode=identity(lab.lockfile.stat())
        now=candidate['payload']['acquired_at_ms']+1000
        p=subprocess.Popen([sys.executable,str(SELF),'--holder',str(lab.root),str(source2),
                            canonical(pointer(candidate)).decode(),str(now)],
                           stdout=subprocess.PIPE,stderr=subprocess.PIPE,close_fds=True)
        try:
            ready=await_ready(p)
            need(ready['ready'] and ready['pending_stage']=='COMMITTED_AWAITING_STATEMENT'
                 and ready['actor_pid']==p.pid and p.poll() is None,'holder not live at target seam')
            need(ready['inode']==lock_inode and ready['exclusive_nonblocking'],'holder did not lock permanent inode')
            marker=lab.lockfile.read_bytes()
            need(marker==f'pid={p.pid} tx_id={TX}\n'.encode('ascii'),'wrong holder metadata')
            writer=call('--contend',lab.root,'exclusive')
            reader=call('--contend',lab.root,'shared')
            need(writer['lock']=='REJECTED_BUSY' and reader['lock']=='REJECTED_BUSY'
                 and p.poll() is None,'active lock failed exclusion or holder exited')
            p.kill()
            rc=p.wait(timeout=10)
            need(rc == -signal.SIGKILL,'not genuine SIGKILL')
            need(identity(lab.lockfile.stat())==lock_inode and lab.lockfile.read_bytes()==marker,
                 'permanent lock inode or stale diagnostic changed')
            # Fresh process, single LOCK_NB attempt, no retry/backoff,
            # no PID-based stale-lock deletion, no lockfile replacement.
            after=call('--recover',lab.root)
            need(after['actor_pid']!=ready['actor_pid'] and after['inode']==lock_inode
                 and after['exclusive_nonblocking'] and after['status']=='RECOVERED_AND_SIGNED',
                 'fresh same-inode recovery did not succeed')
            stale_unchanged=(identity(lab.lockfile.stat())==lock_inode and lab.lockfile.read_bytes()==marker)
            need(stale_unchanged,'recovery changed stale diagnostics or inode')
            entries=lab.entries();head=sha(entries[-1][1])
            body=entries[-1][2]
            need(len(entries)==2 and body['tx_id']==TX and body['interrupted'] is True
                 and body['outcome']=='recovered-degraded' and body['disk_action']=='SWITCHED_VERIFIED'
                 and not lab.pending.exists(),'recovery outcome mismatch')
            disk_verified=independent(lab.root,head,len(entries))
            need(disk_verified['signed_entries']==len(entries) and disk_verified['head']==head,'independent result mismatch')
            reopened=call('--recover',lab.root)
            need(reopened['status']=='NO_PENDING_SIGNED_TRANSACTION' and reopened['inode']==lock_inode
                 and len(lab.entries())==2 and sha(lab.entries()[-1][1])==head,
                 'second recovery not idempotent')
            post_writer=call('--contend',lab.root,'exclusive')['lock']
            post_reader=call('--contend',lab.root,'shared')['lock']
            need(post_writer=='ACQUIRED','writer still wedged')
            need(post_reader=='ACQUIRED','reader still wedged')
            need(identity(lab.lockfile.stat())==lock_inode and lab.lockfile.read_bytes()==marker,
                 'lock inode or diagnostics changed')
            return {'schema':'ailee-40l1-lock-qualification-v1','scope':SCOPE,
                    'source_40l_report_sha256':hashlib.sha256(BASE.read_bytes()).hexdigest(),
                    'actual_child_returncode':rc,
                    'holder_ready_stage':ready['pending_stage'],
                    'active_writer':writer['lock'],'active_reader':reader['lock'],
                    'same_process_auxiliary_inode':ready['same_process_auxiliary_inode'],
                    'holder_descriptor_noninheritable':ready['noninheritable'],
                    'exec_probe_inherited':ready['exec_probe_inherited'],
                    'explicit_pass_fd_control':ready['explicit_pass_fd_control'],
                    'fresh_recovery_status':after['status'],
                    'same_inode_preserved':after['inode']==lock_inode,
                    'stale_pid_metadata_preserved':stale_unchanged,
                    'fresh_recovery_nonblocking':after['exclusive_nonblocking'],
                    'fresh_recovery_descriptor_noninheritable':after['noninheritable'],
                    'independent_disk_log_verification':'ACCEPTED',
                    'recovery_outcome':body['outcome'],'recovered_signed_entries':len(entries),
                    'idempotent_reopen_status':reopened['status'],
                    'post_recovery_exclusive_shared_available':post_writer==post_reader=='ACQUIRED',
                    'independent_disk_inventory_sha256':disk_verified['actual_live_inventory_sha256'],
                    'independent_signed_head':disk_verified['head'],
                    'limitations':{'local_filesystem_only':True,'advisory_cooperative_lock_only':True,
                                   'power_loss_qualified':False,'network_filesystem_qualified':False,
                                   'distributed_lock_qualified':False,'hostile_lock_path_replacement_qualified':False,
                                   'wall_clock_latency_measured':False}}
        finally:
            if p.poll() is None:
                p.kill()
            p.communicate(timeout=10)


if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='--fd-probe':
        fd_probe(int(sys.argv[2]),[int(x) for x in sys.argv[3:]])
    elif len(sys.argv)>1 and sys.argv[1]=='--holder':
        holder(Path(sys.argv[2]),Path(sys.argv[3]),json.loads(sys.argv[4]),int(sys.argv[5]))
    elif len(sys.argv)>1 and sys.argv[1]=='--contend':
        contend(Path(sys.argv[2]),sys.argv[3]=='exclusive')
    elif len(sys.argv)>1 and sys.argv[1]=='--recover':
        recover(Path(sys.argv[2]))
    else:
        args=argparse.ArgumentParser()
        args.add_argument('--check',action='store_true')
        report=execute()
        data=canonical(report)
        if args.parse_args().check:
            need(REPORT.read_bytes()==data,'40L.1 observed qualification differs')
        else:
            REPORT.write_bytes(data)
        print(data.decode())
