"""Actual process SIGKILL qualification; all operations confined to disposable 40D lab."""
import argparse
import copy
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from continuity import SignedPublisher, HERE, trusted, build_package, pointer, canonical, sha, signer, SUBJECT, PIN, KPIN, BOUNDARY, Quarantined, atomic_json
from verify_disk import parse_statement, chain, encode, decode, disk_verification
def need(ok,msg):
    if not ok:raise AssertionError(msg)
def independent(root,head,n,expect=True):
    r=subprocess.run([sys.executable,str(HERE/'verify_disk.py'),str(root),head,str(n)],capture_output=True,timeout=20)
    if expect:
        need(r.returncode==0,'independent on-disk verifier failed:'+r.stderr.decode()[-500:]);return json.loads(r.stdout)
    need(r.returncode!=0,'modified disk/log accepted');return 'REJECTED'
def child_recover(root):
    p=subprocess.run([sys.executable,str(Path(__file__).resolve()),'--recover-child',str(root)],capture_output=True,timeout=40)
    need(p.returncode==0,'fresh recovery process failed: '+p.stderr.decode()[-500:]);return json.loads(p.stdout)
def command(root,source,ptr,tx,now,mode):
    return subprocess.run([sys.executable,str(Path(__file__).resolve()),'--child',str(root),str(source),canonical(ptr).decode(),tx,str(now),mode],capture_output=True,timeout=40)
def blocked(lab):
    try:lab.read_active();return False
    except (Quarantined,ValueError,OSError,KeyError):return True
def execute():
    with tempfile.TemporaryDirectory(prefix='ailee-40l-') as d:
        work=Path(d);packages={};pointers={};cat=trusted()
        for n in range(1,9):
            p=work/f'package-{n}';m=build_package(p,n,cat);packages[n]=p;pointers[n]=pointer(m)
            if n==2:now=m['payload']['acquired_at_ms']+1000
        lab=SignedPublisher(work/'local-publication');lab.seed_signed(packages[1])
        cases=[];mock_attempts=0;blocked_new_writers=0
        def state():
            entries=lab.entries();return sha(entries[-1][1]),len(entries),entries[-1][2]
        def post(name,outcome,action,interrupted=False,orphan=False,kill=None,pending_at_exit=None,recovery=None,idempotent=False):
            nonlocal mock_attempts
            head,n,b=state();need(b['outcome']==outcome and b['disk_action']==action and b['interrupted']==interrupted
                                and b['orphan_tmp_removed']==orphan and b['scitt_transparency_status']=='unregistered',name+' outcome mismatch')
            need(not lab.pending.exists(),name+' pending not cleared')
            # Model of unavailable local mock TS, invoked only AFTER durable signed outcome.
            try:
                mock_attempts+=1
                raise ConnectionError('MOCK_TS_UNAVAILABLE')
            except ConnectionError:
                need(state()[0]==head,'mock service changed signed bytes')
            verify=independent(lab.root,head,n)
            cases.append(dict(case=name,outcome=outcome,disk_action=action,interrupted=interrupted,orphan_tmp_removed=orphan,
                              actual_child_returncode=kill,pending_at_exit=pending_at_exit,fresh_recovery_status=recovery,
                              signed_once_after_reopen=idempotent,quarantined=b['quarantined'],actual_disk_verifier=verify))
        # Initial rejected candidate: copy a real package and mutate actual bytes.
        bad=work/'bad-source';shutil.copytree(packages[2],bad);(bad/'inspection.html').write_bytes(b'bad source')
        lab.publish_signed(bad,pointers[2],'tx-0001',now)
        post('pre_switch_bad_source','failed','UNCHANGED_VERIFIED')
        lab.publish_signed(packages[2],pointers[2],'tx-0002',now,'CORRUPT_CANDIDATE_AFTER_SWITCH')
        post('post_switch_corruption_actual_rollback','recovered-degraded','ROLLED_BACK_VERIFIED')
        lab.publish_signed(packages[3],pointers[3],'tx-0003',now)
        post('clean_verified_switch','switched','SWITCHED_VERIFIED')
        def interrupt(seq,tx,mode,outcome,action,interrupted=True,orphan=False,already=False,cleared=False):
            nonlocal blocked_new_writers
            before,oldcount,_=state()
            result=command(lab.root,packages[seq],pointers[seq],tx,now,mode)
            need(result.returncode==-9,mode+' expected actual SIGKILL, got '+str(result.returncode)+result.stderr.decode()[-300:])
            pending=lab.pending.exists();need(pending!=cleared,mode+' pending state')
            if pending:
                need(blocked(lab),mode+' reader not blocked')
                before_pending=lab.pending.read_bytes()
                try:lab.publish_signed(packages[seq],pointers[seq],'tx-9998',now)
                except ValueError as exc:need('pending' in str(exc),mode+' writer did not hit pending barrier')
                else:raise AssertionError(mode+' accepted new writer before recovery')
                need(lab.pending.read_bytes()==before_pending,mode+' wrong writer mutated pending state');blocked_new_writers+=1
            if mode=='CRASH_MID_STATEMENT_TEMP':
                temp=list(lab.log.glob('.tmp-*'));need(len(temp)==1 and temp[0].stat().st_size==17,'missing real truncated orphan')
            # A valid already-signed seam must preserve original bytes on restart.
            existing=state()[0] if already or cleared else None
            res=child_recover(lab.root)
            expected_recovery='ALREADY_SIGNED_CLEARED' if already else 'NO_PENDING_SIGNED_TRANSACTION' if cleared else 'RECOVERED_AND_SIGNED'
            need(res['status']==expected_recovery,mode+' recovery class')
            head,newcount,body=state()
            need(newcount==oldcount+1 and body['tx_id']==tx,mode+' duplicate/missing tx')
            if existing is not None:need(head==existing,mode+' duplicate signature')
            need(not lab.pending.exists() and not list(lab.log.glob('.tmp-*')),mode+' failed settled local cleanup')
            post(mode,outcome,action,interrupted,orphan,-9,pending,res['status'],already or cleared)
        interrupt(4,'tx-0004','CRASH_BEFORE_SIGN','recovered-degraded','SWITCHED_VERIFIED')
        interrupt(5,'tx-0005','CRASH_MID_STATEMENT_TEMP','recovered-degraded','SWITCHED_VERIFIED',orphan=True)
        interrupt(6,'tx-0006','CRASH_AFTER_SIGN_BEFORE_CLEAR','switched','SWITCHED_VERIFIED',interrupted=False,already=True)
        # All original six 40D process-cut locations; this extension keeps a
        # durable pending attempt even at pre-stage boundaries.
        for tx,mode,action in [('tx-0007','CRASH_BEFORE_STAGE','UNCHANGED_VERIFIED'),('tx-0008','CRASH_AFTER_STAGE','UNCHANGED_VERIFIED'),
                               ('tx-0009','CRASH_AFTER_JOURNAL','UNCHANGED_VERIFIED'),('tx-0010','CRASH_AFTER_SWITCH','ROLLED_BACK_VERIFIED'),
                               ('tx-0011','CRASH_AFTER_VERIFY','ROLLED_BACK_VERIFIED')]:
            interrupt(7,tx,mode,'recovered-degraded',action)
        interrupt(7,'tx-0012','CRASH_AFTER_CLEAR','switched','SWITCHED_VERIFIED',interrupted=False,cleared=True)
        lab.publish_signed(packages[8],pointers[8],'tx-0013',now,'ROLLBACK_FAILURE')
        post('rollback_failure_remains_quarantined','failed','QUARANTINED')
        need(blocked(lab),'quarantine reader not blocked')
        head,count,last=state();need(count==14 and mock_attempts==13,'event/mocked TS count')
        archived=[{'filename':p.name,'statement':wire.hex()} for p,wire,b in lab.entries()]
        mutation_results=[]
        def mutate_file(name,path,changed):
            original=path.read_bytes();path.write_bytes(changed)
            try:independent(lab.root,head,count,False);mutation_results.append(name)
            finally:path.write_bytes(original)
        final=lab.log/archived[-1]['filename'];final_wire=bytes.fromhex(archived[-1]['statement'])
        # Real modified target bytes rejected even when signature remains valid.
        active=lab.releases/last['recomputed_live']['pointer']['release_id']/'inspection.html'
        b=active.read_bytes();mutate_file('actual_live_byte_changed_after_sign',active,bytes([b[0]^1])+b[1:])
        # Delete an intermediate degraded event; retained count and predecessor bind it.
        mid=lab.log/archived[2]['filename'];wire=mid.read_bytes();mid.unlink()
        try:independent(lab.root,head,count,False);mutation_results.append('deleted_intermediate_failure')
        finally:mid.write_bytes(wire)
        def resign(body):return bytes.fromhex(signer('sign',body=body).decode())
        wrong=copy.deepcopy(last);wrong['subject']='urn:ailee:wrong-subject'
        mutate_file('resigned_split_subject',final,resign(wrong))
        wrong=copy.deepcopy(last);wrong.pop('freshness')
        mutate_file('resigned_omitted_freshness',final,resign(wrong))
        wrong=copy.deepcopy(last);wrong['recomputed_live']['inventory']['sha256']='0'*64
        mutate_file('resigned_false_live_digest',final,resign(wrong))
        # Retain a cryptographically valid false-health body with self-consistent
        # wrong inventory; terminal independently walked bytes still reject.
        wrong=copy.deepcopy(last);m=wrong['recomputed_live']['inventory'];m['files']['inspection.html']['sha256']='0'*64;m['sha256']=sha(canonical(m['files']))
        forged_wire=resign(wrong);original=final.read_bytes();final.write_bytes(forged_wire)
        try:
            # Do not rely solely on retained head mismatch: give the recomputed
            # adversarial head to the verifier; disk truth must still refuse.
            independent(lab.root,sha(forged_wire),count,False);mutation_results.append('self_consistent_resigned_inventory_lie')
        finally:final.write_bytes(original)
        t=decode(final_wire);t[1][1][394]=[b'not a receipt']
        wrapped=encode(t);t[1][1]={};need(encode(t)==final_wire,'bare predecessor changes on receipt attachment')
        mutate_file('fabricated_unprotected_receipt',final,wrapped)
        # Valid signature over alternate final event, same prior/index; preserve both.
        alt=copy.deepcopy(last);alt['tx_id']='tx-9999';alt['event_id']=sha(canonical({'subject':SUBJECT,'tx_id':alt['tx_id'],'sequence':alt['sequence']}));alt['failure_code']='ALTERNATE_SIGNED_FAILURE'
        fork_wire=resign(alt);fork=lab.log/f"{count:04d}-tx-9999.cbor";fork.write_bytes(fork_wire)
        try:independent(lab.root,head,count,False);mutation_results.append('actual_signed_same_index_fork')
        finally:fork.unlink()
        altbody=parse_statement(fork_wire);originalbody=parse_statement(final_wire)
        need(altbody['sequence']==originalbody['sequence'] and altbody['prev_event']==originalbody['prev_event'] and fork_wire!=final_wire,'not competing signed records')
        extra=active.parent/'unexpected';extra.write_bytes(b'x')
        try:independent(lab.root,head,count,False);mutation_results.append('unexpected_live_file')
        finally:extra.unlink()
        symlink=active.parent/'unexpected-symlink';symlink.symlink_to(active)
        try:independent(lab.root,head,count,False);mutation_results.append('unexpected_live_symlink')
        finally:symlink.unlink()
        final.unlink()
        try:independent(lab.root,head,count,False);mutation_results.append('truncated_log_tail')
        finally:final.write_bytes(final_wire)
        verified=independent(lab.root,head,count)
        return dict(schema='ailee-40l-signed-continuity-qualification-v1',scope='OFFLINE_LOCAL_SIGNED_FAILURE_CONTINUITY_ONLY',
            source_40d_implementation_sha256=PIN,source_40k_evidence_sha256=KPIN,key_scope='PUBLIC_DETERMINISTIC_FIXTURE_ED25519',subject=SUBJECT,
            cases=cases,statements=archived,retained_head=head,terminal_independent_disk=verified,negative_disk_log_mutations=mutation_results,
            fork_evidence=dict(index=count,first_statement=final_wire.hex(),second_statement=fork_wire.hex()),bare_statement_digest_invariant_under_receipt_attachment=True,
            counts=dict(attempts=13,signed_entries=count,sigkill_children=sum(c['actual_child_returncode']==-9 for c in cases),
                        mock_ts_unavailable=mock_attempts,registered_receipts=0,blocked_pending_new_writer_attempts=blocked_new_writers,mutation_rejections=len(mutation_results)),
            limitations=dict(power_loss_qualified=False,production_identity_provisioned=False,network_registration_attempted=False,
                             independent_retained_head_required=True,key_rotation_qualified_here=False,quarantine_exit_qualified_here=False),boundary=BOUNDARY)
if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='--child':
        _,_,root,source,ptr,tx,now,mode=sys.argv
        result=SignedPublisher(root).publish_signed(Path(source),json.loads(ptr),tx,int(now),mode)
        print(canonical(result).decode(),end='')
    elif len(sys.argv)>1 and sys.argv[1]=='--recover-child':
        result=SignedPublisher(sys.argv[2]).recover_signed();print(canonical(result).decode(),end='')
    else:
        p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args()
        q=execute();data=canonical(q);out=HERE/'qualification.json'
        if a.check:need(out.read_bytes()==data,'40L byte replay differs')
        else:out.write_bytes(data)
        print(json.dumps(q['counts'],sort_keys=True))
