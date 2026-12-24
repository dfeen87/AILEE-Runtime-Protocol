"""Deterministic offline Phase 40D fault qualification of local publication."""
import argparse
import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from publication_lab import (HERE,MAX_AGE,SCOPE,LocalPublisher,InjectedCrash,Quarantined,Rejected,
                             catalog,build_package,verify_package,pointer,canonical,digest,decode,
                             read,atomic_json,manifest_payload)

def need(condition,message):
    if not condition:raise AssertionError(message)

def active_state(lab,old,new):
    try:
        p=lab.read_active()
        return 'OLD' if p==old else 'NEW' if p==new else 'UNEXPECTED'
    except (Quarantined,ValueError,KeyError,OSError,TypeError):
        return 'BLOCKED'

def invoke(lab,package,now,fault=None):
    try:
        return lab.publish(package,now,**({'fault':fault} if fault else {}))
    except Quarantined:return 'QUARANTINED'
    except (ValueError,OSError):return 'REJECTED'

def execute():
    trusted=catalog();results=[]
    with tempfile.TemporaryDirectory(prefix='ailee-40d-') as tmp:
        root=Path(tmp)
        old_dir=root/'old-package';new_dir=root/'new-package'
        m1=build_package(old_dir,1,trusted);m2=build_package(new_dir,2,trusted)
        old,new=pointer(m1),pointer(m2);need(old!=new,'distinct public captures required')
        need((old_dir/'inputs/live-state.json').read_bytes()!=(new_dir/'inputs/live-state.json').read_bytes(),'distinct capture bytes required')
        now=m2['payload']['acquired_at_ms']+1000
        def lab_for(label):
            lab=LocalPublisher(root/label,trusted);need(lab.seed(old_dir)==old,'seed failed')
            need(active_state(lab,old,new)=='OLD','initial state mismatch')
            return lab
        def record(label,expected,observed):
            matched=expected==observed;results.append({'case':label,'expected':expected,'observed':observed,'matched':matched})
            need(matched,'case mismatch: '+label)
        def observe(lab,status):
            return {'outcome':status,'active':active_state(lab,old,new),'pending':lab.pending.exists()}
        def exp(status,active,pending=False):
            return {'outcome':status,'active':active,'pending':pending}
        lab=lab_for('success');record('successful_promotion',exp('PUBLISHED_VERIFIED','NEW'),observe(lab,invoke(lab,new_dir,now)))
        record('identical_replay_noop',exp('NOOP_IDENTICAL','NEW'),observe(lab,invoke(lab,new_dir,now)))
        record('superseded_prior_rejected',exp('REJECTED','NEW'),observe(lab,invoke(lab,old_dir,now)))
        record('prior_release_preserved',{'previous_verified':True},{'previous_verified':verify_package(lab.releases/old['release_id'],trusted)==m1})
        for label,time in [('future_capture',m2['payload']['acquired_at_ms']-1),('stale_capture',m2['payload']['acquired_at_ms']+MAX_AGE+1)]:
            lab=lab_for(label);record(label,exp('REJECTED','OLD'),observe(lab,invoke(lab,new_dir,time)))
        # Tamper with the source package before staging: neither the pointer nor old bytes change.
        import shutil
        for label,mutation in [('changed_input_bytes','input'),('extra_file','extra'),('rehashed_false_settlement','semantic'),('wrong_capture_pin','pin')]:
            lab=lab_for(label);bad=root/(label+'-candidate');shutil.copytree(new_dir,bad)
            if mutation=='input':(bad/'inputs/live-state.json').write_bytes(b'{}')
            elif mutation=='extra':(bad/'unexpected.txt').write_text('unexpected')
            elif mutation=='semantic':
                bundle=decode(read(bad/'composite.json'));bundle['payload']['boundary']['settlement']=True
                bundle['integrity_sha256']=digest(canonical(bundle['payload']));(bad/'composite.json').write_bytes(canonical(bundle))
                p=manifest_payload(bad,2,trusted[2]);atomic_json(bad/'manifest.json',{'payload':p,'release_id':digest(canonical(p))})
            else:
                p=manifest_payload(bad,2,'f'*64);atomic_json(bad/'manifest.json',{'payload':p,'release_id':digest(canonical(p))})
            record(label,exp('REJECTED','OLD'),observe(lab,invoke(lab,bad,now)))
        # Actual child self-termination at six explicit checkpoints. No claims about power loss.
        for phase in ('before_stage','after_stage','after_journal','after_switch','after_verify','after_commit'):
            lab=lab_for('process-'+phase)
            child=subprocess.run([sys.executable,str(Path(__file__).resolve()),'--interrupt-child',str(lab.root),str(new_dir),phase,str(now)],capture_output=True)
            interim=active_state(lab,old,new);pending=lab.pending.exists()
            recovered=lab.recover();final=active_state(lab,old,new)
            expect_pending=phase in ('after_journal','after_switch','after_verify')
            expect_final='NEW' if phase=='after_commit' else 'OLD'
            record('process_exit_'+phase,{'child_exit':91,'interim':'BLOCKED' if expect_pending else expect_final,
                    'pending_at_exit':expect_pending,'recovery':'RESTORED_PREVIOUS' if expect_pending else 'NO_PENDING_RELEASE',
                    'final':expect_final,'pending_after_recovery':False},
                   {'child_exit':child.returncode,'interim':interim,'pending_at_exit':pending,'recovery':recovered,
                    'final':final,'pending_after_recovery':lab.pending.exists()})
        # Explicit byte corruption after staging, before and after switching the pointer.
        for label,phase,expected in [('corrupted_stage','after_stage',exp('REJECTED','OLD')),
                                     ('post_switch_corruption','after_switch',exp('RESTORED_PREVIOUS','OLD'))]:
            lab=lab_for(label)
            def corrupt(p,l,b,a):
                if p==phase:(l.releases/a['release_id']/'inspection.html').write_text('corrupt candidate')
            record(label,expected,observe(lab,invoke(lab,new_dir,now,corrupt)))
        # Inject an ordinary failure after verification to require restoration.
        lab=lab_for('postverify_failure')
        def postverify(p,l,b,a):
            if p=='after_verify':raise RuntimeError('injected postverify failure')
        record('postverify_failure_rollback',exp('RESTORED_PREVIOUS','OLD'),observe(lab,invoke(lab,new_dir,now,postverify)))
        record('recovery_idempotent',{'outcome':'NO_PENDING_RELEASE','active':'OLD'},
               {'outcome':lab.recover(),'active':active_state(lab,old,new)})
        # If previous evidence fails validation, do not falsely claim restoration.
        lab=lab_for('rollback_failure')
        def break_old(p,l,b,a):
            if p=='after_switch':
                (l.releases/b['release_id']/'inspection.html').write_text('corrupt previous')
                raise RuntimeError('injected post-switch + previous-corruption failure')
        record('rollback_failure_quarantines',exp('QUARANTINED','BLOCKED',True),observe(lab,invoke(lab,new_dir,now,break_old)))
        try:lab.recover();retry='UNEXPECTED_SUCCESS'
        except Quarantined:retry='QUARANTINED'
        record('corrupted_backup_retry_fails_closed',exp('QUARANTINED','BLOCKED',True),observe(lab,retry))
        lab=lab_for('journal_corruption')
        def crash_after_journal(p,l,b,a):
            if p=='after_journal':raise InjectedCrash()
        try:lab.publish(new_dir,now,fault=crash_after_journal)
        except InjectedCrash:pass
        lab.pending.write_text('not valid JSON')
        try:lab.recover();retry='UNEXPECTED_SUCCESS'
        except Quarantined:retry='QUARANTINED'
        record('malformed_journal_quarantines',exp('QUARANTINED','BLOCKED',True),observe(lab,retry))
        lab=lab_for('concurrent')
        with lab.lock():
            busy=invoke(lab,new_dir,now)
            reader=active_state(lab,old,new)
        print_state=active_state(lab,old,new)
        record('exclusive_writer_and_reader_barrier',{'concurrent_writer':'REJECTED','concurrent_reader':'BLOCKED','after_unlock':'OLD'},
               {'concurrent_writer':busy,'concurrent_reader':reader,'after_unlock':print_state})
        # Restart after crash and rollback, then retry a valid candidate.
        lab=lab_for('retry')
        try:lab.publish(new_dir,now,fault=crash_after_journal)
        except InjectedCrash:pass
        need(lab.recover()=='RESTORED_PREVIOUS','retry recovery failed')
        record('verified_retry_after_recovery',exp('PUBLISHED_VERIFIED','NEW'),observe(lab,invoke(lab,new_dir,now)))
        return {'schema':'ailee-40d-publication-qualification-v1','scope':SCOPE,'source_releases':[m1,m2],
                'admission_time_ms':now,'counts':{'cases':len(results),'matched':sum(x['matched'] for x in results),
                'discrepancies':sum(not x['matched'] for x in results)},'cases':results,
                'limitations':['Cooperative local readers and atomic same-filesystem pointer updates; not a distributed transaction.',
                    'Child process exits at explicit checkpoints; no claim about power failure or cloud rollback.',
                    'Trusted local catalog and nonmalicious filesystem except named injected faults; no producer authentication.',
                    'No live site, D1, authority, DNS, billing or deployment changes.']}

def main():
    if len(sys.argv)>1 and sys.argv[1]=='--interrupt-child':
        _,_,folder,package,phase,now=sys.argv
        lab=LocalPublisher(Path(folder),catalog())
        def interrupt(p,l,b,a):
            if p==phase:
                import os
                os._exit(91)
        lab.publish(Path(package),int(now),fault=interrupt)
        raise SystemExit(92)
    p=argparse.ArgumentParser();p.add_argument('--write',action='store_true');p.add_argument('--check',action='store_true');a=p.parse_args()
    result=execute();raw=canonical(result)
    if a.write:(HERE/'qualification.json').write_bytes(raw)
    if a.check:need(raw==(HERE/'qualification.json').read_bytes(),'qualification bytes differ')
    print(json.dumps(result['counts'],sort_keys=True))

if __name__=='__main__':main()
