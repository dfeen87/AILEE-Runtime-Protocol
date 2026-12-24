"""Run actual 41A process/role/disk experiments in disposable directories."""
import argparse
import copy
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from recovery import (HERE,AUTH,PROD,TS,SCOPE,RELEASE,GovernedExit,keys,node,sign_body,validate_keys,old,
                      canonical,sha,load_json,require,verify_package,pointer)
SELF=Path(__file__).resolve()
PREFIX=HERE.parent/'phase40l'/'qualify.py'
PINS={'phase40l/continuity.py':'16ff8e71ed64e40cc2c78592a41017a798d7e5645ef12210796b4cf21e8fd356',
      'phase40l/verify_disk.py':'af5cb8d537ac6404b77d70a5768d5e8d843b7f0f9bd1989581503587b43206f7',
      'phase40l/signer.mjs':'55587cf0bfbe82b34c44cc9b4cb7d527822a1d5f28ec740a49158db8ce2aaa88',
      'phase40l/qualification.json':'1562684f93acd264806cee1f4ee361e958e1602969a57ab3d0b77a0ec5b94f6a',
      'phase40h/scitt.mjs':'74c31e22cee0464c054cac629e850bdc1801b45e4b52fad04974f8f5fbff27a5',
      'phase40h/verify.py':'e0257f29bf06d99da2ce5cfd332075a83f05194f1595230d6f14b992ead93998'}


def run(*args,expect=0,timeout=40):
    p=subprocess.run([sys.executable,*map(str,args)],capture_output=True,timeout=timeout)
    require(p.returncode==expect,f'child status {p.returncode}, expected {expect}: '+p.stderr.decode()[-1000:])
    return p.stdout


def denied(fn):
    try:fn()
    except (ValueError,TypeError,KeyError,OSError,IndexError,AttributeError):return True
    raise AssertionError('unexpected acceptance')


def setup(work,campaign):
    for name,digest in PINS.items():require(sha((HERE.parent/name).read_bytes())==digest,'v40 source pin: '+name)
    work.mkdir()
    cat=old.trusted();packages={};ptr={}
    for i in range(1,5):
        p=work/f'package-{i}';m=old.build_package(p,i,cat);packages[i]=p;ptr[i]=pointer(m)
    now=verify_package(packages[4],cat)['payload']['acquired_at_ms']+1000
    lab=old.SignedPublisher(work/'publication');lab.seed_signed(packages[1])
    # The unchanged legacy engine is genuinely interrupted and recovered,
    # then placed into actual final quarantine by a rollback failure.
    run(PREFIX,'--child',lab.root,packages[2],canonical(ptr[2]).decode(),'tx-0001',now,'CRASH_BEFORE_SIGN',expect=-9)
    require(json.loads(run(PREFIX,'--recover-child',lab.root))['status']=='RECOVERED_AND_SIGNED','legacy recovery')
    lab.publish_signed(packages[3],ptr[3],'tx-0002',now,'ROLLBACK_FAILURE')
    prefix=lab.entries();require(len(prefix)==3 and prefix[-1][2]['quarantined'],'legacy quarantine')
    marker=load_json(lab.quarantine)
    # Each run supplies separate trust context, not keys taken from a signed
    # request. A fresh campaign uses genuinely generated replacement keys.
    keydir=work/'private-lab-roles';pub=keys(keydir,campaign)
    ctx={'keys':pub,'legacy_head':sha(prefix[-1][1]),'legacy_count':len(prefix),'clock_ms':now,'campaign':campaign,'source_commit':RELEASE}
    ctxfile=work/'trusted-context.json';ctxfile.write_bytes(canonical(ctx))
    ge=GovernedExit(lab.root,ctx,keydir);require(denied(ge.read_active),'pre-exit reader should hold')
    return ge,ctx,ctxfile,keydir,packages[4],marker,prefix


def bundle(keydir,request):
    return {'request':request,'authority':sign_body(keydir,AUTH,'exit-authorization',request),
            'possession':sign_body(keydir,PROD,'proof-of-possession',request)}


def admission_mutations(ge,ctx,keydir,source,valid):
    outcomes=[];baseline=ge.lab.disk();marker=ge.lab.quarantine.read_bytes()
    def assert_held():
        require(ge.lab.disk()==baseline and ge.lab.quarantine.read_bytes()==marker
                and not ge.pending.exists() and not ge.approval.exists() and not list(ge.log.iterdir()),'rejection changed state')
    def attempt(name,altered,src=source):
        require(denied(lambda:ge.begin(src,altered)),name+' accepted');assert_held();outcomes.append(name)
    x=copy.deepcopy(valid);x['authority']=sign_body(keydir,PROD,'exit-authorization',x['request']);attempt('producer_self_authorization',x)
    x=copy.deepcopy(valid);x['authority']=node('legacy-adversary',role=AUTH,kind='exit-authorization',body=x['request'])
    # Verify the old producer's signature under its actual old public key
    # first, then demonstrate that it cannot pass the independent authority pin.
    require(json.loads(node('verify',public_spki=ge.lab.key['public_spki'],role=AUTH,kind='exit-authorization',wire=x['authority']))==x['request'],'old producer forgery control invalid')
    attempt('legacy_producer_self_authorization',x)
    x=copy.deepcopy(valid);x['possession']=sign_body(keydir,AUTH,'proof-of-possession',x['request']);attempt('wrong_new_key_possession',x)
    x=copy.deepcopy(valid);x.pop('authority');attempt('missing_recovery_authorization',x)
    x=copy.deepcopy(valid);x.pop('possession');attempt('missing_new_key_possession',x)
    # Even both valid signatures cannot override independent context.
    for name,field,value in [('valid_dual_wrong_subject','subject','urn:split'),
        ('valid_dual_wrong_predecessor','prev_event','0'*64),
        ('valid_dual_wrong_legacy_count','prior_count',1),
        ('valid_dual_epoch_skip','new_key_epoch',3),
        ('valid_dual_wrong_new_key','new_key_thumbprint',ctx['keys'][TS]['thumbprint']),
        ('valid_dual_wrong_old_key','old_key_thumbprint','0'*64),
        ('valid_dual_expired_context','logical_expires_ms',ctx['clock_ms']-1),
        ('valid_dual_wrong_quarantine','quarantine_marker_sha256','0'*64),
        ('valid_dual_false_authority','boundary',{**valid['request']['boundary'],'external_execution_authorized':True})]:
        request=copy.deepcopy(valid['request']);request[field]=value;attempt(name,bundle(keydir,request))
    request=copy.deepcopy(valid['request']);request['candidate_inventory']['sha256']='0'*64
    attempt('valid_dual_false_inventory',bundle(keydir,request))
    # Corrupt actual source bytes under otherwise valid authorization.
    bad=source.parent/'mutated-candidate';shutil.copytree(source,bad);(bad/'inspection.html').write_bytes(b'invalid')
    attempt('candidate_bytes_changed',valid,bad)
    # Old head/count cannot be restored by merely supplying a shorter log.
    last=ge.lab.entries()[-1][0];wire=last.read_bytes();last.unlink()
    try:require(denied(lambda:ge.begin(source,valid)),'truncated history accepted')
    finally:last.write_bytes(wire)
    assert_held();outcomes.append('history_truncated')
    # Same raw key cannot occupy independent roles under different aliases.
    altered=copy.deepcopy(ctx);altered['keys'][PROD]=copy.deepcopy(altered['keys'][AUTH])
    require(denied(lambda:validate_keys(altered,ge.lab.key['public_spki'])),'duplicate roles accepted')
    assert_held();outcomes.append('duplicate_role_key')
    return outcomes


def offline(ge,keydir,prefix):
    try:node('backfill',keydir=str(keydir),online=False,entries=[e[1].hex() for e in prefix],old_size=len(prefix))
    except ValueError as exc:require('MOCK_TS_UNAVAILABLE' in str(exc),'wrong outage result')
    else:raise AssertionError('offline TS issued receipt')
    require(denied(ge.read_active),'offline registration influenced quarantine admission')
    return 'MOCK_TS_UNAVAILABLE'


def report(ge,ctx,keydir,marker,prefix,valid,offline_probe,outcomes,crashes):
    ge.append_checkpoint()
    bare=ge.bare_entries()
    require(bare[:len(prefix)]==[e[1] for e in prefix],'legacy bytes changed')
    b=json.loads(node('backfill',keydir=str(keydir),online=True,entries=[x.hex() for x in bare],old_size=len(prefix)))
    # Persist the receipt-bearing versions in a separate disposable directory.
    # The original continuity files remain bare and immutable.
    side=ge.dir/'receipts';side.mkdir()
    for i,w in enumerate(b['wrapped'],1):old.atomic_statement(side,f'{i:04d}-wrapped.cbor',bytes.fromhex(w))
    old.atomic_statement(side,'old-inclusion.cbor',bytes.fromhex(b['old_inclusion']))
    old.atomic_statement(side,'consistency.cbor',bytes.fromhex(b['consistency']))
    old.sync_dir(ge.dir)
    require(ge.bare_entries()==bare,'backfill mutated bare chain')
    require(denied(lambda:ge.begin(ge.lab.releases/valid['request']['candidate']['release_id'],valid)),'replayed exit accepted')
    if outcomes:outcomes.append('replayed_exit')
    require(denied(ge.lab.read_active),'legacy reader falsely advertised rotated state')
    return {'schema':'ailee-41a-qualification-v1','scope':SCOPE,'source_commit':RELEASE,
            'prefix':[{'filename':p.name,'statement':wire.hex()} for p,wire,_ in prefix],
            'marker':marker,'approval':valid,'suffix':[v.hex() for v in bare[len(prefix):]],'backfill':b,
            'offline_probe':offline_probe,'admission_rejections':outcomes,'crash_seams':crashes,
            'limitations':{'local_filesystem_only':True,'mock_transparency_service':True,'producer_key_scope':'LAB_ONLY',
                           'external_execution_authorized':False,'production_identity_provisioned':False,
                           'power_loss_qualified':False,'live_network_qualified':False}}


def audit_actual(q,ctxfile,ge,path):
    path.write_bytes(canonical(q))
    result=json.loads(run(HERE/'audit.py','--report',path,'--context',ctxfile,'--root',ge.lab.root))
    require(result['actual_disk_verified'] and result['all_predecessors_preserved'],'actual independent audit failed')
    return result


def execute(work,campaign,include_crashes=True):
    ge,ctx,ctxfile,keydir,source,marker,prefix=setup(work/'primary',campaign)
    valid=bundle(keydir,ge.request(source));offline_probe=offline(ge,keydir,prefix)
    failures=admission_mutations(ge,ctx,keydir,source,valid)
    require(ge.begin(source,valid)=='EXIT_SIGNED','valid exit failed')
    require(ge.read_active()==valid['request']['candidate'],'rotated reader denied')
    require(ge.resume()=='NO_PENDING','normal recovery not idempotent')
    crashes=[]
    if include_crashes:
        for seam in ['AFTER_SWITCH','AFTER_SIGN','AFTER_QUARANTINE_CLEAR']:
            w=work/seam.lower();c,cctx,cctxfile,ckey,src,cm,cp=setup(w,campaign)
            cb=bundle(ckey,c.request(src));offline(c,ckey,cp)
            bp=w/'grant.json';bp.write_bytes(canonical(cb))
            run(SELF,'--begin-child',c.lab.root,cctxfile,ckey,src,bp,seam,expect=-9)
            require(c.pending.exists() and denied(c.read_active),'crash admission barrier failed')
            seen_exit=(c.log/'exit.cbor').exists()
            original=(c.log/'exit.cbor').read_bytes() if seen_exit else None
            status=json.loads(run(SELF,'--resume-child',c.lab.root,cctxfile,ckey))['status']
            require(status==('ALREADY_SIGNED_CLEARED' if seen_exit else 'EXIT_SIGNED'),'wrong restart disposition')
            if seen_exit:require((c.log/'exit.cbor').read_bytes()==original,'duplicate signed exit')
            need_no_pending=json.loads(run(SELF,'--resume-child',c.lab.root,cctxfile,ckey))['status']
            require(need_no_pending=='NO_PENDING','restart idempotence')
            cq=report(c,cctx,ckey,cm,cp,cb,'MOCK_TS_UNAVAILABLE',[],[])
            observed=audit_actual(cq,cctxfile,c,w/'report.json')
            crashes.append({'seam':seam,'child_returncode':-9,'reader_held_before_recovery':True,
                            'already_signed':seen_exit,'fresh_recovery_status':status,'idempotent_reopen':need_no_pending,
                            'independent_disk_verified':observed['actual_disk_verified']})
    q=report(ge,ctx,keydir,marker,prefix,valid,offline_probe,failures,crashes)
    actual=audit_actual(q,ctxfile,ge,work/'primary-report.json')
    # Mutate a promoted actual file after valid backfill, then prove both the
    # live read gate and independent disk verifier fail closed.
    active=ge.lab.releases/q['approval']['request']['candidate']['release_id']/'inspection.html'
    original=active.read_bytes();active.write_bytes(original+b'corruption')
    try:
        require(denied(ge.read_active),'mutated active bytes accepted')
        p=subprocess.run([sys.executable,str(HERE/'audit.py'),'--report',str(work/'primary-report.json'),'--context',str(ctxfile),'--root',str(ge.lab.root)],capture_output=True,timeout=30)
        require(p.returncode!=0,'independent disk audit accepted changed live file')
    finally:active.write_bytes(original)
    q['admission_rejections'].append('post_exit_actual_disk_mutation')
    # Corrupt an actual receipt sidecar. Independent evidence verification
    # rejects it, but the local active gate must remain receipt-independent.
    wrapped=ge.dir/'receipts'/'0001-wrapped.cbor';original=wrapped.read_bytes();wrapped.write_bytes(original+b'corrupt')
    try:
        require(ge.read_active()==valid['request']['candidate'],'receipt corruption changed local authority')
        p=subprocess.run([sys.executable,str(HERE/'audit.py'),'--report',str(work/'primary-report.json'),'--context',str(ctxfile),'--root',str(ge.lab.root)],capture_output=True,timeout=30)
        require(p.returncode!=0,'independent audit accepted changed receipt sidecar')
    finally:wrapped.write_bytes(original)
    q['admission_rejections'].append('post_exit_actual_receipt_mutation')
    # A valid old-key signature over the current checkpoint body is not a
    # valid epoch-2 signature, even when the semantic payload is identical.
    checkpoint=ge.log/'checkpoint.cbor';original=checkpoint.read_bytes()
    current=ge.checkpoint_body(ge.lab.disk(),(ge.log/'exit.cbor').read_bytes())
    forged=node('legacy-adversary',role=PROD,kind='active-checkpoint',body=current)
    require(json.loads(node('verify',public_spki=ge.lab.key['public_spki'],role=PROD,kind='active-checkpoint',wire=forged))==current,'old-key checkpoint control invalid')
    checkpoint.write_bytes(bytes.fromhex(forged))
    try:
        require(denied(ge.read_active),'old producer regained epoch-2 authority')
        p=subprocess.run([sys.executable,str(HERE/'audit.py'),'--report',str(work/'primary-report.json'),'--context',str(ctxfile),'--root',str(ge.lab.root)],capture_output=True,timeout=30)
        require(p.returncode!=0,'independent audit accepted old-key successor')
    finally:checkpoint.write_bytes(original)
    q['admission_rejections'].append('old_key_post_rotation_checkpoint')
    audit_actual(q,ctxfile,ge,work/'primary-report.json')
    return q,ctx,actual


if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='--begin-child':
        _,_,root,ctxfile,keydir,source,bundlefile,seam=sys.argv
        g=GovernedExit(Path(root),load_json(Path(ctxfile)),Path(keydir))
        g.begin(Path(source),load_json(Path(bundlefile)),seam)
        raise AssertionError('child should have been killed')
    elif len(sys.argv)>1 and sys.argv[1]=='--resume-child':
        _,_,root,ctxfile,keydir=sys.argv
        g=GovernedExit(Path(root),load_json(Path(ctxfile)),Path(keydir));print(json.dumps({'status':g.resume()}))
    else:
        p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');p.add_argument('--fresh',action='store_true');a=p.parse_args()
        with tempfile.TemporaryDirectory(prefix='ailee-41a-') as d:
            q,ctx,observed=execute(Path(d), 'fresh' if a.fresh else 'fixture',include_crashes=not a.fresh)
            if not a.fresh:
                for file,value in [('qualification.json',q),('fixture-trust.json',ctx)]:
                    path=HERE/file;data=canonical(value)
                    if a.check:require(path.read_bytes()==data,'41A replay differs: '+file)
                    else:path.write_bytes(data)
            print(canonical({'campaign':ctx['campaign'],'legacy_signed':observed['legacy_statements'],'new_signed':observed['rotated_statements'],
                 'verified_grants':observed['verified_grants'],'inclusions':observed['verified_inclusions'],'consistency':observed['verified_consistency'],
                 'negative_admission_cases':len(q['admission_rejections']),'crash_seams':len(q['crash_seams']),'actual_disk_verified':observed['actual_disk_verified']}).decode(),end='')
