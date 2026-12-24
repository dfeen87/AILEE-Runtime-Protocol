"""41B.1 fixed historical replay with actual 40F/40J/40K/40L handoffs.

No live network, no final 40A export, no external execution. The independent
auditor is executed as a separate process before local publication.
"""
import argparse
import copy
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'phase40l'))
import continuity as old
from continuity import SignedPublisher, canonical, sha, atomic_json
from publication_lab import require, verify_package, pointer
spec=importlib.util.spec_from_file_location('engine40f',HERE.parent/'phase40f'/'engine.py');f=importlib.util.module_from_spec(spec);spec.loader.exec_module(f)
SOURCE='fc33eed152b18999601bf7f2366a5337803c6b523c8acf827f50f8e78cd09be6'
CAPTURE='2b8708e9d71ea69b35863edaf1831c336c9cc05a33872df8a5a0b078e400d684'
SCOPE='OFFLINE_FROZEN_CROSS_LAYER_COMPOSITION_ONLY'
BOUNDARY=dict(external_execution_authorized=False,bitcoin_settlement=False,physical_execution_attested=False,vcp_authorized=False,production_identity_provisioned=False)


def node(**kwargs):
    p=subprocess.run(['node',str(HERE/'compose.mjs')],input=canonical(kwargs),capture_output=True,timeout=180)
    require(p.returncode==0,'composition subprocess: '+p.stderr.decode()[:1500]);return json.loads(p.stdout)


def independent(path,*args,expect=True):
    p=subprocess.run([sys.executable,str(HERE/'audit.py'),'--report',str(path),*map(str,args)],capture_output=True,timeout=180)
    if expect:require(p.returncode==0,'independent audit: '+p.stderr.decode()[-1500:]);return json.loads(p.stdout)
    require(p.returncode!=0,'mutated handoff passed auditor');return 'REJECTED_NO_PUBLICATION'


def snapshot(lab):
    entries=lab.entries();return {'head':sha(entries[-1][1]),'disk':lab.disk(),'count':len(entries)}


def execute():
    with tempfile.TemporaryDirectory(prefix='ailee-41b1-') as tmp:
        d=Path(tmp);raw=(HERE.parent/'phase40d'/'candidate-state.json').read_bytes()
        cap=(HERE.parent/'phase40d'/'candidate-capture.json').read_bytes()
        require(sha(raw)==SOURCE and sha(cap)==CAPTURE,'fixed capture pin')
        data=json.loads(raw);rows=list(reversed(data['history']))
        journal=f.Journal(d/'composition.sqlite')
        try:
            for record in rows:journal.observation(record,record['completed_at_ms'])
            export=journal.export()
        finally:journal.close()
        b=node(mode='compose',source_sha256=SOURCE,entries=export['entries'])
        q={'schema':'ailee-41b1-qualification-v1','scope':SCOPE,'source_sha256':SOURCE,'capture_sha256':CAPTURE,'journal':export,'hybrid':b}
        path=d/'bundle.json';path.write_bytes(canonical(q))
        # Independent semantic and cryptographic verification is mandatory
        # before any actual candidate publication.
        approved=independent(path,'--gate')
        require(len(approved)==len(rows),'incomplete handoffs')
        p1=d/'package-1';p2=d/'package-2';cat=old.trusted()
        old.build_package(p1,1,cat);m=old.build_package(p2,2,cat);now=m['payload']['acquired_at_ms']+1000
        lab=SignedPublisher(d/'publication');lab.seed_signed(p1)
        initial=snapshot(lab);neg=[]
        # Execute actual cross-layer mutations at the independent pre-write
        # gate and check the seeded publisher did not advance.
        for name,change in (
            ('wrong_source_context',lambda x:x.update(source_sha256='0'*64)),
            ('force_upstream_hold',lambda x:next(r for r in x['hybrid']['rows'] if r['verdict']=='HELD_UPSTREAM').update(verdict='LOCAL_EVIDENCE_PUBLICATION_ELIGIBLE')),
            ('force_structural_hold',lambda x:next(r for r in x['hybrid']['rows'] if r['verdict']=='HELD_STRUCTURAL').update(verdict='LOCAL_EVIDENCE_PUBLICATION_ELIGIBLE')),
            ('splice_checkpoint_votes',lambda x:x['hybrid']['rows'][0].update(votes=x['hybrid']['rows'][1]['votes'])),
        ):
            damaged=copy.deepcopy(q);change(damaged);bad=d/'bad.json';bad.write_bytes(canonical(damaged))
            result=independent(bad,'--gate',expect=False)
            require(snapshot(lab)==initial,'rejected gate advanced actual publication');neg.append({'name':name,'result':result})
        cases=[];bindings=[]
        for row in approved:
            i=row['sequence'];before=snapshot(lab)
            require(b['rows'][i-1]['verdict']==row['verdict'],'generator/auditor decision divergence')
            binding=None
            if row['verdict']=='LOCAL_EVIDENCE_PUBLICATION_ELIGIBLE':
                # This is the frozen 40D inspection package, not a new VCP or
                # Bitcoin execution. The supplemental binding links the actual
                # 40L signed event to the exact qualified composition checkpoint.
                require(not bindings,'fixture permits only one candidate publication')
                lab.publish_signed(p2,pointer(m),'tx-4101',now)
                after=snapshot(lab);event=lab.entries()[-1][2]
                require(after['count']==before['count']+1 and event['outcome']=='switched','actual publication missing')
                body=dict(schema='ailee-41b-local-publication-binding-v1',scope=SCOPE,source_sha256=SOURCE,sequence=i,
                    entry_sha256=row['entry_sha256'],checkpoint_sha256=row['checkpoint_sha256'],registration_root=b['registration_root'],
                    quorum_result_sha256=sha(canonical(b['rows'][i-1]['quorum'])),candidate=event['recomputed_live']['pointer'],
                    continuity_event_sha256=after['head'],boundary=BOUNDARY)
                binding={'body':body,'pair':node(mode='bind',body=body)}
                bindings.append(binding);atomic_json(lab.root/'composition-bindings.json',bindings)
            else:
                after=snapshot(lab);require(after==before,'held event changed publication')
            cases.append({'sequence':i,'verdict':row['verdict'],'before_head':before['head'],'after_head':after['head'],
                          'before_pointer':before['disk']['pointer'],'after_pointer':after['disk']['pointer'],
                          'before_inventory_sha256':before['disk']['inventory']['sha256'],'after_inventory_sha256':after['disk']['inventory']['sha256'],
                          'binding':binding})
        signed=lab.entries();q['publication']={'cases':cases,'signed_head':sha(signed[-1][1]),
            'continuity':[{'filename':p.name,'statement':wire.hex()} for p,wire,_ in signed],'prewrite_rejections':neg}
        path.write_bytes(canonical(q));actual=independent(path,'--root',lab.root)
        require(actual['actual_disk_verified'] and actual['local_publications']==1 and actual['nonpublication_cases']==len(rows)-1,'actual composition results')
        # Independently deny actual disk mutation, not merely a JSON change.
        active=lab.releases/lab.disk()['pointer']['release_id']/'inspection.html';original=active.read_bytes();active.write_bytes(original+b'mutation')
        try:
            require(independent(path,'--root',lab.root,expect=False)=='REJECTED_NO_PUBLICATION','actual mutation accepted')
        finally:active.write_bytes(original)
        q['publication']['disk_mutation_rejected']=True;path.write_bytes(canonical(q))
        independent(path,'--root',lab.root)
        return q,actual


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args()
    q,actual=execute();output=HERE/'qualification.json';data=canonical(q)
    if a.check:require(output.read_bytes()==data,'composition replay differs')
    else:output.write_bytes(data)
    print(canonical(actual).decode(),end='')
