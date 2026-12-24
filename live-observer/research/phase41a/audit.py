"""Independent Python/OpenSSL validation of 41A's actual signed bytes.

No import of the new transaction engine or Node generator. Historical 40L
prefix and RFC 9162 Merkle mathematics are checked by previous independent
reference implementations. Trust context is supplied separately from the report.
"""
import argparse
import copy
import importlib.util
import json
from pathlib import Path
import re

HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('disk40l',HERE.parent/'phase40l'/'verify_disk.py')
old=importlib.util.module_from_spec(spec);spec.loader.exec_module(old)
ref=old.ref
encode,decode,need,sha,raw,exact=old.encode,old.decode,old.need,old.sha,old.raw,old.exact
SUB='urn:ailee:phase40l:local-observatory'
SCOPE='OFFLINE_41A_GOVERNED_LOCAL_CONTINUITY_ONLY'
AUTH='recovery-authority';PROD='replacement-producer';TS='transparency-service'
BOUNDARY=dict(external_execution_authorized=False,bitcoin_settlement=False,production_identity_provisioned=False,
              cloud_rollback_qualified=False,physical_power_loss_qualified=False,vcp_authorized=False)
RELEASE='a48d1cbc8f2295895fc4fec31a829018cee80ea3'
TX='tx-4101'


def thumb(key):return ref.h(encode({1:1,-1:6,-2:key[-32:]}))


def keymap(ctx):
    need(set(ctx)=={'keys','legacy_head','legacy_count','clock_ms','campaign','source_commit'}
         and ctx['source_commit']==RELEASE and ctx['campaign'] in ('fixture','fresh') and type(ctx['clock_ms']) is int
         and set(ctx['keys'])=={AUTH,PROD,TS},'trusted context fields')
    out={}
    for role,v in ctx['keys'].items():
        need(set(v)=={'public_spki','thumbprint'} and re.fullmatch('302a300506032b6570032100[0-9a-f]{64}',v['public_spki']),'SPKI profile')
        k=bytes.fromhex(v['public_spki']);need(thumb(k).hex()==v['thumbprint'],'key thumbprint');out[role]=k
    need(len(set([old.KEY,*out.values()]))==4,'duplicate role raw key')
    return out


def headers(key,role,kind):
    return {1:-19,2:['ailee-profile'],3:'application/json',4:thumb(key),
            15:{1:'urn:ailee:phase41a:'+role,2:SUB},'ailee-profile':'AILEE_41A_'+kind.upper().replace('-','_')}


def statement(wire,key,role,kind):
    ph,p,uh,payload,sig=ref.parse_cose(wire)
    need(p==headers(key,role,kind) and uh=={} and type(payload) is bytes,'signed statement profile')
    ref.sigverify(key,ph,payload,sig)
    value=json.loads(payload);need(raw(value)==payload,'canonical signed JSON');return value


def receipt(wire,key,kind,entries,index_or_old):
    ph,p,uh,payload,sig=ref.parse_cose(wire)
    h=headers(key,TS,kind);h.pop(3);h.update({395:1,'ailee-tree-size':len(entries)})
    need(p==h and payload is None,'receipt protected context')
    n=len(entries)
    if kind=='receipt-inclusion':
        v={396:{-1:[encode([n,index_or_old,ref.expected_path(entries,index_or_old)])]}}
    else:
        v={396:{-2:[encode([index_or_old,n,ref.expected_consistency(entries,index_or_old)])]}}
    exact_bytes=encode(v)
    need(encode(uh)==exact_bytes,'receipt proof bytes mismatch')
    ref.sigverify(key,ph,ref.root_from_nodes(entries),sig)


def verify_report(q,ctx,root=None):
    keys=keymap(ctx)
    need(set(q)=={'schema','scope','source_commit','prefix','marker','approval','suffix','backfill','offline_probe','admission_rejections','crash_seams','limitations'}
         and q['schema']=='ailee-41a-qualification-v1' and q['scope']==SCOPE and q['source_commit']==RELEASE,'report scope')
    prefix=[(x['filename'],bytes.fromhex(x['statement'])) for x in q['prefix']]
    parsed=old.chain(prefix,ctx['legacy_head'],ctx['legacy_count']);tail=parsed[-1]
    need(tail['quarantined'] and tail['disk_action']=='QUARANTINED' and tail['outcome']=='failed','not quarantined predecessor')
    need(any(x['outcome']=='recovered-degraded' and x['interrupted'] for x in parsed),'no historical interrupted recovery')
    marker=q['marker'];exact(marker,{'schema':'ailee-40l-quarantine-v1','tx_id':tail['tx_id'],'reason':'PREVIOUS_RELEASE_INVALID'},'marker linkage')
    grant=q['approval'];need(set(grant)=={'request','authority','possession'},'approval shape')
    request=grant['request'];target=request['candidate'];inventory=request['candidate_inventory']
    need(set(target)=={'schema','release_id','sequence'} and target['schema']=='ailee-40d-local-pointer-v1'
         and re.fullmatch('[0-9a-f]{64}',target['release_id']) and type(target['sequence']) is int
         and target['sequence']>tail['attempted_candidate']['sequence'],'candidate identity')
    old.check_inventory(inventory)
    expected={'schema':'ailee-41a-exit-request-v1','scope':SCOPE,'subject':SUB,'tx_id':TX,
              'prev_event':ctx['legacy_head'],'prior_count':ctx['legacy_count'],'quarantine_marker_sha256':sha(raw(marker)),
              'prior_disk':tail['recomputed_live'],'candidate':target,'candidate_inventory':inventory,
              'old_key_epoch':1,'new_key_epoch':2,'old_key_thumbprint':old.THUMB.hex(),
              'new_key_thumbprint':thumb(keys[PROD]).hex(),'recovery_key_thumbprint':thumb(keys[AUTH]).hex(),
              'logical_not_before_ms':ctx['clock_ms'],'logical_expires_ms':ctx['clock_ms']+1000,'boundary':BOUNDARY}
    exact(request,expected,'request semantics')
    exact(statement(bytes.fromhex(grant['authority']),keys[AUTH],AUTH,'exit-authorization'),expected,'authority grant')
    exact(statement(bytes.fromhex(grant['possession']),keys[PROD],PROD,'proof-of-possession'),expected,'new-key possession')
    need(len(q['suffix'])==2,'suffix length')
    exit_wire,checkpoint_wire=map(bytes.fromhex,q['suffix'])
    live={'pointer':target,'inventory':inventory,'verified_release_bytes':True}
    exit_body={'schema':'ailee-41a-continuity-v1','scope':SCOPE,'subject':SUB,'sequence':ctx['legacy_count']+1,
               'tx_id':TX,'prev_event':ctx['legacy_head'],'outcome':'quarantine-exit','prior_quarantined':True,'quarantined':False,
               'key_epoch':2,'prior_key_thumbprint':old.THUMB.hex(),'issuer_thumbprint':thumb(keys[PROD]).hex(),
               'approval_sha256':sha(raw(grant)),'recomputed_live':live,'scitt_transparency_status':'unregistered','freshness':None,
               'external_anchor':None,'operational_health':'NOT_TESTED','boundary':BOUNDARY}
    exact(statement(exit_wire,keys[PROD],PROD,'quarantine-exit'),exit_body,'signed exit semantics')
    checkpoint={'schema':'ailee-41a-continuity-v1','scope':SCOPE,'subject':SUB,'sequence':ctx['legacy_count']+2,
                'tx_id':'tx-4102','prev_event':sha(exit_wire),'outcome':'active-checkpoint','quarantined':False,
                'issuer_thumbprint':thumb(keys[PROD]).hex(),'key_epoch':2,'recomputed_live':live,
                'scitt_transparency_status':'unregistered','freshness':None,'external_anchor':None,'operational_health':'NOT_TESTED','boundary':BOUNDARY}
    exact(statement(checkpoint_wire,keys[PROD],PROD,'active-checkpoint'),checkpoint,'post-rotation checkpoint')
    entries=[x[1] for x in prefix]+[exit_wire,checkpoint_wire];m=ctx['legacy_count'];n=len(entries)
    back=q['backfill'];need(set(back)=={'old_size','new_size','old_root','new_root','old_inclusion','consistency','receipts','wrapped'}
         and back['old_size']==m and back['new_size']==n and back['old_root']==ref.root_from_nodes(entries[:m]).hex()
         and back['new_root']==ref.root_from_nodes(entries).hex(),'receipt root/context')
    need(len(back['receipts'])==len(back['wrapped'])==n,'receipt coverage')
    for i,(entry,r,w) in enumerate(zip(entries,back['receipts'],back['wrapped'])):
        r=bytes.fromhex(r);w=bytes.fromhex(w);receipt(r,keys[TS],'receipt-inclusion',entries,i)
        ph,protected,uh,payload,sig=ref.parse_cose(w)
        need(uh=={394:[r]} and encode((18,[ph,{},payload,sig]))==entry,'bare COSE changed by attachment')
        # All historical and future predecessor digests are over the exact
        # stripped bare bytes, not the receipt-bearing wrapper.
        body=json.loads(payload)
        need(body['prev_event']==(None if i==0 else sha(entries[i-1])),'prev-event chain broken by attachment')
    receipt(bytes.fromhex(back['old_inclusion']),keys[TS],'receipt-inclusion',entries[:m],0)
    receipt(bytes.fromhex(back['consistency']),keys[TS],'receipt-consistency',entries,m)
    exact(q['limitations'],{'local_filesystem_only':True,'mock_transparency_service':True,'producer_key_scope':'LAB_ONLY',
                            'external_execution_authorized':False,'production_identity_provisioned':False,
                            'power_loss_qualified':False,'live_network_qualified':False},'claim boundary')
    need(q['offline_probe']=='MOCK_TS_UNAVAILABLE','offline outcome')
    need(type(q['admission_rejections']) is list and len(set(q['admission_rejections']))==len(q['admission_rejections']),'negative case report inventory')
    need(type(q['crash_seams']) is list,'crash qualification inventory')
    if root is not None:
        root=Path(root);d=root/'phase41a'
        for name in ['pending.json','quarantine.json']:
            need(not (root/name).exists() and not (root/name).is_symlink(),'unresolved original state')
        need(not (d/'pending.json').exists() and not (d/'pending.json').is_symlink(),'unresolved new state')
        for path,obj in [(d/'approval.json',grant),(d/'quarantine-evidence.json',marker),(root/'active.json',target)]:
            need(path.is_file() and not path.is_symlink() and path.read_bytes()==raw(obj),'durable context mismatch')
        actual_prefix=[(p.name,p.read_bytes()) for p in sorted((root/'continuity').iterdir()) if p.is_file() and not p.is_symlink()]
        need(actual_prefix==prefix and len(list((root/'continuity').iterdir()))==len(prefix),'actual legacy history altered')
        need(set(p.name for p in (d/'suffix').iterdir())=={'exit.cbor','checkpoint.cbor'},'actual suffix inventory')
        for name,wire in [('exit.cbor',exit_wire),('checkpoint.cbor',checkpoint_wire)]:
            p=d/'suffix'/name;need(p.is_file() and not p.is_symlink() and p.read_bytes()==wire,'actual suffix mismatch')
        side=d/'receipts';need(side.is_dir() and not side.is_symlink(),'receipt sidecar absent')
        expected_side={f'{i:04d}-wrapped.cbor':bytes.fromhex(w) for i,w in enumerate(back['wrapped'],1)}
        expected_side.update({'old-inclusion.cbor':bytes.fromhex(back['old_inclusion']),'consistency.cbor':bytes.fromhex(back['consistency'])})
        need(set(p.name for p in side.iterdir())==set(expected_side),'receipt sidecar inventory')
        for name,wire in expected_side.items():
            p=side/name;need(p.is_file() and not p.is_symlink() and p.read_bytes()==wire,'actual receipt sidecar mismatch')
        active=root/'releases'/target['release_id'];actual=old.inventory_on_disk(active)
        exact(actual,inventory,'actual target disk contents differ')
        manifest=json.loads((active/'manifest.json').read_bytes());mp=manifest['payload']
        need(manifest['release_id']==target['release_id']==sha(raw(mp)) and mp['sequence']==target['sequence']
             and mp['authority'] is False and mp['settlement'] is False and mp['cloud_publication_established'] is False
             and 0<=ctx['clock_ms']-mp['acquired_at_ms']<=48*3600*1000,'actual manifest identity/context')
        exact(mp['files'],{k:v for k,v in actual['files'].items() if k!='manifest.json'},'manifest actual files')
    return {'legacy_statements':m,'rotated_statements':2,'verified_grants':2,'verified_inclusions':n+1,
            'verified_consistency':1,'bare_head':sha(checkpoint_wire),'all_predecessors_preserved':True,
            'historical_quarantine_visible':True,'actual_disk_verified':root is not None}


def run(q,ctx):
    verified=verify_report(q,ctx)
    expected_cases=['producer_self_authorization','legacy_producer_self_authorization','wrong_new_key_possession','missing_recovery_authorization','missing_new_key_possession',
                    'valid_dual_wrong_subject','valid_dual_wrong_predecessor','valid_dual_wrong_legacy_count','valid_dual_epoch_skip',
                    'valid_dual_wrong_new_key','valid_dual_wrong_old_key','valid_dual_expired_context','valid_dual_wrong_quarantine',
                    'valid_dual_false_authority','valid_dual_false_inventory','candidate_bytes_changed','history_truncated','duplicate_role_key',
                    'replayed_exit','post_exit_actual_disk_mutation','post_exit_actual_receipt_mutation','old_key_post_rotation_checkpoint']
    exact(q['admission_rejections'],expected_cases,'recorded case inventory')
    for i,seam in enumerate(['AFTER_SWITCH','AFTER_SIGN','AFTER_QUARANTINE_CLEAR']):
        exact(q['crash_seams'][i],{'seam':seam,'child_returncode':-9,'reader_held_before_recovery':True,
              'already_signed':i>0,'fresh_recovery_status':'EXIT_SIGNED' if i==0 else 'ALREADY_SIGNED_CLEARED',
              'idempotent_reopen':'NO_PENDING','independent_disk_verified':True},'crash case inventory')
    need(len(q['crash_seams'])==3,'crash count')
    mutations={
      'legacy_truncation':lambda x:x['prefix'].pop(),
      'marker_mutation':lambda x:x['marker'].update(reason='FORGED'),
      'authority_signature':lambda x:x['approval'].update(authority=x['approval']['possession']),
      'producer_pop':lambda x:x['approval'].update(possession=x['approval']['authority']),
      'wrong_epoch':lambda x:x['approval']['request'].update(new_key_epoch=3),
      'subject_drift':lambda x:x['approval']['request'].update(subject='urn:wrong'),
      'missing_exit':lambda x:x['suffix'].pop(0),
      'wrapper_splice':lambda x:x['backfill']['wrapped'].__setitem__(0,x['backfill']['wrapped'][1]),
      'receipt_splice':lambda x:x['backfill']['receipts'].__setitem__(0,x['backfill']['receipts'][1]),
      'wrong_retained_root':lambda x:x['backfill'].update(old_root='0'*64),
      'wrong_consistency':lambda x:x['backfill'].update(consistency=x['backfill']['old_inclusion']),
      'false_authority':lambda x:x['limitations'].update(external_execution_authorized=True),
    }
    rejected=[]
    for name,change in mutations.items():
        altered=copy.deepcopy(q);change(altered)
        try:verify_report(altered,ctx)
        except (ValueError,KeyError,TypeError,IndexError,AttributeError):rejected.append(name)
        else:raise AssertionError(name+' accepted')
    return {'schema':'ailee-41a-independent-replay-v1',**verified,'archive_mutations_rejected':rejected}


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--report',default=str(HERE/'qualification.json'));p.add_argument('--context',default=str(HERE/'fixture-trust.json'));p.add_argument('--root');p.add_argument('--archive-mutations',action='store_true');a=p.parse_args()
    q=json.loads(Path(a.report).read_bytes());context_bytes=Path(a.context).read_bytes()
    if Path(a.context).resolve()==(HERE/'fixture-trust.json').resolve():
        need(sha(context_bytes)=='bfdfc8afabe3bdfc9f2f275b95f6b5d38aa601f74a0b06acd5aa36b30f205ed6','fixed trust context pin')
    ctx=json.loads(context_bytes)
    result=run(q,ctx) if a.archive_mutations else verify_report(q,ctx,a.root)
    print(raw(result).decode(),end='')
