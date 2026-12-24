"""Independent 41B.1 auditor; never imports the composition engine or Node signer.

Reconstructs observational decisions, 40F receipt graph, COSE wire and receipt
proofs, per-handoff witness admission and 40L signed disk publication.
"""
import argparse
import copy
import importlib.util
import json
from pathlib import Path

HERE=Path(__file__).resolve().parent
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,HERE.parent/path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
f=load('ref40f','phase40f/verify_qualification.py')
k=load('ref40k','phase40k/verify.py');j=k.j
l=load('ref40l','phase40l/verify_disk.py')
raw,H,sha,need,exact=j.raw,j.H,j.sha,j.need,j.exact
SCOPE='OFFLINE_FROZEN_CROSS_LAYER_COMPOSITION_ONLY'
SOURCE='fc33eed152b18999601bf7f2366a5337803c6b523c8acf827f50f8e78cd09be6'
CAPTURE='2b8708e9d71ea69b35863edaf1831c336c9cc05a33872df8a5a0b078e400d684'
BOUNDARY=dict(external_execution_authorized=False,bitcoin_settlement=False,physical_execution_attested=False,vcp_authorized=False,production_identity_provisioned=False)
EPOCH=7
PINS={'phase40f/engine.py':'c218f53761b93bf085ee4e2df5f87273f43afa63d5c0d30f6d40386a9356786c',
      'phase40f/verify_qualification.py':'f7dfa0cab1eb9f7fbe61ac16f5dcf41c952e288b2225c9a6dce566c7df298064',
      'phase40j/hybrid.mjs':'1e40396fd9632c1796553ba5a1b930f31da197b3517c1fd2079bba8cb4c553ce',
      'phase40j/verify.py':'9d5007ed9b6fbbf96f255e9ead8ca2ee6029370caa8dd9d29a35c4309df544ed',
      'phase40k/quorum.mjs':'632ac9d2a81fed3535feb11614a009d5bc96e114e1c7dbd72f8c3ba76bddc34a',
      'phase40k/verify.py':'c70219a3925ddef8d27072544a9cbdd7b787df2496a6aded9d9eda4bab05af3e',
      'phase40k/qualification.json':'c4c2f5d0fabebfb0583494c234fdd7f3e866be5310f33d77797abbc2515bb114',
      'phase40l/continuity.py':'16ff8e71ed64e40cc2c78592a41017a798d7e5645ef12210796b4cf21e8fd356',
      'phase40l/verify_disk.py':'af5cb8d537ac6404b77d70a5768d5e8d843b7f0f9bd1989581503587b43206f7'}


def source_rows():
    for name,pin in PINS.items():need(H((HERE.parent/name).read_bytes()).hex()==pin,'source pin '+name)
    d=HERE.parent/'phase40d';state=(d/'candidate-state.json').read_bytes();cap=(d/'candidate-capture.json').read_bytes()
    need(H(state).hex()==SOURCE and H(cap).hex()==CAPTURE and json.loads(cap)['sha256']['live-state.json']==SOURCE,'raw capture pin')
    s=json.loads(state);need(s['scope']=='THIRD_PARTY_REPORTED_MAINNET_OBSERVATION_ONLY'
          and all(s[x] is False for x in ('authority','settlement','node_validated','verified_execution')),'observation authority')
    return list(reversed(s['history']))


def observations_only(rows):
    # Independent chronological oracle; no local rebaseline is allowed in
    # this frozen campaign. It deliberately does not call 40F decide().
    decisions=[];heights=[];previous_slot=None;head=None;held=False;issued=set()
    for r in rows:
        slot=r['slot_ms'];t=r['completed_at_ms']
        need(previous_slot is None or slot>previous_slot,'not a unique chronological capture')
        if previous_slot is not None and slot-previous_slot!=300000:
            d='HOLD_OBSERVATION_GAP';held=True
        elif t-slot>900000:d='DEFER_STALE'
        elif r['agreement']!='TWO_SOURCES_AGREE':d='DEFER_SOURCE_EVIDENCE'
        elif held:d='DEFER_GOVERNED_HOLD'
        else:
            a,b=r['reports'];need(a['ok'] and b['ok'] and a['block']==b['block'],'two-source claim mismatch')
            block=a['block']
            if head is None:head=block;d='BASELINE_RECORDED_NO_WORK'
            elif block==head:d='NO_NEW_REPORTED_BLOCK'
            elif block['hash']==head['hash'] or block['height']<=head['height'] or (block['height']==head['height']+1 and block['previous_hash']!=head['hash']):
                d='HOLD_POSSIBLE_REORGANIZATION_OR_METADATA_CONFLICT';held=True
            elif block['height']!=head['height']+1:d='HOLD_UNKNOWN_REPORTED_ANCESTRY';held=True
            elif block['hash'] in issued:d='HOLD_DUPLICATE_BLOCK_RECEIPT';held=True
            elif len(issued)>=128:d='HOLD_RECEIPT_BUDGET';held=True
            else:
                d='ADMITTED_LOCAL_HASH_RECEIPT';issued.add(block['hash']);heights.append(block['height']);head=block
        decisions.append(d);previous_slot=slot
    return decisions,heights


def claim(entry):
    p=entry['payload'];rec=p['event']['record']
    return dict(schema='ailee-41b-observation-claim-v1',source_sha256=SOURCE,journal_entry_sha256=entry['entry_sha256'],
                previous_journal_root=p['previous_hash'],sequence=p['sequence'],observation_sha256=sha(rec),source_decision=p['decision'],
                receipt_sha256=p['receipt']['receipt_sha256'] if p['receipt'] else None,boundary=BOUNDARY)


def quorum(c,votes,cp):
    # Reuse independent set enumeration and hybrid vote verification, not the
    # historical admit() hardwired to one 40K checkpoint.
    a=k.structural(c);ids=[]
    need(type(votes) is list and len(votes)<=len(c['roster']),'vote inventory')
    for v in votes:
        need(k.shape(v,'witness_id,pair') and v['witness_id'] not in ids,'duplicate vote')
        w=next((w for w in c['roster'] if w['id']==v['witness_id']),None)
        need(w is not None and w['available'] and k.vote_valid(c,v,cp,c['epoch']),'wrong checkpoint or ineligible vote')
        ids.append(w['id'])
    d=k.diversity(c,ids)
    verdict='HOLD_UNKNOWN_DEPENDENCIES' if a['unknown_dependencies'] else 'HOLD_STRUCTURAL_THRESHOLD' if not a['structurally_eligible'] else 'HOLD_INSUFFICIENT_DISTINCT_VOTES' if len(ids)<c['q'] else 'HOLD_INSUFFICIENT_DIVERSE_VOTES' if d['eligible_blast_mis']['size']<c['min_independent_votes'] else 'QUALIFIED_LOCAL_CHECKPOINT_EVIDENCE_ONLY'
    return dict(analysis=a,verified_distinct_hybrid_votes=len(ids),vote_diversity=d,verdict=verdict,boundary=k.BOUNDARY)


def gate(q):
    need(set(q) in ({'schema','scope','source_sha256','capture_sha256','journal','hybrid'},
                   {'schema','scope','source_sha256','capture_sha256','journal','hybrid','publication'})
         and q['schema']=='ailee-41b1-qualification-v1' and q['scope']==SCOPE and q['source_sha256']==SOURCE and q['capture_sha256']==CAPTURE,'source context')
    rows=source_rows();decisions,heights=observations_only(rows)
    journal=q['journal'];entries=journal['entries']
    need([e['payload']['event']['record'] for e in entries]==rows
         and all(e['payload']['event']['type']=='OBSERVATION' and e['payload']['event']['evaluated_at_ms']==r['completed_at_ms'] for e,r in zip(entries,rows)),'raw input/time altered')
    f.verify_journal(journal,decisions,heights)
    b=q['hybrid'];need(set(b)=={'roles','configs','registration_root','registered','receipt_pairs','wrapped','rows','negative'},'hybrid report shape')
    roles={name:{a:bytes.fromhex(x) for a,x in key.items()} for name,key in b['roles'].items()}
    j.role_keys(roles,True)
    configs=json.loads((HERE.parent/'phase40k'/'qualification.json').read_bytes())['cases']
    exact(b['configs'],{'clean':configs[0]['config'],'shared':configs[1]['config']},'declared fixture topology')
    all_entries=list(map(bytes.fromhex,b['registered']));proofs=[list(map(bytes.fromhex,x)) for x in b['receipt_pairs']]
    wraps=list(map(bytes.fromhex,b['wrapped']));n=len(rows)*2
    need(len(all_entries)==len(proofs)==len(wraps)==n and len(b['rows'])==len(rows),'complete envelope inventory')
    root=j.root_from_nodes(all_entries);need(root.hex()==b['registration_root'],'root mismatch')
    need(all(w==j.wrap(e,p) for w,e,p in zip(wraps,all_entries,proofs)),'logged bytes do not match wrappers')
    out=[];issued=0
    for i,e in enumerate(entries):
        item=b['rows'][i];need(set(item)=={'claim','hybrid','checkpoint_sha256','config','votes','quorum','verdict'},'handoff report shape');expected=claim(e);exact(item['claim'],expected,'claim not derived from exact journal entry')
        result=j.transparent_check(wraps[2*i:2*i+2],roles,raw(expected),all_entries,root,2*i)
        need(result['hybrid_admitted'] and result['authorization_granted'] is False,'invalid or falsely authoritative hybrid evidence')
        exact(result,item['hybrid'],'hybrid output')
        cp=sha(dict(schema='ailee-41b-checkpoint-v1',claim_sha256=sha(expected),
                    pair_wire_sha256=[H(w).hex() for w in all_entries[2*i:2*i+2]],registration_root=root.hex(),base_index=i*2))
        need(cp==item['checkpoint_sha256'],'wrong cross-layer checkpoint')
        if expected['receipt_sha256'] is not None:issued+=1
        profile='shared' if expected['receipt_sha256'] is not None and issued==2 else 'clean'
        need(item['config']==profile,'topology selection')
        qr=quorum(b['configs'][profile],item['votes'],cp);exact(qr,item['quorum'],'quorum result mismatch')
        d=expected['source_decision']
        verdict='HELD_UPSTREAM' if d.startswith('HOLD_') or d=='DEFER_GOVERNED_HOLD' else 'OBSERVATION_ONLY' if expected['receipt_sha256'] is None else 'HELD_STRUCTURAL' if qr['verdict']!='QUALIFIED_LOCAL_CHECKPOINT_EVIDENCE_ONLY' else 'LOCAL_EVIDENCE_PUBLICATION_ELIGIBLE'
        need(item['verdict']==verdict,'handoff status promoted')
        out.append(dict(sequence=i+1,entry_sha256=e['entry_sha256'],checkpoint_sha256=cp,verdict=verdict))
    neg=b['negative'];wrong=copy.deepcopy(claim(entries[0]));wrong['boundary']['external_execution_authorized']=True
    exact(neg['false_claim'],wrong,'adversarial claim context')
    forged=list(map(bytes.fromhex,neg['false_pair']))
    need(j.pair_check(forged,roles['issuer'],'issuer',raw(wrong),EPOCH,'scitt-statement')['hybrid_admitted'],'adversarial pair not valid')
    need(not j.pair_check(forged,roles['issuer'],'issuer',raw(claim(entries[0])),EPOCH,'scitt-statement')['hybrid_admitted'],'false authority accepted')
    try:quorum(b['configs'][b['rows'][0]['config']],b['rows'][0]['votes'],b['rows'][1]['checkpoint_sha256'])
    except ValueError:pass
    else:raise ValueError('cross checkpoint votes accepted')
    need(not j.transparent_check(wraps[2:4],roles,raw(claim(entries[0])),all_entries,root,0)['hybrid_admitted'],'spliced receipt accepted')
    exact(neg['rejected'],['cross_checkpoint_vote_replay','wrong_registration_pair_splice','valid_dual_signed_false_authority'],'negative inventory')
    return out


def expected_binding(row,publication,event,q):
    return dict(schema='ailee-41b-local-publication-binding-v1',scope=SCOPE,source_sha256=SOURCE,
                sequence=row['sequence'],entry_sha256=row['entry_sha256'],checkpoint_sha256=row['checkpoint_sha256'],
                registration_root=q['hybrid']['registration_root'],quorum_result_sha256=sha(q['hybrid']['rows'][row['sequence']-1]['quorum']),
                candidate=event['recomputed_live']['pointer'],continuity_event_sha256=publication['signed_head'],boundary=BOUNDARY)


def audit(q,root=None):
    out=gate(q);pub=q['publication']
    need(set(pub) in ({'cases','signed_head','continuity','prewrite_rejections'},
                      {'cases','signed_head','continuity','prewrite_rejections','disk_mutation_rejected'}),'publication report shape')
    exact(pub['prewrite_rejections'],[{'name':x,'result':'REJECTED_NO_PUBLICATION'} for x in
          ['wrong_source_context','force_upstream_hold','force_structural_hold','splice_checkpoint_votes']],'actual prewrite rejection inventory')
    prefix=[(e['filename'],bytes.fromhex(e['statement'])) for e in pub['continuity']]
    count=len(prefix);parsed=l.chain(prefix,pub['signed_head'],count)
    need(count==1+sum(x['verdict']=='LOCAL_EVIDENCE_PUBLICATION_ELIGIBLE' for x in out),'signed publication count mismatch')
    need(len(pub['cases'])==len(out),'composed publication case count')
    need(parsed[0]['outcome']=='seeded','genesis')
    idx=0;head=H(prefix[0][1]).hex();bindings=[]
    for row,case in zip(out,pub['cases']):
        need(case['sequence']==row['sequence'] and case['verdict']==row['verdict'] and case['before_head']==head
             and case['before_pointer']==parsed[idx]['recomputed_live']['pointer'] and case['before_inventory_sha256']==parsed[idx]['recomputed_live']['inventory']['sha256'],'publication pre-state mismatch')
        if row['verdict']=='LOCAL_EVIDENCE_PUBLICATION_ELIGIBLE':
            idx+=1;event=parsed[idx];head=H(prefix[idx][1]).hex()
            need(event['disk_action']=='SWITCHED_VERIFIED' and event['outcome']=='switched' and case['after_head']==head
                 and case['after_pointer']==event['recomputed_live']['pointer'] and case['after_inventory_sha256']==event['recomputed_live']['inventory']['sha256'],'incorrect actual publication')
            need(event['recomputed_live']['inventory']['files']['inputs/live-state.json']['sha256']==SOURCE and
                 event['recomputed_live']['inventory']['files']['inputs/capture.json']['sha256']==CAPTURE,'published capture does not match input')
            binding=case['binding'];expected=expected_binding(row,{'signed_head':head},event,q)
            exact(binding['body'],expected,'publication binding')
            role={a:bytes.fromhex(v) for a,v in q['hybrid']['roles']['witness'].items()}
            need(j.pair_check(list(map(bytes.fromhex,binding['pair'])),role,'witness',raw(expected),EPOCH,'composition-publication')['hybrid_admitted'],'binding signatures')
            bindings.append(binding)
        else:
            need(case['binding'] is None and case['before_head']==case['after_head']==head
                 and case['before_pointer']==case['after_pointer'] and case['before_inventory_sha256']==case['after_inventory_sha256'],'held observation altered head or pointer')
    need(idx+1==count and head==pub['signed_head'],'publication tail')
    if root is not None:
        state=l.disk_verification(root,head,count)
        need(state['signed_entries']==count,'actual disk signed inventory')
        root=Path(root)
        target=root/'releases'/parsed[-1]['recomputed_live']['pointer']['release_id']
        need(H((target/'inputs/live-state.json').read_bytes()).hex()==SOURCE and H((target/'inputs/capture.json').read_bytes()).hex()==CAPTURE,'actual promoted source bytes differ')
        need([(x.name,x.read_bytes()) for x in sorted((root/'continuity').iterdir())]==prefix,'actual chain changed')
        need((root/'composition-bindings.json').read_bytes()==raw(bindings),'actual binding sidecar mismatch')
    return dict(source_records=len(out),hybrid_claims=len(out),registered_statement_halves=len(q['hybrid']['registered']),
                hybrid_receipt_pairs=len(q['hybrid']['receipt_pairs']),hybrid_witness_pairs=sum(len(r['votes']) for r in q['hybrid']['rows']),
                local_publications=idx,nonpublication_cases=len(out)-idx,retained_signed_entries=count,external_execution_authorized=False,
                actual_disk_verified=root is not None)


def mutations(q):
    tests={
      'alter_raw_observation':lambda x:x['journal']['entries'][0]['payload']['event']['record'].update(slot_ms=0),
      'rewrite_source_verdict':lambda x:x['hybrid']['rows'][0]['claim'].update(source_decision='ADMITTED_LOCAL_HASH_RECEIPT'),
      'splice_valid_pair':lambda x:x['hybrid']['wrapped'].__setitem__(0,x['hybrid']['wrapped'][2]),
      'splice_valid_witness_votes':lambda x:x['hybrid']['rows'][0].update(votes=x['hybrid']['rows'][1]['votes']),
      'promote_structural_hold':lambda x:next(r for r in x['hybrid']['rows'] if r['verdict']=='HELD_STRUCTURAL').update(verdict='LOCAL_EVIDENCE_PUBLICATION_ELIGIBLE'),
      'promote_upstream_hold':lambda x:next(r for r in x['hybrid']['rows'] if r['verdict']=='HELD_UPSTREAM').update(verdict='LOCAL_EVIDENCE_PUBLICATION_ELIGIBLE'),
      'false_checkpoint':lambda x:x['hybrid']['rows'][0].update(checkpoint_sha256='0'*64),
      'held_pointer_mutation':lambda x:x['publication']['cases'][0].update(after_pointer={'fake':True}),
      'forged_publication_binding':lambda x:next(r for r in x['publication']['cases'] if r['binding'])['binding']['body'].update(checkpoint_sha256='0'*64),
      'false_external_authority':lambda x:x['hybrid']['rows'][0]['claim']['boundary'].update(external_execution_authorized=True)}
    rejected=[]
    for name,change in tests.items():
        altered=copy.deepcopy(q);change(altered)
        try:audit(altered)
        except (ValueError,TypeError,KeyError,IndexError,AttributeError):rejected.append(name)
        else:raise ValueError(name+' accepted')
    return rejected


if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--report',default=str(HERE/'qualification.json'));ap.add_argument('--root');ap.add_argument('--gate',action='store_true');ap.add_argument('--mutations',action='store_true');a=ap.parse_args()
    q=json.loads(Path(a.report).read_bytes())
    if a.gate:result=gate(q)
    else:
        result=audit(q,a.root)
        if a.mutations:
            need(q['publication']['disk_mutation_rejected'] is True,'actual disk mutation control omitted')
            result['independent_mutations_rejected']=mutations(q)
    print(raw(result).decode(),end='')
