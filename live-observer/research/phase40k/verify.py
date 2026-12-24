"""Independent exact set-enumeration and Python/OpenSSL hybrid verification for 40K."""
import copy
import importlib.util
import itertools
import json
from pathlib import Path
import re
from collections import deque
from cryptography.hazmat.primitives.asymmetric import ed25519,mldsa

HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('independent_40j',HERE.parent/'phase40j'/'verify.py');j=importlib.util.module_from_spec(spec);spec.loader.exec_module(j)
raw,H,sha,need,exact,key,pair_check=j.raw,j.H,j.sha,j.need,j.exact,j.key,j.pair_check
SCOPE='OFFLINE_DECLARED_STRATA_HYBRID_WITNESS_QUORUM_ONLY'
STRATA=['ADMINISTRATOR','SIGNING_SYSTEM','KEY_STORE','INFRASTRUCTURE','RECOVERY_AUTHORITY','POLICY_CONTROL','CRYPTO_MATH']
PIN_39D='2a92af4d64fd06d163725c8d2c5399fb688dabfd3dafc851cf787b51baa9d0c4'
PIN_40J='3f33b8b5f02a83ddca7f3bbf4a88dcdb2fe23e1c8b7b37613c6e6b9b969f7652'
doc=(HERE.parents[2]/'docs/v39/MATHEMATICAL_ANALYSIS_V39.md').read_bytes();need(H(doc).hex()==PIN_39D,'39D pin')
prior=(HERE.parent/'phase40j'/'qualification.json').read_bytes();need(H(prior).hex()==PIN_40J,'40J pin')
CHECKPOINT=json.loads(prior)['fixture']['witness_claims'][1]['checkpoint_sha256']
BOUNDARY=dict(external_execution_authorized=False,production_witness_independence_verified=False,bitcoin_settlement=False,physical_execution_attested=False,vcp_authorized=False)
def shape(v,fields):return type(v) is dict and set(v)==set(fields.split(','))
def ident(v):return type(v) is str and re.fullmatch('[A-Za-z0-9:_-]{1,100}',v) is not None
def ordered(v):return type(v) is list and all(ident(x) for x in v) and v==sorted(set(v))
def integer(v,lo,hi):return type(v) is int and lo<=v<=hi
def decode_keys(keys):
    need(shape(keys,'ed,pq') and all(type(x) is str and re.fullmatch('(?:[0-9a-f]{2})+',x) for x in keys.values()),'bad key encoding')
    return {k:bytes.fromhex(v) for k,v in keys.items()}
def validate(c):
    need(shape(c,'schema,scope,roster,roots,reductions,prior_roots,budget,q,min_independent_votes,epoch,now_ms,expires_ms')
         and c['schema']=='ailee-40k-config-v1' and c['scope']==SCOPE,'config shape')
    need(type(c['roster']) is list and 1<=len(c['roster'])<=10 and type(c['roots']) is list and len(c['roots'])<=80,'roster/root bound')
    n=len(c['roster']);need(integer(c['q'],1,n) and integer(c['min_independent_votes'],1,c['q']) and integer(c['budget'],0,2),'bounds')
    need(integer(c['epoch'],1,2**53-1) and integer(c['now_ms'],0,2**53-1) and integer(c['expires_ms'],c['now_ms']+1,2**53-1),'epoch/window')
    roots={}
    for r in c['roots']:
        need(shape(r,'id,stratum,eligible') and ident(r['id']) and r['stratum'] in STRATA
             and r['id'].startswith(r['stratum']+':') and type(r['eligible']) is bool and r['id'] not in roots,'root declaration')
        roots[r['id']]=r
    eds,pqs,ids=set(),set(),set()
    for w in c['roster']:
        need(shape(w,'id,roots,available,unknown_dependencies,keys') and ident(w['id']) and w['id'] not in ids
             and type(w['available']) is bool and type(w['unknown_dependencies']) is bool and ordered(w['roots']),'witness declaration')
        ids.add(w['id']);need(all(r in roots for r in w['roots']) and {roots[r]['stratum'] for r in w['roots']}==set(STRATA),'missing root/stratum')
        k=decode_keys(w['keys']);ed,_=key(k['ed'],j.ED);pq,_=key(k['pq'],j.PQ)
        need(ed not in eds and pq not in pqs,'duplicate underlying public key');eds.add(ed);pqs.add(pq)
        er='AILEE-40H-PUBLIC-TEST-KEY:40J-40K-'+w['id'];pr='AILEE-40J-PUBLIC-FIXTURE-PQ:40K-'+w['id']
        need(ed25519.Ed25519PrivateKey.from_private_bytes(H(er.encode())).public_key().public_bytes_raw()==ed and mldsa.MLDSA65PrivateKey.from_seed_bytes(H(pr.encode())).public_key().public_bytes_raw()==pq,'fixture key not independently derived')
    need(ordered(c['prior_roots']) and all(r in roots for r in c['prior_roots']),'prior root declaration')
    need(type(c['reductions']) is list and len(c['reductions'])<=80,'edge bound')
    edges=set()
    for e in c['reductions']:
        need(type(e) is list and len(e)==2 and e[0]!=e[1] and all(x in roots and roots[x]['stratum']=='CRYPTO_MATH' for x in e) and tuple(e) not in edges,'math reduction')
        edges.add(tuple(e))
def blast(c,seeds,roster=None):
    adj={}
    for a,b in c['reductions']:adj.setdefault(a,[]).append(b)
    reached=set(seeds);pending=deque(seeds)
    while pending:
        for nxt in adj.get(pending.popleft(),[]):
            if nxt not in reached:pending.append(nxt);reached.add(nxt)
    return [w['id'] for w in (roster if roster is not None else c['roster']) if reached.intersection(w['roots'])]
def diversity(c,ids):
    roster=[w for w in c['roster'] if w['id'] in ids];n=len(roster)
    blasts=[set(blast(c,[r['id']],roster)) for r in c['roots'] if r['eligible'] or r['id'] in c['prior_roots']]
    def direct(a,b):return bool(set(a['roots']).intersection(b['roots']))
    def eligible(a,b):return any({a['id'],b['id']}<=x for x in blasts)
    def mis(conflict):
        # Descending combinations, not JS bitmask enumeration. Tie resolved by
        # smallest bit-index encoding, preserving canonical witness order.
        for size in range(n,-1,-1):
            valid=[]
            for combo in itertools.combinations(range(n),size):
                if all(not conflict(roster[a],roster[b]) for a,b in itertools.combinations(combo,2)):valid.append(combo)
            if valid:
                best=min(valid,key=lambda v:sum(2**i for i in v))
                return dict(size=size,witness_ids=[roster[i]['id'] for i in best])
    return dict(per_stratum_distinct_roots={s:len({r for w in roster for r in w['roots'] if r.startswith(s+':')}) for s in STRATA},
                all_declared_direct_mis=mis(direct),eligible_blast_mis=mis(eligible),max_single_root_coverage=max([0]+[len(x) for x in blasts]))
def structural(c):
    validate(c);n=len(c['roster']);q=c['q'];eligible=sorted(r['id'] for r in c['roots'] if r['eligible'] and r['id'] not in c['prior_roots'])
    rows=[]
    for k in range(min(c['budget'],len(eligible))+1):
        for subset in itertools.combinations(eligible,k):
            compromised=blast(c,c['prior_roots']+list(subset));offline=[w['id'] for w in c['roster'] if not w['available'] and w['id'] not in compromised]
            rows.append(dict(additional_roots=list(subset),compromised=compromised,honest_offline=offline,c=len(compromised),f=len(offline)))
    cw=max(rows,key=lambda r:r['c']);lw=max(rows,key=lambda r:r['c']+r['f']);sw=max(rows,key=lambda r:3*r['c']+2*r['f'])
    C=cw['c'];loss=lw['c']+lw['f'];score=3*sw['c']+2*sw['f'];lo=max(C+1,(n+C)//2+1);hi=n-loss
    # independent explicit fixed-threshold search over the full family of fault sets
    single=[x for x in range(1,n+1) if all(r['c']<x and x+r['c']+r['f']<=n and n+r['c']<2*x for r in rows)]
    need(single==list(range(lo,hi+1)),'closed-form vs direct uniform threshold mismatch')
    d=diversity(c,[w['id'] for w in c['roster'] if w['available']]);unknown=[w['id'] for w in c['roster'] if w['unknown_dependencies']]
    return dict(n=n,configured_q=q,fault_sets_evaluated=len(rows),max_compromised=C,max_withholding_loss=loss,max_pointwise_3c2f=score,
                worst_compromise=cw,worst_liveness=lw,worst_pointwise=sw,each_scenario_has_feasible_q=score<n,uniform_threshold_exists=bool(single),
                uniform_q_min=lo,uniform_q_max=hi,robust_common_threshold_bound=C+2*loss<n,configured_exclusion=q>C,configured_liveness=q<=hi,
                configured_honest_intersection=n+C<2*q,unknown_dependencies=unknown,available_diversity=d,min_independent_votes=c['min_independent_votes'],
                structurally_eligible=not unknown and q in single and d['eligible_blast_mis']['size']>=c['min_independent_votes'])
def vote_body(c,w,checkpoint,epoch):
    return raw(dict(schema='ailee-40k-hybrid-witness-vote-v1',scope=SCOPE,operation='QUALIFY_LOCAL_CHECKPOINT_EVIDENCE_ONLY',
                    config_sha256=sha(c),source_40j_sha256=PIN_40J,checkpoint_sha256=checkpoint,witness_id=w,epoch=epoch,expires_ms=c['expires_ms'],boundary=BOUNDARY))
def vote_valid(c,v,checkpoint,epoch):
    w=next((x for x in c['roster'] if x['id']==v['witness_id']),None);need(w is not None,'unknown witness')
    result=pair_check(list(map(bytes.fromhex,v['pair'])),decode_keys(w['keys']),'witness',vote_body(c,w['id'],checkpoint,epoch),epoch,'witness-quorum-vote')
    return result['hybrid_admitted'] and not result['authorization_granted']
def admit(c,votes,checkpoint,epoch,now):
    a=structural(c);need(checkpoint==CHECKPOINT and epoch==c['epoch'] and integer(now,c['now_ms'],c['expires_ms']-1),'current context')
    need(type(votes) is list and len(votes)<=len(c['roster']),'vote inventory')
    ids=[]
    for v in votes:
        need(shape(v,'witness_id,pair') and ident(v['witness_id']) and v['witness_id'] not in ids,'duplicate witness')
        w=next((w for w in c['roster'] if w['id']==v['witness_id']),None)
        need(w is not None and w['available'] and vote_valid(c,v,checkpoint,epoch),'ineligible/invalid hybrid vote')
        ids.append(w['id'])
    d=diversity(c,ids)
    verdict='HOLD_UNKNOWN_DEPENDENCIES' if a['unknown_dependencies'] else 'HOLD_STRUCTURAL_THRESHOLD' if not a['structurally_eligible'] else 'HOLD_INSUFFICIENT_DISTINCT_VOTES' if len(ids)<c['q'] else 'HOLD_INSUFFICIENT_DIVERSE_VOTES' if d['eligible_blast_mis']['size']<c['min_independent_votes'] else 'QUALIFIED_LOCAL_CHECKPOINT_EVIDENCE_ONLY'
    return dict(analysis=a,verified_distinct_hybrid_votes=len(ids),vote_diversity=d,verdict=verdict,boundary=BOUNDARY)
NAMES=['declared_independent_eligible_roots_with_one_offline','distinct_keys_shared_administrator','nontransitive_eligible_root_overlap','tight_n5_c1_f1_equality','pointwise_feasible_but_no_uniform_q','unknown_dependency_surface','same_name_different_strata_explicitly_distinct','common_hybrid_math_root_admitted_as_adversarial','directed_crypto_math_reduction_blast','prior_compromise_plus_one_root','feasible_topology_configured_q_too_low','feasible_topology_configured_q_too_high','quorum_count_passes_but_voter_diversity_fails','insufficient_current_distinct_votes','shared_checkpoint_storage_blast','two_root_budget_exact_enumeration']
def run():
    q=json.loads((HERE/'qualification.json').read_bytes())
    need(q['schema']=='ailee-40k-qualification-v1' and q['scope']==SCOPE and q['source_39d_sha256']==PIN_39D and q['source_40j_sha256']==PIN_40J and q['key_scope']=='PUBLIC_FIXTURE_KEYS_SYNTHETIC_DECLARED_TOPOLOGIES_ONLY','provenance')
    exact(q['boundary'],BOUNDARY,'authority boundary')
    need([x['name'] for x in q['cases']]==NAMES,'case inventory')
    reports=[];total_votes=0
    for case in q['cases']:
        c=case['config'];r=admit(c,case['votes'],case['expected_checkpoint'],c['epoch'],c['now_ms'])
        exact(case['result'],r,case['name']+' independent mismatch');reports.append(r);total_votes+=len(case['votes'])
    need(reports[1]['analysis']['max_compromised']==3 and reports[1]['verified_distinct_hybrid_votes']==6,'nominal shared root')
    need(diversity(q['cases'][2]['config'],['w0','w1','w2'])['eligible_blast_mis']['size']==2,'nontransitive overlap')
    need(reports[4]['analysis']['each_scenario_has_feasible_q'] is True and reports[4]['analysis']['uniform_threshold_exists'] is False
         and reports[4]['analysis']['uniform_q_min']==6 and reports[4]['analysis']['uniform_q_max']==5,'different maxima counterexample')
    s=q['split_view'];c=s['config'];a=structural(c);exact(s['structural_result'],a,'split view structural analysis')
    need(s['checkpoint_a']==CHECKPOINT and s['checkpoint_b']!=CHECKPOINT and len(s['quorum_a'])==len(s['quorum_b'])==c['q'],'split view context')
    for field,cp in [('quorum_a',s['checkpoint_a']),('quorum_b',s['checkpoint_b'])]:
        need(all(vote_valid(c,v,cp,c['epoch']) for v in s[field]),'invalid split-view signature')
        total_votes+=len(s[field])
    ix=sorted(set(v['witness_id'] for v in s['quorum_a']).intersection(v['witness_id'] for v in s['quorum_b']))
    need(ix==s['shared_intersection']==['w0','w1'] and set(ix)<=set(blast(c,[s['capturing_root']])) and not a['configured_honest_intersection']
         and s['verdict']=='HOLD_STRUCTURAL_INTERSECTION_AND_UNEXPECTED_CHECKPOINT','split view not contained by declared root')
    base=q['cases'][0];c=base['config'];v=base['votes'];neg=[]
    def reject(name,fn):
        try:fn()
        except (ValueError,KeyError,TypeError,IndexError):neg.append(dict(name=name,observed='REJECTED_NO_AUTHORITY'))
        else:raise AssertionError(name+' accepted')
    def change(name,fn):
        x=copy.deepcopy(c);fn(x);reject(name,lambda:admit(x,v,CHECKPOINT,x['epoch'],x['now_ms']))
    change('missing_stratum_metadata',lambda x:x['roster'][0].update(roots=[r for r in x['roster'][0]['roots'] if not r.startswith('KEY_STORE:')]))
    change('absent_root_reference',lambda x:x['roster'][0].update(roots=sorted(x['roster'][0]['roots']+['KEY_STORE:unknown'])))
    change('duplicate_underlying_ed_key',lambda x:x['roster'][1]['keys'].update(ed=x['roster'][0]['keys']['ed']))
    change('duplicate_underlying_pq_key',lambda x:x['roster'][1]['keys'].update(pq=x['roster'][0]['keys']['pq']))
    change('duplicate_witness_id',lambda x:x['roster'][1].update(id=x['roster'][0]['id']))
    change('root_stratum_name_mismatch',lambda x:x['roots'][1].update(stratum='KEY_STORE'))
    change('undeclared_cross_stratum_reduction',lambda x:x['reductions'].append(['ADMINISTRATOR:w0','KEY_STORE:w1']))
    change('root_budget_beyond_bounded_domain',lambda x:x.update(budget=3))
    def shared_update(x):
        r='INFRASTRUCTURE:revealed-common';x['roots'].append(dict(id=r,stratum='INFRASTRUCTURE',eligible=True))
        for w in x['roster'][:4]:w['roots']=sorted([z for z in w['roots'] if not z.startswith('INFRASTRUCTURE:')]+[r])
    change('config_changed_root_after_vote',shared_update)
    change('malformed_key_hex_alias',lambda x:x['roster'][0]['keys'].update(pq=x['roster'][0]['keys']['pq']+'zz'))
    reject('duplicate_witness_vote',lambda:admit(c,v[:4]+[v[0]],CHECKPOINT,2,1500))
    reject('missing_pq_half_of_vote',lambda:admit(c,[{**v[0],'pair':v[0]['pair'][:1]}]+v[1:],CHECKPOINT,2,1500))
    nv=q['negative_votes']
    for name,field,cp,ep in [('unavailable_witness_vote','unavailable',CHECKPOINT,2),('signed_wrong_checkpoint','wrongCheckpoint',s['checkpoint_b'],2),('signed_wrong_epoch','wrongEpoch',CHECKPOINT,1)]:
        need(vote_valid(c,nv[field],cp,ep),'negative vote not actually signed and valid in alternate context');total_votes+=1
        reject(name,lambda:admit(c,[nv[field]]+v[1:],CHECKPOINT,2,1500))
    reject('exact_expiry',lambda:admit(c,v,CHECKPOINT,2,1600))
    exact(q['mutations'],neg,'mutation inventory')
    tuples=0
    for n in range(1,11):
        for c0 in range(n+1):
            for f in range(n-c0+1):
                need(any(c0<t and t+c0+f<=n and n+c0<2*t for t in range(1,n+1))==(3*c0+2*f<n),'tuple equivalence');tuples+=1
    need(q['tuple_equivalence_checks']==tuples,'tuple denominator')
    counts=dict(synthetic_cases=len(reports),qualified_local=sum(r['verdict']=='QUALIFIED_LOCAL_CHECKPOINT_EVIDENCE_ONLY' for r in reports),held=sum(r['verdict'].startswith('HOLD_') for r in reports),invalid_attempts_rejected=len(neg))
    exact(q['counts'],counts,'case counts')
    exact(q['limits'],dict(single_host=True,actual_independent_witness_nodes=0,undeclared_hidden_roots_detectable=False,threshold_is_not_deployment_assurance=True),'limits')
    return dict(schema='ailee-40k-independent-replay-v1',scope=SCOPE,**counts,independent_fault_sets=sum(r['analysis']['fault_sets_evaluated'] for r in reports)+a['fault_sets_evaluated'],tuple_equivalence_checks=tuples,
                verified_archived_hybrid_votes=total_votes,verified_ed_signatures=total_votes,verified_mldsa65_signatures=total_votes,
                split_view_signed_quorums=2,split_view_capture_root=s['capturing_root'],different_worst_case_uniform_q_impossible=True)
if __name__=='__main__':print(raw(run()).decode(),end='')
