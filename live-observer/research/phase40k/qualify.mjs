import assert from 'node:assert/strict';
import {readFileSync,writeFileSync} from 'node:fs';
import {canonical,hex} from '../phase40h/scitt.mjs';
import {makeRole,rolePublic,pair,checkPair} from '../phase40j/hybrid.mjs';
import {SCOPE,STRATA,PIN_39D,PIN_40J,CHECKPOINT,BOUNDARY,sha,validate,structural,diversity,voteBody,admit} from './quorum.mjs';
const here=new URL('./',import.meta.url);
const privateKeys=Array.from({length:9},(_,i)=>makeRole('40K-w'+i,true));
const pubs=privateKeys.map(r=>{const p=rolePublic(r);return {ed:hex(p.ed),pq:hex(p.pq)}});
const wid=i=>'w'+i;
function base(n,q,offline=[],qInd=q,budget=1){
 const roots=[],roster=[],math='CRYPTO_MATH:common-hybrid-security-assumption';
 roots.push({id:math,stratum:'CRYPTO_MATH',eligible:false});
 for(let i=0;i<n;i++){
  const ids=[math];for(const s of STRATA.slice(0,6)){const id=s+':'+wid(i);roots.push({id,stratum:s,eligible:true});ids.push(id)}
  roster.push({id:wid(i),roots:ids.sort(),available:!offline.includes(i),unknown_dependencies:false,keys:pubs[i]})
 }
 return {schema:'ailee-40k-config-v1',scope:SCOPE,roster,roots,reductions:[],prior_roots:[],budget,q,min_independent_votes:qInd,epoch:2,now_ms:1500,expires_ms:1600}
}
function share(config,stratum,name,indices,eligible=true){
 const id=stratum+':'+name;config.roots.push({id,stratum,eligible});
 for(const i of indices){const w=config.roster[i];w.roots=w.roots.filter(r=>!r.startsWith(stratum+':'));w.roots.push(id);w.roots.sort()}
 return config
}
function vote(c,i,checkpoint=CHECKPOINT,epoch=c.epoch){
 const id=wid(i),payload=canonical(voteBody(c,id,checkpoint,epoch));
 return {witness_id:id,pair:pair(privateKeys[i],'witness',payload,epoch,'witness-quorum-vote')}
}
const serialize=vs=>vs.map(v=>({witness_id:v.witness_id,pair:v.pair.map(hex)}));
function votes(c,indices){return indices.map(i=>vote(c,i))}
const cases=[];
function scenario(name,c,indices,expected){
 const v=votes(c,indices),out=admit(c,v,CHECKPOINT,c.epoch,c.now_ms);
 assert.equal(out.verdict,expected,name);cases.push({name,config:c,votes:serialize(v),expected_checkpoint:CHECKPOINT,result:out});
 console.log(name,out.verdict,out.analysis.max_compromised,out.analysis.max_withholding_loss,out.analysis.uniform_q_min,out.analysis.uniform_q_max);
 return {c,v,out}
}
const clean=scenario('declared_independent_eligible_roots_with_one_offline',base(7,5,[6]),[0,1,2,3,4],'QUALIFIED_LOCAL_CHECKPOINT_EVIDENCE_ONLY');
const shared=scenario('distinct_keys_shared_administrator',share(base(7,5,[6]),'ADMINISTRATOR','shared',[0,1,2]),[0,1,2,3,4,5],'HOLD_STRUCTURAL_THRESHOLD');
let non=base(9,6,[8],5);share(non,'ADMINISTRATOR','ab',[0,1]);share(non,'SIGNING_SYSTEM','bc',[1,2]);
const nonres=scenario('nontransitive_eligible_root_overlap',non,[0,1,2,3,4,5],'QUALIFIED_LOCAL_CHECKPOINT_EVIDENCE_ONLY');
assert.equal(diversity(non,['w0','w1','w2']).eligible_blast_mis.size,2);
scenario('tight_n5_c1_f1_equality',base(5,3,[4]),[0,1,2,3],'HOLD_STRUCTURAL_THRESHOLD');
let varied=base(8,5,[6,7],4);share(varied,'ADMINISTRATOR','offline-pair',[6,7]);
const vres=scenario('pointwise_feasible_but_no_uniform_q',varied,[0,1,2,3,4,5],'HOLD_STRUCTURAL_THRESHOLD');
assert.equal(vres.out.analysis.each_scenario_has_feasible_q,true);assert.equal(vres.out.analysis.uniform_threshold_exists,false);
let unknown=base(7,5,[6]);unknown.roster[3].unknown_dependencies=true;
scenario('unknown_dependency_surface',unknown,[0,1,2,3,4,5],'HOLD_UNKNOWN_DEPENDENCIES');
let collision=base(7,5,[6]);share(collision,'ADMINISTRATOR','acme',[0]);share(collision,'RECOVERY_AUTHORITY','acme',[1]);
scenario('same_name_different_strata_explicitly_distinct',collision,[0,1,2,3,4],'QUALIFIED_LOCAL_CHECKPOINT_EVIDENCE_ONLY');
let math=base(7,5,[6]);math.roots.find(r=>r.stratum==='CRYPTO_MATH').eligible=true;
scenario('common_hybrid_math_root_admitted_as_adversarial',math,[0,1,2,3,4,5],'HOLD_STRUCTURAL_THRESHOLD');
let reduction=base(7,5,[6]);share(reduction,'CRYPTO_MATH','a',[0],true);share(reduction,'CRYPTO_MATH','b',[1,2],false);reduction.reductions.push(['CRYPTO_MATH:a','CRYPTO_MATH:b']);
scenario('directed_crypto_math_reduction_blast',reduction,[0,1,2,3,4,5],'HOLD_STRUCTURAL_THRESHOLD');
let prev=base(9,6,[],5);prev.prior_roots=['ADMINISTRATOR:w0'];
scenario('prior_compromise_plus_one_root',prev,[1,2,3,4,5,6],'QUALIFIED_LOCAL_CHECKPOINT_EVIDENCE_ONLY');
scenario('feasible_topology_configured_q_too_low',base(7,4,[6],4),[0,1,2,3,4],'HOLD_STRUCTURAL_THRESHOLD');
scenario('feasible_topology_configured_q_too_high',base(7,6,[6],5),[0,1,2,3,4,5],'HOLD_STRUCTURAL_THRESHOLD');
let div=base(9,6,[],5);share(div,'KEY_STORE','pair01',[0,1]);share(div,'INFRASTRUCTURE','pair23',[2,3]);
scenario('quorum_count_passes_but_voter_diversity_fails',div,[0,1,2,3,4,5],'HOLD_INSUFFICIENT_DIVERSE_VOTES');
scenario('insufficient_current_distinct_votes',base(7,5,[6]),[0,1,2,3],'HOLD_INSUFFICIENT_DISTINCT_VOTES');
let backup=base(7,5,[6]);share(backup,'INFRASTRUCTURE','shared-checkpoint-storage',[0,1,2,3,4,5]);
scenario('shared_checkpoint_storage_blast',backup,[0,1,2,3,4,5],'HOLD_STRUCTURAL_THRESHOLD');
scenario('two_root_budget_exact_enumeration',base(9,6,[8],6,2),[0,1,2,3,4,5],'QUALIFIED_LOCAL_CHECKPOINT_EVIDENCE_ONLY');
// Same-index split-view witness intersection control: actual two sets of hybrid signatures.
let split=base(8,5,[],4);share(split,'ADMINISTRATOR','shared-intersection',[0,1]);
const s1=[0,1,2,3,4],s2=[0,1,5,6,7],alt=sha({scope:SCOPE,kind:'hypothetical-conflicting-checkpoint'});
const a=votes(split,s1),b=s2.map(i=>vote(split,i,alt));
assert.equal(admit(split,a,CHECKPOINT,2,1500).verdict,'HOLD_STRUCTURAL_THRESHOLD');
for(const v of b){
 const i=Number(v.witness_id.slice(1));const role=rolePublic(privateKeys[i]);
 assert.equal(checkPair(v.pair,role,'witness',canonical(voteBody(split,v.witness_id,alt,2)),2,'witness-quorum-vote').hybrid_admitted,true)
}
assert.throws(()=>admit(split,b,CHECKPOINT,2,1500));
const intersection=s1.filter(i=>s2.includes(i)).map(wid);assert.deepEqual(intersection,['w0','w1']);
const splitView={config:split,checkpoint_a:CHECKPOINT,checkpoint_b:alt,quorum_a:serialize(a),quorum_b:serialize(b),
 shared_intersection:intersection,capturing_root:'ADMINISTRATOR:shared-intersection',structural_result:structural(split),
 verdict:'HOLD_STRUCTURAL_INTERSECTION_AND_UNEXPECTED_CHECKPOINT'};
const mutations=[];
function reject(name,fn){assert.throws(fn,name);mutations.push({name,observed:'REJECTED_NO_AUTHORITY'})}
function change(name,mutate){const c=structuredClone(clean.c);mutate(c);reject(name,()=>admit(c,clean.v,CHECKPOINT,c.epoch,c.now_ms))}
change('missing_stratum_metadata',c=>c.roster[0].roots=c.roster[0].roots.filter(x=>!x.startsWith('KEY_STORE:')));
change('absent_root_reference',c=>{c.roster[0].roots.push('KEY_STORE:unknown');c.roster[0].roots.sort()});
change('duplicate_underlying_ed_key',c=>c.roster[1].keys.ed=c.roster[0].keys.ed);
change('duplicate_underlying_pq_key',c=>c.roster[1].keys.pq=c.roster[0].keys.pq);
change('duplicate_witness_id',c=>c.roster[1].id=c.roster[0].id);
change('root_stratum_name_mismatch',c=>c.roots[1].stratum='KEY_STORE');
change('undeclared_cross_stratum_reduction',c=>c.reductions.push(['ADMINISTRATOR:w0','KEY_STORE:w1']));
change('root_budget_beyond_bounded_domain',c=>c.budget=3);
change('config_changed_root_after_vote',c=>share(c,'INFRASTRUCTURE','revealed-common',[0,1,2,3]));
change('malformed_key_hex_alias',c=>c.roster[0].keys.pq+='zz');
reject('duplicate_witness_vote',()=>admit(clean.c,[...clean.v.slice(0,4),clean.v[0]],CHECKPOINT,2,1500));
reject('missing_pq_half_of_vote',()=>admit(clean.c,[{...clean.v[0],pair:clean.v[0].pair.slice(0,1)},...clean.v.slice(1)],CHECKPOINT,2,1500));
const negativeVotes={unavailable:vote(clean.c,6),wrongCheckpoint:vote(clean.c,0,alt),wrongEpoch:vote(clean.c,0,CHECKPOINT,1)};
reject('unavailable_witness_vote',()=>admit(clean.c,[negativeVotes.unavailable,...clean.v.slice(1)],CHECKPOINT,2,1500));
reject('signed_wrong_checkpoint',()=>admit(clean.c,[negativeVotes.wrongCheckpoint,...clean.v.slice(1)],CHECKPOINT,2,1500));
reject('signed_wrong_epoch',()=>admit(clean.c,[negativeVotes.wrongEpoch,...clean.v.slice(1)],CHECKPOINT,2,1500));
reject('exact_expiry',()=>admit(clean.c,clean.v,CHECKPOINT,2,1600));
let tuples=0;for(let n=1;n<=10;n++)for(let c=0;c<=n;c++)for(let f=0;f<=n-c;f++){
 const found=Array.from({length:n},(_,i)=>i+1).some(q=>c<q&&q+c+f<=n&&n+c<2*q);
 assert.equal(found,3*c+2*f<n);tuples++
}
const q={schema:'ailee-40k-qualification-v1',scope:SCOPE,source_39d_sha256:PIN_39D,source_40j_sha256:PIN_40J,
 key_scope:'PUBLIC_FIXTURE_KEYS_SYNTHETIC_DECLARED_TOPOLOGIES_ONLY',cases,split_view:splitView,mutations,negative_votes:Object.fromEntries(Object.entries(negativeVotes).map(([k,v])=>[k,serialize([v])[0]])),tuple_equivalence_checks:tuples,
 counts:{synthetic_cases:cases.length,qualified_local:cases.filter(x=>x.result.verdict==='QUALIFIED_LOCAL_CHECKPOINT_EVIDENCE_ONLY').length,
 held:cases.filter(x=>x.result.verdict.startsWith('HOLD_')).length,invalid_attempts_rejected:mutations.length},
 boundary:BOUNDARY,limits:{single_host:true,actual_independent_witness_nodes:0,undeclared_hidden_roots_detectable:false,threshold_is_not_deployment_assurance:true}};
const data=canonical(q),out=new URL('qualification.json',here);
if(process.argv.includes('--check'))assert.deepEqual(data,readFileSync(out));else writeFileSync(out,data);
console.log(JSON.stringify(q.counts),tuples);
