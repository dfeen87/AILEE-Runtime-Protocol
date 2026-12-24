import {readFileSync} from 'node:fs';
import {canonical,H,hex} from '../phase40h/scitt.mjs';
import {ED,PQ,inspectKey,checkPair} from '../phase40j/hybrid.mjs';
const need=(x,m)=>{if(!x)throw Error(m)};
export const SCOPE='OFFLINE_DECLARED_STRATA_HYBRID_WITNESS_QUORUM_ONLY';
export const STRATA=['ADMINISTRATOR','SIGNING_SYSTEM','KEY_STORE','INFRASTRUCTURE','RECOVERY_AUTHORITY','POLICY_CONTROL','CRYPTO_MATH'];
export const PIN_39D='2a92af4d64fd06d163725c8d2c5399fb688dabfd3dafc851cf787b51baa9d0c4';
export const PIN_40J='3f33b8b5f02a83ddca7f3bbf4a88dcdb2fe23e1c8b7b37613c6e6b9b969f7652';
export const sha=x=>hex(H(canonical(x)));
const doc=readFileSync(new URL('../../../docs/v39/MATHEMATICAL_ANALYSIS_V39.md',import.meta.url));
need(hex(H(doc))===PIN_39D,'39D source changed');
const prior=readFileSync(new URL('../phase40j/qualification.json',import.meta.url));
need(hex(H(prior))===PIN_40J,'40J source changed');
export const CHECKPOINT=JSON.parse(prior).fixture.witness_claims[1].checkpoint_sha256;
export const BOUNDARY={external_execution_authorized:false,production_witness_independence_verified:false,bitcoin_settlement:false,physical_execution_attested:false,vcp_authorized:false};
const exact=(a,b)=>canonical(a).equals(canonical(b));
const keys=(o,fields)=>o&&Object.keys(o).sort().join(',')===fields.split(',').sort().join(',');
const id=x=>typeof x==='string'&&/^[A-Za-z0-9:_-]{1,100}$/.test(x);
const orderedUnique=items=>Array.isArray(items)&&items.every(id)&&new Set(items).size===items.length&&exact(items,[...items].sort());
export function validate(config){
 need(keys(config,'schema,scope,roster,roots,reductions,prior_roots,budget,q,min_independent_votes,epoch,now_ms,expires_ms')&&config.schema==='ailee-40k-config-v1'&&config.scope===SCOPE,'config schema');
 need(Array.isArray(config.roster)&&config.roster.length>=1&&config.roster.length<=10&&Array.isArray(config.roots)&&config.roots.length<=80,'bounded roster/root count');
 const n=config.roster.length;need(Number.isInteger(config.q)&&config.q>=1&&config.q<=n&&Number.isInteger(config.min_independent_votes)&&config.min_independent_votes>=1&&config.min_independent_votes<=config.q&&Number.isInteger(config.budget)&&config.budget>=0&&config.budget<=2,'threshold or budget');
 need(Number.isSafeInteger(config.epoch)&&config.epoch>=1&&Number.isSafeInteger(config.now_ms)&&config.now_ms>=0&&Number.isSafeInteger(config.expires_ms)&&config.now_ms<config.expires_ms,'logical epoch/window');
 const rs=new Map();for(const r of config.roots){need(keys(r,'id,stratum,eligible')&&id(r.id)&&STRATA.includes(r.stratum)&&r.id.startsWith(r.stratum+':')&&typeof r.eligible==='boolean'&&!rs.has(r.id),'root declaration');rs.set(r.id,r)}
 const seenIds=new Set(),seenEd=new Set(),seenPq=new Set();
 for(const w of config.roster){
  need(keys(w,'id,roots,available,unknown_dependencies,keys')&&id(w.id)&&!seenIds.has(w.id)&&typeof w.available==='boolean'&&typeof w.unknown_dependencies==='boolean'&&orderedUnique(w.roots)&&keys(w.keys,'ed,pq'),'witness declaration');
  seenIds.add(w.id);need(typeof w.keys.ed==='string'&&typeof w.keys.pq==='string'&&/^(?:[0-9a-f]{2})+$/.test(w.keys.ed)&&/^(?:[0-9a-f]{2})+$/.test(w.keys.pq),'malformed public key hex');need(w.roots.every(r=>rs.has(r))&&STRATA.every(s=>w.roots.some(r=>rs.get(r).stratum===s)),'missing root or stratum');
  const ed=inspectKey(Buffer.from(w.keys.ed,'hex'),ED),pq=inspectKey(Buffer.from(w.keys.pq,'hex'),PQ);
  need(!seenEd.has(hex(ed.pub))&&!seenPq.has(hex(pq.pub)),'duplicate underlying public key');
  seenEd.add(hex(ed.pub));seenPq.add(hex(pq.pub))
 }
 need(orderedUnique(config.prior_roots)&&config.prior_roots.every(r=>rs.has(r)),'invalid prior compromise roots');
 need(Array.isArray(config.reductions)&&config.reductions.length<=80,'reduction bound');
 const es=new Set();for(const e of config.reductions){
  need(Array.isArray(e)&&e.length===2&&e.every(r=>rs.get(r)?.stratum==='CRYPTO_MATH')&&e[0]!==e[1]&&!es.has(JSON.stringify(e)),'invalid directed math reduction');es.add(JSON.stringify(e))
 }
 return true
}
function* choose(xs,k,start=0,prefix=[]){
 if(k===0){yield prefix;return}
 for(let i=start;i<=xs.length-k;i++)yield*choose(xs,k-1,i+1,[...prefix,xs[i]])
}
function* subsets(xs,k){for(let i=0;i<=k;i++)yield*choose(xs,i)}
function closure(initial,reductions){
 const r=new Set(initial);let change=true;while(change){change=false;for(const [a,b] of reductions)if(r.has(a)&&!r.has(b)){r.add(b);change=true}}
 return r
}
// Exact independent sets in declared direct overlap and modeled single-root blast overlap.
// Neither is substituted for n in the uniform threshold theorem.
export function diversity(config,ids){
 const roster=config.roster.filter(w=>ids.includes(w.id)),n=roster.length;
 const blasts=config.roots.filter(r=>r.eligible||config.prior_roots.includes(r.id)).map(r=>{
  const hit=closure([r.id],config.reductions);return new Set(roster.filter(w=>w.roots.some(x=>hit.has(x))).map(w=>w.id));
 });
 const shared=(a,b)=>a.roots.some(r=>b.roots.includes(r));
 const eligibleOverlap=(a,b)=>blasts.some(x=>x.has(a.id)&&x.has(b.id));
 function mis(conflict){
  let best=[];for(let mask=0;mask<(1<<n);mask++){
   const selected=roster.filter((_,i)=>mask&(1<<i));if(selected.length<=best.length)continue;
   if(selected.every((a,j)=>selected.slice(j+1).every(b=>!conflict(a,b))))best=selected.map(w=>w.id)
  }return {size:best.length,witness_ids:best}
 }
 return {per_stratum_distinct_roots:Object.fromEntries(STRATA.map(s=>[s,new Set(roster.flatMap(w=>w.roots.filter(r=>r.startsWith(s+':')))).size])),
  all_declared_direct_mis:mis(shared),eligible_blast_mis:mis(eligibleOverlap),max_single_root_coverage:Math.max(0,...blasts.map(x=>x.size))};
}
export function structural(config){
 validate(config);const n=config.roster.length,q=config.q,eligible=config.roots.filter(r=>r.eligible&&!config.prior_roots.includes(r.id)).map(r=>r.id).sort();
 let maxC=-1,maxLoss=-1,maxScore=-1,compWitness,lossWitness,scoreWitness,sets=0;
 for(const initial of subsets(eligible,config.budget)){
  const hit=closure([...config.prior_roots,...initial],config.reductions);
  const compromised=config.roster.filter(w=>w.roots.some(r=>hit.has(r))).map(w=>w.id);
  const honestOffline=config.roster.filter(w=>!w.available&&!compromised.includes(w.id)).map(w=>w.id);
  const c=compromised.length,f=honestOffline.length,loss=c+f,score=3*c+2*f;
  const evidence={additional_roots:initial,compromised,honest_offline:honestOffline,c,f};sets++;
  if(c>maxC){maxC=c;compWitness=evidence}
  if(loss>maxLoss){maxLoss=loss;lossWitness=evidence}
  if(score>maxScore){maxScore=score;scoreWitness=evidence}
 }
 // A fixed q must satisfy EVERY admissible set; the maxima can arise in different sets.
 const qMin=Math.max(maxC+1,Math.floor((n+maxC)/2)+1),qMax=n-maxLoss;
 const unknown=config.roster.filter(w=>w.unknown_dependencies).map(w=>w.id);
 const availableDiversity=diversity(config,config.roster.filter(w=>w.available).map(w=>w.id));
 return {n,configured_q:q,fault_sets_evaluated:sets,max_compromised:maxC,max_withholding_loss:maxLoss,max_pointwise_3c2f:maxScore,
  worst_compromise:compWitness,worst_liveness:lossWitness,worst_pointwise:scoreWitness,
  each_scenario_has_feasible_q:maxScore<n,uniform_threshold_exists:qMin<=qMax,uniform_q_min:qMin,uniform_q_max:qMax,
  robust_common_threshold_bound:maxC+2*maxLoss<n,
  configured_exclusion:q>maxC,configured_liveness:q<=qMax,configured_honest_intersection:n+maxC<2*q,
  unknown_dependencies:unknown,available_diversity:availableDiversity,min_independent_votes:config.min_independent_votes,structurally_eligible:unknown.length===0&&q>=qMin&&q<=qMax&&availableDiversity.eligible_blast_mis.size>=config.min_independent_votes};
}
export function voteBody(config,witnessId,checkpoint=CHECKPOINT,epoch=config.epoch){
 return {schema:'ailee-40k-hybrid-witness-vote-v1',scope:SCOPE,operation:'QUALIFY_LOCAL_CHECKPOINT_EVIDENCE_ONLY',
  config_sha256:sha(config),source_40j_sha256:PIN_40J,checkpoint_sha256:checkpoint,witness_id:witnessId,epoch,
  expires_ms:config.expires_ms,boundary:BOUNDARY}
}
export function admit(config,votes,expectedCheckpoint,epoch,now){
 validate(config);
 need(expectedCheckpoint===CHECKPOINT&&epoch===config.epoch&&Number.isSafeInteger(now)&&now>=config.now_ms&&now<config.expires_ms,'trusted checkpoint/epoch/window mismatch');
 need(Array.isArray(votes)&&votes.length<=config.roster.length,'vote inventory bound');
 const analysis=structural(config);let valid=0;const seen=new Set();
 for(const vote of votes){
  need(keys(vote,'witness_id,pair')&&id(vote.witness_id)&&!seen.has(vote.witness_id),'duplicate or invalid witness vote');
  seen.add(vote.witness_id);const w=config.roster.find(w=>w.id===vote.witness_id);
  need(w&&w.available,'unknown or unavailable witness');
  const role={ed:Buffer.from(w.keys.ed,'hex'),pq:Buffer.from(w.keys.pq,'hex')};
  const result=checkPair(vote.pair,role,'witness',canonical(voteBody(config,w.id,expectedCheckpoint,epoch)),epoch,'witness-quorum-vote');
  need(result.hybrid_admitted&&!result.authorization_granted,'invalid or stripped hybrid vote');valid++;
 }
 const voteDiversity=diversity(config,[...seen]);
 let verdict;
 if(analysis.unknown_dependencies.length)verdict='HOLD_UNKNOWN_DEPENDENCIES';
 else if(!analysis.structurally_eligible)verdict='HOLD_STRUCTURAL_THRESHOLD';
 else if(valid<config.q)verdict='HOLD_INSUFFICIENT_DISTINCT_VOTES';
 else if(voteDiversity.eligible_blast_mis.size<config.min_independent_votes)verdict='HOLD_INSUFFICIENT_DIVERSE_VOTES';
 else verdict='QUALIFIED_LOCAL_CHECKPOINT_EVIDENCE_ONLY';
 return {analysis,verified_distinct_hybrid_votes:valid,vote_diversity:voteDiversity,verdict,boundary:BOUNDARY}
}
