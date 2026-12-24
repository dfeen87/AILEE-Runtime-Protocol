// 41C.1 restricted round-bound adapter; 40K policy primitives remain unchanged.
import {canonical,H,hex} from '../phase40h/scitt.mjs';
import {pair,checkPair} from '../phase40j/hybrid.mjs';
import {validate,structural,diversity,voteBody,BOUNDARY} from '../phase40k/quorum.mjs';
import {configs,need,checkpointHash} from './wire.mjs';
export const ROUND_BUDGET_MS=1500;
export const targeted=structuredClone(configs.clean);
targeted.roster[6].available=true;
targeted.roster[1].roots=targeted.roster[1].roots.map(r=>r==='ADMINISTRATOR:w1'?'ADMINISTRATOR:w0':r).sort();
export const roundConfigs={clean:configs.clean,targeted};
export const delayed={count:['w4','w5'],diversity:['w5','w6']};
export function checkRound(x){
 need(x&&Object.keys(x).sort().join(',')==='budget_ms,checkpoint,config,round_id,scenario'&&x.budget_ms===ROUND_BUDGET_MS&&typeof x.round_id==='string'&&/^[0-9a-f]{32}$/.test(x.round_id)&&typeof x.checkpoint==='string'&&/^[0-9a-f]{64}$/.test(x.checkpoint),'round context');
 need((x.scenario==='count'&&x.config==='clean')||(x.scenario==='diversity'&&x.config==='targeted'),'round scenario');
 return roundConfigs[x.config];
}
export function roundBody(x,id){
 const c=checkRound(x);
 return canonical({...voteBody(c,id,x.checkpoint,c.epoch),schema:'ailee-41c1-round-hybrid-vote-v1',round_id:x.round_id,round_budget_ms:x.budget_ms,scenario:x.scenario});
}
export function roundVote(x,id,key,p){
 const c=checkRound(x);
 need(checkpointHash(p)===x.checkpoint&&c.roster.some(w=>w.id===id&&w.available),'round retained checkpoint or voter');
 return {witness_id:id,pair:pair(key,'witness',roundBody(x,id),c.epoch,'wire-round-vote-v1').map(hex)};
}
export function roundGate(x,votes){
 const c=checkRound(x);validate(c);
 need(Array.isArray(votes)&&votes.length<=c.roster.length,'round vote inventory');
 const a=structural(c),seen=new Set();
 for(const v of votes){
  need(v&&Object.keys(v).sort().join(',')==='pair,witness_id','round vote shape');
  const w=c.roster.find(w=>w.id===v.witness_id&&w.available);need(w&&!seen.has(w.id),'duplicate or ineligible round voter');seen.add(w.id);
  need(Array.isArray(v.pair)&&v.pair.length===2&&v.pair.every(y=>typeof y==='string'&&/^(?:[0-9a-f]{2})+$/.test(y)),'paired vote wire');
  const keys={ed:Buffer.from(w.keys.ed,'hex'),pq:Buffer.from(w.keys.pq,'hex')};
  const r=checkPair(v.pair.map(y=>Buffer.from(y,'hex')),keys,'witness',roundBody(x,w.id),c.epoch,'wire-round-vote-v1');
  need(r.hybrid_admitted&&!r.authorization_granted,'round hybrid verification');
 }
 const d=diversity(c,[...seen]);
 const verdict=a.unknown_dependencies.length?'HOLD_UNKNOWN_DEPENDENCIES':!a.structurally_eligible?'HOLD_STRUCTURAL_THRESHOLD':seen.size<c.q?'HOLD_INSUFFICIENT_DISTINCT_VOTES':d.eligible_blast_mis.size<c.min_independent_votes?'HOLD_INSUFFICIENT_DIVERSE_VOTES':'QUALIFIED_LOCAL_CHECKPOINT_EVIDENCE_ONLY';
 return {analysis:a,verified_distinct_hybrid_votes:seen.size,vote_diversity:d,verdict,boundary:BOUNDARY};
}
