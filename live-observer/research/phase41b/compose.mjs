// 41B.1 dynamic checkpoint adapter. Prior 40K admit() deliberately pins one
// historical checkpoint; reuse its validation, structural/diversity and vote
// profile without changing that historical gate.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {canonical,H,hex,root} from '../phase40h/scitt.mjs';
import {makeRole,rolePublic,pair,checkPair,receipts,transparencyEnvelope,checkTransparentPair,validateRoles} from '../phase40j/hybrid.mjs';
import {validate,structural,diversity,voteBody,BOUNDARY as KBOUNDARY,sha} from '../phase40k/quorum.mjs';
const input=JSON.parse(readFileSync(0,'utf8')), EPOCH=7;
const BOUNDARY={external_execution_authorized:false,bitcoin_settlement:false,physical_execution_attested:false,vcp_authorized:false,production_identity_provisioned:false};
const need=(x,m)=>{if(!x)throw Error(m)};
const keyPrivate=Object.fromEntries(['issuer','transparency','witness'].map(r=>[r,makeRole(r,true)]));
const roles=Object.fromEntries(Object.entries(keyPrivate).map(([r,k])=>[r,rolePublic(k)]));
validateRoles(roles);
const pub=Object.fromEntries(Object.entries(roles).map(([r,k])=>[r,{ed:hex(k.ed),pq:hex(k.pq)}]));
const wire=v=>v.map(hex);
const bhex=v=>Buffer.from(v,'hex');
const qsource=JSON.parse(readFileSync(new URL('../phase40k/qualification.json',import.meta.url)));
const configs={clean:qsource.cases[0].config,shared:qsource.cases[1].config};
const witnesses=Object.fromEntries(configs.clean.roster.map(w=>[w.id,makeRole('40K-'+w.id,true)]));
function admitted(config,votes,checkpoint){
 validate(config);need(/^[0-9a-f]{64}$/.test(checkpoint),'trusted derived checkpoint');
 const a=structural(config),seen=new Set();
 need(Array.isArray(votes)&&votes.length<=config.roster.length,'vote bounded inventory');
 for(const v of votes){
  need(!seen.has(v.witness_id),'duplicate vote');seen.add(v.witness_id);
  const w=config.roster.find(w=>w.id===v.witness_id);
  need(w?.available,'ineligible vote');
  const p={ed:bhex(w.keys.ed),pq:bhex(w.keys.pq)};
  const result=checkPair(v.pair,p,'witness',canonical(voteBody(config,w.id,checkpoint,config.epoch)),config.epoch,'witness-quorum-vote');
  need(result.hybrid_admitted&&result.authorization_granted===false,'invalid checkpoint vote');
 }
 const d=diversity(config,[...seen]);let verdict=a.unknown_dependencies.length?'HOLD_UNKNOWN_DEPENDENCIES':!a.structurally_eligible?'HOLD_STRUCTURAL_THRESHOLD':seen.size<config.q?'HOLD_INSUFFICIENT_DISTINCT_VOTES':d.eligible_blast_mis.size<config.min_independent_votes?'HOLD_INSUFFICIENT_DIVERSE_VOTES':'QUALIFIED_LOCAL_CHECKPOINT_EVIDENCE_ONLY';
 return {analysis:a,verified_distinct_hybrid_votes:seen.size,vote_diversity:d,verdict,boundary:KBOUNDARY};
}
function checkpoint(claim,entries,merkleRoot,index){
 return sha({schema:'ailee-41b-checkpoint-v1',claim_sha256:sha(claim),pair_wire_sha256:entries.map(b=>hex(H(b))),registration_root:hex(merkleRoot),base_index:index});
}
if(input.mode==='bind'){
 const p=canonical(input.body),signed=pair(keyPrivate.witness,'witness',p,EPOCH,'composition-publication');
 need(checkPair(signed,roles.witness,'witness',p,EPOCH,'composition-publication').hybrid_admitted,'binding');
 process.stdout.write(JSON.stringify(wire(signed)));
}else if(input.mode==='compose'){
 need(Array.isArray(input.entries)&&input.entries.length>0&&input.entries.length<=32,'fixture batch bound');
 const claims=input.entries.map(e=>{
  const p=e.payload;need(sha(p)===e.entry_sha256,'entry digest');
  return {schema:'ailee-41b-observation-claim-v1',source_sha256:input.source_sha256,journal_entry_sha256:e.entry_sha256,
    previous_journal_root:p.previous_hash,sequence:p.sequence,observation_sha256:sha(p.event.record),source_decision:p.decision,
    receipt_sha256:p.receipt?.receipt_sha256??null,boundary:BOUNDARY};
 });
 const pairs=claims.map(c=>pair(keyPrivate.issuer,'issuer',canonical(c),EPOCH,'scitt-statement'));
 const log=pairs.flat(),r=root(log),proofs=log.map((_,i)=>receipts(keyPrivate.transparency,log,i,EPOCH));
 const wraps=log.map((b,i)=>transparencyEnvelope(b,proofs[i]));let localReceipts=0;
 const rows=claims.map((claim,i)=>{
  const hybrid=checkTransparentPair(wraps.slice(i*2,i*2+2),roles,canonical(claim),EPOCH,r,log.length,i*2);
  need(hybrid.hybrid_admitted&&hybrid.authorization_granted===false,'hybrid admission');
  const cp=checkpoint(claim,pairs[i],r,2*i);
  const profile=claim.receipt_sha256!==null&&++localReceipts===2?'shared':'clean',config=configs[profile];
  const votes=config.roster.filter(w=>w.available).slice(0,profile==='shared'?6:5).map(w=>({witness_id:w.id,pair:pair(witnesses[w.id],'witness',canonical(voteBody(config,w.id,cp,config.epoch)),config.epoch,'witness-quorum-vote')}));
  const q=admitted(config,votes,cp);
  const verdict=claim.source_decision.startsWith('HOLD_')||claim.source_decision==='DEFER_GOVERNED_HOLD'?'HELD_UPSTREAM':claim.receipt_sha256===null?'OBSERVATION_ONLY':q.verdict!=='QUALIFIED_LOCAL_CHECKPOINT_EVIDENCE_ONLY'?'HELD_STRUCTURAL':'LOCAL_EVIDENCE_PUBLICATION_ELIGIBLE';
  return {claim,hybrid,checkpoint_sha256:cp,config:profile,votes:votes.map(v=>({witness_id:v.witness_id,pair:wire(v.pair)})),quorum:q,verdict};
 });
 const falseClaim=structuredClone(claims[0]);falseClaim.boundary.external_execution_authorized=true;
 const forged=pair(keyPrivate.issuer,'issuer',canonical(falseClaim),EPOCH,'scitt-statement');
 need(checkPair(forged,roles.issuer,'issuer',canonical(falseClaim),EPOCH,'scitt-statement').hybrid_admitted,'invalid adversarial control');
 need(!checkPair(forged,roles.issuer,'issuer',canonical(claims[0]),EPOCH,'scitt-statement').hybrid_admitted,'false authority admitted');
 const n=[];try{admitted(configs[rows[0].config],rows[0].votes.map(v=>({witness_id:v.witness_id,pair:v.pair.map(bhex)})),rows[1].checkpoint_sha256);throw Error('replay accepted')}catch(e){need(e.message!=='replay accepted','cross checkpoint replay accepted');n.push('cross_checkpoint_vote_replay')}
 const splice=checkTransparentPair(wraps.slice(2,4),roles,canonical(claims[0]),EPOCH,r,log.length,0);
 need(!splice.hybrid_admitted,'wrong receipt splice accepted');n.push('wrong_registration_pair_splice','valid_dual_signed_false_authority');
 process.stdout.write(JSON.stringify({roles:pub,configs,registration_root:hex(r),registered:wire(log),receipt_pairs:proofs.map(wire),wrapped:wire(wraps),rows,negative:{false_claim:falseClaim,false_pair:wire(forged),rejected:n}}));
}else throw Error('mode');
