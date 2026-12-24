import assert from 'node:assert/strict';
import {readFileSync,writeFileSync} from 'node:fs';
import {enc,dec,M,canonical,hex,H,root} from '../phase40h/scitt.mjs';
import {SCOPE,PROFILE,BOUNDARY,ED,PQ,makeRole,rolePublic,validateRoles,inspectKey,headers,cose,pair,checkPair,receipts,transparencyEnvelope,checkTransparentPair,checkReceipts,parse,tag,sha,forbiddenHashModeControl} from './hybrid.mjs';
const here=new URL('./',import.meta.url);
const hraw=readFileSync(new URL('../phase40h/qualification.json',here)),iraw=readFileSync(new URL('../phase40i/qualification.json',here)),araw=readFileSync(new URL('../phase40i/witness-audit-report.json',here));
const pins={phase40h:'7a549cd7d57252b6866e304a07f071cbaa503ae7450517e1a6dfdf8ab01eca46',phase40i:'c9da938941fbd8428ea54302a5f9d9e1c161b0ec7fe4cc5f28cd08c360f736c7',audit:'816192b9cc2de1d3d4f8a2d9bb5a01e97385f0375996d6da38069c308c671801'};
assert.equal(hex(H(hraw)),pins.phase40h);assert.equal(hex(H(iraw)),pins.phase40i);assert.equal(hex(H(araw)),pins.audit);
const h=JSON.parse(hraw),i=JSON.parse(iraw).fixture_campaign;
const claims=[0,1].map(j=>({schema:'ailee-40j-historical-scitt-evidence-v1',scope:SCOPE,profile:PROFILE,
 evidence_class:'40H_HISTORICAL_TRANSPARENCY_EVIDENCE_NEW_LAB_ENDORSEMENT',source_sha256:pins.phase40h,
 prior_transparent_statement_sha256:hex(H(Buffer.from(h.transparent_statements[j],'hex'))),
 reported_height:[981454,981455][j],epoch:7,boundary:BOUNDARY}));
const witnessClaims=[{checkpoint:i.first_checkpoint,epoch:1},{checkpoint:i.final_checkpoint,epoch:2}].map(q=>({schema:'ailee-40j-historical-witness-evidence-v1',scope:SCOPE,profile:PROFILE,
 evidence_class:'40I_HISTORICAL_WITNESS_EVIDENCE_NEW_LAB_ENDORSEMENT',source_sha256:pins.phase40i,witness_audit_sha256:pins.audit,
 checkpoint_sha256:q.checkpoint,epoch:q.epoch,boundary:BOUNDARY}));
const encodeHex=items=>items.map(hex);
function create(fixed){
 const keys=Object.fromEntries(['issuer','transparency','witness'].map(r=>[r,makeRole(r,fixed)])),roles=Object.fromEntries(Object.entries(keys).map(([k,v])=>[k,rolePublic(v)]));
 validateRoles(roles);
 const payloads=claims.map(canonical),signedPairs=payloads.map(p=>pair(keys.issuer,'issuer',p,7,'scitt-statement'));
 const log=signedPairs.flat(),r=root(log),proofPairs=log.map((_,j)=>receipts(keys.transparency,log,j,7));
 const transparents=log.map((e,j)=>transparencyEnvelope(e,proofPairs[j]));
 const wp=witnessClaims.map(canonical),witnessPairs=wp.map((p,j)=>pair(keys.witness,'witness',p,witnessClaims[j].epoch,'witness-checkpoint'));
 const controls=[];
 function valid(name,result){assert.equal(result.hybrid_admitted,true,name);assert.equal(result.authorization_granted,false);controls.push({name,result})}
 valid('scitt_pair_0_both_statement_and_receipt_algorithms',checkTransparentPair(transparents.slice(0,2),roles,payloads[0],7,r,4,0));
 valid('scitt_pair_1_both_statement_and_receipt_algorithms',checkTransparentPair(transparents.slice(2,4),roles,payloads[1],7,r,4,2));
 valid('historical_checkpoint_1_dual_endorsement',checkPair(witnessPairs[0],roles.witness,'witness',wp[0],1,'witness-checkpoint'));
 valid('historical_checkpoint_2_dual_endorsement',checkPair(witnessPairs[1],roles.witness,'witness',wp[1],2,'witness-checkpoint'));
 const mutations=[];
 const neg=(name,result)=>{assert.equal(result.hybrid_admitted,false,name);assert.equal(result.authorization_granted,false);mutations.push({name,result})};
 const invalid=(name,fn)=>{assert.throws(fn,name);mutations.push({name,result:'REJECTED_PROFILE_OR_KEY'})};
 const verifyW=b=>checkPair(b,roles.witness,'witness',wp[0],1,'witness-checkpoint');
 const mutate=(raw,fn)=>{const t=dec(raw);fn(t.value);return enc(t)};
 const flip=b=>{const c=Buffer.from(b);c[0]^=1;return c};
 if(fixed){
  neg('strip_pq_witness_signature',verifyW([witnessPairs[0][0]]));
  neg('strip_ed_witness_signature',verifyW([witnessPairs[0][1]]));
  neg('duplicate_classical_instead_of_pq',verifyW([witnessPairs[0][0],witnessPairs[0][0]]));
  neg('splice_valid_pq_from_different_checkpoint',verifyW([witnessPairs[0][0],witnessPairs[1][1]]));
  neg('splice_valid_ed_from_different_checkpoint',verifyW([witnessPairs[1][0],witnessPairs[0][1]]));
  neg('cross_epoch_replay',checkPair(witnessPairs[0],roles.witness,'witness',wp[0],2,'witness-checkpoint'));
  neg('corrupt_pq_signature',verifyW([witnessPairs[0][0],mutate(witnessPairs[0][1],a=>a[3]=flip(a[3]))]));
  neg('corrupt_classical_signature',verifyW([mutate(witnessPairs[0][0],a=>a[3]=flip(a[3])),witnessPairs[0][1]]));
  neg('truncate_pq_signature',verifyW([witnessPairs[0][0],mutate(witnessPairs[0][1],a=>a[3]=a[3].subarray(0,-1))]));
  neg('oversized_pq_envelope',verifyW([witnessPairs[0][0],Buffer.alloc(65537)]));
  neg('trailing_cbor_bytes',verifyW([witnessPairs[0][0],Buffer.concat([witnessPairs[0][1],Buffer.from([0])])]));
  const wh=()=>headers('witness',roles.witness,PQ,wp[0],1,'witness-checkpoint',[[3,'application/json']]);
  const contextPq=cose(keys.witness,PQ,wh(),wp[0],M(),false,Buffer.from('NONEMPTY-CONTEXT'));
  const prehashPq=cose(keys.witness,PQ,wh(),wp[0],M(),false,Buffer.alloc(0),true);
  neg('actual_nonempty_context_signature',verifyW([witnessPairs[0][0],contextPq]));
  neg('actual_prehashed_message_signature',verifyW([witnessPairs[0][0],prehashPq]));
  const hashModePq=forbiddenHashModeControl(keys.witness,wh(),wp[0]);
  neg('valid_hash_mldsa_mode_rejected_by_pure_profile',verifyW([witnessPairs[0][0],hashModePq]));
  const downgraded=wh();downgraded.set(1,-48);
  const downgradePq=cose(keys.witness,PQ,downgraded,wp[0]);
  neg('resigned_wrong_algorithm_label',verifyW([witnessPairs[0][0],downgradePq]));
  const swapped=wh();swapped.set('ailee-companion-kid',Buffer.alloc(32));
  const companionPq=cose(keys.witness,PQ,swapped,wp[0]);
  neg('resigned_wrong_companion_thumbprint',verifyW([witnessPairs[0][0],companionPq]));
  const noCrit=wh();noCrit.delete(2);const noCritPq=cose(keys.witness,PQ,noCrit,wp[0]);
  neg('resigned_missing_critical_hybrid_headers',verifyW([witnessPairs[0][0],noCritPq]));
  const alternate=structuredClone(witnessClaims[0]);alternate.boundary.authorization_granted=true;
  const falsePair=pair(keys.witness,'witness',canonical(alternate),1,'witness-checkpoint');
  assert.equal(checkPair(falsePair,roles.witness,'witness',canonical(alternate),1,'witness-checkpoint').hybrid_admitted,true);
  neg('both_valid_signatures_false_authority_payload',verifyW(falsePair));
  const verifyT=env=>checkTransparentPair(env,roles,payloads[0],7,r,4,0);
  neg('strip_pq_transparency_receipt',verifyT([transparencyEnvelope(log[0],[proofPairs[0][0]]),transparents[1]]));
  neg('strip_ed_transparency_receipt',verifyT([transparencyEnvelope(log[0],[proofPairs[0][1]]),transparents[1]]));
  neg('cross_entry_pq_receipt_splice',verifyT([transparencyEnvelope(log[0],[proofPairs[0][0],proofPairs[1][1]]),transparents[1]]));
  neg('corrupted_pq_receipt_signature',verifyT([transparencyEnvelope(log[0],[proofPairs[0][0],mutate(proofPairs[0][1],a=>a[3]=flip(a[3]))]),transparents[1]]));
  neg('wrong_retained_root',checkTransparentPair(transparents.slice(0,2),roles,payloads[0],7,flip(r),4,0));
  invalid('missing_paired_signed_statement',()=>verifyT([transparents[0]]));
  function keyMutation(name,change){const k=dec(roles.witness.pq);change(k);invalid(name,()=>inspectKey(enc(k),PQ))}
  keyMutation('akp_wrong_kty',k=>k.set(1,1));
  keyMutation('akp_missing_algorithm',k=>k.delete(3));
  keyMutation('akp_mismatched_algorithm',k=>k.set(3,-48));
  keyMutation('akp_truncated_1952_byte_public_key',k=>k.set(-1,k.get(-1).subarray(0,-1)));
  keyMutation('akp_expanded_private_key_forbidden',k=>k.set(-2,Buffer.alloc(4032)));
  keyMutation('akp_seed_private_key_forbidden',k=>k.set(-2,Buffer.alloc(32)));
  keyMutation('akp_wrong_thumbprint_alias',k=>k.set(2,Buffer.alloc(32)));
  invalid('duplicate_underlying_pq_key_across_roles',()=>validateRoles({...roles,witness:{...roles.witness,pq:roles.issuer.pq}}));
  invalid('duplicate_underlying_ed_key_across_roles',()=>validateRoles({...roles,witness:{...roles.witness,ed:roles.issuer.ed}}));
  // Retain actual negative wire artifacts for independent verification, not only boolean labels.
  var negativeWires={contextPq:hex(contextPq),prehashPq:hex(prehashPq),hashModePq:hex(hashModePq),downgradePq:hex(downgradePq),companionPq:hex(companionPq),noCritPq:hex(noCritPq),falsePair:encodeHex(falsePair)};
 }
 return {key_scope:fixed?'PUBLIC_DETERMINISTIC_FIXTURE_KEYS_AND_RANDOMIZER':'DISPOSABLE_FRESH_KEYS_AND_HEDGED_SIGNATURES',
   roles:Object.fromEntries(Object.entries(roles).map(([k,v])=>[k,{ed:hex(v.ed),pq:hex(v.pq)}])),
   claims,witness_claims:witnessClaims,registered_statements:encodeHex(log),inclusion_receipt_pairs:proofPairs.map(encodeHex),
   transparent_statements:encodeHex(transparents),witness_pairs:witnessPairs.map(encodeHex),root:hex(r),size:4,controls,mutations,negative_wires:negativeWires??null}
}
const fixed=create(true);
const q={schema:'ailee-40j-qualification-v1',scope:SCOPE,profile:PROFILE,source_pins:pins,standards:['RFC9964','RFC9679','RFC9052','RFC9942','RFC9943','RFC9162','RFC9864'],
 fixture:fixed,counts:{accepted_bounded_controls:fixed.controls.length,rejected_mutations:fixed.mutations.length},
 boundary:BOUNDARY};
const out=new URL('qualification.json',here),data=canonical(q);
if(process.argv.includes('--check'))assert.deepEqual(data,readFileSync(out));else writeFileSync(out,data);
const freshIndex=process.argv.indexOf('--fresh-output');
if(freshIndex>=0){
 const fresh=create(false);assert.notDeepEqual(fresh.roles,fixed.roles);assert.equal(fresh.controls.length,4);
 writeFileSync(process.argv[freshIndex+1],canonical({schema:'ailee-40j-fresh-campaign-v1',scope:SCOPE,profile:PROFILE,source_pins:pins,boundary:BOUNDARY,fixture:fresh}))
}
console.log(JSON.stringify(q.counts));
