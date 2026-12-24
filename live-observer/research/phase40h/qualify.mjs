import assert from 'node:assert/strict';
import {readFileSync,writeFileSync} from 'node:fs';
import {SCOPE,ISSUER,TS,SUBJECT,M,H,hex,bytes,canonical,digest,enc,dec,fixture,protectedMap,sign1,statement,readStatement,root,inclusion,verifyInclusion,consistency,verifyConsistency,inclusionReceipt,consistencyReceipt,checkInclusion,checkConsistency,transparent,openTransparent,evaluateEvidence} from './scitt.mjs';
const here=new URL('./',import.meta.url),out=new URL('qualification.json',here);
const raw=readFileSync(new URL('../phase40g/qualification.json',here));
const pin='75dac75c20d630715acac6d4121dad486b05d6f6761cf99888f4336905c9a71e';
assert.equal(hex(H(raw)),pin);
const source=JSON.parse(raw),producer=fixture('producer'),ts=fixture('transparency-service'),wrong=fixture('untrusted');
const claims=source.proposals.map((p,i)=>({schema:'ailee-40h-evidence-statement-v1',scope:SCOPE,local_epoch:p.local_epoch,
 source_40g_sha256:pin,proposal_sha256:p.proposal_sha256,result_sha256:source.local_results[i].result_sha256,
 receipt_sha256:source.local_results[i].receipt_sha256,source_root:p.source_journal_root,
 reported_height:p.candidate.inputs.reported_height,boundary:{external_execution_authorized:false,bitcoin_settlement:false,physical_execution_attested:false,vcp_authorized:false}}))
const badAuthority=structuredClone(claims[0]);badAuthority.boundary.external_execution_authorized=true;
const stale={...claims[0],local_epoch:6},wrongRoot={...claims[1],source_root:'0'.repeat(64)};
const all=[...claims,badAuthority,stale,wrongRoot];
const log=all.map(c=>statement(producer,c));
// Registration explicitly verifies issuer's signature, not domain-specific truth.
for(const e of log)readStatement(e,producer);
const oldLog=log.slice(0,2),oldRoot=root(oldLog),newRoot=root(log);
const oldReceipt=inclusionReceipt(ts,oldLog,0);
assert.equal(hex(checkInclusion(ts,log[0],oldReceipt).root),hex(oldRoot));
const advance=consistencyReceipt(ts,log,2);
assert.equal(checkConsistency(ts,advance,2,oldRoot,log.length,newRoot),true);
const receipts=log.map((e,i)=>inclusionReceipt(ts,log,i));
const envelopes=log.map((e,i)=>transparent(e,receipts[i]));
const cases=[];
function check(name,f,expected){
 const value=f();assert.equal(value,expected,name);cases.push({name,observed:value});
}
function reject(name,f){assert.throws(f,name);cases.push({name,observed:'CRYPTOGRAPHIC_OR_PROFILE_REJECTION'})}
function classifyAt(i,expected,epoch=7,revoked=false,held=false){
 return evaluateEvidence(envelopes[i],producer,ts,{expected,currentEpoch:epoch,revoked,held,expectedSize:log.length,expectedRoot:newRoot})
}
check('first_frozen_local_receipt',()=>classifyAt(0,claims[0]),'VERIFIED_LOCAL_EVIDENCE_ONLY');
check('second_frozen_local_receipt',()=>classifyAt(1,claims[1]),'VERIFIED_LOCAL_EVIDENCE_ONLY');
check('valid_registration_false_authority',()=>classifyAt(2,claims[0]),'REJECT_SEMANTIC_EVIDENCE');
check('valid_registration_stale_epoch',()=>classifyAt(3,claims[0]),'HOLD_STALE_EPOCH');
check('valid_registration_false_source_root',()=>classifyAt(4,claims[1]),'REJECT_SEMANTIC_EVIDENCE');
check('valid_registration_revoked_issuer',()=>classifyAt(0,claims[0],7,true),'HOLD_REVOKED_ISSUER_KEY');
check('valid_registration_but_current_source_hold',()=>classifyAt(1,claims[1],7,false,true),'HOLD_SOURCE_CONTINUITY');
check('valid_old_registration_new_epoch',()=>classifyAt(0,claims[0],8),'HOLD_STALE_EPOCH');
function modify(b,fn){const t=dec(b);fn(t.value);return enc(t)}
function flip(b){const v=Buffer.from(b);v[0]^=1;return v}
reject('valid_receipt_wrong_retained_checkpoint',()=>evaluateEvidence(envelopes[0],producer,ts,{expected:claims[0],currentEpoch:7,revoked:false,held:false,expectedSize:2,expectedRoot:oldRoot}));
reject('wrong_trusted_issuer_key',()=>openTransparent(envelopes[0],wrong,ts));
reject('wrong_trusted_service_key',()=>openTransparent(envelopes[0],producer,wrong));
reject('signature_mutation',()=>openTransparent(modify(envelopes[0],a=>a[3]=flip(a[3])),producer,ts));
reject('altered_payload',()=>openTransparent(modify(envelopes[0],a=>a[2]=flip(a[2])),producer,ts));
reject('missing_receipt',()=>openTransparent(log[0],producer,ts));
reject('cross_statement_receipt',()=>openTransparent(transparent(log[0],receipts[1]),producer,ts));
reject('receipt_signature_mutation',()=>openTransparent(transparent(log[0],modify(receipts[0],a=>a[3]=flip(a[3]))),producer,ts));
function proofChange(r,kind,fn){return modify(r,a=>{const p=dec(a[1].get(396).get(kind)[0]);fn(p);a[1]=M([396,M([kind,[enc(p)]])])})}
reject('wrong_leaf_index',()=>checkInclusion(ts,log[0],proofChange(receipts[0],-1,p=>p[1]=1)));
reject('out_of_range_leaf',()=>checkInclusion(ts,log[0],proofChange(receipts[0],-1,p=>p[1]=p[0])));
reject('wrong_size',()=>checkInclusion(ts,log[0],proofChange(receipts[0],-1,p=>p[0]++)));
reject('altered_inclusion_hash',()=>checkInclusion(ts,log[0],proofChange(receipts[0],-1,p=>p[2][0]=flip(p[2][0]))));
reject('extra_inclusion_hash',()=>checkInclusion(ts,log[0],proofChange(receipts[0],-1,p=>p[2].push(H(Buffer.from('extra'))))));
reject('truncated_inclusion_path',()=>checkInclusion(ts,log[0],proofChange(receipts[0],-1,p=>p[2].pop())));
reject('non_detached_receipt',()=>checkInclusion(ts,log[0],modify(receipts[0],a=>a[2]=newRoot)));
reject('wrong_proof_type',()=>checkInclusion(ts,log[0],advance));
reject('trailing_cbor_data',()=>openTransparent(Buffer.concat([envelopes[0],Buffer.from([0])]),producer,ts));
reject('wrong_consistency_anchor',()=>checkConsistency(ts,advance,2,flip(oldRoot),5,newRoot));
reject('wrong_consistency_sizes',()=>checkConsistency(ts,advance,1,oldRoot,5,newRoot));
reject('altered_consistency_path',()=>checkConsistency(ts,proofChange(advance,-2,p=>p[2][0]=flip(p[2][0])),2,oldRoot,5,newRoot));
reject('extra_consistency_path',()=>checkConsistency(ts,proofChange(advance,-2,p=>p[2].push(H(Buffer.from('extra')))),2,oldRoot,5,newRoot));
const fork=[log[1],log[0],...log.slice(2)],forkRoot=root(fork),forkProof=consistencyReceipt(ts,fork,2);
assert.equal(checkConsistency(ts,forkProof,2,root(fork.slice(0,2)),5,forkRoot),true);
reject('validly_signed_fork_conflicts_with_retained_checkpoint',()=>checkConsistency(ts,forkProof,2,oldRoot,5,forkRoot));
reject('algorithm_downgrade_even_resigned',()=>{const h=protectedMap(producer,ISSUER,SUBJECT,[[3,'application/json']]);h.set(1,-8);return readStatement(sign1(producer,h,canonical(claims[0])),producer)});
reject('duplicate_cbor_map_key',()=>dec(Buffer.from('a201010102','hex')));
reject('nonminimal_cbor_uint',()=>dec(Buffer.from('1801','hex')));
let inc=0,con=0;
const matrix=Array.from({length:32},(_,i)=>Buffer.from('fixture-'+i));
for(let n=2;n<=matrix.length;n++){
 const xs=matrix.slice(0,n),r=root(xs);
 for(let i=0;i<n;i++){assert.equal(hex(verifyInclusion(xs[i],n,i,inclusion(xs,i))),hex(r));inc++}
 for(let m=1;m<n;m++){assert.equal(verifyConsistency(m,n,root(xs.slice(0,m)),r,consistency(xs,m)),true);con++}
}
const report={schema:'ailee-40h-qualification-v1',scope:SCOPE,source_40g_sha256:pin,
 standards:['RFC9943','RFC9942','RFC9162','RFC9052','RFC9864'],key_scope:'PUBLIC_DETERMINISTIC_FIXTURE_ONLY',
 producer_public_spki:hex(producer.publicDer),service_public_spki:hex(ts.publicDer),
 registered_statements:log.map(hex),inclusion_receipts:receipts.map(hex),transparent_statements:envelopes.map(hex),
 old_size:2,old_root:hex(oldRoot),old_inclusion_receipt:hex(oldReceipt),new_size:5,new_root:hex(newRoot),
 consistency_receipt:hex(advance),cases,proof_matrix:{inclusion:inc,consistency:con},
 counts:{evidence_only:cases.filter(c=>c.observed==='VERIFIED_LOCAL_EVIDENCE_ONLY').length,
 valid_registration_but_governance_denied:cases.filter(c=>c.observed.startsWith('HOLD_')||c.observed==='REJECT_SEMANTIC_EVIDENCE').length,
 malformed_or_crypto_rejected:cases.filter(c=>c.observed==='CRYPTOGRAPHIC_OR_PROFILE_REJECTION').length},
 limitations:{public_service:false,producer_identity_provisioned:false,production_key_security:false,physical_execution_attested:false,bitcoin_settlement:false,external_execution_authorized:false}};
const result=canonical(report);
if(process.argv.includes('--check'))assert.deepEqual(result,readFileSync(out));else writeFileSync(out,result);
console.log(JSON.stringify({counts:report.counts,proof_matrix:report.proof_matrix}));
