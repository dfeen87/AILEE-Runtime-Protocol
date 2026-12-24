// Independent Node.js oracle: no import of the Python bridge or its qualification implementation.
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const here = new URL('./', import.meta.url);
const read=(name)=>readFileSync(new URL(name,here));
function sorted(x) {
  if (Array.isArray(x)) return x.map(sorted);
  if (x!==null && typeof x==='object') return Object.fromEntries(Object.keys(x).sort().map(k=>[k,sorted(x[k])]));
  return x;
}
const compact=x=>JSON.stringify(sorted(x));
const digest=(algorithm,bytes)=>createHash(algorithm).update(bytes).digest('hex');
const sha=x=>digest('sha256',compact(x)+'\n');
const sha3=x=>digest('sha3-256',compact(x));
const eq=(a,b)=>assert.equal(compact(a),compact(b));
const pin='977af9f3b149f003a7f9e81aa6e8bca461238a445bf5b63a503afc820691349f';
const source=read('../phase40f/qualification.json');
assert.equal(digest('sha256',source),pin);
const prev=JSON.parse(source).genuine_report_replay.export;
const scope='OFFLINE_VCP_PROPOSAL_AND_LOCAL_DIGEST_REPLAY_ONLY';
const upstream='3a194bb34ab5f3aa2e2a36e6d30b1ff919594047';
const policy={schema:'ailee-40g-policy-v1',scope,upstream_commit:upstream,operation:'RECOMPUTE_40F_RECEIPT_DIGEST',required_target_profile:'protected_hybrid_pq',ttl_ms:60000,max_admissions:128};
const boundary={network_dispatched:false,vcp_authorized:false,hybrid_signature_verified:false,zk_proof_verified:false,worker_authenticated:false,bitcoin_settlement:false,physical_execution_attested:false};
const manifestBytes=read('upstream-source.json');
assert.equal(digest('sha256',manifestBytes),'832f59100388c7068ac891ee6b8dcbcf709b26aad97a2b33d59ccf84b2462095');
const manifest=JSON.parse(manifestBytes);
assert.equal(manifest.commit,upstream);
assert.equal(Object.keys(manifest.sha256).length,6);
const cases=['rehash_wrong_block_height','rehash_wrong_input_digest','rehash_wrong_receipt','rehash_legacy_downgrade','rehash_proof_disabled','rehash_unbounded_runtime','rehash_connect_only','rehash_arbitrary_workload','rehash_false_remote_authority','rehash_false_settlement','rehash_wrong_upstream','rehash_wrong_source_root','rehash_extended_expiry','rehash_wrong_epoch','missing_grant','invalid_grant_mac','wrong_operator_key','cross_proposal_grant','expired_at_exact_boundary','premature_evaluation','local_epoch_rotated','stale_source_anchor','advanced_source_snapshot','later_source_hold','source_state_mutation','source_semantic_mutation','duplicate_receipt_same_epoch','duplicate_receipt_after_restart_and_epoch_rotation','nonce_reuse_across_receipts','tampered_persisted_result'];
function expectedProposal(e) {
  const r=e.payload.receipt, {receipt_sha256,...preimage}=r;
  assert.equal(receipt_sha256,sha(preimage));
  assert.equal(e.entry_sha256,sha(e.payload));
  assert.equal(e.payload.state.hold,false);
  const inputs={operation:policy.operation,receipt_sha256,journal_root:e.entry_sha256,reported_height:r.reported_height,source_policy_sha256:r.policy_sha256};
  const candidate={task_type:'computation',inputs,requirements:{min_nodes:1,max_execution_time_sec:1,require_gpu:false,require_proof:true},security_profile:'protected_hybrid_pq',workload_binding:'LOCAL_REFERENCE_ONLY_NOT_REGISTERED_IN_VCP',input_sha3_256:sha3(inputs),missing_remote_prerequisites:['authenticated_submitter','current_vcp_governance','trusted_circuit_and_vk','registered_workload','protected_result_verification']};
  const t=e.payload.event.evaluated_at_ms;
  const p={schema:'ailee-40g-vcp-proposal-v1',scope,policy_sha256:sha(policy),upstream_commit:upstream,local_epoch:7,issued_at_ms:t,expires_at_ms:t+60000,source_journal_root:e.entry_sha256,candidate,boundary};
  return {...p,proposal_sha256:sha(p)};
}
function expectedResult(p){
 const r={schema:'ailee-40g-local-reference-result-v1',scope,proposal_sha256:p.proposal_sha256,receipt_sha256:p.candidate.inputs.receipt_sha256,input_sha3_256:p.candidate.input_sha3_256,local_epoch:7,status:'RECOMPUTED_LOCALLY',boundary};
 return {...r,result_sha256:sha(r)};
}
const entries=prev.entries.filter(e=>e.payload.decision==='ADMITTED_LOCAL_HASH_RECEIPT');
assert.equal(entries.length,2);
assert.equal(prev.state.hold,true);
assert.equal(prev.entries.at(-1).payload.decision,'HOLD_UNKNOWN_REPORTED_ANCESTRY');
const proposals=entries.map(expectedProposal), results=proposals.map(expectedResult);
const expected={schema:'ailee-40g-qualification-v1',scope,policy,policy_sha256:sha(policy),boundary,upstream:manifest,source_40f_sha256:pin,source_mode:'HISTORICAL_VIRTUAL_CLOCK_NOT_LIVE',full_source_root:prev.journal_root,full_source_hold:true,proposals,local_results:results,mutation_checks:cases.map(c=>({case:c,observed:'REJECTED',admission_count_unchanged:true})),controls_accepted:2,negative_cases_rejected:cases.length,network_socket_attempts:0,actual_vcp_tasks:0};
const verify=q=>eq(q,expected);
const q=JSON.parse(read('qualification.json'));
verify(q);
function rehash(obj,key){const b={...obj};delete b[key];obj[key]=sha(b)}
const mutations=[
 ['false_remote_authority_rehashed',x=>{x.local_results[0].boundary.vcp_authorized=true;rehash(x.local_results[0],'result_sha256')}],
 ['wrong_receipt_rehashed',x=>{x.local_results[0].receipt_sha256='f'.repeat(64);rehash(x.local_results[0],'result_sha256')}],
 ['wrong_sha3_rehashed',x=>{x.proposals[0].candidate.input_sha3_256='f'.repeat(64);rehash(x.proposals[0],'proposal_sha256')}],
 ['downgrade_and_rehash',x=>{x.proposals[0].candidate.security_profile='legacy_classical';rehash(x.proposals[0],'proposal_sha256')}],
 ['stale_epoch_and_rehash',x=>{x.proposals[0].local_epoch=6;rehash(x.proposals[0],'proposal_sha256')}],
 ['duplicate_result',x=>x.local_results.push(x.local_results[0])],
 ['erased_source_hold',x=>x.full_source_hold=false],
 ['claim_remote_dispatch',x=>x.actual_vcp_tasks=2],
 ['misreported_mutations',x=>x.negative_cases_rejected++],
 ['forged_upstream_pin',x=>x.upstream.commit='0'.repeat(40)]
];
const rejected=[];
for(const [name,mutate] of mutations){
 const copy=structuredClone(q);mutate(copy);assert.throws(()=>verify(copy));rejected.push(name);
}
console.log(compact({schema:'ailee-40g-independent-replay-v1',scope,verified_proposals:proposals.length,verified_local_results:results.length,mutation_inventory_reconciled:cases.length,independent_evidence_mutations_rejected:rejected,reported_heights:proposals.map(p=>p.candidate.inputs.reported_height),network_dispatch_verified:false}));
