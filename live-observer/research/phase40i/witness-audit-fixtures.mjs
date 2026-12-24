// Generate actual conflicting, fully signed witness histories in isolated SQLite journals.
// Separately, the independent Python auditor reconstructs them and adjudicates continuity.
import {mkdtempSync,rmSync,readFileSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import assert from 'node:assert/strict';
import {canonical,hex,H} from '../phase40h/scitt.mjs';
import {keyPair,policy,genesis,start,runBody,signed,Witness,EVIDENCE,validateRoles} from './continuity.mjs';
const here=new URL('./',import.meta.url);
const source=readFileSync(new URL('qualification.json',here));
const sourcePin='c9da938941fbd8428ea54302a5f9d9e1c161b0ec7fe4cc5f28cd08c360f736c7';
assert.equal(hex(H(source)),sourcePin);
const primary=JSON.parse(source).fixture_campaign;
const keys=Object.fromEntries(['producer_a','producer_b','witness','authority'].map(r=>[r,keyPair(r,true)])),p=policy(keys);
assert.deepEqual(p,primary.policy);
const dir=mkdtempSync(join(tmpdir(),'ailee-40i-audit-'));
const original=primary.journal,head=genesis(p);
function emit(name,first,second){
 const w=new Witness(join(dir,name+'.sqlite'),p,keys.witness);
 try{
  let j=w.append(signed('ailee-40i-producer-run-v1',runBody(p,start(p),head,EVIDENCE[first],1000),keys.producer_a),head);
  if(second!==undefined)j=w.append(signed('ailee-40i-producer-run-v1',runBody(p,j.state,j.head,EVIDENCE[second],1050),keys.producer_a),j.head);
  return j.entries
 }finally{w.close()}
}
let firstFork,secondFork;
try{firstFork=emit('alternate-first',1);secondFork=emit('alternate-second',0,1)}finally{rmSync(dir,{recursive:true,force:true})}
const resign=(entry,change)=>{const body=structuredClone(entry.body);change(body);return signed('ailee-40i-witness-checkpoint-v1',body,keys.witness)};
const seqRegression=[original[0],resign(original[1],b=>b.sequence=1)];
const seqSkip=[original[0],resign(original[1],b=>b.sequence=3)];
const timeRegression=[original[0],resign(original[1],b=>{
 const event=structuredClone(b.event.body);event.logical_ms=999;
 b.event=signed('ailee-40i-producer-run-v1',event,keys.producer_a);
 b.state.clock=999
})];
const wrongParent=[original[0],resign(original[1],b=>b.previous_checkpoint=head)];
const roleVariants=[];
function keyReject(name,change){
 const r=structuredClone(p.roles);change(r);
 assert.throws(()=>validateRoles(r),name);
 roleVariants.push({name,roles:r})
}
keyReject('duplicate_raw_key_distinct_id_alias',r=>r.witness.public_spki=r.producer_a.public_spki);
keyReject('duplicate_raw_key_matching_id',r=>r.authority=structuredClone(r.producer_b));
keyReject('noncanonical_spki_encoding',r=>r.witness.public_spki+='00');
keyReject('key_id_not_derived',r=>r.witness.id='f'.repeat(64));
keyReject('unknown_role_alias',r=>{r.witness_alias=r.witness;delete r.witness});
const invalidSig=structuredClone(secondFork);invalidSig[1].signature='0'.repeat(128);
const q={schema:'ailee-40i-witness-audit-input-v1',scope:'OFFLINE_WITNESS_EQUIVOCATION_AND_MONOTONICITY_AUDIT_ONLY',
 evidence_class:'40I_SIGNED_WITNESS_HISTORY_NOT_40H_TRANSPARENCY_RECEIPT',source_40i_sha256:sourcePin,
 primary,alternate_witness_histories:{firstFork,secondFork},invalid_histories:{seqRegression,seqSkip,timeRegression,wrongParent,invalidSig},raw_key_mutations:roleVariants};
const out=new URL('witness-audit-input.json',here),data=canonical(q);
if(process.argv.includes('--check'))assert.deepEqual(data,readFileSync(out));else writeFileSync(out,data);
console.log('Two fully signed witness forks; five signed/malformed regression and linkage variants; '+roleVariants.length+' role mutations.');
