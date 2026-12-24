import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,readFileSync,writeFileSync,copyFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
import {canonical,H,hex} from '../phase40h/scitt.mjs';
import {SCOPE,SOURCE_PIN,EVIDENCE,BOUNDARY,keyPair,signed,policy,start,genesis,runBody,recoveryBody,Witness,makeRecovery} from './continuity.mjs';
const here=new URL('./',import.meta.url);
const sha=x=>hex(H(canonical(x)));
const reportPath=new URL('qualification.json',here);
function campaign(fixed){
 const keys=Object.fromEntries(['producer_a','producer_b','witness','authority'].map(role=>[role,keyPair(role,fixed)]));
 const p=policy(keys),dir=mkdtempSync(join(tmpdir(),'ailee-40i-')),path=join(dir,'witness.sqlite'),anchor=join(dir,'retained-checkpoint'),backup=join(dir,'older.sqlite');
 const cases=[];let proc=0,w=new Witness(path,p,keys.witness),current=genesis(p);
 function child(body,key){const r=spawnSync(process.execPath,[new URL('producer.mjs',here).pathname],{input:JSON.stringify({body,private_pem:key.privateKey.export({format:'pem',type:'pkcs8'})}),encoding:'utf8',timeout:10000,maxBuffer:32768});
  assert.equal(r.status,0,'producer process failed');proc++;return JSON.parse(r.stdout)}
 function persist(j){writeFileSync(anchor,j.head+'\n',{mode:0o600});current=j.head;return j}
 function reopen(){w.close();w=new Witness(path,p,keys.witness);assert.equal(w.replay(readFileSync(anchor,'utf8').trim()).head,current)}
 function append(event,name,expected){const j=persist(w.append(event,current));assert.equal(j.entries.at(-1).body.verdict,expected);cases.push({name,observed:expected});return j}
 function reject(name,fn,allowCorrupt=false){const before=allowCorrupt?null:w.replay(current);assert.throws(fn,name);if(!allowCorrupt)assert.deepEqual(w.replay(current),before);cases.push({name,observed:'REJECTED_NO_CHECKPOINT_CHANGE'})}
 function signedRun(body,key=keys.producer_a){return signed('ailee-40i-producer-run-v1',body,key)}
 try{
  persist(w.replay(current));
  const first=runBody(p,start(p),current,EVIDENCE[0],1000),firstEvent=child(first,keys.producer_a);
  const alter=(name,patch,key=keys.producer_a)=>reject(name,()=>w.append(signedRun({...first,...patch},key),current));
  alter('wrong_producer_key',{},keys.producer_b);
  alter('wrong_policy',{policy_sha256:'0'.repeat(64)});
  alter('wrong_parent',{prior_checkpoint:'0'.repeat(64)});
  alter('wrong_initial_epoch',{epoch:2});
  alter('skipped_run_number',{run_number:2});
  alter('false_evidence_digest',{evidence:{...EVIDENCE[0],statement_sha256:'0'.repeat(64)}});
  alter('signed_false_authority',{boundary:{...BOUNDARY,external_execution_authorized:true}});
  alter('invalid_logical_time',{logical_ms:0});
  const forged=structuredClone(firstEvent);forged.signature='0'.repeat(128);
  reject('tampered_producer_signature',()=>w.append(forged,current));
  reject('wrong_retained_checkpoint',()=>w.append(firstEvent,'0'.repeat(64)));
  let j=append(firstEvent,'first_process_run','RUN_ACCEPTED_LOCAL_EVIDENCE_ONLY');
  const firstHead=j.head;w.close();copyFileSync(path,backup);w=new Witness(path,p,keys.witness);
  assert.equal(w.replay(readFileSync(anchor,'utf8').trim()).head,firstHead);
  cases.push({name:'witness_reopen_retained_checkpoint',observed:'VERIFIED_IDENTICAL_CHECKPOINT'});
  reject('exact_producer_replay',()=>w.append(firstEvent,current));
  const next=runBody(p,j.state,j.head,EVIDENCE[1],1200);
  reject('authoritative_run_reuse_evidence',()=>w.append(signedRun({...next,evidence:EVIDENCE[0]}),current));
  // Real separately launched producer creates a contradictory claim for exactly the old run ID/root.
  const fork=child({...first,evidence:EVIDENCE[1],logical_ms:1100},keys.producer_a);
  j=append(fork,'signed_fork_enters_hold','HOLD_SIGNED_RUN_FORK');
  reopen();cases.push({name:'hold_survives_witness_restart',observed:'VERIFIED_IDENTICAL_CHECKPOINT'});
  reject('next_run_blocked_while_held',()=>w.append(signedRun(runBody(p,j.state,j.head,EVIDENCE[1],1200)),current));
  const recovery=makeRecovery(p,j,keys,1300);
  function badRecovery(name,body,keyA=keys.authority,keyB=keys.producer_b){const e={schema:'ailee-40i-governed-recovery-v1',authority:signed('ailee-40i-recovery-authority-v1',body,keyA),new_producer:signed('ailee-40i-recovery-possession-v1',body,keyB)};reject(name,()=>w.append(e,current))}
  const rb=recoveryBody(p,j.state,j.head,1300);
  badRecovery('compromised_old_producer_cannot_authorize_recovery',rb,keys.producer_a);
  badRecovery('wrong_new_key_possession',rb,keys.authority,keys.producer_a);
  badRecovery('recovery_wrong_held_checkpoint',{...rb,prior_checkpoint:firstHead});
  badRecovery('recovery_wrong_fork_digest',{...rb,hold_digest:'0'.repeat(64)});
  badRecovery('recovery_skipped_epoch',{...rb,new_epoch:3});
  badRecovery('recovery_stale_time',{...rb,logical_ms:1100});
  badRecovery('recovery_false_authority',{...rb,boundary:{...BOUNDARY,vcp_authorized:true}});
  j=append(recovery,'independent_authority_and_new_key_recover','GOVERNED_RECOVERY_ROTATED_NO_RUN');
  const recoveredHead=j.head;reopen();
  reject('recovery_replay',()=>w.append(recovery,current));
  const second=runBody(p,j.state,j.head,EVIDENCE[1],1400),secondEvent=child(second,keys.producer_b);
  reject('retired_producer_key_after_rotation',()=>w.append(signedRun({...second,producer_key_id:keys.producer_a.id}),current));
  reject('stale_epoch_after_rotation',()=>w.append(signedRun({...second,epoch:1},keys.producer_b),current));
  reject('run_without_recovery_checkpoint',()=>w.append(signedRun({...second,prior_checkpoint:firstHead},keys.producer_b),current));
  reject('already_consumed_evidence_after_recovery',()=>w.append(signedRun({...second,evidence:EVIDENCE[0]},keys.producer_b),current));
  j=append(secondEvent,'second_process_after_rotation','RUN_ACCEPTED_LOCAL_EVIDENCE_ONLY');
  const final=j;reopen();cases.push({name:'final_reopened_witness',observed:'VERIFIED_IDENTICAL_CHECKPOINT'});
  reject('second_run_replay',()=>w.append(secondEvent,current));
  // Rehashed and witness-signed false state still fails independently reconstructed semantics.
  const row=w.db.prepare('SELECT * FROM journal WHERE seq=?').get(final.entries.length);
  const mutated=structuredClone(final.entries.at(-1).body);mutated.state.run_count=99;
  const fake=signed('ailee-40i-witness-checkpoint-v1',mutated,keys.witness),fakeHead=sha(fake);
  w.db.prepare('UPDATE journal SET record=?,checkpoint=? WHERE seq=?').run(canonical(fake).toString(),fakeHead,row.seq);
  reject('valid_witness_signature_false_semantics',()=>w.replay(fakeHead),true);
  w.db.prepare('UPDATE journal SET record=?,checkpoint=? WHERE seq=?').run(row.record,row.checkpoint,row.seq);
  assert.equal(w.replay(current).head,final.head);
  // Restore a genuinely older database while preserving independent latest anchor.
  w.close();copyFileSync(backup,path);w=new Witness(path,p,keys.witness);
  reject('actual_database_rollback_detected_by_retained_anchor',()=>w.replay(readFileSync(anchor,'utf8').trim()),true);
  assert.equal(w.replay(firstHead).head,firstHead); // shows why retained root is indispensable
  cases.push({name:'old_database_with_old_anchor_is_indistinguishable',observed:'LIMITATION_CONFIRMED'});
  const accepted=cases.filter(c=>c.observed==='RUN_ACCEPTED_LOCAL_EVIDENCE_ONLY').length;
  const rejected=cases.filter(c=>c.observed==='REJECTED_NO_CHECKPOINT_CHANGE').length;
  assert.equal(accepted,2);assert.equal(final.state.run_count,2);assert.equal(final.state.epoch,2);assert.equal(final.state.hold,false);
  return {policy:p,genesis:genesis(p),first_checkpoint:firstHead,recovery_checkpoint:recoveredHead,final_checkpoint:final.head,
    journal:final.entries,state:final.state,cases,producer_child_processes:proc,
    counts:{accepted_runs:accepted,rejected_attempts:rejected,held_forks:1,governed_recoveries:1,
       reopened_checkpoint_controls:cases.filter(c=>c.observed==='VERIFIED_IDENTICAL_CHECKPOINT').length,
       limitation_controls:1}};
 }finally{w.close();rmSync(dir,{recursive:true,force:true})}
}
const fixtureRun=campaign(true),freshRun=campaign(false);
assert.deepEqual(fixtureRun.cases,freshRun.cases);assert.deepEqual(fixtureRun.counts,freshRun.counts);
assert.notEqual(fixtureRun.policy.roles.producer_a.id,freshRun.policy.roles.producer_a.id);
const output={schema:'ailee-40i-qualification-v1',scope:SCOPE,source_40h_sha256:SOURCE_PIN,
 key_scope:'FIXTURE_EVIDENCE_PLUS_FRESH_EPHEMERAL_KEYS_NO_DEPLOYMENT',
 fixture_campaign:fixtureRun,ephemeral_campaign:{counts:freshRun.counts,producer_child_processes:freshRun.producer_child_processes,
   identical_outcomes:true,separately_generated_distinct_keys:true},
 limits:{production_identity_provisioned:false,global_non_equivocation:false,independent_anchor_required:true,
  protects_against_all_keys_compromised:false,wall_clock_attested:false,physical_execution_attested:false,external_execution_authorized:false,bitcoin_settlement:false}};
const data=canonical(output);
if(process.argv.includes('--check'))assert.deepEqual(data,readFileSync(reportPath));else writeFileSync(reportPath,data);
console.log(JSON.stringify({fixture:fixtureRun.counts,ephemeral:freshRun.counts,producer_child_processes:fixtureRun.producer_child_processes+freshRun.producer_child_processes}));
