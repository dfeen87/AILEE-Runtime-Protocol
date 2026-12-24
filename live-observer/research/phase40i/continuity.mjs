// Offline producer/witness continuity. A retained checkpoint is mandatory out-of-band state.
import {DatabaseSync} from 'node:sqlite';
import {createHash,createPublicKey,createPrivateKey,generateKeyPairSync,sign,verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {canonical,fixture,hex,H} from '../phase40h/scitt.mjs';
const need=(x,msg)=>{if(!x)throw Error(msg)};
const sha=x=>hex(H(canonical(x)));
const same=(a,b)=>canonical(a).equals(canonical(b));
const unsigned=(schema,body)=>({schema,body});
export const SCOPE='OFFLINE_AUTHENTICATED_PRODUCER_CONTINUITY_LAB_ONLY';
export const SOURCE_PIN='7a549cd7d57252b6866e304a07f071cbaa503ae7450517e1a6dfdf8ab01eca46';
const source=readFileSync(new URL('../phase40h/qualification.json',import.meta.url));
need(hex(H(source))===SOURCE_PIN,'40H evidence digest mismatch');
const original=JSON.parse(source);
export const EVIDENCE=original.registered_statements.slice(0,2).map((e,i)=>({scope:'HISTORICAL_LOCAL_EVIDENCE_ONLY',
    source_40h_sha256:SOURCE_PIN,statement_sha256:hex(H(Buffer.from(e,'hex'))),transparent_sha256:hex(H(Buffer.from(original.transparent_statements[i],'hex'))),
    reported_height:[981454,981455][i]}));
export const BOUNDARY={external_execution_authorized:false,bitcoin_settlement:false,vcp_authorized:false,physical_execution_attested:false};
export function keyPair(role,fixed){
 const k=fixed?fixture('40I-'+role):generateKeyPairSync('ed25519');
 const publicDer=k.publicKey.export({format:'der',type:'spki'});
 return {privateKey:k.privateKey,publicKey:k.publicKey,der:hex(publicDer),id:hex(H(publicDer))};
}
export function publicKey(der){return createPublicKey({key:Buffer.from(der,'hex'),format:'der',type:'spki'})}
export function signed(schema,body,key){
 const msg=unsigned(schema,body);
 return {...msg,signature:hex(sign(null,canonical(msg),key.privateKey))};
}
export function authenticate(envelope,schema,der){
 need(envelope&&Object.keys(envelope).sort().join(',')==='body,schema,signature'&&envelope.schema===schema
      &&typeof envelope.signature==='string'&&/^[a-f0-9]{128}$/.test(envelope.signature),'signed envelope shape');
 need(verify(null,canonical(unsigned(schema,envelope.body)),publicKey(der),Buffer.from(envelope.signature,'hex')),'signature invalid');
 return envelope.body
}
export function validateRoles(roles){
 need(roles&&Object.keys(roles).sort().join(',')==='authority,producer_a,producer_b,witness','invalid role inventory');
 const distinctRaw=new Set();
 for(const role of Object.values(roles)){
  need(role&&Object.keys(role).sort().join(',')==='id,public_spki'
    &&typeof role.public_spki==='string'&&/^302a300506032b6570032100[0-9a-f]{64}$/.test(role.public_spki),'noncanonical Ed25519 SPKI');
  const raw=role.public_spki.slice(24);
  need(!distinctRaw.has(raw),'duplicate underlying Ed25519 public key');
  distinctRaw.add(raw);
 }
 for(const role of Object.values(roles)){
  const der=Buffer.from(role.public_spki,'hex'),key=publicKey(role.public_spki);
  need(role.id===hex(H(der))&&key.asymmetricKeyType==='ed25519'&&key.export({format:'der',type:'spki'}).equals(der),'key ID or canonical public key mismatch');
 }
 return true
}
export function policy(keys){
 const roles=Object.fromEntries(Object.entries(keys).map(([name,key])=>[name,{id:key.id,public_spki:key.der}]));
 validateRoles(roles);
 return {schema:'ailee-40i-policy-v1',scope:SCOPE,roles,source_sha256:SOURCE_PIN,initial_epoch:1,max_entries:32,
   max_runs:2,operator_rotation_only:true,authority_transfer:false};
}
export function start(p){
 return {epoch:1,active_key:p.roles.producer_a.id,run_count:0,used_evidence:[],hold:false,hold_digest:null,clock:0};
}
export function genesis(p){return sha({schema:'ailee-40i-witness-genesis-v1',policy_sha256:sha(p)})}
function signer(p,id){
 const value=Object.values(p.roles).find(k=>k.id===id);need(value,'unknown signer');return value.public_spki;
}
export function runBody(p,state,root,evidence,time){
 return {scope:SCOPE,policy_sha256:sha(p),kind:'RUN',producer_id:'urn:ailee:lab:producer',producer_key_id:state.active_key,
   epoch:state.epoch,run_number:state.run_count+1,prior_checkpoint:root,logical_ms:time,evidence,boundary:BOUNDARY};
}
export function recoveryBody(p,state,root,time){
 return {scope:SCOPE,policy_sha256:sha(p),kind:'RECOVERY',prior_checkpoint:root,hold_digest:state.hold_digest,
   old_key_id:state.active_key,new_key_id:p.roles.producer_b.id,old_epoch:state.epoch,new_epoch:state.epoch+1,
   logical_ms:time,boundary:BOUNDARY};
}
function validateRunBody(b,p,st){
 need(b&&typeof b==='object'&&b.scope===SCOPE&&b.policy_sha256===sha(p)&&b.kind==='RUN'&&b.producer_id==='urn:ailee:lab:producer'
    &&b.producer_key_id===st.active_key&&b.epoch===st.epoch&&Number.isSafeInteger(b.run_number)&&b.run_number>=1
    &&typeof b.prior_checkpoint==='string'&&/^[0-9a-f]{64}$/.test(b.prior_checkpoint)
    &&Number.isSafeInteger(b.logical_ms)&&b.logical_ms>st.clock&&b.logical_ms<=1_000_000
    &&EVIDENCE.some(e=>same(e,b.evidence))&&same(b.boundary,BOUNDARY),'invalid run context or evidence');
 need(same(b,runBody(p,{...st,run_count:b.run_number-1},b.prior_checkpoint,b.evidence,b.logical_ms)),'unexpected run field');
}
function transition(p,state,head,entries,event){
 const st=structuredClone(state);
 if(event?.schema==='ailee-40i-producer-run-v1'){
  need(!st.hold,'governed hold');
  const b=authenticate(event,'ailee-40i-producer-run-v1',signer(p,st.active_key));validateRunBody(b,p,st);
  if(b.run_number<=st.run_count){
   const prior=entries.find(e=>e.body.event.schema==='ailee-40i-producer-run-v1'&&e.body.verdict==='RUN_ACCEPTED_LOCAL_EVIDENCE_ONLY'&&e.body.event.body.run_number===b.run_number);
   need(prior&&prior.body.event.body.prior_checkpoint===b.prior_checkpoint&&prior.body.event.body.epoch===b.epoch
      &&prior.body.event.body.producer_key_id===b.producer_key_id,'stale or unbound run');
   need(!same(prior.body.event,event)&&!same(prior.body.event.body.evidence,b.evidence),'replayed previously admitted work');
   // A conflicting statement signed by the currently approved producer for the same run/root
   // is evidence of equivocation in this finite model. Preserve it; execute no work.
   st.hold=true;st.hold_digest=sha(event);st.clock=b.logical_ms;
   return {state:st,verdict:'HOLD_SIGNED_RUN_FORK'};
  }
  need(b.run_number===st.run_count+1&&b.prior_checkpoint===head,'noncontiguous run');
  need(st.run_count<p.max_runs&&!st.used_evidence.includes(b.evidence.statement_sha256),'duplicate evidence or capacity');
  st.run_count++;st.used_evidence.push(b.evidence.statement_sha256);st.clock=b.logical_ms;
  return {state:st,verdict:'RUN_ACCEPTED_LOCAL_EVIDENCE_ONLY'};
 }
 need(event?.schema==='ailee-40i-governed-recovery-v1'&&Object.keys(event).sort().join(',')==='authority,new_producer,schema','unknown event');
 need(st.hold&&st.active_key===p.roles.producer_a.id,'no eligible hold/recovery');
 const a=authenticate(event.authority,'ailee-40i-recovery-authority-v1',p.roles.authority.public_spki);
 const b=authenticate(event.new_producer,'ailee-40i-recovery-possession-v1',p.roles.producer_b.public_spki);
 need(Number.isSafeInteger(a.logical_ms)&&a.logical_ms>st.clock&&a.logical_ms<=1_000_000
   &&same(a,b)&&same(a,recoveryBody(p,st,head,a.logical_ms)),'unbound recovery');
 st.epoch++;st.active_key=p.roles.producer_b.id;st.hold=false;st.hold_digest=null;st.clock=a.logical_ms;
 return {state:st,verdict:'GOVERNED_RECOVERY_ROTATED_NO_RUN'};
}
function witnessBody(p,head,entries,event,output){
 return {scope:SCOPE,policy_sha256:sha(p),sequence:entries.length+1,previous_checkpoint:head,
  event,verdict:output.verdict,state:output.state,boundary:BOUNDARY};
}
export class Witness {
 constructor(path,p,key){
  validateRoles(p.roles);need(same(p,policy(Object.fromEntries(Object.entries(p.roles).map(([name,r])=>[name,{id:r.id,der:r.public_spki}])))),'unexpected policy');
  need(key.id===p.roles.witness.id&&hex(key.publicKey.export({format:'der',type:'spki'}))===p.roles.witness.public_spki,'wrong witness key');this.p=p;this.key=key;
  this.db=new DatabaseSync(path);this.db.exec('PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS journal (seq INTEGER PRIMARY KEY, record TEXT NOT NULL, checkpoint TEXT NOT NULL UNIQUE)');
 }
 close(){this.db.close()}
 replay(expectedHead){
  const rows=this.db.prepare('SELECT seq,record,checkpoint FROM journal ORDER BY seq LIMIT 33').all();
  need(rows.length<=this.p.max_entries,'journal capacity');let state=start(this.p),head=genesis(this.p);const entries=[];
  for(const [i,row] of rows.entries()){
   need(row.seq===i+1&&typeof row.record==='string'&&row.record.length<=32768,'bad row');
   const e=JSON.parse(row.record);need(canonical(e).toString()===row.record&&sha(e)===row.checkpoint,'noncanonical or false hash');
   const b=authenticate(e,'ailee-40i-witness-checkpoint-v1',this.p.roles.witness.public_spki);
   const effect=transition(this.p,state,head,entries,b.event);
   need(same(b,witnessBody(this.p,head,entries,b.event,effect)),'witness semantic replay failed');
   entries.push(e);state=effect.state;head=row.checkpoint;
  }
  need(typeof expectedHead==='string'&&expectedHead===head,'out-of-band checkpoint mismatch: possible rollback/fork');
  return {state,head,entries}
 }
 append(event,expectedHead){
  this.db.exec('BEGIN IMMEDIATE');
  try{
   const j=this.replay(expectedHead);need(j.entries.length<this.p.max_entries,'capacity');
   const effect=transition(this.p,j.state,j.head,j.entries,event);
   const e=signed('ailee-40i-witness-checkpoint-v1',witnessBody(this.p,j.head,j.entries,event,effect),this.key);
   const checkpoint=sha(e);
   this.db.prepare('INSERT INTO journal VALUES (?,?,?)').run(j.entries.length+1,canonical(e).toString(),checkpoint);
   const newState=this.replay(checkpoint);this.db.exec('COMMIT');return newState
  }catch(e){this.db.exec('ROLLBACK');throw e}
 }
}
export function makeRecovery(p,j,keys,time){
 const body=recoveryBody(p,j.state,j.head,time);
 return {schema:'ailee-40i-governed-recovery-v1',authority:signed('ailee-40i-recovery-authority-v1',body,keys.authority),
    new_producer:signed('ailee-40i-recovery-possession-v1',body,keys.producer_b)}
}
