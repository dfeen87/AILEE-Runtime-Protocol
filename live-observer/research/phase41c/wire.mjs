// Restricted Ed25519 signed-note and C2SP checkpoint/cosignature wire formats.
// Separate from AILEE's paired COSE votes; only public fixture keys are used.
import {createPrivateKey,createPublicKey,sign,verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {H,hex,enc,dec,M,canonical,fixture,sign1,verify1,statement,readStatement,root,inclusion,consistency,verifyConsistency} from '../phase40h/scitt.mjs';
import {makeRole,rolePublic,pair,checkPair} from '../phase40j/hybrid.mjs';
import {validate,structural,diversity,voteBody,BOUNDARY,sha} from '../phase40k/quorum.mjs';
export const ORIGIN='ailee.invalid/41c-log',LOGNAME=ORIGIN,TSNAME='urn:ailee:phase41c:ts';
export const need=(b,m)=>{if(!b)throw Error(m)};
export const logKey=fixture('41C-checkpoint-log'),tsKey=fixture('41C-transparency-service');
const producer=fixture('41C-statement-issuer'),legacy=fixture('40L-continuity-producer');
legacy.kid=H(enc(M([1,1],[-1,6],[-2,legacy.publicDer.subarray(-32)])));
const legacyHeaders=M([1,-19],[2,['ailee-profile']],[3,'application/json'],[4,legacy.kid],[15,M([1,'urn:ailee:phase40l:fixture-producer'],[2,'urn:ailee:phase40l:local-observatory'])],['ailee-profile','AILEE_40L_LOCAL_CONTINUITY_V1']);
const q=JSON.parse(readFileSync(new URL('../phase40k/qualification.json',import.meta.url)));
export const configs={clean:q.cases[0].config,shared:q.cases[1].config};
export const witnessKey=id=>{need(configs.clean.roster.some(w=>w.id===id),'unknown fixture witness');return makeRole('40K-'+id,true)};
export const wname=id=>'ailee.invalid/witness/'+id;
export const pub=k=>k.publicDer.subarray(-32);
export const b64=b=>b.toString('base64');
export function un64(s,n){need(typeof s==='string'&&s.length<=256,'base64 shape');const b=Buffer.from(s,'base64');need(b64(b)===s&&(n===undefined||b.length===n),'noncanonical base64');return b}
export function keyId(name,type,raw){return H(Buffer.concat([Buffer.from(name+'\n'),Buffer.from([type]),raw])).subarray(0,4)}
export function noteLine(name,id,sig){return '— '+name+' '+b64(Buffer.concat([id,sig]))+'\n'}
export function body(size,hash,origin=ORIGIN){need(Number.isInteger(size)&&size>=0&&size<=64&&hash.length===32,'checkpoint bound');return Buffer.from(origin+'\n'+size+'\n'+b64(hash)+'\n')}
export function signedNote(size,hash,origin=ORIGIN){const b=body(size,hash,origin);return Buffer.concat([b,Buffer.from('\n'+noteLine(LOGNAME,keyId(LOGNAME,1,pub(logKey)),sign(null,b,logKey.privateKey)))])}
export function noteParts(raw){
 need(Buffer.isBuffer(raw)&&raw.length<=32768,'note bound');const str=new TextDecoder('utf-8',{fatal:true}).decode(raw);
 need(!/[\x00-\x09\x0b-\x1f\x7f]/.test(str)&&str.endsWith('\n'),'note encoding');
 const pivot=str.lastIndexOf('\n\n');need(pivot>=0,'note separator');
 const b=Buffer.from(str.slice(0,pivot+1)),lines=b.toString().trimEnd().split('\n');
 need(lines.length===3&&/^(0|[1-9][0-9]*)$/.test(lines[1]),'checkpoint body');
 const size=Number(lines[1]);need(Number.isInteger(size)&&size<=64,'checkpoint size');
 const hash=un64(lines[2],32);need(body(size,hash,lines[0]).equals(b),'noncanonical checkpoint body');const signatures=str.slice(pivot+2).split('\n').slice(0,-1);
 need(signatures.length>=1&&signatures.length<=16,'signature inventory');
 return {body:b,origin:lines[0],size,hash,signatures};
}
export function verifyLog(note){
 const p=noteParts(note);if(p.origin!==ORIGIN)throw Object.assign(Error('UNKNOWN_ORIGIN'),{status:404});
 let valid=false;
 for(const line of p.signatures){
  const m=/^— ([^+\s]+) ([A-Za-z0-9+/=]+)$/.exec(line);need(m,'note signature line');
  const wire=un64(m[2]);need(wire.length>=4,'note signature length');
  if(m[1]===LOGNAME&&wire.subarray(0,4).equals(keyId(LOGNAME,1,pub(logKey)))){
   if(wire.length!==68||!verify(null,p.body,logKey.publicKey,wire.subarray(4)))throw Object.assign(Error('INVALID_LOG_SIGNATURE'),{status:403});
   valid=true;
  }
 }
 if(!valid)throw Object.assign(Error('MISSING_TRUSTED_SIGNATURE'),{status:403});return p;
}
export function cosign(p,k,id){
 const time=Math.floor(Date.now()/1000),stamp=Buffer.alloc(8);stamp.writeBigUInt64BE(BigInt(time));
 const sig=sign(null,Buffer.concat([Buffer.from('cosignature/v1\ntime '+time+'\n'),p.body]),k.ed.privateKey);
 return noteLine(wname(id),keyId(wname(id),4,k.ed.pub),Buffer.concat([stamp,sig]));
}
// Startup must reconstruct the retained signed checkpoint, not trust duplicated
// unsigned size/root fields or a corrupt locally stored cosignature.
export function verifyRetainedWitness(latest,k,id){
 need(latest&&Object.keys(latest).sort().join(',')==='cosignature,note,root,size'&&typeof latest.note==='string'&&/^(?:[0-9a-f]{2})+$/.test(latest.note),'retained witness state shape');
 const p=verifyLog(Buffer.from(latest.note,'hex'));
 need(p.size===latest.size&&hex(p.hash)===latest.root,'retained checkpoint metadata mismatch');
 need(typeof latest.cosignature==='string','retained cosignature shape');
 const m=/^— ([^+\s]+) ([A-Za-z0-9+/=]+)\n$/.exec(latest.cosignature);
 need(m&&m[1]===wname(id),'retained cosignature identity');
 const b=un64(m[2],76),time=b.readBigUInt64BE(4);
 need(noteLine(wname(id),b.subarray(0,4),b.subarray(4))===latest.cosignature,'retained cosignature noncanonical framing');
 need(b.subarray(0,4).equals(keyId(wname(id),4,k.ed.pub))&&time<=((1n<<63n)-1n),'retained cosignature context');
 need(verify(null,Buffer.concat([Buffer.from('cosignature/v1\ntime '+time+'\n'),p.body]),k.ed.publicKey,b.subarray(12)),'retained cosignature invalid');
 return p;
}
export function requestParts(raw){
 const text=new TextDecoder('utf-8',{fatal:true}).decode(raw);const pivot=text.indexOf('\n\n');
 need(pivot>=0,'proof separator');
 const [line,...proofs]=text.slice(0,pivot).split('\n');
 need(/^old (0|[1-9][0-9]*)$/.test(line)&&proofs.length<=63,'old size/proof format');
 const size=Number(line.slice(4));need(Number.isSafeInteger(size)&&size<=64,'old size bound');
 return {old:size,proof:proofs.map(x=>un64(x,32)),note:Buffer.from(text.slice(pivot+2))};
}
export function validateAdvance(p,oldSize,oldRoot,proof){
 if(p.size===0&&!p.hash.equals(H(Buffer.alloc(0))))return false;
 if(oldSize===0)return proof.length===0;
 if(oldSize===p.size)return proof.length===0&&p.hash.equals(oldRoot);
 try{return verifyConsistency(oldSize,p.size,oldRoot,p.hash,proof)}catch{return false}
}
export function thirdStatement(){return statement(producer,{schema:'ailee-41c-signed-false-authority-control-v1',external_execution_authorized:true})}
export function validateStatement(raw){
 try{return readStatement(raw,producer)}catch{}
 const t=dec(raw);need(t?.tag===18&&Buffer.isBuffer(t.value[2]),'legacy statement shape');
 const b=JSON.parse(t.value[2].toString());verify1(raw,legacy,legacyHeaders,canonical(b),M());
 need(b.subject==='urn:ailee:phase40l:local-observatory'&&b.local_continuity_signed===true,'legacy profile');return b
}
export function receiptHeader(n){return M([1,-19],[4,tsKey.kid],[15,M([1,TSNAME],[2,ORIGIN])],[395,1],['ailee-tree-size',n])}
export function makeReceipt(log,i){need(log.length>=2,'restricted nonempty inclusion proof');return sign1(tsKey,receiptHeader(log.length),root(log),M([396,M([-1,[enc([log.length,i,inclusion(log,i)])]])]),true)}
export function proof(log,m){return m===0||m===log.length?[]:consistency(log,m)}
export function checkpointHash(p){return hex(H(p.body))}
export function wireVote(id,key,configName,p){
 const c=configs[configName],w=c?.roster.find(w=>w.id===id&&w.available);need(w,'fixture config/ineligible witness');
 const checkpoint=checkpointHash(p),payload=canonical(voteBody(c,id,checkpoint,c.epoch));
 return {witness_id:id,pair:pair(key,'witness',payload,c.epoch,'witness-quorum-vote').map(hex)}
}
export function wireAdmit(configName,checkpoint,votes){
 const c=configs[configName];validate(c);need(/^[0-9a-f]{64}$/.test(checkpoint)&&Array.isArray(votes)&&votes.length<=c.roster.length,'derived vote context');
 const a=structural(c),seen=new Set();
 for(const v of votes){
  const w=c.roster.find(w=>w.id===v.witness_id&&w.available);need(w&&!seen.has(w.id),'duplicate/ineligible vote');seen.add(w.id);
  const p={ed:Buffer.from(w.keys.ed,'hex'),pq:Buffer.from(w.keys.pq,'hex')},b=voteBody(c,w.id,checkpoint,c.epoch);
  const r=checkPair(v.pair.map(x=>Buffer.from(x,'hex')),p,'witness',canonical(b),c.epoch,'witness-quorum-vote');need(r.hybrid_admitted&&!r.authorization_granted,'invalid wire vote');
 }
 const d=diversity(c,[...seen]);
 const verdict=a.unknown_dependencies.length?'HOLD_UNKNOWN_DEPENDENCIES':!a.structurally_eligible?'HOLD_STRUCTURAL_THRESHOLD':seen.size<c.q?'HOLD_INSUFFICIENT_DISTINCT_VOTES':d.eligible_blast_mis.size<c.min_independent_votes?'HOLD_INSUFFICIENT_DIVERSE_VOTES':'QUALIFIED_LOCAL_CHECKPOINT_EVIDENCE_ONLY';
 return {analysis:a,verified_distinct_hybrid_votes:seen.size,vote_diversity:d,verdict,boundary:BOUNDARY};
}
export function keyInventory(){return {log:hex(logKey.publicDer),ts:hex(tsKey.publicDer),ts_kid:hex(tsKey.kid),third_issuer:hex(producer.publicDer),witnesses:Object.fromEntries(configs.clean.roster.map(w=>[w.id,hex(Buffer.from(w.keys.ed,'hex'))]))}}
