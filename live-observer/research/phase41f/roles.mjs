// Phase 41F COSE role operations and RFC 9942/9162 backfill helper.
// Reuses Phase 40H CBOR/Merkle primitives and Phase 40J hybrid Ed25519+ML-DSA-65 envelopes.
import {createPrivateKey,createPublicKey,generateKeyPairSync,randomBytes} from 'node:crypto';
import {readFileSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {enc,dec,M,H,hex,bytes,canonical,fixture,root,inclusion,consistency} from '../phase40h/scitt.mjs';
import {ED,PQ,publicPQ,rolePublic,headers,cose,parse,pair,checkPair,receipts,transparencyEnvelope} from '../phase40j/hybrid.mjs';

const ROLES=['epoch1-producer','recovery-authority','replacement-producer','transparency-service','competing-producer'];
const need=(ok,msg)=>{if(!ok)throw Error(msg)};
const input=JSON.parse(readFileSync(0,'utf8'));

function thumb(alg,pub){
 return H(enc(alg===ED?M([1,1],[-1,6],[-2,pub]):M([1,7],[3,PQ],[-1,pub])));
}

function hydrateRole(role,edPrivDer,pqSeed,fixed){
 const edPriv=createPrivateKey({key:edPrivDer,format:'der',type:'pkcs8'});
 const edPubObj=createPublicKey(edPriv);
 const edPub=edPubObj.export({format:'der',type:'spki'}).subarray(-32);
 const pqPub=publicPQ(pqSeed);
 return {
  role,
  ed:{privateKey:edPriv,publicKey:edPubObj,pub:edPub,kid:thumb(ED,edPub)},
  pq:{seed:pqSeed,pub:pqPub,kid:thumb(PQ,pqPub)},
  fixed
 };
}

function roleMetadata(r){
 const pub=rolePublic(r);
 return {
  ed:hex(pub.ed),
  pq:hex(pub.pq),
  ed_raw_hex:hex(r.ed.pub),
  pq_raw_sha256:hex(H(r.pq.pub)),
  ed_kid:hex(r.ed.kid),
  pq_kid:hex(r.pq.kid),
  thumbprint:hex(H(enc([r.ed.kid,r.pq.kid])))
 };
}

function loadPrivateRole(keydir,role){
 need(ROLES.includes(role),'unknown 41F role: '+role);
 const saved=JSON.parse(readFileSync(join(keydir,role+'.json'),'utf8'));
 return hydrateRole(role,bytes(saved.ed_pkcs8_hex),bytes(saved.pq_seed_hex),Boolean(saved.fixed));
}

function publicBundle(pub){
 return {ed:bytes(pub.ed),pq:bytes(pub.pq)};
}

function roleNameFor(role){
 if(role==='epoch1-producer'||role==='replacement-producer'||role==='competing-producer')return 'producer';
 return role;
}

function checkBareEntry(entry){
 const v=parse(entry);
 need(v.uh instanceof Map&&v.uh.size===0&&Buffer.isBuffer(v.payload),'requires bare COSE_Sign1 entry');
 return v;
}

function consistencyContext(oldSize,newSize,oldRoot,newRoot){
 return canonical({kind:'RFC9162_CONSISTENCY',old_size:oldSize,new_size:newSize,old_root:hex(oldRoot),new_root:hex(newRoot)});
}

function consistencyReceiptPair(tsRole,log,oldSize,epoch){
 need(Number.isInteger(oldSize)&&oldSize>=1&&oldSize<log.length,'invalid consistency oldSize');
 const oldRoot=root(log.slice(0,oldSize)),newRoot=root(log),n=log.length,proof=consistency(log,oldSize);
 const uh=M([396,M([-2,[enc([oldSize,n,proof])]])]);
 const ctx=consistencyContext(oldSize,n,oldRoot,newRoot);
 return [ED,PQ].map(alg=>{
  const h=headers('transparency',rolePublic(tsRole),alg,ctx,epoch,'consistency',[[395,1],['ailee-old-size',oldSize],['ailee-tree-size',n]]);
  return cose(tsRole,alg,h,newRoot,uh,true);
 });
}

if(input.mode==='keygen'){
 need(['fixture','fresh'].includes(input.campaign),'unknown campaign');
 const fixed=input.campaign==='fixture';
 const keys={};
 const seenEd=new Set(),seenPq=new Set();
 for(const role of ROLES){
  const edPair=fixed?fixture('41F-'+role):generateKeyPairSync('ed25519');
  const edDer=edPair.privateKey.export({type:'pkcs8',format:'der'});
  const pqSeed=fixed?H(Buffer.from('AILEE-41F-PUBLIC-FIXTURE-PQ:'+role)):randomBytes(32);
  const hydrated=hydrateRole(role,edDer,pqSeed,fixed);
  need(!seenEd.has(hex(hydrated.ed.pub))&&!seenPq.has(hex(hydrated.pq.pub)),'duplicate generated key');
  seenEd.add(hex(hydrated.ed.pub));seenPq.add(hex(hydrated.pq.pub));
  writeFileSync(join(input.keydir,role+'.json'),JSON.stringify({ed_pkcs8_hex:hex(edDer),pq_seed_hex:hex(pqSeed),fixed}),{flag:'wx',mode:0o600});
  keys[role]=roleMetadata(hydrated);
 }
 process.stdout.write(JSON.stringify(keys));
}else if(input.mode==='sign'){
 const r=loadPrivateRole(input.keydir,input.role);
 const payload=input.body_hex?bytes(input.body_hex):canonical(input.body);
 const p=pair(r,roleNameFor(input.role),payload,input.epoch,input.kind);
 process.stdout.write(JSON.stringify(p.map(hex)));
}else if(input.mode==='verify'){
 const payload=input.body_hex?bytes(input.body_hex):canonical(input.body);
 const res=checkPair(input.pair.map(bytes),publicBundle(input.public_key),roleNameFor(input.role),payload,input.epoch,input.kind);
 process.stdout.write(JSON.stringify(res));
}else if(input.mode==='backfill'){
 need(input.online===true,'MOCK_TS_UNAVAILABLE');
 const tsRole=loadPrivateRole(input.keydir,'transparency-service');
 const log=input.entries.map(bytes),n=log.length,m=input.old_size,epoch=input.epoch;
 need(n>=4&&n<=64&&Number.isInteger(m)&&m>=2&&m<n,'bounded backfill log size');
 for(const entry of log)checkBareEntry(entry);
 const oldLog=log.slice(0,m),oldRoot=root(oldLog),newRoot=root(log);
 const incl=log.map((_,i)=>receipts(tsRole,log,i,epoch).map(hex));
 const oldIncl=oldLog.map((_,i)=>receipts(tsRole,oldLog,i,input.old_epoch??1).map(hex));
 const cons=consistencyReceiptPair(tsRole,log,m,epoch).map(hex);
 const wrapped=log.map((entry,i)=>hex(transparencyEnvelope(entry,incl[i].map(bytes))));
 // Verify stripping receipt wrappers preserves exact original bare COSE bytes.
 for(let i=0;i<n;i++){
  const w=parse(bytes(wrapped[i]));
  need(enc({tag:18,value:[w.ph,M(),w.payload,w.sig]}).equals(log[i]),'bare COSE mutated by wrapper');
 }
 process.stdout.write(JSON.stringify({
  old_size:m,
  new_size:n,
  old_root:hex(oldRoot),
  new_root:hex(newRoot),
  old_inclusions:oldIncl,
  consistency:cons,
  receipts:incl,
  wrapped
 }));
}else if(input.mode==='omitted_backfill'){
 // Negative control generator: valid append-only Merkle tree over an omitted subset of entries.
 const tsRole=loadPrivateRole(input.keydir,'transparency-service');
 const log=input.entries.map(bytes),n=log.length,m=input.old_size,epoch=input.epoch;
 need(n>=2&&n<=64&&Number.isInteger(m)&&m>=2&&m<n,'bounded omitted log size');
 for(const entry of log)checkBareEntry(entry);
 const oldLog=log.slice(0,m),oldRoot=root(oldLog),newRoot=root(log);
 const incl=log.map((_,i)=>receipts(tsRole,log,i,epoch).map(hex));
 const cons=consistencyReceiptPair(tsRole,log,m,epoch).map(hex);
 const wrapped=log.map((entry,i)=>hex(transparencyEnvelope(entry,incl[i].map(bytes))));
 process.stdout.write(JSON.stringify({
  old_size:m,
  new_size:n,
  old_root:hex(oldRoot),
  new_root:hex(newRoot),
  consistency:cons,
  receipts:incl,
  wrapped
 }));
}else throw Error('unknown 41F mode');
