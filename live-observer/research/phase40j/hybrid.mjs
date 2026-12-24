// Restricted paired COSE_Sign1 application profile; not a composite COSE algorithm.
import {spawnSync} from 'node:child_process';
import {createHash,createPublicKey,randomBytes,generateKeyPairSync,sign,verify} from 'node:crypto';
import {enc,dec,M,H,hex,bytes,canonical,fixture,root,inclusion,verifyInclusion} from '../phase40h/scitt.mjs';
const need=(x,m)=>{if(!x)throw Error(m)};
const rustPath=process.env.AILEE_MLDSA_BIN;
need(typeof rustPath==='string'&&rustPath.length>0,'AILEE_MLDSA_BIN required: build locked Rust helper');
export const SCOPE='OFFLINE_HYBRID_COSE_EVIDENCE_QUALIFICATION_ONLY';
export const PROFILE='AILEE_ED25519_AND_MLDSA65_V1';
export const ED=-19,PQ=-49;
export const BOUNDARY={authorization_granted:false,production_identity_provisioned:false,bitcoin_settlement:false,physical_execution_attested:false,vcp_authorized:false};
export const tag=value=>({tag:18,value});
export const sha=x=>hex(H(canonical(x)));
const empty=Buffer.alloc(0);
function rust(parts){
 const r=spawnSync(rustPath,[],{input:parts.join('\n'),encoding:'utf8',timeout:15000,maxBuffer:100000});
 need(r.status===0,'Rust ML-DSA operation failure');return r.stdout.trim()
}
export const publicPQ=seed=>bytes(rust(['public',hex(seed)]));
function pqSign(key,msg,context=empty,randomize=false){
 return bytes(rust(['sign',hex(key.seed),hex(randomize?randomBytes(32):Buffer.alloc(32)),hex(msg),hex(context)]))
}
function pqVerify(pub,msg,sig){
 return rust(['verify',hex(pub),hex(msg),hex(sig),''])==='VALID'
}
function thumb(alg,pub){return H(enc(alg===ED?M([1,1],[-1,6],[-2,pub]):M([1,7],[3,PQ],[-1,pub])))}
export function makeRole(role,fixed=true){
 const ed=fixed?fixture('40J-'+role):generateKeyPairSync('ed25519'),edPub=ed.publicKey.export({format:'der',type:'spki'}).subarray(-32);
 const seed=fixed?H(Buffer.from('AILEE-40J-PUBLIC-FIXTURE-PQ:'+role)):randomBytes(32);
 const pqPub=publicPQ(seed);
 return {role,ed:{...ed,pub:edPub,kid:thumb(ED,edPub)},pq:{seed,pub:pqPub,kid:thumb(PQ,pqPub)},fixed}
}
export function keyBytes(role,alg){
 const k=alg===ED?role.ed:role.pq;
 return enc(alg===ED?M([1,1],[2,k.kid],[3,ED],[-1,6],[-2,k.pub]):M([1,7],[2,k.kid],[3,PQ],[-1,k.pub]))
}
export function inspectKey(raw,alg){
 const k=dec(raw);need(k instanceof Map,'COSE_Key map');
 const pub=alg===ED?k.get(-2):k.get(-1);
 need(Buffer.isBuffer(pub)&&pub.length===(alg===ED?32:1952),'raw public key length');
 const kid=thumb(alg,pub);
 const exp=alg===ED?M([1,1],[2,kid],[3,ED],[-1,6],[-2,pub]):M([1,7],[2,kid],[3,PQ],[-1,pub]);
 need(enc(exp).equals(raw),'key profile/algorithm/ID or private material mismatch');
 return {pub,kid}
}
export function validateRoles(roles){
 need(Object.keys(roles).sort().join(',')==='issuer,transparency,witness','role inventory');
 const seenEd=new Set(),seenPq=new Set();
 for(const r of Object.values(roles)){
  const ed=inspectKey(r.ed,ED),pq=inspectKey(r.pq,PQ);
  need(!seenEd.has(hex(ed.pub))&&!seenPq.has(hex(pq.pub)),'duplicate underlying key across roles');
  seenEd.add(hex(ed.pub));seenPq.add(hex(pq.pub));
 }
 return true
}
export const rolePublic=r=>({ed:keyBytes(r,ED),pq:keyBytes(r,PQ)});
function id(role,payload,epoch,kind){
 const ed=inspectKey(role.ed,ED),pq=inspectKey(role.pq,PQ);
 return sha({profile:PROFILE,kind,epoch,payload_sha256:hex(H(payload)),ed_kid:hex(ed.kid),pq_kid:hex(pq.kid)})
}
export function headers(roleName,role,alg,payload,epoch,kind,extra=[]){
 const ed=inspectKey(role.ed,ED),pq=inspectKey(role.pq,PQ),kid=alg===ED?ed.kid:pq.kid,comp=alg===ED?pq.kid:ed.kid;
 const critical=['ailee-hybrid-profile','ailee-pair-id','ailee-companion-kid','ailee-epoch',...extra.map(([k])=>k).filter(k=>typeof k==='string')];
 return M([1,alg],[2,critical],[4,kid],[15,M([1,'urn:ailee:40j:'+roleName],[2,'urn:ailee:40j:'+kind])],
  ['ailee-hybrid-profile',PROFILE],['ailee-pair-id',id(role,payload,epoch,kind)],['ailee-companion-kid',comp],
  ['ailee-epoch',epoch],...extra)
}
export function cose(role,alg,h,payload,uh=M(),detached=false,context=empty,wrongPrehash=false){
 const ph=enc(h),preimage=enc(['Signature1',ph,empty,payload]),msg=wrongPrehash?H(preimage):preimage;
 const sig=alg===ED?sign(null,msg,role.ed.privateKey):pqSign(role.pq,msg,context,!role.fixed);
 return enc(tag([ph,uh,detached?null:payload,sig]))
}
export function parse(raw){
 const t=dec(raw);need(t?.tag===18&&Array.isArray(t.value)&&t.value.length===4,'COSE_Sign1');
 const [ph,uh,payload,sig]=t.value;need(Buffer.isBuffer(ph)&&uh instanceof Map&&(payload===null||Buffer.isBuffer(payload))&&Buffer.isBuffer(sig),'COSE fields');
 const h=dec(ph);need(h instanceof Map,'protected map');return {ph,uh,payload,sig,h}
}
export function verifyEnvelope(raw,alg,h,payload,key,uh=M(),detached=false){
 const v=parse(raw);need(v.sig.length===(alg===ED?64:3309),'signature length');
 need(v.ph.equals(enc(h))&&enc(v.uh).equals(enc(uh))&&(detached?v.payload===null:Buffer.isBuffer(v.payload)&&v.payload.equals(payload)),'envelope context');
 const pk=inspectKey(key,alg),preimage=enc(['Signature1',v.ph,empty,payload]);
 if(alg===ED){
  const der=Buffer.concat([Buffer.from('302a300506032b6570032100','hex'),pk.pub]);
  return verify(null,preimage,createPublicKey({key:der,format:'der',type:'spki'}),v.sig)
 }
 return pqVerify(pk.pub,preimage,v.sig)
}
export function pair(role,roleName,payload,epoch,kind){
 return [ED,PQ].map(alg=>cose(role,alg,headers(roleName,rolePublic(role),alg,payload,epoch,kind,[[3,'application/json']]),payload))
}
const safe=f=>{try{return f()===true}catch{return false}};
export function checkPair(bundle,role,roleName,payload,epoch,kind){
 let classical_valid=false,pq_valid=false;
 need(Buffer.isBuffer(payload)&&payload.length<=8192&&Number.isInteger(epoch)&&epoch>=1,'trusted context invalid');
 if(Array.isArray(bundle)&&bundle.length===2){
  classical_valid=safe(()=>verifyEnvelope(bundle[0],ED,headers(roleName,role,ED,payload,epoch,kind,[[3,'application/json']]),payload,role.ed));
  pq_valid=safe(()=>verifyEnvelope(bundle[1],PQ,headers(roleName,role,PQ,payload,epoch,kind,[[3,'application/json']]),payload,role.pq));
 }else if(Array.isArray(bundle)&&bundle.length===1){
  // Measure surviving half, but policy must reject absent companion.
  classical_valid=safe(()=>verifyEnvelope(bundle[0],ED,headers(roleName,role,ED,payload,epoch,kind,[[3,'application/json']]),payload,role.ed));
  pq_valid=safe(()=>verifyEnvelope(bundle[0],PQ,headers(roleName,role,PQ,payload,epoch,kind,[[3,'application/json']]),payload,role.pq));
 }
 return {classical_valid,pq_valid,hybrid_admitted:Array.isArray(bundle)&&bundle.length===2&&classical_valid&&pq_valid,authorization_granted:false}
}
function receiptContext(entry,merkleRoot,size,index){
 return canonical({kind:'RFC9162_INCLUSION',entry_sha256:hex(H(entry)),root:hex(merkleRoot),size,index})
}
function receiptHeaders(role,alg,entry,merkleRoot,size,index,epoch){
 return headers('transparency',role,alg,receiptContext(entry,merkleRoot,size,index),epoch,'inclusion',[[395,1],['ailee-tree-size',size],['ailee-leaf-index',index]])
}
export function receipts(role,log,i,epoch){
 const r=root(log),n=log.length,path=inclusion(log,i),uh=M([396,M([-1,[enc([n,i,path])]])]);
 return [ED,PQ].map(alg=>cose(role,alg,receiptHeaders(rolePublic(role),alg,log[i],r,n,i,epoch),r,uh,true))
}
export function transparencyEnvelope(entry,bundle){
 const v=parse(entry);need(v.uh.size===0,'not clean registration entry');
 return enc(tag([v.ph,M([394,bundle]),v.payload,v.sig]))
}
export function checkReceipts(bundle,role,entry,pinnedRoot,n,i,epoch){
 const verifyAt=(raw,alg)=>{
  const v=parse(raw),map=v.uh.get(396);need(v.uh.size===1&&map instanceof Map&&map.size===1&&Array.isArray(map.get(-1))&&map.get(-1).length===1,'VDP fields');
  const p=dec(map.get(-1)[0]);need(Array.isArray(p)&&p.length===3&&p[0]===n&&p[1]===i,'proof index/size');
  const reconstructed=verifyInclusion(entry,n,i,p[2]);need(reconstructed.equals(pinnedRoot),'wrong retained root');
  return verifyEnvelope(raw,alg,receiptHeaders(role,alg,entry,pinnedRoot,n,i,epoch),pinnedRoot,alg===ED?role.ed:role.pq,v.uh,true)
 };
 let classical_valid=false,pq_valid=false;
 if(Array.isArray(bundle)&&bundle.length===2){classical_valid=safe(()=>verifyAt(bundle[0],ED));pq_valid=safe(()=>verifyAt(bundle[1],PQ))}
 else if(Array.isArray(bundle)&&bundle.length===1){classical_valid=safe(()=>verifyAt(bundle[0],ED));pq_valid=safe(()=>verifyAt(bundle[0],PQ))}
 return {classical_valid,pq_valid,hybrid_admitted:Array.isArray(bundle)&&bundle.length===2&&classical_valid&&pq_valid,authorization_granted:false}
}
export function checkTransparentPair(envelopes,roles,payload,epoch,pinnedRoot,size,baseIndex){
 validateRoles(roles);
 need(Array.isArray(envelopes)&&envelopes.length===2,'both SCITT signed statements required');
 const entries=[],proofs=[];
 for(let j=0;j<2;j++){
  const v=parse(envelopes[j]);need(v.uh.size===1&&Array.isArray(v.uh.get(394)),'missing paired receipts');
  const entry=enc(tag([v.ph,M(),v.payload,v.sig]));entries.push(entry);
  proofs.push(checkReceipts(v.uh.get(394),roles.transparency,entry,pinnedRoot,size,baseIndex+j,epoch));
 }
 const statements=checkPair(entries,roles.issuer,'issuer',payload,epoch,'scitt-statement');
 return {statements,receipts:proofs,hybrid_admitted:statements.hybrid_admitted&&proofs.every(x=>x.hybrid_admitted),authorization_granted:false}
}


// A deliberately excluded algorithm-mode control. Valid HashML-DSA, not a
// permitted RFC 9964 pure ML-DSA signature. Never used to admit evidence.
export function forbiddenHashModeControl(role,h,payload){
 const ph=enc(h),preimage=enc(['Signature1',ph,empty,payload]);
 const d=createHash('sha512').update(preimage).digest('hex');
 const sig=bytes(rust(['hash-sign-test-only',hex(role.pq.seed),hex(Buffer.alloc(32)),d]));
 need(rust(['hash-verify-test-only',hex(role.pq.pub),d,hex(sig)])==='VALID','HashML-DSA positive control failed');
 return enc(tag([ph,M(),payload,sig]))
}
