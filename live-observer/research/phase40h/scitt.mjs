// Restricted, deterministic CBOR/COSE lab profile. No external dependencies or transport.
import {createHash, createPrivateKey, createPublicKey, sign, verify} from 'node:crypto';
import assert from 'node:assert/strict';
const need=(ok,m)=>{if(!ok)throw new Error(m)};
export const H=b=>createHash('sha256').update(b).digest();
export const hex=b=>b.toString('hex');
export const bytes=h=>{need(typeof h==='string'&&/^(?:[0-9a-f]{2})+$/.test(h),'bad hex');return Buffer.from(h,'hex')};
export const canonical=x=>Buffer.from(JSON.stringify(sort(x))+'\n');
function sort(x){if(Array.isArray(x))return x.map(sort);if(x!==null&&typeof x==='object')return Object.fromEntries(Object.keys(x).sort().map(k=>[k,sort(x[k])]));return x}
export const digest=x=>hex(H(canonical(x)));
const tag=x=>({tag:18,value:x});
export const M=(...pairs)=>new Map(pairs);
const cat=(...items)=>Buffer.concat(items);
function head(t,n){
 need(Number.isSafeInteger(n)&&n>=0&&n<=0xffffffff,'CBOR integer bound');
 if(n<24)return Buffer.from([t*32+n]);
 if(n<256)return Buffer.from([t*32+24,n]);
 if(n<65536){const b=Buffer.alloc(3);b[0]=t*32+25;b.writeUInt16BE(n,1);return b}
 const b=Buffer.alloc(5);b[0]=t*32+26;b.writeUInt32BE(n,1);return b
}
export function enc(x){
 if(x===null)return Buffer.from([0xf6]);
 if(Number.isSafeInteger(x))return x>=0?head(0,x):head(1,-1-x);
 if(Buffer.isBuffer(x))return cat(head(2,x.length),x);
 if(typeof x==='string'){const b=Buffer.from(x,'utf8');return cat(head(3,b.length),b)}
 if(Array.isArray(x))return cat(head(4,x.length),...x.map(enc));
 if(x instanceof Map){const pairs=[...x].map(([k,v])=>[enc(k),enc(v)]).sort((a,b)=>Buffer.compare(a[0],b[0]));return cat(head(5,pairs.length),...pairs.flat())}
 if(x?.tag===18)return cat(head(6,18),enc(x.value));
 throw new Error('unsupported CBOR type')
}
export function dec(raw){
 need(Buffer.isBuffer(raw)&&raw.length<=65536,'CBOR size bound');let p=0;
 function read(depth){
  need(depth<=12&&p<raw.length,'CBOR depth/truncation');const b=raw[p++],t=b>>5,a=b&31;if(b===0xf6)return null;
  let n=a;
  if(a>=24){need(a<=26&&p+2**(a-24)<=raw.length,'CBOR length');const len=2**(a-24);n=raw.readUIntBE(p,len);p+=len;need(n>=(a===24?24:a===25?256:65536),'non-minimal CBOR')}
  if(t===0)return n;if(t===1)return -1-n;
  if(t===2||t===3){need(p+n<=raw.length,'truncation');const v=raw.subarray(p,p+n);p+=n;if(t===2)return v;return new TextDecoder('utf-8',{fatal:true}).decode(v)}
  need(n<=128,'container bound');
  if(t===4)return Array.from({length:n},()=>read(depth+1));
  if(t===5){const m=new Map();for(let i=0;i<n;i++){const k=read(depth+1);need(typeof k==='string'||Number.isSafeInteger(k),'unsupported map key');need(!m.has(k),'duplicate CBOR map key');m.set(k,read(depth+1))}return m}
  if(t===6&&n===18)return tag(read(depth+1));throw new Error('unsupported CBOR')
 }
 const v=read(0);need(p===raw.length&&enc(v).equals(raw),'trailing or noncanonical CBOR');return v
}
export const SCOPE='OFFLINE_SCITT_RECEIPT_LAB_ONLY';
export const SUBJECT='urn:ailee:phase40g:evidence';
export const ISSUER='urn:ailee:lab:producer';
export const TS='urn:ailee:lab:transparency-service';
// Public deterministic fixture seeds, deliberately non-secret and NEVER deployment credentials.
export function fixture(name){
 const seed=H(Buffer.from('AILEE-40H-PUBLIC-TEST-KEY:'+name));
 const privateKey=createPrivateKey({key:cat(Buffer.from('302e020100300506032b657004220420','hex'),seed),format:'der',type:'pkcs8'});
 const publicKey=createPublicKey(privateKey), publicDer=publicKey.export({format:'der',type:'spki'});
 return {privateKey,publicKey,publicDer,kid:H(publicDer).subarray(0,16)}
}
export function protectedMap(key,iss,sub,extra=[]){
 return M([1,-19],[4,key.kid],[15,M([1,iss],[2,sub])],...extra)
}
export function sign1(key,headers,payload,unprotected=M(),detached=false){
 const ph=enc(headers),sig=sign(null,enc(['Signature1',ph,Buffer.alloc(0),payload]),key.privateKey);
 return enc(tag([ph,unprotected,detached?null:payload,sig]))
}
function parsed(raw){
 const t=dec(raw);need(t?.tag===18&&Array.isArray(t.value)&&t.value.length===4,'not tagged COSE_Sign1');
 const [ph,uh,payload,sig]=t.value;
 need(Buffer.isBuffer(ph)&&uh instanceof Map&&(payload===null||Buffer.isBuffer(payload))&&Buffer.isBuffer(sig)&&sig.length===64,'bad Sign1 fields');
 const h=dec(ph);need(h instanceof Map,'protected headers not map');
 return {ph,uh,payload,sig,h}
}
export function verify1(raw,key,headers,payload,unprotected,detached=false){
 const p=parsed(raw);
 need(enc(headers).equals(p.ph),'protected header mismatch');
 need(enc(unprotected).equals(enc(p.uh)),'unprotected profile mismatch');
 need(detached?p.payload===null:Buffer.isBuffer(p.payload)&&p.payload.equals(payload),'payload mismatch');
 need(verify(null,enc(['Signature1',p.ph,Buffer.alloc(0),payload]),key.publicKey,p.sig),'invalid COSE signature');
 return p
}
export function statement(key,claim){
 return sign1(key,protectedMap(key,ISSUER,SUBJECT,[[3,'application/json']]),canonical(claim))
}
export function readStatement(raw,key){
 const p=parsed(raw);need(Buffer.isBuffer(p.payload),'detached statement unsupported in lab');
 verify1(raw,key,protectedMap(key,ISSUER,SUBJECT,[[3,'application/json']]),p.payload,M());
 const claim=JSON.parse(p.payload.toString('utf8'));need(canonical(claim).equals(p.payload),'noncanonical claim');return claim
}
// RFC 9162 SHA-256: separate leaf and internal-node domains.
const leaf=b=>H(cat(Buffer.from([0]),b));
const parent=(l,r)=>H(cat(Buffer.from([1]),l,r));
function split(n){need(n>1,'split size');let k=1;while(k*2<n)k*=2;return k}
export function root(log){need(log.length<=64,'lab log bound');if(!log.length)return H(Buffer.alloc(0));if(log.length===1)return leaf(log[0]);const k=split(log.length);return parent(root(log.slice(0,k)),root(log.slice(k)))}
export function inclusion(log,i){need(Number.isInteger(i)&&i>=0&&i<log.length,'index');if(log.length===1)return [];const k=split(log.length);return i<k?[...inclusion(log.slice(0,k),i),root(log.slice(k))]:[...inclusion(log.slice(k),i-k),root(log.slice(0,k))]}
export function verifyInclusion(entry,n,i,path){
 need(Number.isInteger(n)&&n>=2&&n<=64&&Number.isInteger(i)&&i>=0&&i<n&&Array.isArray(path)&&path.length>0&&path.length<=6&&path.every(x=>Buffer.isBuffer(x)&&x.length===32),'invalid inclusion shape');
 let j=0;function rec(n,i){if(n===1)return leaf(entry);const k=split(n);if(i<k){const l=rec(k,i);need(j<path.length,'short path');return parent(l,path[j++])}const r=rec(n-k,i-k);need(j<path.length,'short path');return parent(path[j++],r)}
 const result=rec(n,i);need(j===path.length,'extra inclusion hash');return result
}
export function consistency(log,m){
 need(Number.isInteger(m)&&m>=1&&m<log.length,'consistency size');
 function sub(xs,m,complete){if(m===xs.length)return complete?[]:[root(xs)];const k=split(xs.length);return m<=k?[...sub(xs.slice(0,k),m,complete),root(xs.slice(k))]:[...sub(xs.slice(k),m-k,false),root(xs.slice(0,k))]}
 return sub(log,m,true)
}
export function verifyConsistency(m,n,oldRoot,newRoot,path){
 need(Number.isInteger(m)&&Number.isInteger(n)&&m>=1&&m<n&&n<=64&&Array.isArray(path)&&path.length>0&&path.length<=7&&path.every(x=>Buffer.isBuffer(x)&&x.length===32),'invalid consistency shape');
 let fn=m-1,sn=n-1;while((fn&1)===1){fn>>=1;sn>>=1}
 let fr,sr,j=0;if(fn===0){fr=sr=oldRoot}else{fr=sr=path[j++]}
 for(;j<path.length;j++){need(sn!==0,'extra consistency hash');const c=path[j];if((fn&1)===1||fn===sn){fr=parent(c,fr);sr=parent(c,sr);while(fn!==0&&(fn&1)===0){fn>>=1;sn>>=1}}else{sr=parent(sr,c)}fn>>=1;sn>>=1}
 need(sn===0&&fr.equals(oldRoot)&&sr.equals(newRoot),'inconsistent checkpoint');return true
}
function receiptHeaders(key,kind,n){return protectedMap(key,TS,SUBJECT,[[395,1],['ailee-proof-kind',kind],['ailee-tree-size',n]])}
export function inclusionReceipt(key,log,i){
 need(log.length>=2,'single-entry receipt excluded by nonempty path profile');
 const n=log.length;return sign1(key,receiptHeaders(key,'inclusion',n),root(log),M([396,M([-1,[enc([n,i,inclusion(log,i)])]])]),true)
}
export function consistencyReceipt(key,log,m){
 const n=log.length;return sign1(key,receiptHeaders(key,'consistency',n),root(log),M([396,M([-2,[enc([m,n,consistency(log,m)])]])]),true)
}
function proofField(p,kind){
 need(p.uh.size===1&&p.uh.get(396) instanceof Map,'missing VDP');
 const proofs=p.uh.get(396);need(proofs.size===1&&Array.isArray(proofs.get(kind))&&proofs.get(kind).length===1,'wrong VDP type/count');
 const proof=dec(proofs.get(kind)[0]);need(Array.isArray(proof)&&proof.length===3,'proof shape');return proof
}
export function checkInclusion(key,entry,receipt){
 const p=parsed(receipt),[n,i,path]=proofField(p,-1),r=verifyInclusion(entry,n,i,path);
 verify1(receipt,key,receiptHeaders(key,'inclusion',n),r,p.uh,true);return {size:n,index:i,root:r}
}
export function checkConsistency(key,receipt,oldSize,oldRoot,newSize,newRoot){
 const p=parsed(receipt),[m,n,path]=proofField(p,-2);
 need(m===oldSize&&n===newSize,'wrong retained checkpoint size');
 verify1(receipt,key,receiptHeaders(key,'consistency',n),newRoot,p.uh,true);
 return verifyConsistency(m,n,oldRoot,newRoot,path)
}
export function transparent(entry,receipt){
 const p=parsed(entry);need(p.uh.size===0,'not a canonical registered statement');
 return enc(tag([p.ph,M([394,[receipt]]),p.payload,p.sig]))
}
export function openTransparent(raw,issuerKey,tsKey){
 const p=parsed(raw);need(p.uh.size===1&&Array.isArray(p.uh.get(394))&&p.uh.get(394).length===1,'bad receipts');
 const entry=enc(tag([p.ph,M(),p.payload,p.sig])),claim=readStatement(entry,issuerKey),proof=checkInclusion(tsKey,entry,p.uh.get(394)[0]);
 return {claim,entry,proof}
}
// The additional local policy is independent of cryptographic inclusion.
// Even a passing result remains evidence only; there is no dispatcher or authority transfer.
function classify(claim,expected,currentEpoch,revoked,held){
 if(revoked)return 'HOLD_REVOKED_ISSUER_KEY';
 if(held)return 'HOLD_SOURCE_CONTINUITY';
 if(claim.local_epoch!==currentEpoch)return 'HOLD_STALE_EPOCH';
 if(!canonical(claim).equals(canonical(expected)))return 'REJECT_SEMANTIC_EVIDENCE';
 return 'VERIFIED_LOCAL_EVIDENCE_ONLY'
}

export function evaluateEvidence(raw,issuerKey,tsKey,context){
 const {expected,currentEpoch,revoked,held,expectedSize,expectedRoot}=context;
 need(Number.isSafeInteger(currentEpoch)&&currentEpoch>=1&&typeof revoked==='boolean'&&typeof held==='boolean'
      &&Number.isInteger(expectedSize)&&Buffer.isBuffer(expectedRoot)&&expectedRoot.length===32&&expected&&typeof expected==='object','missing trusted evaluation context');
 const opened=openTransparent(raw,issuerKey,tsKey);
 need(opened.proof.size===expectedSize&&opened.proof.root.equals(expectedRoot),'receipt does not match independently selected checkpoint');
 return classify(opened.claim,expected,currentEpoch,revoked,held);
}
