// Phase 42A AILEE COSE_Sign1 helper reusing Phase 40H/40J Ed25519 + pure ML-DSA-65 (ctx="").
import {createPrivateKey,createPublicKey,generateKeyPairSync,randomBytes} from 'node:crypto';
import {readFileSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {enc,M,H,hex,bytes,fixture} from '../phase40h/scitt.mjs';
import {ED,PQ,publicPQ,rolePublic,headers,cose,parse,verifyEnvelope} from '../phase40j/hybrid.mjs';

const need=(ok,msg)=>{if(!ok)throw Error(msg)};
const input=JSON.parse(readFileSync(0,'utf8'));

function thumb(alg,pub){
 return H(enc(alg===ED?M([1,1],[-1,6],[-2,pub]):M([1,7],[3,PQ],[-1,pub])));
}

function hydrate(role,edPrivDer,pqSeed,fixed){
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

function loadPrivate(keydir,role){
 const saved=JSON.parse(readFileSync(join(keydir,role+'.json'),'utf8'));
 return hydrate(role,bytes(saved.ed_pkcs8_hex),bytes(saved.pq_seed_hex),Boolean(saved.fixed));
}

function meta(r){
 const pub=rolePublic(r);
 return {
  ed:hex(pub.ed),
  pq:hex(pub.pq),
  ed_raw_hex:hex(r.ed.pub),
  pq_raw_hex:hex(r.pq.pub),
  pq_raw_sha256:hex(H(r.pq.pub)),
  ed_kid:hex(r.ed.kid),
  pq_kid:hex(r.pq.kid),
  thumbprint:hex(H(enc([r.ed.kid,r.pq.kid])))
 };
}

if(input.mode==='keygen'){
 need(['fixture','fresh'].includes(input.campaign),'unknown campaign');
 const fixed=input.campaign==='fixture';
 const edPair=fixed?fixture('42A-issuer'):generateKeyPairSync('ed25519');
 const edDer=edPair.privateKey.export({type:'pkcs8',format:'der'});
 const pqSeed=fixed?H(Buffer.from('AILEE-42A-PUBLIC-FIXTURE-PQ:issuer')):randomBytes(32);
 const role=hydrate('issuer',edDer,pqSeed,fixed);
 writeFileSync(join(input.keydir,'issuer.json'),JSON.stringify({ed_pkcs8_hex:hex(edDer),pq_seed_hex:hex(pqSeed),fixed}),{flag:'wx',mode:0o600});
 process.stdout.write(JSON.stringify(meta(role)));
}else if(input.mode==='sign'){
 const role=loadPrivate(input.keydir,input.role||'issuer');
 const payload=bytes(input.payload_hex);
 const pub=rolePublic(role);
 const ctxBuf=input.wrong_context_hex?bytes(input.wrong_context_hex):Buffer.alloc(0);
 const pair=[ED,PQ].map(alg=>{
  const h=headers('issuer',pub,alg,payload,input.epoch,input.kind,[[3,'application/cbor']]);
  return cose(role,alg,h,payload,M(),false,ctxBuf);
 });
 process.stdout.write(JSON.stringify(pair.map(hex)));
}else if(input.mode==='verify'){
 const payload=bytes(input.payload_hex);
 const pub={ed:bytes(input.public_key.ed),pq:bytes(input.public_key.pq)};
 const bundle=input.pair.map(bytes);
 let ed_ok=false,pq_ok=false;
 if(bundle.length>=1){
  try{ed_ok=verifyEnvelope(bundle[0],ED,headers('issuer',pub,ED,payload,input.epoch,input.kind,[[3,'application/cbor']]),payload,pub.ed)===true}catch{}
 }
 if(bundle.length===2){
  try{pq_ok=verifyEnvelope(bundle[1],PQ,headers('issuer',pub,PQ,payload,input.epoch,input.kind,[[3,'application/cbor']]),payload,pub.pq)===true}catch{}
 }
 process.stdout.write(JSON.stringify({
  ed_valid:ed_ok,
  pq_valid:pq_ok,
  hybrid_admitted:bundle.length===2&&ed_ok&&pq_ok,
  authorization_granted:false
 }));
}else throw Error('unknown 42A mode');
