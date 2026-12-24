// Phase 41A lab-only COSE roles and asynchronous receipt issuance.
// The fixed fixture keys are public test material, never deployment credentials.
import {createPrivateKey,createPublicKey,generateKeyPairSync} from 'node:crypto';
import {readFileSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {enc,dec,M,H,hex,bytes,canonical,fixture,sign1,verify1,root,inclusion,consistency,transparent} from '../phase40h/scitt.mjs';
const SUB='urn:ailee:phase40l:local-observatory';
const ROLES=['recovery-authority','replacement-producer','transparency-service'];
const input=JSON.parse(readFileSync(0,'utf8'));
const need=(condition,msg)=>{if(!condition)throw Error(msg)};
const keyOf=der=>{
 const publicKey=createPublicKey({key:bytes(der),type:'spki',format:'der'}),publicDer=publicKey.export({type:'spki',format:'der'});
 need(publicDer.length===44&&publicDer.subarray(0,12).equals(Buffer.from('302a300506032b6570032100','hex')),'not Ed25519 SPKI');
 return {publicKey,publicDer,kid:H(enc(M([1,1],[-1,6],[-2,publicDer.subarray(-32)])))};
};
function privateRole(role){
 need(ROLES.includes(role),'unknown lab role');
 const privateKey=createPrivateKey({key:readFileSync(join(input.keydir,role+'.der')),type:'pkcs8',format:'der'});
 const k=keyOf(hex(createPublicKey(privateKey).export({type:'spki',format:'der'})));
 return {...k,privateKey};
}
function head(k,role,kind){
 need(ROLES.includes(role)&&['exit-authorization','proof-of-possession','quarantine-exit','active-checkpoint','receipt-inclusion','receipt-consistency'].includes(kind),'profile');
 return M([1,-19],[2,['ailee-profile']],[3,'application/json'],[4,k.kid],[15,M([1,'urn:ailee:phase41a:'+role],[2,SUB])],['ailee-profile','AILEE_41A_'+kind.toUpperCase().replaceAll('-','_')]);
}
function parse(raw){const x=dec(raw);need(x?.tag===18&&Array.isArray(x.value)&&x.value.length===4,'not Sign1');return x.value}
function receiptHead(k,kind,n){
 const m=head(k,'transparency-service',kind);m.delete(3);m.set(395,1);m.set('ailee-tree-size',n);return m;
}
if(input.mode==='keygen'){
 need(['fixture','fresh'].includes(input.campaign),'unknown campaign');
 const keys={};
 for(const role of ROLES){
  const pair=input.campaign==='fixture'?fixture('41A-'+role):generateKeyPairSync('ed25519');
  const der=pair.privateKey.export({type:'pkcs8',format:'der'});
  writeFileSync(join(input.keydir,role+'.der'),der,{flag:'wx',mode:0o600});
  const k=keyOf(hex(createPublicKey(pair.privateKey).export({type:'spki',format:'der'})));
  keys[role]={public_spki:hex(k.publicDer),thumbprint:hex(k.kid)};
 }
 process.stdout.write(JSON.stringify(keys));
}else if(input.mode==='sign'){
 const k=privateRole(input.role);
 process.stdout.write(hex(sign1(k,head(k,input.role,input.kind),canonical(input.body),M())));
}else if(input.mode==='legacy-adversary'){
 // Intentionally public old 40L fixture key, for negative controls only.
 const pair=fixture('40L-continuity-producer'),k=keyOf(hex(pair.publicDer));
 need([ 'exit-authorization','active-checkpoint' ].includes(input.kind),'legacy adversary scope');
 process.stdout.write(hex(sign1({...k,privateKey:pair.privateKey},head(k,input.role,input.kind),canonical(input.body),M())));
}else if(input.mode==='verify'){
 const raw=bytes(input.wire),k=keyOf(input.public_spki),[ph,uh,payload,sig]=parse(raw);
 need(Buffer.isBuffer(payload),'detached grant');
 verify1(raw,k,head(k,input.role,input.kind),payload,M());
 const value=JSON.parse(payload.toString('utf8'));need(canonical(value).equals(payload),'noncanonical JSON');
 process.stdout.write(JSON.stringify(value));
}else if(input.mode==='backfill'){
 need(input.online===true,'MOCK_TS_UNAVAILABLE');
 const k=privateRole('transparency-service'),log=input.entries.map(bytes),n=log.length,m=input.old_size;
 need(n>=3&&n<=32&&Number.isInteger(m)&&m>=2&&m<n,'bounded receipt inventory');
 for(const entry of log){const [,uh,payload]=parse(entry);need(uh instanceof Map&&uh.size===0&&Buffer.isBuffer(payload),'requires bare signed entry');}
 const receipts=log.map((_,i)=>sign1(k,receiptHead(k,'receipt-inclusion',n),root(log),M([396,M([-1,[enc([n,i,inclusion(log,i)])]])]),true));
 const consistencyReceipt=sign1(k,receiptHead(k,'receipt-consistency',n),root(log),M([396,M([-2,[enc([m,n,consistency(log,m)])]])]),true);
 const oldRoot=root(log.slice(0,m)), oldReceipt=sign1(k,receiptHead(k,'receipt-inclusion',m),oldRoot,M([396,M([-1,[enc([m,0,inclusion(log.slice(0,m),0)])]])]),true);
 process.stdout.write(JSON.stringify({old_size:m,new_size:n,old_root:hex(oldRoot),new_root:hex(root(log)),
    old_inclusion:hex(oldReceipt),consistency:hex(consistencyReceipt),receipts:receipts.map(hex),wrapped:log.map((x,i)=>hex(transparent(x,receipts[i])))}));
}else throw Error('unknown lab mode');
