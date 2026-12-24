// Local deterministic Ed25519 fixture signer/verifier, not deployment identity.
import {readFileSync} from 'node:fs';
import {enc,M,H,hex,canonical,fixture,sign1,dec,verify1} from '../phase40h/scitt.mjs';
const key=fixture('40L-continuity-producer');
const pub=key.publicDer.subarray(-32);
key.kid=H(enc(M([1,1],[-1,6],[-2,pub])));
const subject='urn:ailee:phase40l:local-observatory';
const issuer='urn:ailee:phase40l:fixture-producer';
const h=M([1,-19],[2,['ailee-profile']],[3,'application/json'],[4,key.kid],[15,M([1,issuer],[2,subject])],['ailee-profile','AILEE_40L_LOCAL_CONTINUITY_V1']);
const input=JSON.parse(readFileSync(0,'utf8'));
if(input.mode==='sign'){
 const payload=canonical(input.body);process.stdout.write(hex(sign1(key,h,payload,M())));
}else if(input.mode==='verify'){
 const raw=Buffer.from(input.statement,'hex'),v=dec(raw);
 if(v?.tag!==18||!Array.isArray(v.value)||v.value.length!==4||!Buffer.isBuffer(v.value[2]))throw Error('bad local COSE');
 const body=JSON.parse(v.value[2].toString('utf8'));
 verify1(raw,key,h,canonical(body),M());process.stdout.write(JSON.stringify(body));
}else if(input.mode==='key'){
 process.stdout.write(JSON.stringify({public_spki:hex(key.publicDer),thumbprint:hex(key.kid)}))
}else throw Error('mode');
