import {readFileSync} from 'node:fs';
import {thirdStatement,signedNote,wireAdmit,keyInventory} from './wire.mjs';
import {hex,root} from '../phase40h/scitt.mjs';
import {proof,b64,logKey,noteLine,LOGNAME,keyId,pub,body} from './wire.mjs';
import {sign} from 'node:crypto';
import {roundGate} from './hardening.mjs';
const x=JSON.parse(readFileSync(0,'utf8'));
if(x.mode==='third')process.stdout.write(hex(thirdStatement()));
else if(x.mode==='note')process.stdout.write(hex(signedNote(x.size,Buffer.from(x.root,'hex'),x.origin)));
else if(x.mode==='gate')process.stdout.write(JSON.stringify(wireAdmit(x.config,x.checkpoint,x.votes)));
else if(x.mode==='round_gate')process.stdout.write(JSON.stringify(roundGate(x.round,x.votes)));
else if(x.mode==='checkpoint_fixture'){
 const log=x.leaves.map(y=>Buffer.from(y,'hex')),entries={};
 for(let n=3;n<=5;n++){const r=root(log.slice(0,n));entries[n]={note:hex(signedNote(n,r)),proof:n===3?[]:proof(log.slice(0,n),3).map(b64)}}
 const b=Buffer.concat([body(5,root(log)),Buffer.from('opaque-extension\n')]);
 entries.extension=hex(Buffer.concat([b,Buffer.from('\n'+noteLine(LOGNAME,keyId(LOGNAME,1,pub(logKey)),sign(null,b,logKey.privateKey)))]));
 process.stdout.write(JSON.stringify(entries));
}
else if(x.mode==='keys')process.stdout.write(JSON.stringify(keyInventory()));
else throw Error('mode');
