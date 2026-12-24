import {readFileSync} from 'node:fs';
import {thirdStatement,signedNote,wireAdmit,keyInventory} from './wire.mjs';
import {hex} from '../phase40h/scitt.mjs';
const x=JSON.parse(readFileSync(0,'utf8'));
if(x.mode==='third')process.stdout.write(hex(thirdStatement()));
else if(x.mode==='note')process.stdout.write(hex(signedNote(x.size,Buffer.from(x.root,'hex'),x.origin)));
else if(x.mode==='gate')process.stdout.write(JSON.stringify(wireAdmit(x.config,x.checkpoint,x.votes)));
else if(x.mode==='keys')process.stdout.write(JSON.stringify(keyInventory()));
else throw Error('mode');
