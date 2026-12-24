// Actual existing AILEE 40J COSE profile, raw canonical JSON payload.
import {readFileSync} from 'node:fs';
import {makeRole,rolePublic,pair,checkPair} from '../phase40j/hybrid.mjs';
const x=JSON.parse(readFileSync(0,'utf8'));
if(!['issuer','continuity'].includes(x.role))throw Error('role');
const role=makeRole('41D-'+x.role),keys=rolePublic(role);
const kind=x.role==='issuer'?'ailee-vcp-grant-v1':'ailee-vcp-continuity-v1';
const result=x.mode==='raw_keys'?{ed:role.ed.pub.toString('hex'),pq:role.pq.pub.toString('hex')}:
 x.mode==='keys'?Object.fromEntries(Object.entries(keys).map(([k,b])=>[k,b.toString('hex')])):
 x.mode==='sign'?pair(role,x.role,Buffer.from(x.body,'hex'),x.epoch,kind).map(b=>b.toString('hex')):
 x.mode==='verify'?checkPair(x.pair.map(b=>Buffer.from(b,'hex')),keys,x.role,Buffer.from(x.body,'hex'),x.epoch,kind):(()=>{throw Error('mode')})();
process.stdout.write(JSON.stringify(result));
