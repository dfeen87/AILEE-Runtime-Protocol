// Each invocation is a distinct local process. Private key supplied only through stdin.
import {readFileSync} from 'node:fs';
import {createPrivateKey} from 'node:crypto';
import {signed} from './continuity.mjs';
const q=JSON.parse(readFileSync(0,'utf8'));
const key={privateKey:createPrivateKey(q.private_pem)};
process.stdout.write(JSON.stringify(signed('ailee-40i-producer-run-v1',q.body,key)));
