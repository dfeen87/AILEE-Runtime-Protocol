import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import {EventEmitter,once} from 'node:events';
import {PassThrough} from 'node:stream';
import {waitForChrome} from './browser-startup.mjs';

function setup(){
 const profile=fs.mkdtempSync(path.join(os.tmpdir(),'ailee-cdp-startup-'));
 const proc=Object.assign(new EventEmitter(),{stderr:new PassThrough(),exitCode:null,signalCode:null});
 return {profile,proc,portFile:path.join(profile,'DevToolsActivePort'),cleanup:()=>fs.rmSync(profile,{recursive:true,force:true})};
}
test('CDP startup tolerates delayed partial port file and unavailable page, then validates exact loopback target',async()=>{
 const x=setup();let ready=false;
 const server=http.createServer((req,res)=>{
  res.setHeader('Content-Type','application/json');
  const port=server.address().port;
  if(req.url==='/json/version')res.end(JSON.stringify({Browser:'Fixture/1'}));
  else if(req.url==='/json/list')res.end(JSON.stringify(ready?[{type:'page',webSocketDebuggerUrl:'ws://127.0.0.1:'+port+'/devtools/page/fixture'}]:[]));
  else{res.statusCode=404;res.end('{}')}
 });
 try{
  server.listen(0,'127.0.0.1');await once(server,'listening');
  const port=server.address().port;
  fs.writeFileSync(x.portFile,String(port));
  const gate=waitForChrome(x.proc,x.profile,{timeoutMs:3000,pollMs:10});
  await new Promise(r=>setTimeout(r,40));
  fs.writeFileSync(x.portFile,port+'\n/devtools/browser/fixture\n');
  await new Promise(r=>setTimeout(r,40));ready=true;
  const result=await gate;
  assert.equal(result.version.Browser,'Fixture/1');
  assert.equal(result.webSocketDebuggerUrl,'ws://127.0.0.1:'+port+'/devtools/page/fixture');
 }finally{server.closeAllConnections();server.close();x.cleanup()}
});
test('Chrome exit fails closed with stderr rather than an opaque assertion',async()=>{
 const x=setup();try{
  const gate=waitForChrome(x.proc,x.profile,{timeoutMs:1500,pollMs:10});
  x.proc.stderr.write('fixture stderr');x.proc.exitCode=7;x.proc.emit('exit',7,null);
  await assert.rejects(gate,/Chrome exited: 7.*fixture stderr/);
 }finally{x.cleanup()}
});
test('missing or malformed file fails on a bounded timeout and retains diagnostic',async()=>{
 const x=setup();try{
  fs.writeFileSync(x.portFile,'bad\n');
  const gate=waitForChrome(x.proc,x.profile,{timeoutMs:120,pollMs:10});
  x.proc.stderr.write('fixture startup stalled');
  await assert.rejects(gate,/readiness timed out.*invalid DevToolsActivePort.*fixture startup stalled/);
 }finally{x.cleanup()}
});
