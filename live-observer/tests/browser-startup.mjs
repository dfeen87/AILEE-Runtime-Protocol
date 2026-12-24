// Bounded Chrome startup for the two isolated loopback smoke gates.
import fs from 'node:fs';
import path from 'node:path';
import {performance} from 'node:perf_hooks';
import {setTimeout as sleep} from 'node:timers/promises';

export async function waitForChrome(proc,profile,{timeoutMs=45000,pollMs=100}={}){
 const deadline=performance.now()+timeoutMs;
 let stderr='',failure=null,last='DevToolsActivePort not published';
 proc.stderr?.on('data',b=>{stderr=(stderr+b.toString()).slice(-6000)});
 proc.on('error',e=>{failure='Chrome spawn error: '+e.message});
 proc.on('exit',(code,signal)=>{failure='Chrome exited: '+code+' signal='+signal});
 const alive=()=>!failure&&proc.exitCode===null&&proc.signalCode===null;
 const remaining=()=>Math.max(0,Math.ceil(deadline-performance.now()));
 const diagnostic=()=>Error((failure||'Chrome CDP readiness timed out after '+timeoutMs+'ms')+'; '+last+'; stderr tail: '+(stderr||'(empty)'));
 async function get(url){
  const budget=remaining();if(!budget)throw Error('startup deadline expired');
  const r=await fetch(url,{redirect:'error',signal:AbortSignal.timeout(Math.min(1000,budget))});
  if(!r.ok)throw Error('CDP HTTP '+r.status);
  return r.json();
 }
 while(remaining()){
  if(!alive())throw diagnostic();
  try{
   const content=fs.readFileSync(path.join(profile,'DevToolsActivePort'),'utf8');
   const [port,browserPath]=content.split('\n');
   if(!/^[1-9][0-9]{0,4}$/.test(port)||Number(port)>65535||!/^\/devtools\/browser\/[a-zA-Z0-9-]+$/.test(browserPath||''))throw Error('incomplete or invalid DevToolsActivePort');
   const base='http://127.0.0.1:'+port;
   const version=await get(base+'/json/version');
   const targets=await get(base+'/json/list');
   const page=Array.isArray(targets)&&targets.find(t=>t.type==='page');
   if(typeof version.Browser!=='string'||!page?.webSocketDebuggerUrl)throw Error('CDP version or page target not ready');
   const url=new URL(page.webSocketDebuggerUrl);
   if(url.protocol!=='ws:'||url.hostname!=='127.0.0.1'||url.port!==port||!url.pathname.startsWith('/devtools/page/')||url.username||url.password||url.search||url.hash)throw Error('non-loopback CDP target');
   if(!alive()||performance.now()>deadline)throw diagnostic();
   return {version,webSocketDebuggerUrl:url.href};
  }catch(e){last=e.code==='ENOENT'?'DevToolsActivePort not published':e.message}
  const budget=remaining();if(budget)await sleep(Math.min(pollMs,budget));
 }
 throw diagnostic();
}
