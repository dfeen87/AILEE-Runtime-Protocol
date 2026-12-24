// Actual headless browser against the local OFFLINE preview. No external source fetch.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawn} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import cleanup from '../../../tests/observatory_browser_cleanup.cjs';
const {stopBrowser,removeProfile}=cleanup;
const chrome=process.env.CHROME_BIN;if(!chrome)throw Error('CHROME_BIN required');
const cwd=fileURLToPath(new URL('.',import.meta.url));
const profile=fs.mkdtempSync(path.join(os.tmpdir(),'ailee-40e-browser-'));
const processGroup=process.platform!=='win32';
let python,proc,ws,origin,browserExit;
const wait=ms=>new Promise(resolve=>setTimeout(resolve,ms));
const requests=[],errors=[],pending=new Map();let counter=0;
try{
 python=spawn('python3',['-u','-c','from preview import Preview,make_server; p=Preview(); s=make_server(p,0); print(s.server_address[1],flush=True); s.serve_forever()'],{cwd,stdio:['ignore','pipe','pipe']});
 python.stderr.resume();
 const port=await new Promise((resolve,reject)=>{let text='';const timer=setTimeout(()=>reject(Error('Preview startup timeout')),10000);python.on('error',reject);python.on('exit',code=>reject(Error('Preview exited '+code)));python.stdout.on('data',b=>{text+=b.toString();if(text.includes('\n')){clearTimeout(timer);resolve(Number(text.trim()));}})});
 assert.ok(port>0);origin='http://127.0.0.1:'+port;
 proc=spawn(chrome,['--headless=new','--no-sandbox','--disable-dev-shm-usage','--disable-background-networking','--no-first-run','--no-default-browser-check','--remote-debugging-port=0','--remote-debugging-address=127.0.0.1','--user-data-dir='+profile,'about:blank'],{stdio:['ignore','ignore','pipe'],detached:processGroup});
 proc.stderr.resume();proc.on('exit',c=>{browserExit='Chrome exited '+c;});proc.on('error',e=>{browserExit=e.message;});
 const portFile=path.join(profile,'DevToolsActivePort');
 for(let i=0;i<100&&!fs.existsSync(portFile);i++){if(browserExit)throw Error(browserExit);await wait(100)}
 assert.ok(fs.existsSync(portFile));const cdp=fs.readFileSync(portFile,'utf8').split('\n')[0];
 const ver=await(await fetch('http://127.0.0.1:'+cdp+'/json/version')).json();
 const tabs=await(await fetch('http://127.0.0.1:'+cdp+'/json/list')).json();ws=new WebSocket(tabs.find(t=>t.type==='page').webSocketDebuggerUrl);
 await new Promise((resolve,reject)=>{const t=setTimeout(()=>reject(Error('CDP timeout')),5000);ws.addEventListener('open',()=>{clearTimeout(t);resolve()},{once:true});ws.addEventListener('error',reject,{once:true})});
 ws.addEventListener('message',e=>{const m=JSON.parse(e.data);if(m.id&&pending.has(m.id)){const p=pending.get(m.id);pending.delete(m.id);clearTimeout(p.timer);m.error?p.reject(Error(m.error.message)):p.resolve(m.result)}if(m.method==='Network.requestWillBeSent')requests.push(m.params.request);if(m.method==='Runtime.exceptionThrown')errors.push(m.params.exceptionDetails.text);});
 function send(method,params={}){return new Promise((resolve,reject)=>{const id=++counter,timer=setTimeout(()=>{pending.delete(id);reject(Error('CDP timeout '+method))},10000);pending.set(id,{resolve,reject,timer});ws.send(JSON.stringify({id,method,params}));});}
 async function evaluate(expression){const r=await send('Runtime.evaluate',{expression,returnByValue:true});if(r.exceptionDetails)throw Error(r.exceptionDetails.text);return r.result.value;}
 async function until(fn){for(let i=0;i<100;i++){try{if(await fn())return;}catch{}await wait(100)}throw Error('Browser assertion timed out');}
 await send('Network.enable');await send('Runtime.enable');await send('Page.enable');
 // Synthetic UI failure after successful offline load, independent from server transport tests.
 await send('Page.addScriptToEvaluateOnNewDocument',{source:`window.__failLive=false;const realFetch=window.fetch;window.fetch=(url,opts)=>window.__failLive&&url==='/api/live'?Promise.resolve(new Response('bad body',{status:503})):realFetch(url,opts);`});
 await send('Emulation.setDeviceMetricsOverride',{width:1440,height:980,deviceScaleFactor:1,mobile:false});
 await send('Page.navigate',{url:origin+'/'});
 await until(()=>evaluate("document.getElementById('node-count')?.textContent==='541' && document.getElementById('bucket-count')?.textContent==='12'"));
 assert.equal(await evaluate("document.getElementById('edge-count').textContent"),'544');
 assert.equal(await evaluate("document.getElementById('live-badge').textContent"),'FROZEN CAPTURE · NOT LIVE');
 assert.equal(await evaluate("document.getElementById('agree-count').textContent"),'5');
 await evaluate("const s=document.getElementById('search');s.value='tick:250';s.dispatchEvent(new Event('input'));true");
 await until(()=>evaluate("document.querySelector('#results button')?.textContent==='tick:250'"));
 await evaluate("document.querySelector('#results button').click();true");
 await until(()=>evaluate("document.getElementById('selected').textContent.includes('tick:250')"));
 assert.ok(await evaluate("document.querySelectorAll('#neighborhood circle').length>1 && document.querySelectorAll('#relationships .relationship').length>0"));
 if(process.env.PREVIEW_SCREENSHOT){const shot=await send('Page.captureScreenshot',{format:'png',captureBeyondViewport:false});fs.writeFileSync(process.env.PREVIEW_SCREENSHOT,Buffer.from(shot.data,'base64'))}
 await send('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:1,mobile:true});await wait(250);
 assert.equal(await evaluate('document.documentElement.scrollWidth<=window.innerWidth'),true);
 await evaluate("window.__failLive=true;document.getElementById('refresh').click();true");
 await until(()=>evaluate("document.getElementById('live-badge').textContent==='UNAVAILABLE' && document.getElementById('observations').children.length===0"));
 assert.deepEqual(errors,[]);assert.deepEqual(requests.filter(r=>!r.url.startsWith(origin+'/')||r.method!=='GET'),[]);
 console.log(JSON.stringify({browser:ver.Browser,pinned_model_rendered:true,vertex_selection:true,incident_relationships:true,frozen_label:true,mobile_no_overflow:true,failed_response_cleared:true,external_or_mutating_requests:0,scope:'LOCALHOST_FROZEN_CAPTURE_BROWSER_TEST'}));
}finally{
 try{if(ws)ws.close();await stopBrowser(proc,{processGroup});}finally{if(python&&!python.killed)python.kill('SIGTERM');removeProfile(profile);}
}
