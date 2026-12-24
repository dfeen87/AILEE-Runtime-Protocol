// Real Chrome with a temporary profile, mocked fixed public response, no external network.
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import cleanup from '../../tests/observatory_browser_cleanup.cjs';
import {capture, INTERVAL, SCOPE} from '../observer.mjs';
import worker from '../worker.mjs';
const {stopBrowser,removeProfile}=cleanup;
const chrome=process.env.CHROME_BIN;
if(!chrome)throw Error('CHROME_BIN required');
const publicDir=new URL('../public/',import.meta.url);
const now=Date.now(),slot=Math.floor(now/INTERVAL)*INTERVAL;
const hash='a'.repeat(64),parent='b'.repeat(64);
const record=await capture(slot,null,async url=>new Response(url.endsWith('/hash')?hash:JSON.stringify({id:hash,height:123,previousblockhash:parent,timestamp:1700000000})),()=>now,now);
let unavailable=false;
const types={'.html':'text/html; charset=utf-8','.mjs':'text/javascript; charset=utf-8','.css':'text/css; charset=utf-8'};
const env={DB:{prepare(){return{bind(){return this;},async all(){if(unavailable)throw Error('unavailable');return{success:true,results:[{slot_ms:slot,record:JSON.stringify(record)}]};}};}},
 ASSETS:{async fetch(req){const file=new URL(req.url).pathname==='/'?'index.html':new URL(req.url).pathname.slice(1);return new Response(fs.readFileSync(new URL(file,publicDir)),{headers:{'content-type':types[path.extname(file)]}});}}};
const wait=ms=>new Promise(resolve=>setTimeout(resolve,ms));
let proc,server,ws,browserExit;
const profile=fs.mkdtempSync(path.join(os.tmpdir(),'ailee-live-browser-'));
const processGroup=process.platform!=='win32';
const requests=[],errors=[],pending=new Map();let counter=0;
try{
 server=http.createServer(async(req,res)=>{
  try{const response=await worker.fetch(new Request('http://127.0.0.1:'+server.address().port+req.url,{method:req.method}),env);
   res.writeHead(response.status,Object.fromEntries(response.headers));res.end(Buffer.from(await response.arrayBuffer()));
  }catch{res.writeHead(500);res.end();}
 });
 server.listen(0,'127.0.0.1');await once(server,'listening');const origin='http://127.0.0.1:'+server.address().port;
 proc=spawn(chrome,['--headless=new','--no-sandbox','--disable-dev-shm-usage','--disable-background-networking','--no-first-run','--no-default-browser-check','--remote-debugging-port=0','--remote-debugging-address=127.0.0.1','--user-data-dir='+profile,'about:blank'],{stdio:['ignore','ignore','pipe'],detached:processGroup});
 proc.stderr.resume();proc.on('exit',code=>{browserExit='Chrome exited '+code;});proc.on('error',err=>{browserExit=err.message;});
 const portFile=path.join(profile,'DevToolsActivePort');
 for(let i=0;i<100&&!fs.existsSync(portFile);i++){if(browserExit)throw Error(browserExit);await wait(100);}
 assert.ok(fs.existsSync(portFile),'Chrome CDP not initialized');
 const port=fs.readFileSync(portFile,'utf8').split('\n')[0];
 const v=await(await fetch('http://127.0.0.1:'+port+'/json/version')).json();
 const tabs=await(await fetch('http://127.0.0.1:'+port+'/json/list')).json();
 ws=new WebSocket(tabs.find(t=>t.type==='page').webSocketDebuggerUrl);
 await new Promise((resolve,reject)=>{const t=setTimeout(()=>reject(Error('CDP timeout')),5000);ws.addEventListener('open',()=>{clearTimeout(t);resolve();},{once:true});ws.addEventListener('error',reject,{once:true});});
 ws.addEventListener('message',e=>{const m=JSON.parse(e.data);if(m.id&&pending.has(m.id)){const x=pending.get(m.id);pending.delete(m.id);clearTimeout(x.timer);m.error?x.reject(Error(m.error.message)):x.resolve(m.result);}if(m.method==='Network.requestWillBeSent')requests.push(m.params.request);if(m.method==='Runtime.exceptionThrown')errors.push(m.params.exceptionDetails.text);});
 function send(method,params={}){return new Promise((resolve,reject)=>{const id=++counter,timer=setTimeout(()=>{pending.delete(id);reject(Error('CDP timeout '+method));},10000);pending.set(id,{resolve,reject,timer});ws.send(JSON.stringify({id,method,params}));});}
 async function evaluate(expression){const r=await send('Runtime.evaluate',{expression,returnByValue:true});if(r.exceptionDetails)throw Error(r.exceptionDetails.text);return r.result.value;}
 async function until(fn){let last;for(let i=0;i<100;i++){try{last=await fn();if(last)return;}catch{}await wait(100);}throw Error('Browser assertion timed out: '+JSON.stringify(last));}
 await send('Network.enable');await send('Runtime.enable');await send('Page.enable');
 // Fake the opt-in WebSocket at the browser boundary; no real external connection.
 await send('Page.addScriptToEvaluateOnNewDocument',{source:`window.__opens=0; window.WebSocket=class extends EventTarget {
  static OPEN=1; constructor(url){super();if(url!=='wss://mempool.space/api/v1/ws')throw Error('wrong URL');window.__opens++;this.readyState=0;setTimeout(()=>{this.readyState=1;this.dispatchEvent(new Event('open'));},0);}
  send(data){if(JSON.parse(data).action==='init')this.dispatchEvent(new MessageEvent('message',{data:JSON.stringify({block:{id:'${hash}',height:124}})}));}
  close(){this.readyState=3;this.dispatchEvent(new Event('close'));}
 };`});
 await send('Emulation.setDeviceMetricsOverride',{width:1280,height:900,deviceScaleFactor:1,mobile:false});
 await send('Page.navigate',{url:origin+'/'});
 await until(()=>evaluate("document.getElementById('a-height')?.textContent==='123'"));
 assert.equal(await evaluate("document.getElementById('agreement').textContent"),'TWO_SOURCES_AGREE');
 assert.equal(await evaluate('window.__opens'),0);
 await evaluate("document.getElementById('connect').click();true");
 await until(()=>evaluate("document.getElementById('ws-height')?.textContent==='124'"));
 assert.equal(await evaluate('window.__opens'),1);
 await evaluate("document.getElementById('connect').click();true");
 assert.equal(await evaluate("document.getElementById('ws-status').textContent"),'DISCONNECTED');
 await send('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:1,mobile:true});
 await wait(250);assert.equal(await evaluate('document.documentElement.scrollWidth<=window.innerWidth'),true);
 unavailable=true;
 await evaluate("document.getElementById('refresh').click();true");
 await until(()=>evaluate("document.getElementById('sample-badge').textContent==='UNAVAILABLE'"));
 assert.deepEqual(errors,[]);
 assert.deepEqual(requests.filter(r=>!r.url.startsWith(origin+'/')||r.method!=='GET'),[]);
 console.log(JSON.stringify({browser:v.Browser,desktop_rendered:true,mobile_no_overflow:true,opt_in_stream_only:true,mock_report_rendered:true,disconnect_checked:true,storage_failure_visible:true,external_requests:0,scope:'LOCALHOST_MOCKED_STREAM_NOT_REAL_HOSTED_SERVICE'}));
}finally{
 try{if(ws)ws.close();await stopBrowser(proc,{processGroup});}finally{if(server){server.closeAllConnections();server.close();}removeProfile(profile);}
}
