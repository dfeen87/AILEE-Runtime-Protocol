/* Real browser smoke using the runner's installed Chromium/Chrome and CDP.
 * No package install, browser cookies, external site or backend. Missing
 * browser is a hard failure; the CI candidate is not uploaded on failure.
 */
const assert=require("node:assert/strict");
const http=require("node:http"),fs=require("node:fs"),os=require("node:os"),path=require("node:path");
const {spawn}=require("node:child_process"),{once}=require("node:events");
const {stopBrowser,removeProfile}=require("./observatory_browser_cleanup.cjs");
const site=path.resolve(process.argv[2]||"observatory-site");
const output=process.argv[3]||"observatory-browser-qualification.json";
const chromium=process.env.CHROME_BIN;
if(!chromium)throw Error("CHROME_BIN must name runner's installed Chrome");
const manifest=JSON.parse(fs.readFileSync(path.join(site,"site-manifest.json"),"utf8"));
const names=new Set(["site-manifest.json",...Object.keys(manifest.payload.files)]);
const wait=ms=>new Promise(r=>setTimeout(r,ms));
const types={".html":"text/html; charset=utf-8",".js":"text/javascript; charset=utf-8",".css":"text/css; charset=utf-8",".json":"application/json; charset=utf-8"};
async function main(){
 const profile=fs.mkdtempSync(path.join(os.tmpdir(),"ailee-browser-"));
 let tamper=false,proc,ws,server,result;
 const processGroup=process.platform!=="win32";
 const requests=[],errors=[],pending=new Map();let counter=0,browserExit;
 try{
  server=http.createServer((req,res)=>{
   const part=req.url==="/"?"index.html":req.url.slice(1);
   if(req.method!=="GET"||!names.has(part)){res.writeHead(404);res.end();return}
   let data=fs.readFileSync(path.join(site,part));
   if(tamper&&part==="evidence/governed-graph.json")data=Buffer.concat([data,Buffer.from("x")]);
   res.writeHead(200,{"Content-Type":types[path.extname(part)]||"application/octet-stream","Content-Length":data.length,"Cache-Control":"no-store","X-Content-Type-Options":"nosniff"});res.end(data);
  });
  server.listen(0,"127.0.0.1");await once(server,"listening");
  const origin="http://127.0.0.1:"+server.address().port;
  proc=spawn(chromium,["--headless=new","--no-sandbox","--disable-dev-shm-usage","--disable-background-networking","--no-first-run","--no-default-browser-check","--remote-debugging-port=0","--remote-debugging-address=127.0.0.1","--user-data-dir="+profile,"about:blank"],{stdio:["ignore","ignore","pipe"],detached:processGroup});
  let stderr="";proc.stderr.on("data",b=>{stderr=(stderr+b).slice(-3000)});
  proc.on("error",e=>{browserExit=e.message});proc.on("exit",code=>{browserExit="Chrome exited: "+code+" "+stderr});
  const portFile=path.join(profile,"DevToolsActivePort");
  for(let i=0;i<100&&!fs.existsSync(portFile);i++){if(browserExit)throw Error(browserExit);await wait(100)}
  assert.ok(fs.existsSync(portFile),"Chrome CDP did not initialize");
  const port=fs.readFileSync(portFile,"utf8").split("\n")[0];
  const base="http://127.0.0.1:"+port;
  const version=await (await fetch(base+"/json/version")).json();
  const tabs=await (await fetch(base+"/json/list")).json();
  const tab=tabs.find(t=>t.type==="page");assert.ok(tab,"Chrome page target missing");
  ws=new WebSocket(tab.webSocketDebuggerUrl);
  await new Promise((ok,bad)=>{const t=setTimeout(()=>bad(Error("CDP websocket timeout")),5000);ws.addEventListener("open",()=>{clearTimeout(t);ok()},{once:true});ws.addEventListener("error",e=>{clearTimeout(t);bad(Error("CDP websocket error"))},{once:true})});
  ws.addEventListener("message",ev=>{
   const m=JSON.parse(ev.data);
   if(m.id&&pending.has(m.id)){const x=pending.get(m.id);pending.delete(m.id);clearTimeout(x.timer);m.error?x.reject(Error(m.error.message)):x.resolve(m.result);}
   if(m.method==="Network.requestWillBeSent")requests.push({url:m.params.request.url,method:m.params.request.method});
   if(m.method==="Runtime.exceptionThrown")errors.push(m.params.exceptionDetails.text);
  });
  function send(method,params={}){return new Promise((resolve,reject)=>{const id=++counter,timer=setTimeout(()=>{pending.delete(id);reject(Error("CDP timeout "+method))},8000);pending.set(id,{resolve,reject,timer});ws.send(JSON.stringify({id,method,params}))})}
  async function evaluate(expression){const r=await send("Runtime.evaluate",{expression,returnByValue:true});if(r.exceptionDetails)throw Error(r.exceptionDetails.text);return r.result.value}
  await send("Page.enable");await send("Network.enable");await send("Runtime.enable");
  await send("Emulation.setDeviceMetricsOverride",{width:1280,height:900,deviceScaleFactor:1,mobile:false});
  await send("Page.navigate",{url:origin+"/"});
  let loaded=false,last;
  for(let i=0;i<100;i++){try{last=await evaluate("({ready:!document.getElementById('results')?.hidden,nodes:document.getElementById('nodes')?.textContent,status:document.getElementById('public-state')?.textContent})");if(last?.ready&&last.nodes==="541"){loaded=true;break;}}catch{}await wait(100)}
  assert.ok(loaded,"Snapshot did not render: "+JSON.stringify(last));
  assert.equal(await evaluate("document.getElementById('edges').textContent"),"544");
  await evaluate("document.getElementById('domain').value='obs';document.getElementById('domain').dispatchEvent(new Event('change'));document.getElementById('search').value='OBSERVATION_RECORD';document.getElementById('search').dispatchEvent(new Event('input'));document.getElementById('vertex').value='obs:record:2';document.getElementById('vertex').dispatchEvent(new Event('change'));true");
  assert.equal(await evaluate("document.querySelectorAll('#vertex option').length"),2);
  assert.equal(await evaluate("document.querySelectorAll('#relationships tr').length"),2);
  await send("Emulation.setDeviceMetricsOverride",{width:390,height:844,deviceScaleFactor:1,mobile:true});
  await wait(250);
  assert.equal(await evaluate("document.documentElement.scrollWidth<=window.innerWidth"),true,"mobile page horizontally overflows");
  tamper=true;await send("Page.navigate",{url:origin+"/"});
  let refused=false;
  for(let i=0;i<100;i++){try{const s=await evaluate("({hidden:document.getElementById('results')?.hidden,status:document.getElementById('public-state')?.textContent})");if(s.hidden&&s.status?.includes("rejected")){refused=true;break}}catch{}await wait(100)}
  assert.ok(refused,"Tampered static graph was not rejected");
  assert.deepEqual(errors,[],"Uncaught browser exceptions");
  const external=requests.filter(r=>!r.url.startsWith(origin+"/")||r.method!=="GET");assert.deepEqual(external,[],"Unexpected external or mutating browser request");
  result={schema:"ailee-observatory-browser-smoke-v1",browser:version.Browser,site_integrity_sha256:manifest.integrity_sha256,
    desktop_rendered_graph:true,mobile_no_horizontal_overflow:true,domain_filter_and_relationship_inspection:true,mutated_graph_rejected:true,
    external_or_mutating_page_requests:external.length,uncaught_browser_exceptions:errors.length,scope:"LOCALHOST_CHROME_SMOKE_NOT_PUBLIC_DEPLOYMENT"};
 }finally{
  try{
   try{if(ws)ws.close()}finally{await stopBrowser(proc,{processGroup})}
  }finally{
   if(server){server.closeAllConnections();server.close();}
   removeProfile(profile);
  }
 }
 // A successful report is emitted only once assertions and cleanup have passed.
 fs.writeFileSync(output,JSON.stringify(result,null,2)+"\n");console.log(JSON.stringify(result));
}
main().catch(e=>{console.error(e);process.exitCode=1});
