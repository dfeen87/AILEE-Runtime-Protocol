const {test}=require("node:test"),assert=require("node:assert/strict"),vm=require("node:vm");
const {readFileSync}=require("node:fs"),{resolve}=require("node:path"),{createHash,webcrypto}=require("node:crypto");
const dir=process.env.AILEE_OBSERVATORY_SITE_DIR;
if(!dir)throw new Error("AILEE_OBSERVATORY_SITE_DIR must point to a built H.6 site");
const paths=["site-manifest.json","evidence/manifest.json","qualification.json","evidence/governed-graph.json"];
const original=Object.fromEntries(paths.map(p=>[p,readFileSync(resolve(dir,p))]));
const site=JSON.parse(original["site-manifest.json"]);
const h=x=>createHash("sha256").update(x).digest("hex");
const wire=x=>Array.isArray(x)?"["+x.map(wire).join(",")+"]":x!==null&&typeof x==="object"?"{"+Object.keys(x).sort().map(k=>JSON.stringify(k)+":"+wire(x[k])).join(",")+"}":JSON.stringify(x);
function rehash(data,name,fn){
 const value=JSON.parse(data[name]);fn(value);
 if(name==="site-manifest.json"||name==="evidence/manifest.json")value.integrity_sha256=h(wire(value.payload));
 data[name]=Buffer.from(wire(value)+"\n");
 if(name!=="site-manifest.json") rehash(data,"site-manifest.json",s=>{s.payload.files[name]={bytes:data[name].length,sha256:h(data[name])}});
}
function env(data={...original}){
 const elements={},requests=[];
 function element(){return {textContent:"",hidden:true,value:"",children:[],addEventListener(){},replaceChildren(){this.children=[]},append(item){this.children.push(item)}}}
 const document={getElementById(id){return elements[id]??=element()},createElement:element,addEventListener(){}};
 const fetch=async (url,opts)=>{
   assert.equal(opts.method,"GET");assert.equal(opts.mode,"same-origin");assert.equal(opts.credentials,"omit");assert.equal(opts.redirect,"error");
   requests.push(url);const p=url.slice(2);assert.ok(paths.includes(p));return data[p]===undefined?new Response("",{status:404}):new Response(data[p],{status:200});
 };
 const ctx=vm.createContext({document,crypto:webcrypto,TextEncoder,TextDecoder,Uint8Array,fetch,Date});
 vm.runInContext(readFileSync(resolve(dir,"evidence/observatory.js"),"utf8"),ctx);
 vm.runInContext(readFileSync(resolve(dir,"public-loader.js"),"utf8"),ctx);
 return {elements,requests,run:vm.runInContext("bootPublic",ctx),age:vm.runInContext("ageLabel",ctx)};
}
test("static snapshot opens without upload and uses only four fixed same-origin GETs",async()=>{
 const {elements,requests,run}=env();await run();
 assert.equal(elements.results.hidden,false);
 assert.equal(elements.nodes.textContent,"541");assert.equal(elements.edges.textContent,"544");
 assert.equal(elements["public-meta"].hidden,false);
 assert.match(elements["public-tests"].textContent,/23 rejected/);
 assert.match(elements["public-state"].textContent,site.payload.mode==="RETROSPECTIVE_PREVIEW_ONLY"?/PREVIEW/:/QUALIFIED STATIC/);
 assert.deepEqual(requests,paths.map(p=>"./"+p));
});
test("public loader fails closed on file mutation and unavailable graph",async()=>{
 for(const data of [{...original,"evidence/governed-graph.json":Buffer.concat([original["evidence/governed-graph.json"],Buffer.from("x")])},{...original,"evidence/governed-graph.json":undefined}]){
  const {elements,run}=env(data);await run();
  assert.equal(elements.results.hidden,true);assert.equal(elements["public-meta"].hidden,true);assert.match(elements["public-state"].textContent,/rejected/);
 }
});
test("public loader rejects self-consistent false authority and report context claims",async()=>{
 for(const fn of [
  d=>rehash(d,"site-manifest.json",s=>{s.payload.boundary.on_chain_settled=true}),
  d=>rehash(d,"qualification.json",q=>{q.regtest.declared_same_workflow_context_checked=!q.regtest.declared_same_workflow_context_checked}),
  d=>rehash(d,"qualification.json",q=>{q.independent_reference.snapshot_digest="0".repeat(64)}),
  d=>rehash(d,"qualification.json",q=>{q.mutation_campaign.discrepancies=1})
 ]){
  const data={...original};fn(data);
  const {elements,run}=env(data);await run();assert.equal(elements.results.hidden,true);assert.match(elements.status.textContent,/Rejected/);
 }
});
test("future, malformed and stale timestamp never described as live",()=>{
 const {age}=env(),t=Date.parse("2026-12-24T08:00:00Z");
 assert.match(age("2026-12-24T08:00:00Z",t),/not live/);
 assert.match(age("2026-12-24T08:00:00Z",t+48*3600000+1),/stale/);
 assert.match(age("2026-12-24T08:00:00Z",t-1),/future/);
 assert.match(age("2026-02-30T00:00:00Z",t),/invalid/);
 assert.match(age("bogus",t),/invalid/);
});
test("bounded streaming rejects an oversized manifest before interpreting data",async()=>{
 const {elements,requests,run}=env({...original,"site-manifest.json":Buffer.alloc(150001,65)});
 await run();assert.equal(elements.results.hidden,true);assert.deepEqual(requests,["./site-manifest.json"]);assert.match(elements.status.textContent,/exceeds limit/);
});
