"use strict";
// Fixed, same-origin static downloads. No URL parameters, remote endpoints,
// credentials, telemetry, dynamic RPC, or upload. The offline viewer remains
// unchanged; this wrapper only renders published, digest-consistent evidence.
const publicLimits = Object.freeze({
  "site-manifest.json":150000, "evidence/manifest.json":150000,
  "qualification.json":200000, "evidence/governed-graph.json":2000000
});
const publicFiles = ["index.html","public-loader.js","public.css","qualification.json",
  "evidence/index.html","evidence/observatory.css","evidence/observatory.js","evidence/observatory.json",
  "evidence/governed-graph.json","evidence/snapshot.html","evidence/manifest.json"].sort();
const publicText = (id,value) => { document.getElementById(id).textContent=String(value); };
function publicNeed(ok,message){if(!ok)throw new Error(message);}
async function publicSha(bytes){
  publicNeed(crypto.subtle,"WebCrypto requires HTTPS or localhost");
  return Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",bytes)),b=>b.toString(16).padStart(2,"0")).join("");
}
async function downloadStatic(path){
  publicNeed(Object.hasOwn(publicLimits,path),"Unsupported static path");
  const response=await fetch("./"+path,{method:"GET",mode:"same-origin",credentials:"omit",redirect:"error",cache:"no-store"});
  publicNeed(response.ok&&response.body,"Snapshot file unavailable: "+path);
  const max=publicLimits[path],header=response.headers.get("content-length");
  if(header!==null)publicNeed(/^\d+$/.test(header)&&Number(header)<=max,"Snapshot file exceeds limit");
  const reader=response.body.getReader(), parts=[];let size=0;
  try {
    for (;;) {
      const {done,value}=await reader.read();
      if(done)break;
      size+=value.byteLength;publicNeed(size<=max,"Snapshot file exceeds limit");parts.push(value);
    }
  } finally { await reader.cancel().catch(()=>{});reader.releaseLock(); }
  const bytes=new Uint8Array(size);let offset=0;for(const p of parts){bytes.set(p,offset);offset+=p.byteLength;}
  const raw=new TextDecoder("utf-8",{fatal:true}).decode(bytes);
  return {bytes,raw};
}
function publicParse(raw){
  publicNeed(/^[\x00-\x7f]*$/.test(raw),"Non-ASCII evidence envelope");
  const value=JSON.parse(raw);
  publicNeed(canonical(value)+"\n"===raw,"Noncanonical JSON or duplicate key");
  return value;
}
async function checkPublicFile(path,entry){
  publicNeed(entry&&/^[0-9a-f]{64}$/.test(entry.sha256)&&Number.isSafeInteger(entry.bytes)&&entry.bytes>=0,"Invalid file inventory entry");
  const file=await downloadStatic(path);
  publicNeed(file.bytes.length===entry.bytes&&await publicSha(file.bytes)===entry.sha256,"Static file digest mismatch: "+path);
  return file;
}
function ageLabel(recorded,now=Date.now()){
  if(typeof recorded!=="string"||!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(recorded))
    return "Reported timestamp invalid";
  const t=Date.parse(recorded);
  if(!Number.isFinite(t)||new Date(t).toISOString()!==recorded.replace("Z",".000Z"))return "Reported timestamp invalid";
  const hrs=(now-t)/3600000;
  if(hrs<0)return "Reported time is in the future — not current";
  if(hrs>48)return "Historical / stale (reported age exceeds 48 h)";
  return "Reported age under 48 h — completed snapshot, not live";
}
async function bootPublic(){
  document.getElementById("results").hidden=true;
  document.getElementById("public-meta").hidden=true;
  publicText("public-state","Checking the published snapshot…");
  try {
    const site=publicParse((await downloadStatic("site-manifest.json")).raw);
    const p=site.payload;
    publicNeed(site.integrity_sha256===await publicSha(new TextEncoder().encode(canonical(p))),"Site manifest digest mismatch");
    publicNeed(p.schema==="ailee-observatory-site-v1"&&p.boundary?.live_network===false&&p.boundary?.producer_authenticated===false&&p.boundary?.on_chain_settled===false&&p.boundary?.authority_independently_verified===false,"Unsupported site authority assertion");
    publicNeed(["QUALIFIED_STATIC_CANDIDATE","RETROSPECTIVE_PREVIEW_ONLY"].includes(p.mode),"Unsupported site mode");
    publicNeed(canonical(Object.keys(p.files).sort())===canonical(publicFiles),"Unexpected site inventory");
    const man=publicParse((await checkPublicFile("evidence/manifest.json",p.files["evidence/manifest.json"])).raw);
    const m=man.payload;
    publicNeed(man.integrity_sha256===p.snapshot_digest&&man.integrity_sha256===await publicSha(new TextEncoder().encode(canonical(m)))&&m.snapshot_id===p.snapshot_id,"Snapshot manifest mismatch");
    publicNeed(m.boundary?.live_network===false&&m.boundary?.on_chain_settled===false&&m.boundary?.producer_authenticated===false&&m.boundary?.authority_independently_verified===false,"Unsupported snapshot authority assertion");
    const q=publicParse((await checkPublicFile("qualification.json",p.files["qualification.json"])).raw);
    const qref=q.independent_reference,qmut=q.mutation_campaign,qbtc=q.regtest;
    publicNeed(q.schema==="ailee-observatory-qualification-v1"&&qref?.snapshot_digest===p.snapshot_digest&&qref?.snapshot_id===p.snapshot_id&&canonical(q.source)===canonical(m.source),"Qualification does not correspond to snapshot");
    publicNeed(qmut?.total===25&&qmut?.negative_cases===23&&qmut?.negative_cases_rejected===23&&qmut?.positive_controls===2&&qmut?.positive_controls_accepted===2&&qmut?.discrepancies===0&&Array.isArray(qmut.cases)&&qmut.cases.length===25&&qmut.cases.every(c=>c.expected===c.observed),"Qualification outcome mismatch");
    publicNeed(qbtc?.tests===2&&qbtc?.errors===0&&qbtc?.failures===0&&qbtc?.skipped===0,"Regtest report not fully passing");
    const strict=p.mode==="QUALIFIED_STATIC_CANDIDATE";
    publicNeed(qbtc.declared_same_workflow_context_checked===strict&&p.same_workflow_context_checked===strict,"Site mode/context mismatch");
    const path="evidence/governed-graph.json";
    publicNeed(canonical(p.files[path])===canonical(m.files["governed-graph.json"]),"Governed graph file inventory mismatch");
    const graph=await checkPublicFile(path,p.files[path]);
    publicNeed(publicParse(graph.raw).integrity_sha256===m.summary.graph_digest,"Governed graph payload pointer mismatch");
    await load({size:graph.bytes.length,text:async()=>graph.raw});
    publicText("public-state",strict?"QUALIFIED STATIC RESEARCH SNAPSHOT — not live":"RETROSPECTIVE PREVIEW — same-workflow context not established; not deployment-qualified");
    publicText("public-age",ageLabel(m.summary.recorded_at_utc));
    publicText("public-recorded",m.summary.recorded_at_utc);
    publicText("public-run",m.source.run_id+" / "+m.source.run_attempt);
    publicText("public-tests","2 valid / 23 rejected / 0 discrepancies (reported)");
    publicText("public-snapshot",p.snapshot_id);
    document.getElementById("public-meta").hidden=false;
  }catch(error){
    document.getElementById("results").hidden=true;
    document.getElementById("public-meta").hidden=true;
    publicText("public-state","Snapshot unavailable or rejected. No live state inferred.");
    publicText("status","Rejected: "+error.message);
  }
}
document.addEventListener("DOMContentLoaded",bootPublic);
