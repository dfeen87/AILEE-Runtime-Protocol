"use strict";
// The browser checks only the canonical digest and presentation boundary.
// Full chain replay and semantic graph reconstruction are performed by scripts/observatory.py.
const $ = (id) => document.getElementById(id);
const canonical = (value) => {
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  if (value !== null && typeof value === "object") {
    return "{" + Object.keys(value).sort().map(k => JSON.stringify(k) + ":" + canonical(value[k])).join(",") + "}";
  }
  if (typeof value === "number" && !Number.isSafeInteger(value)) throw new Error("Unexpected numeric field");
  return JSON.stringify(value);
};
const hashRE = /^[0-9a-f]{64}$/;
const rootRE = /^0x[0-9a-f]{64}$/;
const set = (id, val) => { $(id).textContent = String(val); };
const same = (a,b) => canonical(a) === canonical(b);
const H2 = "ailee-governed-execution-graph-v1";
const MODEL = "INDEPENDENT_MODEL_RECONSTRUCTION";
const REC = "RECORDED_CLAIM_NOT_INDEPENDENT_AUTHORIZATION";
const CHAIN = "HASH_CHAIN_CONSISTENT_NOT_AUTHENTICATED";
const ENV = "MODEL_CONTEXT_HASH_MATCH_NO_SIGNATURE_EVIDENCE";
const SIM = "SIMULATED_OBSERVATION_NOT_BITCOIN_SETTLEMENT";
const CROSS = "CROSS_RUN_CONTENT_MATCH_NOT_SHARED_IDENTITY";
const domainOf = n => n.id.startsWith("gov:") ? "gov" : n.id.startsWith("obs:") ? "obs" : "heartbeat";
const graphBoundary = {authority_independently_verified:false, identity_verified:false, on_chain_settled:false,
  governed_recovery_executed:false, external_observation:"SIMULATED", cross_run_identity_established:false};
const countBy = (items, field) => {
  const result = Object.create(null);
  for (const i of items) result[i[field]] = (result[i[field]] || 0) + 1;
  return result;
};
async function checkDigest(bundle) {
  if (!bundle || !same(Object.keys(bundle).sort(), ["integrity_sha256","payload"])) throw new Error("Invalid evidence envelope");
  const bytes = new TextEncoder().encode(canonical(bundle.payload));
  if (!crypto.subtle) throw new Error("WebCrypto unavailable: use a localhost static server");
  const computed = Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)), b => b.toString(16).padStart(2, "0")).join("");
  if (!hashRE.test(bundle.integrity_sha256) || computed !== bundle.integrity_sha256) throw new Error("Digest mismatch");
  return computed;
}
function validateGoverned(p) {
  if (p.profile !== "SYNTHETIC_BOOTSTRAP_RENEW_ENROLL_REVOKE_DUAL_CLOCK_V1" || !same(p.boundary,graphBoundary))
    throw new Error("Unsupported governed authority or settlement assertion");
  const s=p.fixture_source, g=p.graph;
  if (!s || s.provenance!=="PRODUCER_REPORTED_NOT_AUTHENTICATED" || !/^[0-9a-f]{40}$/.test(s.commit) ||
      (s.run_id!==null && !/^[0-9]{1,24}$/.test(s.run_id))) throw new Error("Invalid fixture source");
  if (!Array.isArray(g?.nodes)||!Array.isArray(g.edges)||g.nodes.length!==541||g.edges.length!==544)
    throw new Error("Invalid governed graph shape");
  const expectedClasses = {[MODEL]:522,[REC]:7,[CHAIN]:6,[ENV]:4,[SIM]:2};
  const expectedEdges = {[MODEL]:521,[REC]:15,[CHAIN]:6,[SIM]:1,[CROSS]:1};
  if (!same(countBy(g.nodes,"evidence_class"),expectedClasses)||!same(countBy(g.edges,"evidence_class"),expectedEdges))
    throw new Error("Unsupported evidence classification");
  const base=p.inputs?.heartbeat?.payload?.graph;
  if (!base || !same(g.nodes.filter(n=>domainOf(n)==="heartbeat"),base.nodes.map(n=>({...n,evidence_class:MODEL}))) ||
      !same(g.edges.filter(e=>e.evidence_class===MODEL),base.edges.map(e=>({...e,evidence_class:MODEL}))))
    throw new Error("Heartbeat graph projection mismatch");
  const byId=new Map();
  const kinds={SYNTHETIC_GOVERNANCE_PROBE:[REC,"gov"],GOVERNANCE_EPOCH:[REC,"gov"],WAL_RECORD:[CHAIN,"gov"],
    RECONSTRUCTED_ENVELOPE_DIGEST:[ENV,"gov"],RECORDED_ACCEPTANCE:[REC,"gov"],REPORTED_KEY:[REC,"gov"],
    SYNTHETIC_OBSERVER_RUN:[SIM,"obs"],OBSERVATION_RECORD:[CHAIN,"obs"],OBSERVED_LOCAL_COMMITMENT:[SIM,"obs"]};
  const allowedKinds={SYNTHETIC_GOVERNANCE_PROBE:1,GOVERNANCE_EPOCH:2,WAL_RECORD:4,RECONSTRUCTED_ENVELOPE_DIGEST:4,
    RECORDED_ACCEPTANCE:2,REPORTED_KEY:2,SYNTHETIC_OBSERVER_RUN:1,OBSERVATION_RECORD:2,OBSERVED_LOCAL_COMMITMENT:1};
  if (!same(countBy(g.nodes.filter(n=>domainOf(n)!=="heartbeat"),"kind"),allowedKinds)) throw new Error("Unsupported vertex type");
  for (const n of g.nodes) {
    if (typeof n.id!=="string" || !/^[a-zA-Z0-9:_-]{1,128}$/.test(n.id)||byId.has(n.id)) throw new Error("Invalid or duplicate vertex ID");
    if (domainOf(n)!=="heartbeat" && (!Object.hasOwn(kinds,n.kind)||!same(kinds[n.kind],[n.evidence_class,domainOf(n)])))
      throw new Error("Unsupported governed vertex");
    if (n.on_chain_settled!==undefined && n.on_chain_settled!==false) throw new Error("Unsupported vertex settlement assertion");
    byId.set(n.id,n);
  }
  const relationClasses={PART_OF:REC,FOLLOWS_RECORD:CHAIN,RECORDS_ENVELOPE:REC,RECORDED_IN_EPOCH:REC,RECORDED_BY:REC,
    SUPERSEDES:REC,RECORDED_ENROLLMENT:REC,RECORDED_REVOCATION:REC,REPORTED_OBSERVED_IN:SIM,SAME_MODEL_COMMITMENT_BYTES:CROSS};
  const seen=new Set();
  for (const e of g.edges) {
    if (!byId.has(e.source)||!byId.has(e.target)) throw new Error("Dangling graph relationship");
    const k=canonical([e.source,e.target,e.type]);
    if (seen.has(k)) throw new Error("Duplicate relationship");
    seen.add(k);
    if (e.evidence_class===MODEL) continue;
    if (!Object.hasOwn(relationClasses,e.type)||relationClasses[e.type]!==e.evidence_class) throw new Error("Unsupported relationship authority");
    const a=byId.get(e.source), b=byId.get(e.target);
    if (e.type==="SAME_MODEL_COMMITMENT_BYTES") {
      if (a.id!=="obs:checkpoint:1"||b.id!=="checkpoint:1"||!rootRE.test(a.commitment)||a.commitment!==b.commitment)
        throw new Error("Cross-run content mismatch");
    } else if(domainOf(a)!==domainOf(b)||domainOf(a)==="heartbeat") throw new Error("Unsupported cross-run relationship");
  }
  const operations=["AUTHORIZED_TRANSITION","EPOCH_RENEW","KEY_ENROLL","AUTHORITY_REVOKE"];
  for (let i=0;i<operations.length;i++) {
    const id="gov:wal:"+(i+1), n=byId.get(id);
    if(n?.kind!=="WAL_RECORD"||n.event!==operations[i]||!rootRE.test(n.record_digest)||
       !g.edges.some(e=>e.source===id&&e.target==="gov:epoch:"+(i<2?1:2)&&e.type==="RECORDED_IN_EPOCH"))
      throw new Error("Invalid recorded lifecycle");
  }
  return g;
}
let activeGraph=null, loadGeneration=0;
function row(parent,values) {
  const tr=document.createElement("tr");
  for(const v of values){const td=document.createElement("td");td.textContent=String(v);tr.append(td);}
  $(parent).append(tr);
}
function showVertex() {
  $("relationships").replaceChildren();
  const n=activeGraph?.nodes.find(n=>n.id===$("vertex").value);
  set("vertex-detail",n?JSON.stringify(n,null,2):"No matching vertex.");
  if(!n)return;
  for(const e of activeGraph.edges.filter(e=>e.source===n.id||e.target===n.id))
    row("relationships",[e.source===n.id?"Outgoing":"Incoming",e.type,e.source===n.id?e.target:e.source,e.evidence_class]);
}
function filterGraph(){
  if(!activeGraph)return;
  const domain=$("domain").value||"gov", q=($("search").value||"").toLowerCase();
  const list=activeGraph.nodes.filter(n=>(domain==="all"||domainOf(n)===domain)&&(n.id+" "+n.kind).toLowerCase().includes(q));
  $("vertex").replaceChildren();
  for(const n of list){const o=document.createElement("option");o.value=n.id;o.textContent=n.id+" · "+n.kind;$("vertex").append(o);}
  $("vertex").value=list[0]?.id||"";
  set("matchcount",list.length+" matching vertices");showVertex();
}
function showGoverned(p,g) {
  activeGraph=g;
  for(const [id,d] of [["domain-heartbeat","heartbeat"],["domain-governance","gov"],["domain-observer","obs"]])
    set(id,g.nodes.filter(n=>domainOf(n)===d).length+" vertices");
  $("lifecycle").replaceChildren();$("classes").replaceChildren();
  for(const n of g.nodes.filter(n=>n.kind==="WAL_RECORD")){
    row("lifecycle",[n.id,n.event,g.edges.find(e=>e.source===n.id&&e.type==="RECORDED_IN_EPOCH").target,n.evidence_class]);
  }
  const nc=countBy(g.nodes,"evidence_class"), ec=countBy(g.edges,"evidence_class");
  for(const k of [MODEL,CHAIN,ENV,REC,SIM,CROSS])row("classes",[k,nc[k]||0,ec[k]||0]);
  set("fixture-commit",p.fixture_source.commit);set("fixture-run",p.fixture_source.run_id??"Local / not specified");
  set("heartbeat-digest",p.inputs.heartbeat.integrity_sha256);
  $("domain").value="gov";$("search").value="";filterGraph();$("governed").hidden=false;
}
async function load(file) {
  const generation=++loadGeneration;
  $("results").hidden=true;$("governed").hidden=true;activeGraph=null;
  if (!file || file.size > 2000000) throw new Error("Select a bundle smaller than 2 MB");
  const raw = await file.text();
  // Python exporter emits one canonical ASCII JSON line plus newline.
  if (!/^[\x00-\x7f]*$/.test(raw)) throw new Error("Only canonical ASCII bundles are accepted");
  const bundle = JSON.parse(raw);
  if (raw !== canonical(bundle) + "\n") throw new Error("Noncanonical envelope (or duplicate keys)");
  const computed=await checkDigest(bundle);
  const outer=bundle.payload;
  let governed=null, p=outer;
  if(outer?.schema===H2){
    governed=validateGoverned(outer);
    await checkDigest(outer.inputs.heartbeat);
    p=outer.inputs.heartbeat.payload;
  }
  if (!p || p.schema !== "ailee-observatory-v1" || p.profile !== "SIMULATED_WNN_500_EMPTY_EPOCH_V1")
    throw new Error("Unsupported evidence profile");
  const b = p.boundary, s = p.source, e = p.evidence, graph = p.graph;
  if (!b || b.mode !== "SIMULATED" || b.on_chain_settled !== false ||
      b.live_network !== false || b.external_observation !== "UNAVAILABLE" ||
      b.authorization !== "NOT_EVALUATED" || b.identity_verified !== false || b.policy_digest !== null ||
      b.previous_snapshot_digest !== null) throw new Error("Unsupported authority or settlement assertion");
  if (!s || s.provenance !== "PRODUCER_REPORTED_NOT_AUTHENTICATED" || !/^[0-9a-f]{40}$/.test(s.commit) ||
      !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(s.recorded_at_utc) ||
      (s.run_id !== null && !/^[0-9]{1,24}$/.test(s.run_id))) throw new Error("Invalid source fields");
  if (e?.report?.ticks_executed !== 500 || e.report.epochs_completed_in_run !== 10 ||
      e.independent_epoch_roots_checked !== 10 || !Array.isArray(p.checkpoints) ||
      p.checkpoints.length !== 10 || !Array.isArray(graph?.nodes) || !Array.isArray(graph.edges) ||
      graph.nodes.length !== 522 || graph.edges.length !== 521) throw new Error("Invalid bounded profile shape");
  let last = 0;
  for (let i = 0; i < p.checkpoints.length; i++) {
    const c = p.checkpoints[i];
    if (c.epoch !== i + 1 || !Number.isSafeInteger(c.tick) || c.tick <= last || c.tick > 500 ||
        !rootRE.test(c.local_commitment) || !rootRE.test(c.execution_root) || !rootRE.test(c.state_root))
      throw new Error("Invalid checkpoint record");
    last = c.tick;
  }
  if(generation!==loadGeneration)return;
  set("ticks", e.report.ticks_executed); set("epochs", e.report.epochs_completed_in_run);
  set("nodes", governed?.nodes.length??graph.nodes.length); set("edges", governed?.edges.length??graph.edges.length);
  set("commit", s.commit); set("time", s.recorded_at_utc); set("run", s.run_id ?? "Local / not specified"); set("digest", computed);
  $("rows").replaceChildren(); $("timeline").replaceChildren();
  for (const c of p.checkpoints) {
    const tr = document.createElement("tr");
    for (const val of [c.epoch, c.tick, c.local_commitment]) {
      const td = document.createElement("td"); td.textContent = String(val); tr.append(td);
    }
    $("rows").append(tr);
    const marker = document.createElement("div"); marker.className = "marker"; marker.textContent = String(c.tick);
    marker.title = "Epoch " + c.epoch + ", tick " + c.tick; $("timeline").append(marker);
  }
  if(governed)showGoverned(outer,governed);
  set("status", "Digest consistent · full replay verification requires the CLI.");
  $("results").hidden = false;
}
$("file").addEventListener("change", async (event) => {
  $("results").hidden = true; set("status", "Checking bundle…");
  const expected=loadGeneration+1;
  try { await load(event.target.files[0]); }
  catch (error) { if(expected===loadGeneration)set("status", "Rejected: " + error.message); }
});

$("domain").addEventListener("change",filterGraph);
$("search").addEventListener("input",filterGraph);
$("vertex").addEventListener("change",showVertex);
