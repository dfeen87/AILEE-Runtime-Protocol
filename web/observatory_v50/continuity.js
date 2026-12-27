"use strict";
const MAX_BYTES=65536;
const HEX=/^[0-9a-f]{64}$/;
const requireThat=(ok,msg)=>{if(!ok)throw new Error(msg);};
const isObject=v=>v!==null && typeof v==="object" && !Array.isArray(v);
const exact=(v,keys)=>isObject(v) && Object.keys(v).sort().join("|")===keys.slice().sort().join("|");
const uint=(v,max=Number.MAX_SAFE_INTEGER)=>Number.isSafeInteger(v)&&v>=0&&v<=max;
const hash=v=>typeof v==="string" && HEX.test(v) && v!=="0".repeat(64);
function canonical(d){
  if(d===null||typeof d!=="object")return JSON.stringify(d);
  if(Array.isArray(d))return "["+d.map(canonical).join(",")+"]";
  return "{"+Object.keys(d).sort().map(k=>JSON.stringify(k)+":"+canonical(d[k])).join(",")+"}";
}
const STALL=["progressing","stalled","awaiting_progress","unknown","sample_stale"];
const CONTINUITY=["progressing","stalled","between_checkpoints","unknown","sample_stale"];
const L1=["connectivity_unavailable","awaiting_verified_inclusion","qualified_inclusion_under_pins","no_selection"];
const RECON=["not_observed","view_unavailable","reorg_reconciling","reorg_surviving_anchor",
             "requalified","confirmation_qualified","awaiting_confirmations","awaiting_inclusion"];
const FALSE_FIELDS=["bitcoin_finality_verified","broadcast_authorized","execution_authorized",
                    "live_heartbeat_proven","real_independent_administration_verified","settlement_verified","wall_clock_age_exact"];
function validateAnchor(v){
  return v===null||(exact(v,["network","txid","height","block_hash","confirmations","generation"])&&
    ["regtest","mainnet"].includes(v.network)&&hash(v.txid)&&hash(v.block_hash)&&uint(v.height,10000000)&&
    uint(v.confirmations,256)&&v.confirmations>=3&&uint(v.generation,16)&&v.generation>=1);
}
async function verifySnapshot(text,pin){
  requireThat(typeof text==="string"&&new TextEncoder().encode(text).length<=MAX_BYTES,"Snapshot exceeds size limit");
  requireThat(hash(pin),"Enter an independently obtained SHA-256 digest");
  const actual=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(text))),
    b=>b.toString(16).padStart(2,"0")).join("");
  requireThat(actual===pin,"Snapshot digest mismatch");
  const d=JSON.parse(text);
  requireThat(exact(d,["version","qualification_only","sample_sha256","sampled_at","heartbeat_status","continuity_status",
      "l1_status","reorg_reconciliation_state","local_tip","pending","observed_external_tip",
      "last_verified_mainnet_anchor_height","current_verified_anchor","last_historical_verified_anchor",...FALSE_FIELDS]),"Closed snapshot schema required");
  requireThat(d.version==="ailee-network-observatory-continuity/1"&&d.qualification_only===true&&
    FALSE_FIELDS.every(k=>d[k]===false),"Unsupported authority, freshness or settlement claim");
  requireThat(hash(d.sample_sha256)&&uint(d.sampled_at)&&STALL.includes(d.heartbeat_status)&&
    CONTINUITY.includes(d.continuity_status)&&L1.includes(d.l1_status)&&RECON.includes(d.reorg_reconciliation_state),"Invalid status");
  const l=d.local_tip;
  requireThat(exact(l,["scope","mode","tick","count","root"])&&hash(l.scope)&&hash(l.root)&&
    ["SIMULATED","REGTEST_OBSERVATION","MAINNET_READ_ONLY"].includes(l.mode)&&uint(l.tick)&&uint(l.count,16384),"Invalid local continuity tip");
  const p=d.pending;
  requireThat(p===null||(exact(p,["selection_id","root","checkpoint_count","checkpoints_after_selection",
      "age_ticks_since_checkpoint","observed_age_seconds_lower_bound","persisted","reported_persisted"])&&hash(p.selection_id)&&
    hash(p.root)&&uint(p.checkpoint_count,l.count)&&p.checkpoint_count>0&&
    p.checkpoints_after_selection===l.count-p.checkpoint_count&&uint(p.age_ticks_since_checkpoint,l.tick)&&
    uint(p.observed_age_seconds_lower_bound,d.sampled_at)&&typeof p.persisted==="boolean"&&
    typeof p.reported_persisted==="boolean"&&(!p.persisted||p.reported_persisted)),"Invalid pending selection");
  const e=d.observed_external_tip;
  const modes={SIMULATED:"simulated",REGTEST_OBSERVATION:"regtest",MAINNET_READ_ONLY:"mainnet"};
  requireThat(exact(e,["network","height","hash","connected"])&&e.network===modes[l.mode]&&typeof e.connected==="boolean"&&
    ((e.height===null&&e.hash===null&&!e.connected)||(uint(e.height,10000000)&&hash(e.hash))),"Invalid external observation");
  requireThat(validateAnchor(d.current_verified_anchor)&&validateAnchor(d.last_historical_verified_anchor),"Invalid anchor proof summary");
  const qualified=d.current_verified_anchor!==null;
  const expectedL1=!e.connected?"connectivity_unavailable":qualified?"qualified_inclusion_under_pins":
    p?"awaiting_verified_inclusion":"no_selection";
  requireThat(d.l1_status===expectedL1&&
    qualified===["confirmation_qualified","requalified","reorg_surviving_anchor"].includes(d.reorg_reconciliation_state)&&
    (p!==null||(!d.last_historical_verified_anchor&&d.reorg_reconciliation_state==="not_observed")),
    "Inconsistent selection or inclusion status");
  if(qualified){
    requireThat(canonical(d.current_verified_anchor)===canonical(d.last_historical_verified_anchor),"Current/historical anchor disagreement");
  }
  if(d.last_verified_mainnet_anchor_height!==null){
    requireThat(uint(d.last_verified_mainnet_anchor_height,10000000)&&d.last_historical_verified_anchor!==null&&
      d.last_historical_verified_anchor.network==="mainnet"&&d.last_historical_verified_anchor.height===d.last_verified_mainnet_anchor_height,
      "Unsupported mainnet anchor claim");
  } else {
    requireThat(!d.last_historical_verified_anchor||d.last_historical_verified_anchor.network!=="mainnet","Missing mainnet proof height label");
  }
  requireThat(canonical(d)===text,"Noncanonical or duplicate-key snapshot");
  return d;
}
const title=s=>s.replaceAll("_"," ").replace(/^./,c=>c.toUpperCase());
function viewModel(d){
  const tone=s=>s==="progressing"?"good":s==="stalled"||s==="sample_stale"?"bad":"neutral";
  const v=d.local_tip,e=d.observed_external_tip,p=d.pending;
  const anchorText=x=>x?x.network+" height "+x.height+" · "+x.confirmations+" confirmations under selected pins":"No historical qualified inclusion";
  return {
    heartbeat:title(d.heartbeat_status),heartbeatTone:tone(d.heartbeat_status),
    continuity:title(d.continuity_status),continuityTone:tone(d.continuity_status),
    l1:title(d.l1_status),l1Tone:d.l1_status==="qualified_inclusion_under_pins"?"good":"warn",
    reconciliation:title(d.reorg_reconciliation_state),
    localTick:String(v.tick),localCount:String(v.count),localRoot:v.root,mode:v.mode,scope:v.scope,
    externalTip:e.height===null?"No external tip observed":e.network+" height "+e.height+(e.connected?" · connected":" · disconnected / last observed"),
    externalHash:e.hash||"Unavailable",
    mainnetHeight:d.last_verified_mainnet_anchor_height===null?"Not qualified":String(d.last_verified_mainnet_anchor_height)+" · conditional proof, not settlement",
    currentAnchor:d.current_verified_anchor?anchorText(d.current_verified_anchor):"No current qualified inclusion",
    currentBlock:d.current_verified_anchor?.block_hash||"Unavailable",
    historicalAnchor:anchorText(d.last_historical_verified_anchor),
    historicalBlock:d.last_historical_verified_anchor?.block_hash||"Unavailable",
    pendingAge:p?p.age_ticks_since_checkpoint+" logical ticks · ≥"+p.observed_age_seconds_lower_bound+" sample seconds":"No selected commitment",
    selectedCount:p?String(p.checkpoint_count):"—",backlog:p?String(p.checkpoints_after_selection):"—",
    selectedRoot:p?p.root:"Not selected",selectionId:p?p.selection_id:"Not selected",
    persisted:p?(p.persisted?"Retained metadata verified":p.reported_persisted?"Reported persisted; metadata not verified":"Transient"): "Not selected",
    sampleDigest:d.sample_sha256
  };
}
if(typeof module!=="undefined")module.exports={verifySnapshot,viewModel};
if(typeof document!=="undefined"){
  const $=id=>document.getElementById(id);
  let generation=0;
  function render(m){
    for(const id of ["heartbeat","continuity","l1","reconciliation","localTick","localCount","localRoot","mode","scope",
                    "externalTip","externalHash","mainnetHeight","currentAnchor","currentBlock","historicalAnchor","historicalBlock",
                    "pendingAge","selectedCount","backlog","selectedRoot","selectionId","persisted","sampleDigest"]){
      $(id).textContent=m[id];
    }
    for(const id of ["heartbeat","continuity","l1"])$(id+"Card").dataset.tone=m[id+"Tone"];
    $("results").hidden=false;
  }
  async function load(text,pin,source){
    const token=++generation;$("results").hidden=true;$("status").textContent="Checking snapshot digest and schema…";
    try{
      const report=await verifySnapshot(text,pin);
      if(token!==generation)return;
      render(viewModel(report));
      $("status").textContent=source==="example"?"Bundled qualification example · not independent authentication or live telemetry":"Digest matches supplied pin · snapshot projection only; full verification requires native/CLI evidence.";
    }catch(e){
      if(token!==generation)return;
      $("status").textContent="Snapshot refused: "+String(e.message);
    }
  }
  $("exampleButton").addEventListener("click",()=>{
    const example=globalThis.AILEE_V50_EXAMPLES[$("example").value];
    if(example)load(example.raw,example.sha256,"example");
  });
  $("openButton").addEventListener("click",async()=>{
    const f=$("file").files[0];
    if(!f||f.size>MAX_BYTES){++generation;$("results").hidden=true;$("status").textContent="Choose a bounded JSON snapshot first.";return;}
    const token=++generation;$("results").hidden=true;
    try{
      const text=new TextDecoder("utf-8",{fatal:true}).decode(await f.arrayBuffer());
      if(token!==generation)return;
      load(text,$("pin").value.trim(),"file");
    }catch(e){if(token===generation)$("status").textContent="Snapshot refused.";}
  });
  const initial=globalThis.AILEE_V50_EXAMPLES["healthy-l1-lagging"];
  load(initial.raw,initial.sha256,"example");
}
