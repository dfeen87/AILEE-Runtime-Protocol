'use strict';
const $=id=>document.getElementById(id);
const set=(id,t)=>{$(id).textContent=String(t)};
const el=(name,t,cls)=>{const e=document.createElement(name);if(t!==undefined)e.textContent=t;if(cls)e.className=cls;return e};
const utc=n=>new Date(n).toISOString().replace('T',' ').replace('Z',' UTC');
const boundary=b=>b&&['authority','settlement','node_validated','verified_execution','producer_authenticated','cross_run_identity_established','real_time_alignment_established','observation_authorizes_execution','on_chain_inclusion_established'].every(k=>b[k]===false)&&b.placement==='CO_PRESENTATION_ONLY';
const HEX=/^[0-9a-f]{64}$/;
let model=null,selected=null,busy=false,lastLive=null,lastReceipt=0;
async function get(path){
 const r=await fetch(path,{cache:'no-store',redirect:'error'});const text=await r.text();
 if(text.length>1500000)throw Error('Oversized data');const x=JSON.parse(text);return [r.status,x];
}
function verifyModel(x){
 if(!x||x.schema!=='ailee-local-model-view-v1'||x.scope!=='BOUNDED_SIMULATED_MODEL_ONLY'||!boundary(x.boundary)||!HEX.test(x.integrity_sha256)||!HEX.test(x.site_manifest_sha256)||x.vertices!==541||x.relationships!==544||x.graph.nodes.length!==x.vertices||x.graph.edges.length!==x.relationships)throw Error('Invalid model evidence');
 const ids=new Set(x.graph.nodes.map(n=>n.id));if(ids.size!==541||x.graph.nodes.some(n=>typeof n.id!=='string'||typeof n.kind!=='string')||x.graph.edges.some(e=>!ids.has(e.source)||!ids.has(e.target)||typeof e.type!=='string'))throw Error('Invalid graph shape');
 return x;
}
function choose(id){selected=id;renderResults();renderNeighborhood();}
function renderResults(){
 const q=$('search').value.toLowerCase(),k=$('kind').value;
 const nodes=model.graph.nodes.filter(n=>(!k||n.kind===k)&&n.id.toLowerCase().includes(q));
 const list=$('results');list.replaceChildren();
 for(const n of nodes.slice(0,80)){const b=el('button',n.id);b.type='button';b.setAttribute('aria-pressed',String(n.id===selected));b.addEventListener('click',()=>choose(n.id));list.append(b);}
 set('model-status',nodes.length+' matching nodes'+(nodes.length>80?' (first 80 shown; narrow your search)':''));
}
const SVG='http://www.w3.org/2000/svg';
function svg(name,attrs,text){const e=document.createElementNS(SVG,name);for(const [k,v] of Object.entries(attrs))e.setAttribute(k,String(v));if(text!==undefined)e.textContent=text;return e;}
function renderNeighborhood(){
 const n=model.graph.nodes.find(x=>x.id===selected);if(!n)return;
 set('selected',n.kind+' · '+n.id);set('detail',JSON.stringify(n,null,2));
 const incident=model.graph.edges.filter(e=>e.source===selected||e.target===selected);
 const neighbors=[...new Set(incident.map(e=>e.source===selected?e.target:e.source))].slice(0,12);
 const view=$('neighborhood');view.replaceChildren();
 const cx=330,cy=150;
 neighbors.forEach((id,i)=>{
  const a=2*Math.PI*i/neighbors.length-Math.PI/2,x=cx+245*Math.cos(a),y=cy+105*Math.sin(a);
  view.append(svg('line',{x1:cx,y1:cy,x2:x,y2:y}),svg('circle',{cx:x,cy:y,r:10}),svg('text',{x,y:y-16,'text-anchor':'middle'},id.length>19?id.slice(0,17)+'…':id));
 });
 view.append(svg('circle',{cx,cy,r:17,class:'selected-node'}),svg('text',{x:cx,y:cy-25,'text-anchor':'middle'},selected.length>31?selected.slice(0,29)+'…':selected));
 const rel=$('relationships');rel.replaceChildren();
 if(incident.length>12)rel.append(el('p','Neighborhood drawing shows up to 12 vertices; list below contains all '+incident.length+' incident relationships.','muted'));
 for(const e of incident){const row=el('div',undefined,'relationship');row.append(el('span',e.source+' → '+e.type+' → '+e.target));const target=e.source===selected?e.target:e.source;const b=el('button','Inspect '+(target.length>30?target.slice(0,28)+'…':target));b.addEventListener('click',()=>choose(target));row.append(b);rel.append(row);}
 if(!incident.length)rel.append(el('p','No incident relationships.','muted'));
}
async function loadModel(){
 try{const [status,data]=await get('/api/model');if(status!==200)throw Error();model=verifyModel(data);
 set('node-count',model.vertices);set('edge-count',model.relationships);set('model-digest',model.integrity_sha256);set('site-digest',model.site_manifest_sha256);
 for(const k of [...new Set(model.graph.nodes.map(n=>n.kind))].sort()){$('kind').append(el('option',k));}
 $('kind').addEventListener('change',renderResults);$('search').addEventListener('input',renderResults);
 choose(model.graph.nodes.find(n=>n.kind==='RESEARCH_RUN').id);
 }catch{set('model-status','MODEL EVIDENCE UNAVAILABLE');}
}
function verifyLive(x){
 if(!x||x.schema!=='ailee-local-observation-view-v1'||!boundary(x.boundary)||!['FROZEN_CAPTURE_REPLAY','LIVE_THIRD_PARTY_REPORTS_READ_ONLY'].includes(x.mode))throw Error();
 if(x.status==='UPSTREAM_UNAVAILABLE'&&x.state===null)return x;
 const s=x.state;
 if(!s||s.schema!=='ailee-live-state-v1'||s.scope!=='THIRD_PARTY_REPORTED_MAINNET_OBSERVATION_ONLY'||!['RECENT_SAMPLE','STALE','UNAVAILABLE'].includes(s.freshness)||!['authority','settlement','node_validated','verified_execution'].every(k=>s[k]===false)||!Array.isArray(s.history)||s.history.length>12||!Number.isSafeInteger(s.server_time_ms))throw Error();
 if(x.mode==='FROZEN_CAPTURE_REPLAY'&&x.status!=='FROZEN_NOT_LIVE'||x.mode==='LIVE_THIRD_PARTY_REPORTS_READ_ONLY'&&(x.status!=='REPORTED'||!Number.isSafeInteger(x.received_at_ms)))throw Error();
 for(const r of s.history){if(!Number.isSafeInteger(r.slot_ms)||!Number.isSafeInteger(r.trigger_scheduled_at_ms)||!Array.isArray(r.reports)||r.reports.length!==2||!['TWO_SOURCES_AGREE','SOURCE_DISAGREEMENT','ONE_SOURCE_ONLY','UNAVAILABLE'].includes(r.agreement))throw Error();}
 return x;
}
function unavailable(message){lastLive=null;set('live-badge','UNAVAILABLE');$('live-badge').className='badge';set('live-context','No current observation response');set('live-error',message);['bucket-count','agree-count','partial-count'].forEach(id=>set(id,'—'));$('observations').replaceChildren();}
function badge(){
 if(!lastLive)return;const {mode,state,received_at_ms:received}=lastLive;
 let text='FROZEN CAPTURE · NOT LIVE',good=false;
 if(mode==='LIVE_THIRD_PARTY_REPORTS_READ_ONLY'){
 const r=state.history[0],elapsed=Math.max(0,Date.now()-lastReceipt);
 const age=r?Math.max(state.server_time_ms+elapsed,received+elapsed,Date.now())-r.slot_ms:Infinity;
 text=state.freshness==='RECENT_SAMPLE'&&age<=900000?'RECENT THIRD-PARTY REPORTS':'STALE OR UNAVAILABLE';good=text==='RECENT THIRD-PARTY REPORTS';
 }
 set('live-badge',text);$('live-badge').className='badge'+(good?' good':'');
}
function renderLive(x){
 if(!x.state)return unavailable('Upstream unavailable. No previously displayed partial records are presented as current.');
 lastLive=x;lastReceipt=Date.now();badge();const s=x.state,rows=s.history;
 set('live-context','Server-reported timestamp: '+utc(s.server_time_ms)+(x.mode==='LIVE_THIRD_PARTY_REPORTS_READ_ONLY'?' · Local fetch: '+utc(x.received_at_ms):' · Frozen fixture'));
 set('bucket-count',rows.length);set('agree-count',rows.filter(r=>r.agreement==='TWO_SOURCES_AGREE').length);
 set('partial-count',rows.filter(r=>r.agreement!=='TWO_SOURCES_AGREE').length);
 set('live-error','');const box=$('observations');box.replaceChildren();
 for(const r of rows){const card=el('article',undefined,'record');card.append(el('strong',utc(r.slot_ms)),el('p',r.agreement.replaceAll('_',' '),'label'),el('p','Trigger reported: '+utc(r.trigger_scheduled_at_ms)+' · '+r.transition.replaceAll('_',' '),'muted'));
 const providers=el('div',undefined,'providers');
 for(const p of r.reports){const sub=el('div');sub.append(el('b',p.source));sub.append(el('p',p.ok?'Reported block '+p.block.height:p.error.replaceAll('_',' ')));if(p.ok)sub.append(el('code',p.block.hash));providers.append(sub);}
 card.append(providers);box.append(card);}
 if(!rows.length)box.append(el('p','No observations recorded in this response.','muted'));
}
async function refresh(){if(busy||document.hidden)return;busy=true;$('refresh').disabled=true;
 try{const [status,x]=await get('/api/live');if(status!==200&&status!==503)throw Error();renderLive(verifyLive(x));}
 catch{unavailable('Cannot retrieve or verify the current response.');}
 finally{busy=false;$('refresh').disabled=false;}}
$('refresh').addEventListener('click',refresh);setInterval(()=>{badge();},1000);setInterval(refresh,60000);
document.addEventListener('visibilitychange',()=>{if(!document.hidden)refresh();});
loadModel();refresh();
