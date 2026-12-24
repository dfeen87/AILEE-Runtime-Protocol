import {decodeState,decodeStream} from './view-model.mjs';
const $ = id => document.getElementById(id);
const set = (id,t) => { $(id).textContent = t; };
function badge(id, text, good=false){set(id,text);$(id).dataset.good=String(good);}
const utc = n => new Date(n).toISOString().replace('T',' ').replace('Z',' UTC');
let busy=false, latestState=null, loadedAt=0, ws=null, lastEvent=0;
function render(state) {
  const r=state.history[0];
  const age=state.server_time_ms-(r?.slot_ms??0) + (Date.now()-loadedAt);
  const fresh=r && state.freshness==='RECENT_SAMPLE' && age>=0 && age<=900000;
  badge('sample-badge',r?(fresh?'RECENT SAMPLE':'STALE OR UNAVAILABLE'):'UNAVAILABLE',fresh);
  set('sample-time',r?'UTC bucket: '+utc(r.slot_ms)+' | Trigger reported: '+utc(r.trigger_scheduled_at_ms)+' | Captured: '+utc(r.completed_at_ms):'Waiting for a stored sample.');
  for(const [i,prefix] of [[0,'a'],[1,'b']]){
    const s=r?.reports[i];set(prefix+'-height',s?.ok?String(s.block.height):'—');
    set(prefix+'-hash',s?.ok?s.block.hash:(s?.error??'No report'));
    set(prefix+'-time',s?utc(s.observed_at_ms):'Not observed');
  }
  set('agreement',r?.agreement??'UNKNOWN');set('transition',r?.transition??'UNKNOWN');
  const list=$('history');list.replaceChildren();
  if(!state.history.length){const p=document.createElement('p');p.textContent='No journal entries yet.';list.append(p);}
  for(const s of state.history){
    const p=document.createElement('div');p.className='entry';
    const title=document.createElement('strong');title.textContent=s.agreement;
    const when=document.createElement('small');when.textContent=' Bucket '+utc(s.slot_ms)+' | Trigger '+utc(s.trigger_scheduled_at_ms);
    const t=document.createElement('div');t.textContent=s.reports.map(x=>x.source+': '+(x.ok?'#'+x.block.height:x.error)).join(' • ')+' | '+s.transition;
    p.append(title,when,t);list.append(p);
  }
}
async function refresh(){
  if(busy || document.hidden)return;busy=true;$('refresh').disabled=true;
  const controller=new AbortController();const timer=setTimeout(()=>controller.abort(),8000);
  try {
    const res=await fetch('/api/state',{cache:'no-store',signal:controller.signal,redirect:'error'});
    if(!res.ok)throw new Error('Unavailable');
    const body=await res.text();if(body.length>128000)throw new Error('Response too large');
    latestState=decodeState(JSON.parse(body));loadedAt=Date.now();render(latestState);set('sample-error','');
  }catch{
    badge('sample-badge','UNAVAILABLE');
    set('sample-error','Unable to retrieve current samples. Any displayed entries are previously received records only.');
    latestState=null;
  }finally{clearTimeout(timer);busy=false;$('refresh').disabled=false;}
}
$('refresh').addEventListener('click',refresh);
function disconnect(){
  if(ws){const old=ws;ws=null;old.close();}
  set('connect','Connect to public feed');badge('ws-status','DISCONNECTED');
}
$('connect').addEventListener('click',()=>{
  if(ws){disconnect();return;}
  lastEvent=0;set('ws-height','—');set('ws-hash','Waiting for reported block');set('ws-time','No observation');
  const socket=new WebSocket('wss://mempool.space/api/v1/ws');ws=socket;
  badge('ws-status','CONNECTING');set('connect','Disconnect public feed');
  const timeout=setTimeout(()=>{if(ws===socket && socket.readyState!==WebSocket.OPEN)disconnect();},10000);
  socket.addEventListener('open',()=>{
    clearTimeout(timeout);if(ws!==socket)return;
    badge('ws-status','CONNECTED • NO EVENT',true);
    socket.send(JSON.stringify({action:'want',data:['blocks']}));socket.send(JSON.stringify({action:'init'}));
  });
  socket.addEventListener('message',e=>{
    if(ws!==socket)return;const b=decodeStream(e.data);if(!b)return;
    lastEvent=Date.now();set('ws-height',String(b.height));set('ws-hash',b.hash);set('ws-time','Received '+utc(lastEvent));badge('ws-status','REPORTED BLOCK RECEIVED',true);
  });
  socket.addEventListener('close',()=>{clearTimeout(timeout);if(ws===socket)disconnect();});
  socket.addEventListener('error',()=>{if(ws===socket){disconnect();badge('ws-status','FEED UNAVAILABLE');}});
});
document.addEventListener('visibilitychange',()=>{if(document.hidden){disconnect();}else refresh();});
window.addEventListener('pagehide',disconnect);
setInterval(()=>{refresh();},60_000);
setInterval(()=>{
  if(latestState)render(latestState);
  if(ws && lastEvent && Date.now()-lastEvent>900000)badge('ws-status','CONNECTED • LAST REPORT OLD');
},30_000);
refresh();
