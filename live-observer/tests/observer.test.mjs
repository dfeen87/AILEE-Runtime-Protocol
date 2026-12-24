import test from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { readFileSync } from 'node:fs';
import { SOURCES, INTERVAL, RETENTION, SCOPE, capture, readProvider, validRecord, freshness, transition } from '../observer.mjs';
import worker, { collect, state } from '../worker.mjs';
import { decodeStream, decodeState } from '../public/view-model.mjs';

const SLOT = 1_800_000_000_000;
const A = 'a'.repeat(64), B = 'b'.repeat(64), C = 'c'.repeat(64);
const time = () => SLOT + 20;
const block = (id=A,height=100,previousblockhash=B,timestamp=1700000000) => ({id,height,previousblockhash,timestamp});
function fakeFetch(blocks=[block(),block()]) {
  const calls=[];
  const f = async(url, opts) => {
    calls.push({url,opts});
    const i=SOURCES.findIndex(s=>url.startsWith(s.base+'/'));
    assert.ok(i>=0);
    assert.equal(opts.method,'GET');assert.equal(opts.redirect,'error');
    const b=blocks[i];if(!b) return new Response('unavailable',{status:503});
    return url.endsWith('/blocks/tip/hash') ? new Response(b.id+'\n') : new Response(JSON.stringify(b));
  };
  return {fetch:f,calls};
}
function dbEnv(){
  const db=new DatabaseSync(':memory:');
  db.exec(readFileSync(new URL('../schema.sql',import.meta.url),'utf8'));
  function prepare(sql){
    return {sql,args:[],bind(...args){this.args=args;return this;},
      first(){return Promise.resolve(db.prepare(sql).get(...this.args)??null);},
      all(){return Promise.resolve({success:true,results:db.prepare(sql).all(...this.args)});},
      run(){const r=db.prepare(sql).run(...this.args);return {success:true,meta:{changes:Number(r.changes)}};}};
  }
  return {DB:{prepare,async batch(stmts){db.exec('BEGIN');try{const r=stmts.map(s=>s.run());db.exec('COMMIT');return r;}catch(e){db.exec('ROLLBACK');throw e;}}},
    ASSETS:{fetch:async()=>new Response('asset',{headers:{'Content-Type':'text/html'}})},
    raw:db};
}
test('two distinct fixed sources report the same chain tip; four bounded GETs',async()=>{
  const {fetch,calls}=fakeFetch();const r=await capture(SLOT,null,fetch,time);
  assert.equal(calls.length,4);assert.equal(r.agreement,'TWO_SOURCES_AGREE');
  assert.equal(r.scope,SCOPE);assert.equal(r.transition,'NO_COMPARABLE_PREVIOUS');
  assert.equal(validRecord(r),true);assert.deepEqual(r.reports.map(x=>x.block.hash),[A,A]);
});
test('provider disagreement and unavailability cannot become agreement',async()=>{
  for(const [blocks,outcome] of [[[block(),block(C)],'SOURCE_DISAGREEMENT'],[[block(),null],'ONE_SOURCE_ONLY'],[[null,null],'UNAVAILABLE']]){
    const {fetch}=fakeFetch(blocks);const r=await capture(SLOT,null,fetch,time);
    assert.equal(r.agreement,outcome);assert.equal(r.transition,'UNCLASSIFIED');
  }
});
test('hash matches but contradictory source metadata is disagreement',async()=>{
 const {fetch}=fakeFetch([block(),block(A,101)]);assert.equal((await capture(SLOT,null,fetch,time)).agreement,'SOURCE_DISAGREEMENT');
});
test('malformed hash blocks follow-up and SSRF',async()=>{
  const calls=[];const f=async u=>{calls.push(u);return new Response('https://example.com/app');};
  const r=await readProvider(SOURCES[0],f,time);assert.equal(r.ok,false);
  assert.equal(r.error,'INVALID_RESPONSE');assert.equal(calls.length,1);
  await assert.rejects(readProvider({name:'fake',base:'https://untrusted.example'},f,time));
});
test('oversized body and mismatched block hash fail closed',async()=>{
  const f=async()=>new Response('x'.repeat(129));
  assert.equal((await readProvider(SOURCES[0],f,time)).error,'INVALID_RESPONSE');
  const g=async u=>new Response(u.endsWith('/hash')?A:JSON.stringify(block(B)));
  assert.equal((await readProvider(SOURCES[0],g,time)).error,'INVALID_RESPONSE');
});
test('record transitions are conditional reports, not proven reorgs',async()=>{
  const old=await capture(SLOT,null,fakeFetch().fetch,time);
  for(const [b,expected] of [[block(),'SAME_REPORTED_TIP'],[block(C,101,A),'REPORTED_DIRECT_EXTENSION'],[block(C,100),'POSSIBLE_REORGANIZATION'],[block(C,101,B),'POSSIBLE_REORGANIZATION'],[block(C,102),'GAP_OR_NONADJACENT_SAMPLE']]){
    const r=await capture(SLOT+INTERVAL,old,fakeFetch([b,b]).fetch,()=>SLOT+INTERVAL+20);
    assert.equal(r.transition,expected);
    assert.equal(transition(old,{...r,slot_ms:SLOT+2*INTERVAL}),'NO_COMPARABLE_PREVIOUS');
  }
});
test('future, off-cadence, and delayed samples rejected',async()=>{
  await assert.rejects(capture(SLOT+INTERVAL,null,fakeFetch().fetch,time),/INVALID_SCHEDULE/);
  await assert.rejects(capture(SLOT+1,null,fakeFetch().fetch,time),/INVALID_SCHEDULE/);
  await assert.rejects(capture(SLOT,null,fakeFetch().fetch,()=>SLOT+901000),/INVALID_SCHEDULE/);
});
test('real scheduler offset is preserved and bucketed, not rewritten into an exact scheduled time',async()=>{
  const env=dbEnv();const {fetch,calls}=fakeFetch();
  const reported=SLOT+55000;
  assert.equal(await collect(env,reported,fetch,()=>reported+100),'STORED');
  let s=await state(env,reported+100);
  assert.equal(s.history[0].slot_ms,SLOT);
  assert.equal(s.history[0].trigger_scheduled_at_ms,reported);
  assert.equal(s.history[0].started_at_ms,reported+100);
  assert.deepEqual(decodeState(s),s);
  assert.equal(await collect(env,SLOT+299999,fetch,()=>SLOT+300000),'DUPLICATE_OR_SUPERSEDED');
  assert.equal(calls.length,4);
  const next=SLOT+INTERVAL+55000;
  assert.equal(await collect(env,next,fetch,()=>next+100),'STORED');
  s=await state(env,next+100);
  assert.equal(s.history[0].transition,'SAME_REPORTED_TIP');
  assert.equal(s.history[0].trigger_scheduled_at_ms,next);
  for(const event of [-1,NaN,0.5,next+101,SLOT-INTERVAL*4]){
    assert.equal(await collect(env,event,fetch,()=>next+100),'REJECTED_SCHEDULE');
  }
  assert.equal(calls.length,8);
  for(const changed of [undefined,next+INTERVAL,next+1000,SLOT-1]){
    const altered={...s.history[0],trigger_scheduled_at_ms:changed};
    assert.equal(validRecord(altered),false);
    assert.throws(()=>decodeState({...s,history:[altered,...s.history.slice(1)]}),/Invalid stored observation/);
  }
});
test('freshness is bounded by scheduled time and cannot label a future or malformed record recent',async()=>{
  const r=await capture(SLOT,null,fakeFetch().fetch,time);
  assert.equal(freshness(r,SLOT+21),'RECENT_SAMPLE');assert.equal(freshness(r,SLOT+900001),'STALE');
  assert.equal(freshness(r,SLOT-1),'UNAVAILABLE');
  assert.equal(freshness({...r,agreement:'UNAVAILABLE'},time()),'UNAVAILABLE');
  assert.equal(freshness(null,time()),'UNAVAILABLE');
});
test('real SQLite schema: durable sample, no repeat fetch on duplicate, public GET only',async()=>{
  const env=dbEnv();const {fetch,calls}=fakeFetch();
  const t=Date.now(), slot=Math.floor(t/INTERVAL)*INTERVAL;
  assert.equal(await collect(env,slot,fetch,()=>t),'STORED');
  assert.equal(await collect(env,slot,fetch,()=>t),'DUPLICATE_OR_SUPERSEDED');
  assert.equal(calls.length,4);
  const r=await state(env,Date.now());assert.equal(r.history.length,1);assert.equal(r.verified_execution,false);
  const valid=await worker.fetch(new Request('https://test.invalid/api/state'),env);
  assert.equal(valid.status,200);assert.equal(valid.headers.get('cache-control'),'no-store');
  assert.equal((await worker.fetch(new Request('https://test.invalid/api/state',{method:'POST'}),env)).status,405);
  assert.equal((await worker.fetch(new Request('https://test.invalid/api/state?url=x'),env)).status,400);
  assert.equal((await worker.fetch(new Request('https://test.invalid/api/collect'),env)).status,404);
  assert.equal(calls.length,4);
  const html=await worker.fetch(new Request('https://test.invalid/'),env);
  assert.equal(html.status,200);assert.match(html.headers.get('content-security-policy'),/connect-src 'self' wss:\/\/mempool.space/);
});
test('overlapping scheduled samples refuse a stale previous-state commit',async()=>{
  const env=dbEnv();let nested=false;
  const t2=()=>SLOT+INTERVAL+20;
  const outer=async(url,opts)=>{
    if(!nested){nested=true;assert.equal(await collect(env,SLOT+INTERVAL,fakeFetch().fetch,t2),'STORED');}
    return fakeFetch().fetch(url,opts);
  };
  assert.equal(await collect(env,SLOT,outer,time),'DUPLICATE_OR_SUPERSEDED');
  assert.equal(env.raw.prepare('SELECT COUNT(*) AS n FROM samples').get().n,1);
});
test('retention bounds and missing slots: no synthetic backfill',async()=>{
  const env=dbEnv();await collect(env,SLOT,fakeFetch().fetch,time);
  const next=SLOT+RETENTION+INTERVAL;
  await collect(env,next,fakeFetch().fetch,()=>next+20);
  assert.equal(env.raw.prepare('SELECT COUNT(*) AS n FROM samples').get().n,1);
  assert.equal((await state(env,next+20)).history[0].transition,'NO_COMPARABLE_PREVIOUS');
});
test('invalid stored sample fails closed rather than rendering false context',async()=>{
  const env=dbEnv();env.raw.prepare('INSERT INTO samples VALUES (?,?)').run(SLOT,'{"authority":true}');
  const r=await worker.fetch(new Request('https://test.invalid/api/state'),env);assert.equal(r.status,503);
});
test('browser stream validates shape and rejects malformed, ambiguous or oversized input',()=>{
  assert.deepEqual(decodeStream(JSON.stringify({block:block()})),{hash:A,height:100});
  assert.deepEqual(decodeStream(JSON.stringify({blocks:[block(),block(C,101,A)]})),{hash:C,height:101});
  assert.equal(decodeStream(JSON.stringify({blocks:[block(),block(C)]})),null);
  assert.equal(decodeStream(JSON.stringify({block:{id:'<img>',height:100}})),null);
  assert.equal(decodeStream('x'.repeat(512001)),null);assert.equal(decodeStream('{'),null);
});
test('browser rejects false authority and a stale sample mislabeled as recent',async()=>{
  const env=dbEnv();await collect(env,SLOT,fakeFetch().fetch,time);
  const s=await state(env,time());assert.deepEqual(decodeState(s),s);
  assert.throws(()=>decodeState({...s,authority:true}),/Invalid observation response/);
  assert.throws(()=>decodeState({...s,server_time_ms:SLOT+900001}),/Stale sample/);
});
test('cloud storage failure is explicit 503; get never triggers sampling',async()=>{
  const env={DB:{prepare(){throw new Error('quota');}}};
  const r=await worker.fetch(new Request('https://test.invalid/api/state'),env);
  assert.equal(r.status,503);assert.equal((await r.json()).freshness,'UNAVAILABLE');
});
