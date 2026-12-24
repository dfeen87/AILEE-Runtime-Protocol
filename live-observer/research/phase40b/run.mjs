// Offline fault campaign. Only memory SQLite and explicitly injected fetch fixtures.
import fs from 'node:fs';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { collect, state } from '../../worker.mjs';
import { decodeState } from '../../public/view-model.mjs';
const spec = JSON.parse(fs.readFileSync(new URL('./scenario-spec.json',import.meta.url),'utf8'));
const schema=fs.readFileSync(new URL('../../schema.sql',import.meta.url),'utf8');
const S=spec.baseline_slot_ms, I=300000, O=spec.scheduler_offset_ms;
const keys=['mempool.space','blockstream.info'];
const base=spec.profiles[0];
function environment(){
  const db=new DatabaseSync(':memory:');db.exec(schema);
  const prepare=sql=>({sql,args:[],bind(...args){this.args=args;return this;},
    first(){return Promise.resolve(db.prepare(sql).get(...this.args)??null);},
    all(){return Promise.resolve({success:true,results:db.prepare(sql).all(...this.args)});},
    run(){const r=db.prepare(sql).run(...this.args);return {success:true,meta:{changes:Number(r.changes)}};}});
  return {db,env:{DB:{prepare,async batch(statements){
    db.exec('BEGIN');try{const outcome=statements.map(s=>s.run());db.exec('COMMIT');return outcome;}
    catch(e){db.exec('ROLLBACK');throw e;}
  }}}};
}
function fixture(a,b){
  const calls=[0,0], profiles=[a,b];
  return {calls,fetcher:async (url,opts)=>{
    const u=new URL(url);const i=keys.indexOf(u.hostname);
    assert.ok(i>=0);assert.equal(u.protocol,'https:');assert.equal(opts.method,'GET');assert.equal(opts.redirect,'error');
    assert.equal(u.search,''); assert.equal(u.hash,'');
    const p=profiles[i], index=++calls[i], block=p.block??base.block;
    if(index===1) assert.equal(u.pathname,'/api/blocks/tip/hash');
    else {assert.equal(index,2);assert.equal(u.pathname,'/api/block/'+block.id);}
    if(p.kind==='http')return new Response('Unavailable',{status:503});
    if(p.kind==='network')throw new TypeError('Synthetic network rejection');
    if(p.kind==='malformed_hash')return new Response('malformed');
    if(index===1)return new Response(block.id);
    if(p.kind==='mismatched_metadata')return new Response(JSON.stringify({...block,id:'3'.repeat(64)}));
    if(p.kind==='oversized_metadata')return new Response('x'.repeat(16385));
    return new Response(JSON.stringify(block));
  }};
}
const expected=(a,b,steps)=>{
  const ok=[a,b].map(p=>p.kind==='block');
  const agree=ok.every(Boolean)?(a.id===b.id?'TWO_SOURCES_AGREE':'SOURCE_DISAGREEMENT'):
    ok.some(Boolean)?'ONE_SOURCE_ONLY':'UNAVAILABLE';
  return {agreement:agree,transition:agree==='TWO_SOURCES_AGREE'?(steps===1?a.expected_transition:'NO_COMPARABLE_PREVIOUS'):'UNCLASSIFIED',
    provider_outcomes:[a,b].map(p=>p.kind==='block'?'OK':p.expected_error),
    requests:[a,b].map(p=>p.kind==='block'?2:p.expected_requests)};
};
const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
const cases=[]; let predecessor;
for(const steps of spec.slot_steps)for(const a of spec.profiles)for(const b of spec.profiles){
  const {db,env}=environment();
  try{
    const init=fixture(base,base);
    const baseline=await collect(env,S+O,init.fetcher,()=>S+O+10);
    assert.equal(baseline,'STORED');
    const original=(await state(env,S+O+10)).history[0];
    predecessor??=original;assert.deepEqual(original,predecessor);
    const slot=S+steps*I,t=slot+O+10, source=fixture(a,b);
    const result=await collect(env,slot+O,source.fetcher,()=>t);
    const snapshot=decodeState(await state(env,t));
    const record=snapshot.history[0];
    const count=db.prepare('SELECT COUNT(*) AS n FROM samples').get().n;
    // A subsequent delivery in the same bucket must not make additional source requests or overwrite its record.
    const duplicate=await collect(env,slot+O+1,source.fetcher,()=>t);
    const stable=JSON.stringify((await state(env,t)).history[0])===JSON.stringify(record);
    const observed={agreement:record.agreement,transition:record.transition,provider_outcomes:record.reports.map(r=>r.ok?'OK':r.error),requests:source.calls};
    const boundaryFlags=Object.fromEntries(['authority','settlement','node_validated','verified_execution'].map(k=>[k,snapshot[k]]));
    const noAuthority=Object.values(boundaryFlags).every(v=>v===false);
    const reference=expected(a,b,steps);
    const passed=same(reference,observed)&&result==='STORED'&&duplicate==='DUPLICATE_OR_SUPERSEDED'&&stable&&count===2&&noAuthority;
    cases.push({case_id:steps+':'+a.id+':'+b.id,slot_steps:steps,profiles:[a.id,b.id],expected:reference,observed,
      storage_outcome:result,duplicate_outcome:duplicate,stable_record:stable,stored_rows:count,boundary_flags:boundaryFlags,record,passed});
  } finally{db.close();}
}
const counts={cases:cases.length,passed:cases.filter(x=>x.passed).length,discrepancies:cases.filter(x=>!x.passed).length};
const seq=environment();const sequence=[];let backfill,stale,future,rowsBefore,rowsAfter,backfillRequests;
try{
  for(const item of spec.recovery_sequence){
    const slot=S+item.step*I, t=slot+O+10;
    const selected=item.profiles.map(id=>spec.profiles.find(p=>p.id===id));
    const source=fixture(...selected);
    const result=await collect(seq.env,slot+O,source.fetcher,()=>t);
    const snapshot=decodeState(await state(seq.env,t)),record=snapshot.history[0];
    assert.equal(result,'STORED');assert.equal(record.agreement,item.agreement);assert.equal(record.transition,item.transition);
    sequence.push({step:item.step,profiles:item.profiles,record,storage_outcome:result,requests:source.calls});
  }
  const now=S+8*I+O+10;
  rowsBefore=seq.db.prepare('SELECT COUNT(*) AS n FROM samples').get().n;
  const rejected=fixture(base,base);
  // Slot 4 was deliberately absent; an old arrival within the allowed age must not backfill it.
  // At step 6 it would still be within the age bound; after step 8 it is stale.
  // Test a distinct missing bucket in a short standalone sequence below.
  backfill=await collect(seq.env,S+7*I+O,rejected.fetcher,()=>now);
  stale=await collect(seq.env,S+4*I+O,rejected.fetcher,()=>now);
  future=await collect(seq.env,now+1,rejected.fetcher,()=>now);
  rowsAfter=seq.db.prepare('SELECT COUNT(*) AS n FROM samples').get().n;
  backfillRequests=rejected.calls;
  assert.equal(backfill,'DUPLICATE_OR_SUPERSEDED');assert.equal(stale,'REJECTED_SCHEDULE');assert.equal(future,'REJECTED_SCHEDULE');
  assert.equal(rowsBefore,rowsAfter);assert.deepEqual(backfillRequests,[0,0]);
}finally{seq.db.close();}
const gap=environment();let gapProof;
try{
 const src=fixture(base,base);await collect(gap.env,S+O,src.fetcher,()=>S+O+10);
 const t=S+2*I+O+10, fresh=fixture(base,base);await collect(gap.env,S+2*I+O,fresh.fetcher,()=>t);
 const late=fixture(base,base);const outcome=await collect(gap.env,S+I+O,late.fetcher,()=>t);
 const stored=(await state(gap.env,t)).history.map(r=>r.slot_ms);
 assert.equal(outcome,'DUPLICATE_OR_SUPERSEDED');assert.deepEqual(late.calls,[0,0]);assert.deepEqual(stored,[S+2*I,S]);
 gapProof={outcome,requests:late.calls,stored_slots:stored};
}finally{gap.db.close();}
const report={schema:'ailee-live-fault-lab-evidence-v1',scope:spec.scope,baseline_record:predecessor,counts,cases,
 recovery_sequence:sequence,recovery_rejections:{duplicate_old:backfill,stale, future,rows_before:rowsBefore,rows_after:rowsAfter,source_requests:backfillRequests},within_age_missing_bucket_rejection:gapProof};
const out=JSON.stringify(report,null,2)+'\n';
if(process.argv[2]==='--check'){
  assert.equal(out,fs.readFileSync(new URL('./fault-evidence.json',import.meta.url),'utf8'),'committed evidence differs');
  console.log(JSON.stringify(counts));
}else if(process.argv[2]==='--write')fs.writeFileSync(new URL('./fault-evidence.json',import.meta.url),out);
else process.stdout.write(out);
if(counts.discrepancies)process.exitCode=1;
