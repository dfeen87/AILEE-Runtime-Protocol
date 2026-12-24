import http from 'node:http';
import {readFileSync,existsSync,openSync,writeFileSync,fsyncSync,closeSync,renameSync,unlinkSync} from 'node:fs';
import {dirname} from 'node:path';
import {randomUUID} from 'node:crypto';
import {enc,M,H,hex,canonical,root} from '../phase40h/scitt.mjs';
import {need,ORIGIN,configs,witnessKey,verifyLog,signedNote,requestParts,validateAdvance,cosign,checkpointHash,wireVote,validateStatement,makeReceipt,proof,b64,verifyRetainedWitness} from './wire.mjs';
import {checkRound,roundVote,delayed} from './hardening.mjs';
const [mode,path,option='']=process.argv.slice(2);
const hardening=process.env.AILEE_41C1==='1';
const barriers=new Map();
async function pause(test){
 need(!barriers.has(test),'barrier already active');
 let release;const gate=new Promise(r=>{release=r});
 const timer=setTimeout(()=>release(false),12000);barriers.set(test,{release});
 try{need(await gate,'test barrier expired')}finally{clearTimeout(timer);barriers.delete(test)}
}
need(['ts','witness'].includes(mode)&&path,'mode/state path');
const k=mode==='witness'?witnessKey(option):null;
const MAX=131072;
function atomic(value){
 const tmp=path+'.tmp-'+randomUUID(),fd=openSync(tmp,'wx',0o600);
 try{writeFileSync(fd,canonical(value));fsyncSync(fd)}finally{closeSync(fd)}
 try{renameSync(tmp,path);const d=openSync(dirname(path),'r');try{fsyncSync(d)}finally{closeSync(d)}}
 finally{if(existsSync(tmp))unlinkSync(tmp)}
}
let state=existsSync(path)?JSON.parse(readFileSync(path)):mode==='ts'?{entries:[],polled:{}}:{latest:null,rejected:[]};
if(mode==='ts'){
 need(Array.isArray(state.entries)&&state.entries.length<=32,'persisted log shape');
 for(const x of state.entries)validateStatement(Buffer.from(x,'hex'));
}else{
 need(state&&Array.isArray(state.rejected)&&state.rejected.length<=16&&(state.latest===null||typeof state.latest==='object'),'persisted witness shape');
 if(state.latest)verifyRetainedWitness(state.latest,k,option);
}
function commitWitness(next){
 // If durability is uncertain, never continue signing from pre- or post-rename
 // memory. Stop the owned daemon; a fresh restart must verify retained bytes.
 try{atomic(next)}catch(e){process.stderr.write('witness durable commit failed: '+e.message+'\n');process.exit(1)}
 state=next;
}
function output(res,status,body=Buffer.alloc(0),type='text/plain; charset=utf-8',headers={}){
 if(typeof body==='string')body=Buffer.from(body);
 if(res.destroyed)return;
 res.writeHead(status,{'Content-Type':type,'Content-Length':body.length,'Cache-Control':'no-store',...headers});res.end(body)
}
function problem(res,status,title){output(res,status,enc(M([-1,title])), 'application/concise-problem-details+cbor')}
async function readBody(req){
 const chunks=[];let total=0;
 for await(const c of req){total+=c.length;need(total<=MAX,'payload bound');chunks.push(c)}
 return Buffer.concat(chunks)
}
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
const server=http.createServer(async(req,res)=>{
 try{
  need(req.headers.host==='127.0.0.1:'+server.address().port,'loopback Host required');
  const route=req.url;
  if(mode==='ts'){
    if(option==='offline'){problem(res,503,'Service unavailable');return}
    if(req.method==='POST'&&route==='/entries'){
     if(req.headers['content-type']!=='application/cose'){problem(res,415,'Unsupported media type');return}
     const raw=await readBody(req);
     try{validateStatement(raw)}catch{problem(res,400,'Invalid signed statement');return}
     const id=hex(H(raw)),value=hex(raw),existing=state.entries.indexOf(value);
     if(existing<0){if(state.entries.length>=32){problem(res,409,'Bounded log full');return}
       state.entries.push(value);state.polled[id]=false;atomic(state)}
     output(res,202,Buffer.alloc(0),'application/cose',{'Location':'http://127.0.0.1:'+server.address().port+'/entries/'+id,'Retry-After':'1'});return
    }
    const match=/^\/entries\/([0-9a-f]{64})$/.exec(route);
    if(req.method==='GET'&&match){
     const id=match[1],log=state.entries.map(x=>Buffer.from(x,'hex')),index=log.findIndex(b=>hex(H(b))===id);
     if(index<0){problem(res,404,'Receipt not found');return}
     if(!state.polled[id]||log.length<2){state.polled[id]=true;atomic(state);output(res,204,Buffer.alloc(0),'application/cose',{'Retry-After':'1'});return}
     output(res,200,makeReceipt(log,index),'application/cose',{'Location':'http://127.0.0.1:'+server.address().port+route});return
    }
    if(req.method==='GET'&&route==='/ailee/checkpoint'){
     const log=state.entries.map(x=>Buffer.from(x,'hex'));output(res,200,signedNote(log.length,root(log)));return
    }
    const c=/^\/ailee\/consistency\/(0|[1-9][0-9]*)$/.exec(route);
    if(req.method==='GET'&&c){
     const m=Number(c[1]),log=state.entries.map(x=>Buffer.from(x,'hex'));
     need(m<=log.length,'old size outside log');output(res,200,canonical(proof(log,m).map(b64)),'application/json');return
    }
    problem(res,404,'Resource not found');return
  }
  // Explicitly enabled loopback-only test barriers; absent in the original profile.
  const barrier=/^\/ailee\/test\/barrier\/(race|[0-9a-f]{32})$/.exec(route);
  if(hardening&&barrier){
   const id=barrier[1],gate=barriers.get(id);
   if(req.method==='GET'){output(res,gate?200:404,gate?'waiting\n':'not waiting\n');return}
   if(req.method==='POST'&&gate){gate.release(true);output(res,200,'released\n');return}
   output(res,404,'no active barrier\n');return
  }
  if(req.method==='POST'&&route==='/add-checkpoint'){
   const raw=await readBody(req);
   if(!hardening&&option==='w6')await sleep(2500); // actual stalled witness, not a synthetic outcome.
   let r,p;try{r=requestParts(raw);p=verifyLog(r.note)}
   catch(e){output(res,e.status||400,e.message+'\n');return}
   const known=state.latest,oldSize=known?.size??0,oldRoot=known?Buffer.from(known.root,'hex'):H(Buffer.alloc(0));
   if(r.old>p.size){output(res,400,'old size exceeds proposed size\n');return}
   if(r.old!==oldSize){output(res,409,oldSize+'\n','text/x.tlog.size');return}
   if(!validateAdvance(p,oldSize,oldRoot,r.proof)){
    // Persist both valid conflicting log statements, never co-sign the fork.
    if(state.rejected.length<16)commitWitness({...state,rejected:[...state.rejected,{note:hex(r.note),old_note:known?.note??null,request_sha256:hex(H(raw))}]});
    output(res,422,'inconsistent checkpoint\n');return
   }
   // Recheck exact predecessor at commit after any asynchronous proof/transport work.
   // No await between CAS, signing and durable update in this single-writer daemon.
   if(hardening&&option==='w0'&&r.old===3&&p.size===4)await pause('race');
   const latest=state.latest,latestSize=latest?.size??0;
   if(latestSize!==oldSize||(latest?.root??null)!==(known?.root??null)){
    output(res,409,latestSize+'\n','text/x.tlog.size');return
   }
   const line=cosign(p,k,option);
   commitWitness({...state,latest:{size:p.size,root:hex(p.hash),note:hex(r.note),cosignature:line}});
   output(res,200,line);return
  }
  if(req.method==='GET'&&route==='/' +hex(H(Buffer.from(ORIGIN)))+'/checkpoint'){
   if(!state.latest){output(res,404,'no checkpoint\n');return}
   output(res,200,Buffer.concat([Buffer.from(state.latest.note,'hex'),Buffer.from(state.latest.cosignature)]));return
  }
  if(hardening&&req.method==='POST'&&route==='/ailee/round-vote'){
   const raw=await readBody(req),x=JSON.parse(raw);need(canonical(x).equals(raw),'noncanonical round request');
   checkRound(x);
   if(delayed[x.scenario].includes(option))await pause(x.round_id);
   const current=state.latest?verifyLog(Buffer.from(state.latest.note,'hex')):null;
   if(!current||checkpointHash(current)!==x.checkpoint){output(res,409,'not retained checkpoint\n');return}
   output(res,200,canonical(roundVote(x,option,k,current)),'application/json');return
  }
  if(req.method==='POST'&&route==='/ailee/vote'){
   const raw=await readBody(req),x=JSON.parse(raw);
   need(Object.keys(x).sort().join(',')==='checkpoint,config,scenario'&&canonical(x).equals(raw),'vote request profile');
   need(['normal','timeout'].includes(x.scenario)&&['clean','shared'].includes(x.config),'declared fixture scenario');
   if(x.scenario==='timeout'&&['w4','w5'].includes(option))await sleep(3000);
   const current=state.latest?verifyLog(Buffer.from(state.latest.note,'hex')):null;
   if(!current||checkpointHash(current)!==x.checkpoint){output(res,409,'not retained checkpoint\n');return}
   if(!configs[x.config].roster.some(w=>w.id===option&&w.available)){output(res,403,'ineligible witness\n');return}
   output(res,200,canonical(wireVote(option,k,x.config,current)),'application/json');return
  }
  output(res,404,'unknown endpoint\n')
 }catch(e){if(mode==='ts')problem(res,400,'Invalid bounded request');else output(res,400,'invalid bounded request\n')}
});
server.requestTimeout=10000;server.headersTimeout=10000;
server.listen(0,'127.0.0.1',()=>process.stdout.write(JSON.stringify({port:server.address().port,pid:process.pid,mode,option})+'\n'));
