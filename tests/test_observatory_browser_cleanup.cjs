const test=require("node:test"),assert=require("node:assert/strict");
const fs=require("node:fs"),os=require("node:os"),path=require("node:path");
const {spawn}=require("node:child_process"),{once}=require("node:events");
const {stopBrowser,removeProfile}=require("./observatory_browser_cleanup.cjs");

const processGroup=process.platform!=="win32";
async function childReady(source){
 const child=spawn(process.execPath,["-e",source],{stdio:["ignore","pipe","ignore"],detached:processGroup});
 await once(child.stdout,"data");
 return child;
}
test("waits for graceful browser exit and removes the owned profile",async()=>{
 const profile=fs.mkdtempSync(path.join(os.tmpdir(),"ailee-cleanup-test-"));
 const child=await childReady("console.log('ready');setInterval(()=>{},1000)");
 try{
  fs.mkdirSync(path.join(profile,"Default"));
  fs.writeFileSync(path.join(profile,"Default","test"),"profile");
  await stopBrowser(child,{processGroup});
  assert.ok(child.exitCode!==null||child.signalCode!==null);
  removeProfile(profile);
  assert.equal(fs.existsSync(profile),false);
 }finally{await stopBrowser(child,{processGroup});removeProfile(profile)}
});
test("escalates a TERM-resistant process and waits for killed process exit",{skip:process.platform==="win32"},async()=>{
 const child=await childReady("process.on('SIGTERM',()=>{});console.log('ready');setInterval(()=>{},1000)");
 try{
  await stopBrowser(child,{processGroup,graceMs:100,killMs:2000});
  assert.equal(child.signalCode,"SIGKILL");
 }finally{await stopBrowser(child,{processGroup})}
});
test("already-exited and absent browser handles are harmless",async()=>{
 const child=spawn(process.execPath,["-e","process.exit(0)"]);
 await once(child,"exit");
 await stopBrowser(child);
 await stopBrowser(undefined);
 assert.equal(child.exitCode,0);
});
