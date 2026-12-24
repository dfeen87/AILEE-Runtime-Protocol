/* Bounded shutdown of the owned browser process before deleting its profile. */
const fs=require("node:fs");

function running(proc){
 return Boolean(proc?.pid)&&proc.exitCode===null&&proc.signalCode===null;
}
function waitForExit(proc,timeoutMs){
 if(!running(proc))return Promise.resolve(true);
 return new Promise(resolve=>{
  const finish=exited=>{clearTimeout(timer);proc.removeListener("exit",onExit);resolve(exited)};
  const onExit=()=>finish(true);
  const timer=setTimeout(()=>finish(!running(proc)),timeoutMs);
  proc.once("exit",onExit);
  if(!running(proc))finish(true);
 });
}
function signalOwnedProcess(proc,signal,processGroup){
 if(!running(proc))return;
 if(processGroup&&process.platform!=="win32"){
  try{process.kill(-proc.pid,signal);return}
  catch(e){if(e.code!=="ESRCH")throw e}
 }
 proc.kill(signal);
}
async function stopBrowser(proc,{processGroup=false,graceMs=5000,killMs=5000}={}){
 if(!running(proc))return;
 signalOwnedProcess(proc,"SIGTERM",processGroup);
 if(await waitForExit(proc,graceMs))return;
 signalOwnedProcess(proc,"SIGKILL",processGroup);
 if(!await waitForExit(proc,killMs))throw Error("Browser process did not exit after SIGKILL");
}
function removeProfile(profile){
 // Chrome subprocesses can finish writing after the parent exits; Node retries
 // transient ENOTEMPTY/EBUSY/EPERM errors with bounded linear backoff.
 // A persistent failure still fails the smoke gate.
 fs.rmSync(profile,{recursive:true,force:true,maxRetries:12,retryDelay:100});
}
module.exports={stopBrowser,removeProfile};
