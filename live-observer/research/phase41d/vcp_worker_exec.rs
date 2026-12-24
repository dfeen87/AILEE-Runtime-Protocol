// Compiled as an example against pinned Ambient VCP wasm-engine, not a replacement VM.
use anyhow::{ensure,Result};
use std::{fs::{self,OpenOptions,File},io::{self,Write},path::Path,thread,time::Duration};
use wasm_engine::{WasmEngine,WasmRuntime,SandboxLimits,SandboxCapabilities,WasmCall};

extern "C" { fn read(fd:i32,buf:*mut u8,count:usize)->isize; fn _exit(status:i32)->!; }
fn read_gate()->Option<u8>{
    let mut b=[0u8;1];
    loop{
        let n=unsafe{read(0,b.as_mut_ptr(),1)};
        if n==1{return Some(b[0])}
        if n<0&&io::Error::last_os_error().kind()==io::ErrorKind::Interrupted{continue}
        return None
    }
}
fn gate(){
    if read_gate()!=Some(1){unsafe{_exit(137)}}
    // A detached OS thread owns the read end for the entire native run.
    // EOF or any additional byte is a containment failure, not graceful exit.
    thread::Builder::new().name("supervisor-liveness".into()).spawn(||{
        let _=read_gate();unsafe{_exit(137)}
    }).expect("liveness watcher");
}
fn atomic(name:&str,bytes:&[u8])->Result<()>{
    let tmp=format!("{name}.tmp");
    let mut f=OpenOptions::new().create_new(true).write(true).open(&tmp)?;
    f.write_all(bytes)?;f.sync_all()?;drop(f);
    fs::rename(tmp,name)?;File::open(".")?.sync_all()?;Ok(())
}
fn main()->Result<()>{
    ensure!(cfg!(feature="wasm-runtime"),"native runtime required");
    // Nothing from the guest is parsed before the durable parent GO.
    gate();
    let args:Vec<String>=std::env::args().collect();
    ensure!(args.len()==1,"fixed scratch manifest required");
    let meta:serde_json::Value=serde_json::from_slice(&fs::read("worker-input.json")?)?;
    let function=meta["function"].as_str().ok_or_else(||anyhow::anyhow!("function"))?;
    ensure!(["add","trap","spin"].contains(&function),"restricted fixture export");
    let input:Vec<u8>=serde_json::from_value(meta["input"].clone())?;
    let gas=meta["gas"].as_u64().ok_or_else(||anyhow::anyhow!("gas"))?;
    ensure!(input.len()<=8&&gas>0&&gas<=1_000_000_000,"bounded input/cost");
    ensure!(Path::new("module.wasm").is_file(),"fixed input module");
    let rt=tokio::runtime::Builder::new_current_thread().enable_time().build()?;
    let engine=WasmEngine::new(WasmRuntime::WasmEdge,SandboxLimits::new(1,2,gas).with_max_module_bytes(4096).with_max_concurrent_executions(1)).with_capabilities(SandboxCapabilities::no_access());
    let result=rt.block_on(async{
        let fut=engine.execute(WasmCall{module_path:"module.wasm".to_string(),function_name:function.to_string(),inputs:input});
        tokio::pin!(fut);
        let mut marked=false;
        loop {
            tokio::select! {
                r=&mut fut=>break r,
                _=tokio::time::sleep(Duration::from_millis(5)), if !marked=>{
                    if engine.active_native_executions()>0{
                        atomic("native-active.json",b"{\"active_native_executions\":1}\n")?;
                        marked=true;
                    }
                }
            }
        }
    })?;
    let active=engine.active_native_executions();
    let output=serde_json::json!({"result":result,"active_native_executions":active});
    atomic("worker-result.json",&serde_json::to_vec(&output)?)?;
    // Parent still requires clean OS exit; in particular dropping rt may block
    // on a live native worker on macOS, and never licenses a result.
    ensure!(active==0,"native worker still running");
    Ok(())
}
