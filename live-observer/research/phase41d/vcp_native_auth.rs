// Compiled with the pinned Ambient VCP trust-governance crate. Public lab keys.
use std::io::{self,Read};
use trust_governance::hybrid_auth::{HybridKeyPair,HybridSignatureBundle,HybridPublicKey,SecurityProfile,verify_protected_signature};
use serde_json::{Value,json};
fn key(role:&str)->Result<HybridKeyPair,Box<dyn std::error::Error>>{
    let (a,b)=match role{"vcp-operator"=>(0x31,0x32),"vcp-executor"=>(0x41,0x42),_=>return Err("unknown public fixture role".into())};
    Ok(HybridKeyPair::from_independent_seeds([a;32],[b;32])?)
}
fn main()->Result<(),Box<dyn std::error::Error>>{
    let mut buf=String::new();io::stdin().take(100000).read_to_string(&mut buf)?;
    let x:Value=serde_json::from_str(&buf)?;
    let role=x["role"].as_str().ok_or("role")?;
    let k=key(role)?;
    let pk:HybridPublicKey=k.public_key();
    let mode=x["mode"].as_str().ok_or("mode")?;
    let result=match mode{
        "keys"=>json!(pk),
        "sign"=>{
            let payload:Vec<u8>=serde_json::from_value(x["payload"].clone())?;
            let epoch=x["epoch"].as_u64().ok_or("epoch")?;
            let nonce=x["nonce"].as_str().ok_or("nonce")?;
            let expiry=x["expires_at"].as_u64().ok_or("expires_at")?;
            json!(k.sign_protected(role,epoch,nonce,expiry,&payload)?)
        },
        "verify"=>{
            let payload:Vec<u8>=serde_json::from_value(x["payload"].clone())?;
            let bundle:HybridSignatureBundle=serde_json::from_value(x["bundle"].clone())?;
            let epoch=x["epoch"].as_u64().ok_or("epoch")?;
            let now=x["now"].as_u64().ok_or("now")?;
            let valid=bundle.signer_key_id==role&&verify_protected_signature(SecurityProfile::ProtectedHybridPq,&pk,&bundle,&payload,epoch,now).is_ok();
            json!({"valid":valid})
        },
        _=>return Err("unknown mode".into())
    };
    println!("{}",serde_json::to_string(&result)?);Ok(())
}
