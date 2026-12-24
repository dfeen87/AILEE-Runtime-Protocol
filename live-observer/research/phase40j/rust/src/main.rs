// Bounded research adapter around the independently maintained FIPS-204 implementation.
// All seeds/messages are transferred through local stdin; no production keys or network.
use fips204::{ml_dsa_65, pre_hash, traits::{KeyGen, SerDes, Signer, Verifier}};
use std::io::{self, Read};
fn decode(s: &str) -> Result<Vec<u8>, &'static str> {
    if s.len() > 131072 || s.len() % 2 != 0 { return Err("invalid hex length"); }
    s.as_bytes().chunks_exact(2).map(|x| {
        let a = (x[0] as char).to_digit(16).ok_or("invalid hex")?;
        let b = (x[1] as char).to_digit(16).ok_or("invalid hex")?;
        Ok((a*16+b) as u8)
    }).collect()
}
fn hex(b:&[u8])->String { b.iter().map(|x| format!("{x:02x}")).collect() }
fn run()->Result<(), &'static str>{
    let mut input=String::new();
    io::stdin().take(300000).read_to_string(&mut input).map_err(|_|"stdin")?;
    let f:Vec<&str>=input.split('\n').collect();
    match f.as_slice(){
      ["public",seed]=>{
        let seed:[u8;32]=decode(seed)?.try_into().map_err(|_|"seed length")?;
        let (pk,_)=ml_dsa_65::KG::keygen_from_seed(&seed);
        println!("{}",hex(&pk.into_bytes()));
      },
      ["sign",seed,rand,msg,ctx]=>{
        let seed:[u8;32]=decode(seed)?.try_into().map_err(|_|"seed length")?;
        let rand:[u8;32]=decode(rand)?.try_into().map_err(|_|"rnd length")?;
        let (_,sk)=ml_dsa_65::KG::keygen_from_seed(&seed);
        let msg=decode(msg)?;let ctx=decode(ctx)?;
        let sig=sk.try_sign_with_seed(&rand,&msg,&ctx)?;
        println!("{}",hex(&sig));
      },
      ["hash-sign-test-only",seed,rand,digest]=>{
        let seed:[u8;32]=decode(seed)?.try_into().map_err(|_|"seed length")?;
        let rand:[u8;32]=decode(rand)?.try_into().map_err(|_|"rnd length")?;
        let (_,sk)=ml_dsa_65::KG::keygen_from_seed(&seed);
        let digest=decode(digest)?;if digest.len()!=64{return Err("SHA512 length");}
        let sig=sk.try_hash_sign_with_seed(&rand,&digest,&[],&pre_hash::SHA2_512)?;
        println!("{}",hex(&sig));
      },
      ["hash-verify-test-only",key,digest,sig]=>{
        let key=ml_dsa_65::PublicKey::try_from_bytes(decode(key)?.try_into().map_err(|_|"key length")?)?;
        let signature=decode(sig)?.try_into().map_err(|_|"signature length")?;
        let digest=decode(digest)?;if digest.len()!=64{return Err("SHA512 length");}
        println!("{}",if key.hash_verify(&digest,&signature,&[],&pre_hash::SHA2_512) {"VALID"} else {"INVALID"});
      },
      ["verify",key,msg,sig,ctx]=>{
        let key=ml_dsa_65::PublicKey::try_from_bytes(decode(key)?.try_into().map_err(|_|"key length")?)?;
        let signature=decode(sig)?.try_into().map_err(|_|"signature length")?;
        let good=key.verify(&decode(msg)?,&signature,&decode(ctx)?);
        println!("{}",if good {"VALID"} else {"INVALID"});
      },
      _=>return Err("invalid command")
    }
    Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(1)}}
