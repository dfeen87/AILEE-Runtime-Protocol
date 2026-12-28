//! Deliberately narrow local Core port. No endpoint or command comes from a peer.
use super::*;
use std::process::Command;
pub(super) struct Node {
    cli: PathBuf,
    flags: Vec<String>,
    pub network: String,
}
impl Node {
    pub fn new(network: &str) -> Result<Self> {
        let bitcoin = net(network)?;
        let cli = PathBuf::from(env::var("AILEE_CORE_CLI")?);
        let dir = PathBuf::from(env::var("AILEE_CORE_DIR")?);
        check(
            cli.is_absolute() && dir.is_absolute(),
            "absolute Core paths required",
        )?;
        let port = env::var("AILEE_CORE_PORT")?.parse::<u16>()?;
        let node = Self {
            cli,
            network: network.into(),
            flags: vec![
                format!("-datadir={}", dir.display()),
                format!("-chain={}", bitcoin.to_core_arg()),
                format!("-rpcport={port}"),
                "-rpcconnect=127.0.0.1".into(),
                "-rpcclienttimeout=6".into(),
            ],
        };
        check(
            node.call(&["getblockhash", "0"])?
                == bitcoin::blockdata::constants::genesis_block(bitcoin)
                    .block_hash()
                    .to_string(),
            "genesis mismatch",
        )?;
        Ok(node)
    }
    pub fn call(&self, args: &[&str]) -> Result<String> {
        let out = Command::new(&self.cli)
            .env_clear()
            .args(&self.flags)
            .args(args)
            .output()?;
        check(
            out.status.success() && out.stdout.len() <= 8_388_608,
            "Core unavailable or refused",
        )?;
        Ok(String::from_utf8(out.stdout)?.trim().into())
    }
    pub fn json(&self, args: &[&str]) -> Result<Value> {
        let out = self.call(args)?;
        if out.is_empty() {
            return Ok(Value::Null);
        }
        Ok(serde_json::from_str(&out)?)
    }
    pub fn tip(&self) -> Result<Value> {
        let v = self.json(&["getblockchaininfo"])?;
        check(
            v["chain"] == net(&self.network)?.to_core_arg() && v["initialblockdownload"] == false,
            "wrong chain or syncing",
        )?;
        let block = v["bestblockhash"].as_str().ok_or("tip")?;
        let h = self.json(&["getblockheader", block])?;
        Ok(
            json!({"blocks":v["blocks"],"bestblockhash":block,"chainwork":v["chainwork"],"parent":h["previousblockhash"]}),
        )
    }
    pub fn stable(&self, tip: &Value) -> Result<()> {
        check(
            tip["bestblockhash"] == self.call(&["getbestblockhash"])?,
            "chain view changed",
        )
    }
    pub fn unspent(&self, point: OutPoint, amount: u64, addr: &str, depth: u32) -> Result<Value> {
        let t = self.tip()?;
        let txid = point.txid.to_string();
        let v = self.json(&["gettxout", &txid, &point.vout.to_string(), "true"])?;
        check(
            v["confirmations"].as_u64().unwrap_or(0) >= depth as u64
                && v["coinbase"] == false
                && v["bestblock"] == t["bestblockhash"],
            "missing, spent or immature funding",
        )?;
        let tx: Transaction =
            deserialize(&hex::decode(self.call(&["getrawtransaction", &txid])?)?)?;
        let output = tx.output.get(point.vout as usize).ok_or("missing output")?;
        check(
            tx.compute_txid() == point.txid
                && !tx.is_coinbase()
                && output.value.to_sat() == amount
                && output.script_pubkey == destination(&self.network, addr)?.script_pubkey(),
            "funding mismatch",
        )?;
        self.stable(&t)?;
        Ok(t)
    }
    pub fn funded(&self, t: &Terms) -> Result<Value> {
        self.unspent(
            t.funding.parse()?,
            t.funded_sat,
            &t.customer.address,
            t.depth,
        )
    }
}
