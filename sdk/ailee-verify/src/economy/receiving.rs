//! Address history and voluntary test receipts are strictly outside the service ledger.
use super::proof::Inclusion;
use super::*;
use bitcoin::Txid;

impl Book {
    pub fn test_request(&mut self, amount_sat: u64, rate: u64) -> Result<Value> {
        check(
            (546..=100_000).contains(&amount_sat) && (1..=100).contains(&rate),
            "test bounds",
        )?;
        let r = self.registration()?;
        let scope = id("control", &r)?;
        check(
            self.last("test-request", &scope).is_none(),
            "request already exists; use show-test",
        )?;
        let uri = format!(
            "bitcoin:{}?amount=0.{amount_sat:08}&label=AILEE%20self-funded%20test",
            r.address
        );
        let preview = json!({"network":self.me.network,"amount_sat":amount_sat,"estimated_fee_sat":141*rate,
            "assumed_vbytes":141,"assumed_sat_per_vbyte":rate,"live_fee_quote":false,
            "funding":"user-selected external wallet","inputs_selected":false,
            "reward_sat":0,"broadcast":false,"authorized":false});
        self.append(
            "test-request",
            &scope,
            &json!({"preview":preview,"uri":uri}),
            None,
        )?;
        Ok(preview)
    }
    pub fn show_test(&self) -> Result<Value> {
        let r = self.registration()?;
        Ok(self
            .last("test-request", &id("control", &r)?)
            .ok_or("no test request")?
            .clone())
    }
    pub fn discover(&self, wallet: &str) -> Result<Value> {
        check(valid_name(wallet), "wallet name")?;
        let reg = self.registration()?;
        let script = destination(&reg.identity.network, &reg.address)?.script_pubkey();
        let node = Node::new(&self.me.network)?;
        let tip = node.tip()?;
        // No destination on the RPC command line. The wallet must already track it.
        let list = node.json(&[
            &format!("-rpcwallet={wallet}"),
            "listreceivedbyaddress",
            "0",
            "true",
        ])?;
        let hit = list
            .as_array()
            .ok_or("wallet")?
            .iter()
            .find(|x| x["address"] == reg.address)
            .ok_or("untracked address; history unknown")?;
        let txids = hit["txids"].as_array().ok_or("txids")?;
        check(txids.len() <= 512, "history too large")?;
        let mut receipts = Vec::new();
        for item in txids {
            let txid = item.as_str().ok_or("txid")?;
            check(digest(txid), "txid")?;
            let v = node.json(&["getrawtransaction", txid, "true"])?;
            let tx: Transaction = deserialize(&hex::decode(v["hex"].as_str().ok_or("raw")?)?)?;
            check(tx.compute_txid().to_string() == txid, "wrong transaction")?;
            for (i, o) in tx
                .output
                .iter()
                .enumerate()
                .filter(|(_, o)| o.script_pubkey == script)
            {
                receipts.push(json!({"txid":txid,"vout":i,"sat":o.value.to_sat(),"depth":v["confirmations"].as_u64().unwrap_or(0),
                    "coinbase":tx.is_coinbase(),"unspent":!node.json(&["gettxout",txid,&i.to_string(),"true"])?.is_null()}));
            }
        }
        node.stable(&tip)?;
        Ok(
            json!({"receipts":receipts,"scope":"local wallet observations only","history_complete":false,
            "tip":tip["bestblockhash"],"reward_sat":0}),
        )
    }
    pub fn reconcile(
        &mut self,
        txid: &str,
        tip: &str,
        import: Option<&Path>,
        stored: bool,
        depth: u32,
    ) -> Result<Value> {
        check(
            digest(txid) && digest(tip) && depth >= 1,
            "txid, trusted tip and depth required",
        )?;
        let request = self.show_test()?;
        let r = self.registration()?;
        let wanted = request["preview"]["amount_sat"].as_u64().ok_or("amount")?;
        let scope = id("test-receipt", &(id("control", &r)?, txid, tip))?;
        let prior = self.last("test", &scope);
        check(stored || prior.is_none(), "already reconciled at this tip")?;
        let proof: Inclusion = if stored {
            serde_json::from_value(
                prior.ok_or("no retained proof for that tip")?["inclusion"].clone(),
            )?
        } else if let Some(path) = import {
            load(path)?
        } else {
            let node = Node::new(&self.me.network)?;
            let t = node.tip()?;
            check(t["bestblockhash"] == tip, "different active tip")?;
            let proof = node.inclusion(Txid::from_str(txid)?, &t)?;
            node.stable(&t)?;
            proof
        };
        let (tx, n) = proof.verify(&self.me.network, tip, depth)?;
        check(
            tx.compute_txid().to_string() == txid,
            "different transaction",
        )?;
        let script = destination(&r.identity.network, &r.address)?.script_pubkey();
        let matching: Vec<_> = tx
            .output
            .iter()
            .enumerate()
            .filter(|(_, o)| o.script_pubkey == script)
            .collect();
        check(
            matching.len() == 1 && matching[0].1.value.to_sat() == wanted,
            "expected one exact receipt",
        )?;
        let result = json!({"network":self.me.network,"txid":txid,"vout":matching[0].0,"tip":tip,"depth":n,
            "received_sat":wanted,"reward_sat":0,"classification":"self-funded-test","source_ownership_proven":false});
        if !stored {
            self.append(
                "test",
                &scope,
                &json!({"receipt":result,"inclusion":proof}),
                None,
            )?;
        }
        Ok(result)
    }
}
