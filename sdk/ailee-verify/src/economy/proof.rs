//! Proofs are relative to a recipient-selected active chain tip. Validation of
//! consensus and tip selection remain with the recipient's own Bitcoin node.
use super::payment::Claim;
use super::*;
use bitcoin::{block::Header, MerkleBlock, Target, Txid};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Inclusion {
    pub raw: String,
    merkle: String,
    successors: Vec<String>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Proof {
    grant: Grant,
    claims: Vec<Claim>,
    funding: Inclusion,
    anchor: Inclusion,
    settlement: Inclusion,
}
#[derive(Args)]
pub struct VerifySettlement {
    proof: PathBuf,
    #[command(flatten)]
    ctx: Replay,
    /// Exact independently selected Bitcoin block hash.
    #[arg(long)]
    tip: String,
    #[arg(long, default_value_t = 1)]
    minimum_confirmations: u32,
}
impl Inclusion {
    pub fn verify(&self, network: &str, tip: &str, depth: u32) -> Result<(Transaction, usize)> {
        let n = self.successors.len() + 1;
        check(
            depth >= 1 && n >= depth as usize && n <= 2016 && digest(tip),
            "depth or tip",
        )?;
        let tx: Transaction = deserialize(&hex::decode(&self.raw)?)?;
        let tree: MerkleBlock = deserialize(&hex::decode(&self.merkle)?)?;
        let mut matches = vec![];
        let mut indexes = vec![];
        tree.extract_matches(&mut matches, &mut indexes)?;
        check(
            matches == [tx.compute_txid()]
                && indexes.len() == 1
                && indexes[0] > 0
                && !tx.is_coinbase(),
            "expected non-coinbase inclusion",
        )?;
        let maximum = match net(network)? {
            Network::Bitcoin => Target::MAX_ATTAINABLE_MAINNET,
            _ => Target::MAX_ATTAINABLE_REGTEST,
        };
        let mut h = tree.header;
        for i in 0..n {
            check(h.target() <= maximum, "target above network limit")?;
            let prev = h.validate_pow(h.target())?;
            if i == n - 1 {
                check(prev.to_string() == tip, "tip mismatch")?;
                break;
            }
            h = deserialize::<Header>(&hex::decode(&self.successors[i])?)?;
            check(h.prev_blockhash == prev, "disconnected header")?;
        }
        Ok((tx, n))
    }
}
impl Node {
    pub fn inclusion(&self, txid: Txid, tip: &Value) -> Result<Inclusion> {
        let tx = txid.to_string();
        let v = self.json(&["getrawtransaction", &tx, "true"])?;
        let block = v["blockhash"].as_str().ok_or("unconfirmed")?;
        let conf = v["confirmations"].as_u64().ok_or("no active depth")?;
        check((1..=2016).contains(&conf), "proof outside bounded window")?;
        let merkle = self.call(&["gettxoutproof", &json!([tx]).to_string(), block])?;
        let height = tip["blocks"].as_u64().ok_or("tip")?;
        let start = (height + 1).checked_sub(conf).ok_or("depth")?;
        let mut successors = Vec::new();
        for i in start + 1..=height {
            let hash = self.call(&["getblockhash", &i.to_string()])?;
            successors.push(self.call(&["getblockheader", &hash, "false"])?);
        }
        Ok(Inclusion {
            raw: v["hex"].as_str().ok_or("raw transaction")?.into(),
            merkle,
            successors,
        })
    }
    pub fn proof(&self, g: Grant, claims: Vec<Claim>, ctx: &Replay) -> Result<Value> {
        let q = g.replay(ctx)?;
        g.claims(&q, &claims)?;
        let tip = self.tip()?;
        let funding = self.inclusion(OutPoint::from_str(&g.terms().funding)?.txid, &tip)?;
        let anchor = self.inclusion(g.anchor()?.unsigned.compute_txid(), &tip)?;
        let settlement = self.inclusion(g.settlement(&q)?.unsigned.compute_txid(), &tip)?;
        self.stable(&tip)?;
        let proof = Proof {
            grant: g,
            claims,
            funding,
            anchor,
            settlement,
        };
        proof.check(ctx, tip["bestblockhash"].as_str().ok_or("tip")?, 1)?;
        value(&proof)
    }
}
impl Proof {
    fn check(&self, ctx: &Replay, tip: &str, minimum: u32) -> Result<Value> {
        let g = &self.grant;
        let mut q = g.replay(ctx)?;
        g.claims(&q, &self.claims)?;
        let t = g.terms();
        let depth = minimum.max(t.depth);
        let (f, nf) = self.funding.verify(t.network(), tip, depth)?;
        let (a, na) = self.anchor.verify(t.network(), tip, depth)?;
        let (s, ns) = self.settlement.verify(t.network(), tip, depth)?;
        let anchor = g.anchor()?;
        let point = anchor.unsigned.input[0].previous_output;
        check(
            f.compute_txid() == point.txid
                && f.output.get(point.vout as usize) == Some(&anchor.prev),
            "funding mismatch",
        )?;
        anchor.validate(&a)?;
        g.settlement(&q)?.validate(&s)?;
        check(
            nf >= na + t.depth as usize && na >= ns + t.depth as usize,
            "insufficient funding or anchor depth before spend",
        )?;
        q.earned = true;
        Ok(
            json!({"network":t.network(),"confirmed":true,"tip":tip,"depth":ns,"txid":s.compute_txid().to_string(),
            "checkpoint":g.root,"anchor_txid":a.compute_txid().to_string(),"anchor_vbytes":a.vsize(),"settlement_vbytes":s.vsize(),
            "payout_sat":q.payouts.values().sum::<u64>(),"budget":q,"independence_proven":false,"active_tip_independently_selected":false}),
        )
    }
}
pub fn verify_settlement(cmd: VerifySettlement) -> Result<Value> {
    load::<Proof>(&cmd.proof)?.check(&cmd.ctx, &cmd.tip, cmd.minimum_confirmations)
}
