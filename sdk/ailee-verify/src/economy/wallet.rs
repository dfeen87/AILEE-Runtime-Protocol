use super::payment::{Claim, Plan};
use super::*;

#[derive(Args)]
pub struct Batch {
    grant: PathBuf,
    #[command(flatten)]
    ctx: Replay,
}
#[derive(Args)]
pub struct Spend {
    #[command(flatten)]
    batch: Batch,
    /// Omit for the collective checkpoint. Supply all operator claims to settle.
    #[arg(long)]
    claims: Option<PathBuf>,
}
#[derive(Args, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[arg(long)]
    max_fee_sat: u64,
    #[arg(long)]
    max_debit_sat: u64,
    #[arg(long)]
    max_rate: u64,
    #[arg(long)]
    min_depth: u32,
}
#[derive(Subcommand)]
pub enum Wallet {
    /// Supply '-' to keep the destination out of shell history.
    Register {
        address: String,
        #[arg(long)]
        rotate: bool,
    },
    /// Local wallet receipts. Requires a preconfigured Core wallet tracking the script.
    Discover {
        wallet: String,
    },
    /// Prepare a private URI only. P2WPKH one input, payment and change fee assumption.
    TestRequest {
        #[arg(long)]
        amount_sat: u64,
        #[arg(long)]
        rate: u64,
    },
    /// Reveal the exact private payment URI on this terminal.
    ShowTest,
    /// Reconcile an external, non-reward receipt with a trusted active tip.
    ReconcileTest {
        txid: String,
        #[arg(long)]
        tip: String,
        #[arg(long)]
        import: Option<PathBuf>,
        #[arg(long, default_value_t = 3)]
        depth: u32,
    },
    /// Repeat inclusion and amount checks with no network.
    VerifyTest {
        txid: String,
        #[arg(long)]
        tip: String,
        #[arg(long, default_value_t = 3)]
        depth: u32,
    },
    Status {
        #[arg(long)]
        show_address: bool,
    },
    /// BIP322 simple witness for the status challenge.
    Prove {
        witness: String,
    },
    Policy(Policy),
    Prepare(Spend),
    /// Only regtest. Requires the independently authorized txid and externally signed bytes.
    Submit {
        #[command(flatten)]
        spend: Spend,
        #[arg(long)]
        signed: PathBuf,
        #[arg(long)]
        txid: String,
    },
    Proof {
        #[command(flatten)]
        batch: Batch,
        #[arg(long)]
        claims: PathBuf,
    },
}
#[derive(Subcommand)]
pub enum Rewards {
    Balance,
    History,
    Claim(Batch),
    Sync(Batch),
}
impl Policy {
    fn valid(&self) -> Result<()> {
        check(
            (1..=1_000_000).contains(&self.max_fee_sat)
                && (1..=MONEY).contains(&self.max_debit_sat)
                && (1..=1000).contains(&self.max_rate)
                && (1..=100).contains(&self.min_depth),
            "policy bounds",
        )
    }
    fn allows(&self, plan: &Plan, t: &Terms, vbytes: usize) -> Result<()> {
        self.valid()?;
        check(
            t.depth >= self.min_depth
                && t.funded_sat <= self.max_debit_sat
                && plan.fee <= self.max_fee_sat
                && plan.fee <= self.max_rate * (vbytes as u64),
            "outside local policy",
        )
    }
}
impl Spend {
    fn authorize(&self, b: &Book) -> Result<(Plan, Grant, Node, Policy)> {
        let ctx = &self.batch.ctx;
        let grant: Grant = load(&self.batch.grant)?;
        let q = grant.replay(ctx)?;
        let t = grant.terms();
        b.authority(t)?;
        b.reserved(t, &ctx.pin)?;
        check(
            b.last("accept", &ctx.pin) == Some(&value(&grant)?),
            "unaccepted request",
        )?;
        let plan = if let Some(path) = &self.claims {
            let claims: Vec<Claim> = load(path)?;
            grant.claims(&q, &claims)?;
            grant.settlement(&q)?
        } else {
            grant.anchor()?
        };
        let policy: Policy =
            serde_json::from_value(b.last("policy", "").ok_or("set operator policy")?.clone())?;
        // Minimum possible witnessed size bounds the fee rate even before signing.
        policy.allows(&plan, t, plan.unsigned.vsize() + 11)?;
        check(
            b.last("intent", &plan.txid()).is_none(),
            "already attempted; observe only",
        )?;
        let node = Node::new(t.network())?;
        Ok((plan, grant, node, policy))
    }
}
impl Book {
    fn status(&self, show: bool) -> Result<Value> {
        let r = self.registration()?;
        let challenge = id("control", &r)?;
        Ok(
            json!({"operator":self.me,"network":self.me.network,"generation":r.generation,
          "destination":if show{Some(&r.address)}else{None},
          "signed_registration":if show{Some(&r)}else{None},"type":"p2wpkh","registration_authenticated":true,
          "control_proven":self.last("control",&challenge).is_some(),"challenge":challenge,
          "bitcoin_wallet_balance_sat":Value::Null,"rewards":self.balance()?,"spending_policy":self.last("policy",""),
          "mainnet_broadcast_enabled":false}),
        )
    }
    fn position(&self, g: &Grant, q: &Quote, state: &str) -> Result<Value> {
        let t = g.terms();
        let key = &self.me.key;
        let mut expense = 0;
        let amount = if *key == t.auditor.identity.key {
            t.review_sat
        } else if let Some(net) = q.payouts.get(key) {
            let n = t.tasks.len() as u64;
            let costs = t.review_sat + t.settlement_sat;
            for (i, task) in t.tasks.iter().enumerate() {
                if task.operator == *key {
                    expense += costs / n + u64::from((i as u64) < costs % n);
                }
            }
            *net
        } else {
            check(self.me == t.customer.identity, "not in this agreement")?;
            0
        };
        Ok(
            json!({"state":state,"root":g.root,"net_sat":amount,"expenses_sat":expense,
            "gross_sat":amount+expense,"txid":g.settlement(q)?.txid(),"funding":t.funding}),
        )
    }
    pub fn balance(&self) -> Result<Value> {
        let mut seen = BTreeSet::new();
        let mut eligible = 0u64;
        let (mut pending, mut confirmed, mut expenses, mut held) = (0u64, 0u64, 0u64, 0u64);
        for s in self.log.iter().rev() {
            let e = &s.event;
            if e.kind != "position" || !seen.insert(e.scope.as_str()) {
                continue;
            }
            let amount = e.payload["net_sat"].as_u64().ok_or("position")?;
            let bucket = match e.payload["state"].as_str() {
                Some("confirmed") => &mut confirmed,
                Some("pending") => &mut pending,
                Some("claimable") => {
                    if self.last("register", "").and_then(|r| r.get("generation"))
                        == e.payload.get("generation")
                    {
                        eligible = eligible.checked_add(amount).ok_or("eligibility overflow")?;
                    }
                    &mut pending
                }
                _ => &mut held,
            };
            *bucket = bucket.checked_add(amount).ok_or("too many positions")?;
            if e.payload["state"] == "claimable"
                || e.payload["state"] == "pending"
                || e.payload["state"] == "confirmed"
            {
                expenses = expenses
                    .checked_add(e.payload["expenses_sat"].as_u64().ok_or("expenses")?)
                    .ok_or("expenses overflow")?;
            }
        }
        let net = confirmed.checked_add(pending).ok_or("net overflow")?;
        Ok(
            json!({"pending_sat":pending,"confirmed_sat":confirmed,"quarantined_sat":held,
          "expenses_sat":expenses,"net_sat":net,"gross_sat":net.checked_add(expenses).ok_or("gross overflow")?,
          "wallet_balance_sat":Value::Null,"last_observation_only":true,"eligible_for_new_claim_sat":eligible}),
        )
    }
    fn record(&mut self, g: &Grant, q: &Quote, state: &str, tip: Value) -> Result<Value> {
        let scope = &g.review.delivery.offer.pin;
        let mut p = self.position(g, q, state)?;
        p["generation"] = json!(self.registration()?.generation);
        // Never count two competing grants backed by the same outpoint.
        check(
            !self.log.iter().any(|s| {
                s.event.kind == "position"
                    && s.event.scope != *scope
                    && s.event.payload["funding"] == p["funding"]
            }),
            "conflicting funding reservation",
        )?;
        self.append("position", scope, &p, Some(tip))?;
        Ok(p)
    }
}
pub fn wallet(cmd: Wallet) -> Result<Value> {
    if let Wallet::Submit {
        spend,
        signed,
        txid,
    } = cmd
    {
        // COMMIT completes before RPC. Do not retry a lost acknowledgement,
        // missing transaction or orphan with another set of coins.
        let mut send = None;
        Book::with(|b| {
            check(b.me.network == "regtest", "mainnet submission disabled")?;
            let (plan, g, node, policy) = spend.authorize(b)?;
            check(plan.txid() == txid, "wrong txid permit")?;
            let raw = String::from_utf8(read_bounded(&signed, 16384, false)?)?
                .trim()
                .to_owned();
            let tx: Transaction = deserialize(&hex::decode(&raw)?)?;
            plan.validate(&tx)?;
            policy.allows(&plan, g.terms(), tx.vsize())?;
            let tip = plan.available(&node, g.terms())?;
            let verdict = node.json(&["testmempoolaccept", &json!([raw]).to_string()])?;
            check(
                verdict[0]["allowed"] == true
                    && verdict[0]["txid"] == txid
                    && verdict[0]["vsize"] == tx.vsize(),
                "not admitted by Core",
            )?;
            node.stable(&tip)?;
            b.append("intent",&txid,&json!({"root":g.root,"pin":spend.batch.ctx.pin,"raw":raw,"policy":policy,"stage":plan.stage}),Some(tip.clone()))?;
            send = Some((node, raw, tip));
            Ok(Value::Null)
        })?;
        let (node, raw, tip) = send.ok_or("missing intent")?;
        node.stable(&tip)?;
        check(
            node.call(&["sendrawtransaction", &raw])? == txid,
            "ambiguous broadcast",
        )?;
        return Book::with(|b| {
            b.append("ack", &txid, &true, None)?;
            Ok(json!({"txid":txid,"acknowledged":true,"confirmed":false}))
        });
    }
    Book::with(|b| match cmd {
        Wallet::Register { address, rotate } => {
            let s = if address == "-" {
                let mut line = String::new();
                std::io::stdin().read_line(&mut line)?;
                line.trim().to_owned()
            } else {
                address
            };
            b.enroll(s, rotate)?;
            b.status(false)
        }
        Wallet::Discover { wallet } => b.discover(&wallet),
        Wallet::TestRequest { amount_sat, rate } => b.test_request(amount_sat, rate),
        Wallet::ShowTest => b.show_test(),
        Wallet::ReconcileTest {
            txid,
            tip,
            import,
            depth,
        } => b.reconcile(&txid, &tip, import.as_deref(), false, depth),
        Wallet::VerifyTest { txid, tip, depth } => b.reconcile(&txid, &tip, None, true, depth),
        Wallet::Status { show_address } => b.status(show_address),
        Wallet::Prove { witness } => {
            let reg = b.registration()?;
            payment::control(&reg, &witness)?;
            b.append("control", &id("control", &reg)?, &witness, None)?;
            b.status(false)
        }
        Wallet::Policy(p) => {
            p.valid()?;
            b.append("policy", "", &p, None)?;
            value(&p)
        }
        Wallet::Prepare(spend) => {
            let (plan, g, node, _) = spend.authorize(b)?;
            plan.available(&node, g.terms())?;
            plan.psbt()
        }
        Wallet::Proof { batch, claims } => {
            let g: Grant = load(&batch.grant)?;
            check(g.terms().network() == b.me.network, "network")?;
            Node::new(&b.me.network)?.proof(g, load(&claims)?, &batch.ctx)
        }
        Wallet::Submit { .. } => unreachable!(),
    })
}

impl Node {
    fn status(&self, plan: &Plan, depth: u32) -> Result<&'static str> {
        let txid = plan.txid();
        let tx = match self.json(&["getrawtransaction", &txid, "true"]) {
            Ok(tx) => tx,
            Err(_) => return Ok("unknown"),
        };
        let actual: Transaction =
            deserialize(&hex::decode(tx["hex"].as_str().ok_or("transaction")?)?)?;
        plan.validate(&actual)?;
        if tx["confirmations"].as_u64().unwrap_or(0) >= depth as u64 {
            return Ok("confirmed");
        }
        if tx["confirmations"].as_u64().unwrap_or(0) > 0
            || self.json(&["getmempoolentry", &txid]).is_ok()
        {
            return Ok("pending");
        }
        Ok("unknown")
    }
}
pub fn rewards(cmd: Rewards) -> Result<Value> {
    Book::with(|b| {
        let batch = match &cmd {
            Rewards::Balance => return b.balance(),
            Rewards::History => {
                let events: Vec<_> = b
                    .log
                    .iter()
                    .filter(|s| matches!(s.event.kind.as_str(), "claim" | "position" | "test"))
                    .collect();
                return Ok(json!({"head":b.head,"events":events,"balance":b.balance()?}));
            }
            Rewards::Sync(batch) | Rewards::Claim(batch) => batch,
        };
        let g: Grant = load(&batch.grant)?;
        let q = g.replay(&batch.ctx)?;
        let t = g.terms();
        let pin = &batch.ctx.pin;
        let member = t
            .members()
            .chain([&t.customer])
            .find(|r| r.identity == b.me)
            .ok_or("not a participant")?;
        let pay = g.settlement(&q)?;
        let node = Node::new(t.network())?;
        if matches!(cmd, Rewards::Claim(_)) {
            b.matches(member)?;
            check(b.last("claim", pin).is_none(), "duplicate claim")?;
            let tip = pay.available(&node, t)?;
            let amount_sat = *q.payouts.get(&b.me.key).ok_or("not an operator")?;
            let claim = Claim {
                key: b.me.key.clone(),
                amount_sat,
                signature: b.sign("claim", &(&g.root, amount_sat))?,
            };
            b.append("claim", pin, &claim, None)?;
            b.record(&g, &q, "pending", tip)?;
            return value(&claim);
        }
        let tip = node.tip()?;
        let anchor = node.status(&g.anchor()?, t.depth)?;
        let payment = node.status(&pay, t.depth)?;
        let state = if anchor != "confirmed" {
            "quarantined"
        } else if payment == "confirmed" {
            "confirmed"
        } else if payment == "pending" {
            "pending"
        } else if pay.available(&node, t).is_err() {
            "quarantined"
        } else if q.payouts.contains_key(&b.me.key) && b.last("claim", pin).is_none() {
            b.matches(member)?;
            "claimable"
        } else {
            "pending"
        };
        node.stable(&tip)?;
        b.record(&g, &q, state, tip)
    })
}
