//! Per-customer, fully reserved service batches. Wire messages are typed and signed.
//! Never infer a person's independence, availability of money or work from ticks.
use ailee_verify::{
    crypto::{raw_json, sha256_hex as hash, verify_ed25519},
    files::read_bounded,
};
use bitcoin::{consensus::deserialize, Address, Network, OutPoint, Transaction};
use clap::{Args, Parser, Subcommand};
use ed25519_dalek::{Signer, SigningKey};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    path::{Path, PathBuf},
    str::FromStr,
};
mod book;
mod core;
mod discovery;
pub(crate) use discovery::verify_directory_provider;
mod exchange;
pub(crate) mod onboarding;
mod payment;
mod proof;
mod receiving;
mod single_receipt;
mod wallet;
mod work;
use self::{book::Book, core::Node};
pub use proof::{verify_settlement, VerifySettlement};
pub use wallet::{rewards, wallet, Rewards, Wallet};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
pub fn error(e: Box<dyn std::error::Error>) -> ailee_verify::error::VerifyError {
    ailee_verify::error::VerifyError::new("ERR_SERVICE", e.to_string())
}
fn check(ok: bool, msg: &'static str) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(msg.into())
    }
}
fn load<T: DeserializeOwned>(path: &Path) -> Result<T> {
    Ok(serde_json::from_slice(&read_bounded(
        path, 4_194_304, false,
    )?)?)
}
fn value(v: &impl Serialize) -> Result<Value> {
    Ok(serde_json::to_value(v)?)
}
fn bytes(label: &str, v: &impl Serialize) -> Result<Vec<u8>> {
    Ok(raw_json(&json!(["ailee-service/2", label, v]))?)
}
fn id(label: &str, v: &impl Serialize) -> Result<String> {
    Ok(hash(&bytes(label, v)?))
}
fn digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}
fn verify(pk: &str, label: &str, v: &impl Serialize, sig: &str) -> Result<()> {
    check(
        digest(pk) && sig.len() == 128 && sig == sig.to_ascii_lowercase(),
        "noncanonical key/signature",
    )?;
    Ok(verify_ed25519(
        &hex::decode(pk)?,
        &bytes(label, v)?,
        &hex::decode(sig)?,
    )?)
}
fn net(network: &str) -> Result<Network> {
    match network {
        "mainnet" => Ok(Network::Bitcoin),
        "regtest" => Ok(Network::Regtest),
        _ => Err("unsupported network".into()),
    }
}
fn destination(network: &str, s: &str) -> Result<Address> {
    let addr = Address::from_str(s)
        .map_err(|_| "invalid address")?
        .require_network(net(network)?)
        .map_err(|_| "wrong network")?;
    check(
        addr.to_string() == s && addr.script_pubkey().is_p2wpkh(),
        "canonical native P2WPKH required",
    )?;
    Ok(addr)
}

#[derive(Serialize, Deserialize, PartialEq, Clone)]
#[serde(deny_unknown_fields)]
struct Identity {
    principal: String,
    network: String,
    key: String,
}
#[derive(Serialize, Deserialize, PartialEq, Clone)]
#[serde(deny_unknown_fields)]
struct Registration {
    identity: Identity,
    generation: u64,
    address: String,
    signature: String,
}
impl Registration {
    fn validate(&self, network: &str) -> Result<()> {
        let i = &self.identity;
        check(
            i.network == network && valid_name(&i.principal) && self.generation > 0,
            "invalid operator",
        )?;
        destination(network, &self.address)?;
        verify(
            &i.key,
            "registration",
            &(i, self.generation, &self.address),
            &self.signature,
        )
    }
}
fn valid_name(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Task {
    driver: String,
    operator: String,
    files: BTreeMap<String, String>,
    pins: BTreeMap<String, String>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Terms {
    customer: Registration,
    auditor: Registration,
    operators: Vec<Registration>,
    tasks: Vec<Task>,
    funding: String,
    funded_sat: u64,
    service_sat: u64,
    anchor_sat: u64,
    review_sat: u64,
    settlement_sat: u64,
    share_savings: bool,
    depth: u32,
    min_payout_sat: u64,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Offer {
    terms: Terms,
    pin: String,
    signature: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    slot: usize,
    report: String,
    signature: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Delivery {
    offer: Offer,
    receipts: Vec<Receipt>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Review {
    delivery: Delivery,
    signature: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    review: Review,
    signature: String,
    root: String,
}
#[derive(Serialize)]
struct Quote {
    funded_sat: u64,
    service_sat: u64,
    savings_sat: u64,
    shared_sat: u64,
    anchor_sat: u64,
    review_sat: u64,
    settlement_sat: u64,
    refund_sat: u64,
    unit_net_sat: u64,
    payouts: BTreeMap<String, u64>,
    conserved: bool,
    earned: bool,
}
const MONEY: u64 = 2_100_000_000_000_000;
impl Terms {
    fn network(&self) -> &str {
        &self.customer.identity.network
    }
    fn members(&self) -> impl Iterator<Item = &Registration> {
        self.operators.iter().chain([&self.auditor])
    }
    fn quote(&self) -> Result<Quote> {
        let n = self.tasks.len() as u64;
        check(
            (2..=5).contains(&n) && (2..=n as usize).contains(&self.operators.len()),
            "cohort size",
        )?;
        check(
            (1..=100).contains(&self.depth)
                && self.funded_sat <= MONEY
                && self.service_sat > 0
                && self.service_sat <= self.funded_sat
                && (1..=1_000_000).contains(&self.anchor_sat)
                && (1..=1_000_000).contains(&self.settlement_sat)
                && (546..=self.funded_sat).contains(&self.review_sat)
                && self.min_payout_sat >= 546,
            "budget bounds",
        )?;
        let outpoint = OutPoint::from_str(&self.funding)?;
        check(
            outpoint.to_string() == self.funding && !outpoint.is_null(),
            "funding outpoint",
        )?;
        let (mut names, mut keys, mut addresses) =
            (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
        for r in self.members().chain([&self.customer]) {
            r.validate(self.network())?;
            check(
                names.insert(&r.identity.principal)
                    && keys.insert(&r.identity.key)
                    && addresses.insert(&r.address),
                "overlapping authority or payout",
            )?;
        }
        let mut drivers = BTreeSet::new();
        let mut payouts: BTreeMap<_, _> = self
            .operators
            .iter()
            .map(|r| (r.identity.key.clone(), 0u64))
            .collect();
        let savings = (n - 1) * self.anchor_sat;
        let shared = if self.share_savings { savings } else { 0 };
        check(
            self.funded_sat >= self.service_sat + n * self.anchor_sat,
            "standalone reserve not funded",
        )?;
        let unit = (self.service_sat + shared)
            .checked_sub(self.review_sat + self.settlement_sat)
            .ok_or("insufficient revenue")?
            / n;
        for task in &self.tasks {
            check(
                drivers.insert(&task.driver)
                    && matches!(
                        task.driver.as_str(),
                        "history" | "custody" | "web" | "reuse" | "collective"
                    ),
                "unsupported or duplicate slot",
            )?;
            *payouts.get_mut(&task.operator).ok_or("not admitted")? += unit;
        }
        check(
            payouts.values().all(|v| *v >= self.min_payout_sat),
            "uneconomical payout",
        )?;
        let costs = self.anchor_sat + self.review_sat + self.settlement_sat;
        let refund = self
            .funded_sat
            .checked_sub(unit * n + costs)
            .ok_or("insolvent")?;
        check(refund == 0 || refund >= 546, "dust refund")?;
        check(
            payouts.values().sum::<u64>() + refund + costs == self.funded_sat,
            "conservation",
        )?;
        Ok(Quote {
            funded_sat: self.funded_sat,
            service_sat: self.service_sat,
            savings_sat: savings,
            shared_sat: shared,
            anchor_sat: self.anchor_sat,
            review_sat: self.review_sat,
            settlement_sat: self.settlement_sat,
            refund_sat: refund,
            unit_net_sat: unit,
            payouts,
            conserved: true,
            earned: false,
        })
    }
}
impl Offer {
    fn verify(&self, pin: &str) -> Result<Quote> {
        check(
            self.pin == pin && id("terms", &self.terms)? == pin,
            "different request",
        )?;
        verify(
            &self.terms.customer.identity.key,
            "offer",
            &pin,
            &self.signature,
        )?;
        self.terms.quote()
    }
}
impl Delivery {
    fn replay(&self, ctx: &Replay) -> Result<Quote> {
        let q = self.offer.verify(&ctx.pin)?;
        let tasks = &self.offer.terms.tasks;
        check(tasks.len() == self.receipts.len(), "incomplete delivery")?;
        for (i, (task, r)) in tasks.iter().zip(&self.receipts).enumerate() {
            check(i == r.slot, "order or duplicate")?;
            verify(
                &task.operator,
                "work",
                &(&ctx.pin, i, &r.report),
                &r.signature,
            )?;
            check(
                task.replay(&ctx.evidence)? == r.report,
                "different native verdict",
            )?;
        }
        Ok(q)
    }
}
impl Review {
    fn replay(&self, ctx: &Replay) -> Result<Quote> {
        verify(
            &self.delivery.offer.terms.auditor.identity.key,
            "review",
            &self.delivery,
            &self.signature,
        )?;
        self.delivery.replay(ctx)
    }
}
impl Grant {
    fn terms(&self) -> &Terms {
        &self.review.delivery.offer.terms
    }
    fn replay(&self, ctx: &Replay) -> Result<Quote> {
        verify(
            &self.terms().customer.identity.key,
            "accept",
            &self.review,
            &self.signature,
        )?;
        check(
            self.root == id("checkpoint", &(&self.review, &self.signature))?,
            "wrong checkpoint",
        )?;
        self.review.replay(ctx)
    }
}
#[derive(Args)]
pub struct Replay {
    /// Independently retained customer request digest.
    #[arg(long)]
    pin: String,
    /// Directory of exact inputs to the five bounded native drivers.
    #[arg(long)]
    evidence: PathBuf,
}
#[derive(Subcommand)]
pub enum Service {
    /// Replay pinned Calintio, directory, Ignite and Bitcoin evidence offline.
    VerifyContinuity(crate::continuity::Verify),
    /// Explicit offline service handoffs with local trust and no wallet access.
    #[command(subcommand)]
    Exchange(exchange::Command),
    /// Noncustodial single-order payment receipts (separate from collective batches).
    #[command(subcommand)]
    SingleReceipt(single_receipt::Command),
    /// Plan matches from explicitly supplied opt-in request and capability catalogs.
    Discover {
        #[arg(long)]
        requests: PathBuf,
        #[arg(long)]
        providers: PathBuf,
        /// Caller-supplied Unix time for deterministic expiry filtering.
        #[arg(long)]
        at: u64,
    },
    /// Sign an explicit service listing using the local AILEE identity (not a wallet).
    SignListing {
        listing: PathBuf,
        #[arg(long)]
        issued_at: u64,
    },
    /// Bind a reviewed v1 listing to one private pairing or check the binding against a provider pin.
    PairListing(discovery::PairListing),
    /// Match portable signed listings against independently supplied trusted public keys.
    DiscoverSigned {
        #[arg(long)]
        feed: PathBuf,
        #[arg(long)]
        trust: PathBuf,
        #[arg(long)]
        at: u64,
    },
    /// Select unpaid local rehearsal slots only. Never executes or funds work.
    SelectLocal(discovery::LocalSelection),
    /// Observe one operator-selected public HTTPS listing feed and plan matches.
    DiscoverUrl {
        #[arg(long)]
        url: String,
        #[arg(long)]
        trust: PathBuf,
        #[arg(long)]
        at: u64,
    },
    /// Replay an archived JSON feed against an independently retained body digest.
    DiscoverSnapshot {
        #[arg(long)]
        snapshot: PathBuf,
        #[arg(long)]
        expected_sha256: String,
        #[arg(long)]
        trust: PathBuf,
        #[arg(long)]
        at: u64,
    },
    Init {
        principal: String,
        #[arg(long)]
        network: String,
    },
    Enroll {
        address: String,
        #[arg(long)]
        rotate: bool,
    },
    /// Customer admission after independently checking key and principal.
    Admit {
        registration: PathBuf,
    },
    Quote {
        terms: PathBuf,
    },
    Offer {
        terms: PathBuf,
    },
    Work {
        offer: PathBuf,
        slot: usize,
        #[command(flatten)]
        ctx: Replay,
    },
    Review {
        delivery: PathBuf,
        #[command(flatten)]
        ctx: Replay,
    },
    Accept {
        review: PathBuf,
        #[command(flatten)]
        ctx: Replay,
    },
    Verify {
        grant: PathBuf,
        #[command(flatten)]
        ctx: Replay,
    },
    /// Export signed events for the disposable regtest auditor.
    Journal,
    VerifyJournal {
        path: PathBuf,
        #[arg(long)]
        key: String,
        #[arg(long)]
        head: String,
    },
    Tick,
    Graph,
}
pub fn run(cmd: Service) -> Result<Value> {
    match cmd {
        Service::VerifyContinuity(args) => Ok(crate::continuity::verify(args)?),
        Service::Exchange(command) => exchange::run(command),
        Service::SingleReceipt(command) => single_receipt::run(command),
        Service::Discover {
            requests,
            providers,
            at,
        } => discovery::plan(&requests, &providers, at),
        Service::PairListing(args) => args.evaluate(),
        Service::DiscoverSigned { feed, trust, at } => discovery::plan_signed(&feed, &trust, at),
        Service::SelectLocal(args) => args.evaluate(),
        Service::SignListing { listing, issued_at } => {
            Book::with(|b| discovery::sign_listing(b, &listing, issued_at))
        }
        Service::DiscoverUrl { url, trust, at } => discovery::plan_url(&url, &trust, at),
        Service::DiscoverSnapshot {
            snapshot,
            expected_sha256,
            trust,
            at,
        } => discovery::plan_snapshot(&snapshot, &expected_sha256, &trust, at),
        Service::Init { principal, network } => Book::init(principal, network),
        Service::VerifyJournal { path, key, head } => book::verify_journal(&path, &key, &head),
        Service::Quote { terms } => value(&load::<Terms>(&terms)?.quote()?),
        Service::Verify { grant, ctx } => value(&load::<Grant>(&grant)?.replay(&ctx)?),
        _ => Book::with(|b| match cmd {
            Service::Enroll { address, rotate } => b.enroll(address, rotate),
            Service::Admit { registration } => {
                let r: Registration = load(&registration)?;
                r.validate(&b.me.network)?;
                let old = b.last("admit", &r.identity.principal);
                if let Some(prev) = old {
                    let prior: Registration = serde_json::from_value(prev.clone())?;
                    check(r.generation > prior.generation, "stale registration")?;
                }
                b.append("admit", &r.identity.principal, &r, None)?;
                Ok(json!({"admitted":r.identity}))
            }
            Service::Offer { terms } => {
                let t: Terms = load(&terms)?;
                t.quote()?;
                b.authority(&t)?;
                check(
                    b.last("reserve", &t.funding).is_none()
                        && b.last("single-funding", &t.funding).is_none()
                        && b.last("single-intent-funding", &t.funding).is_none(),
                    "already reserved",
                )?;
                let tip = Node::new(t.network())?.funded(&t)?;
                let pin = id("terms", &t)?;
                let sig = b.sign("offer", &pin)?;
                b.append("reserve", &t.funding, &pin, Some(tip))?;
                value(&Offer {
                    terms: t,
                    pin,
                    signature: sig,
                })
            }
            Service::Work { offer, slot, ctx } => {
                let o: Offer = load(&offer)?;
                o.verify(&ctx.pin)?;
                let t = &o.terms;
                let task = t.tasks.get(slot).ok_or("slot")?;
                check(task.operator == b.me.key, "not assigned")?;
                b.matches(
                    t.operators
                        .iter()
                        .find(|x| x.identity.key == b.me.key)
                        .ok_or("operator")?,
                )?;
                let tip = Node::new(t.network())?.funded(t)?;
                let report = task.replay(&ctx.evidence)?;
                let signature = b.sign("work", &(&ctx.pin, slot, &report))?;
                let r = Receipt {
                    slot,
                    report,
                    signature,
                };
                b.append("work", &ctx.pin, &r, Some(tip))?;
                value(&r)
            }
            Service::Review { delivery, ctx } => {
                let d: Delivery = load(&delivery)?;
                let t = &d.offer.terms;
                b.matches(&t.auditor)?;
                d.replay(&ctx)?;
                let tip = Node::new(t.network())?.funded(t)?;
                let signature = b.sign("review", &d)?;
                b.append("review", &ctx.pin, &signature, Some(tip))?;
                value(&Review {
                    delivery: d,
                    signature,
                })
            }
            Service::Accept { review, ctx } => {
                let r: Review = load(&review)?;
                let t = &r.delivery.offer.terms;
                b.authority(t)?;
                b.reserved(t, &ctx.pin)?;
                check(b.last("accept", &ctx.pin).is_none(), "already accepted")?;
                r.replay(&ctx)?;
                let tip = Node::new(t.network())?.funded(t)?;
                let signature = b.sign("accept", &r)?;
                let root = id("checkpoint", &(&r, &signature))?;
                let grant = Grant {
                    review: r,
                    signature,
                    root,
                };
                b.append("accept", &ctx.pin, &grant, Some(tip))?;
                value(&grant)
            }
            Service::Journal => {
                check(b.me.network == "regtest", "private mainnet journal")?;
                value(&b.log)
            }
            Service::Graph => b.graph(),
            Service::Tick => {
                b.append("tick", "", &0, None)?;
                b.graph()
            }
            _ => unreachable!(),
        }),
    }
}
