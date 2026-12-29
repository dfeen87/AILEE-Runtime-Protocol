//! Portable signatures are separate from local decisions and from funded batches.
use super::*;
mod customer;
pub(super) use customer::requester;
pub(super) mod delivery;
mod inbox;
pub(super) mod journal;
use delivery::Receipt;
pub(super) use inbox::dashboard;
mod manifest;
use journal::{Change, Jobs, Policy, State};
use manifest::Manifest;

pub(super) const EVENT: &str = "exchange/1";
const PROPOSAL: &str = "exchange-proposal/1";
const SCOPE: &str = "unpaid-offline-rehearsal";

#[derive(Args)]
pub struct Context {
    /// Independent local discovery role keys.
    #[arg(long)]
    pub(super) trust: PathBuf,
    /// Caller reference seconds. This is not proof of freshness.
    #[arg(long)]
    pub(super) at: u64,
}

#[derive(Args)]
pub struct Decision {
    /// Independently retained and approved order digest.
    #[arg(long)]
    pub(super) pin: String,
    #[command(flatten)]
    pub(super) ctx: Context,
}

#[derive(Subcommand)]
pub enum Command {
    /// Check the native input contract and compute the listing commitment.
    Manifest { path: PathBuf },
    /// Requester signs an unpaid proposal from a matching pair of signed listings.
    Propose {
        #[arg(long)]
        feed: PathBuf,
        #[arg(long)]
        manifest: PathBuf,
        #[command(flatten)]
        ctx: Context,
    },
    /// Authenticate a portable message without importing, executing or approving it.
    Inspect {
        path: PathBuf,
        #[command(flatten)]
        ctx: Context,
    },
    /// Provider admits one exact proposal under a local input budget.
    Import {
        path: PathBuf,
        #[command(flatten)]
        decision: Decision,
        #[command(flatten)]
        policy: Policy,
    },
    /// Provider countersigns an admitted proposal. No execution.
    Agree(Decision),
    /// Requester authorizes one offline rehearsal under the countersigned terms.
    Authorize {
        path: PathBuf,
        #[command(flatten)]
        decision: Decision,
    },
    /// Provider explicitly accepts the authorized rehearsal. No execution.
    Accept {
        path: PathBuf,
        #[command(flatten)]
        decision: Decision,
    },
    /// One explicit, fail-closed offline replay of an accepted job.
    Deliver {
        #[command(flatten)]
        decision: Decision,
        #[arg(long)]
        evidence: PathBuf,
    },
    /// Independently replay a historical delivery. No identity or wallet required.
    Verify(delivery::Replay),
    /// Requester explicitly replays a delivery and records a successful review.
    Review(delivery::Replay),
    /// Close a local open job. Does not recall exported messages.
    Cancel {
        #[arg(long)]
        pin: String,
        #[arg(long)]
        at: u64,
    },
    /// Record an elapsed dispatch deadline.
    Expire {
        #[arg(long)]
        pin: String,
        #[arg(long)]
        at: u64,
    },
    /// Read the authenticated local projection without executing anything.
    Inbox,
    /// Recover the latest portable message for one order.
    Export {
        #[arg(long)]
        pin: String,
    },
}

fn read<T: DeserializeOwned + Serialize>(path: &Path) -> Result<T> {
    crate::web_io::named(&read_bounded(path, 16384, false)?)
        .ok_or_else(|| "invalid exchange message".into())
}

#[derive(Serialize, Deserialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Order {
    pub(super) version: String,
    pub(super) scope: String,
    pub(super) network: String,
    pub(super) request_id: String,
    pub(super) requester_key: String,
    pub(super) provider_id: String,
    pub(super) issued_at: u64,
    pub(super) expires_at: u64,
    pub(super) quote_sat: u64,
    pub(super) max_quote_sat: u64,
    pub(super) manifest: Manifest,
    pub(super) evidence_sha256: String,
    pub(super) required_true: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) publication: Option<customer::Criterion>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Packet {
    pub(super) order: Order,
    pub(super) pin: String,
    pub(super) requester_signature: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) agreement: Option<Seal>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) authorization: Option<Seal>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) delivery: Option<Receipt>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Seal {
    at: u64,
    signature: String,
}

impl Order {
    fn validate(&self) -> Result<()> {
        check(
            self.version == "ailee-work-order/1"
                && self.network == "regtest"
                && self.scope == SCOPE
                && digest(&self.request_id)
                && digest(&self.requester_key)
                && digest(&self.provider_id)
                && self.requester_key != self.provider_id,
            "order scope or parties",
        )?;
        check(
            self.issued_at < self.expires_at
                && self.expires_at - self.issued_at <= 7 * 86400
                && self.quote_sat <= self.max_quote_sat
                && self.max_quote_sat <= MONEY,
            "order lifetime or price",
        )?;
        check(
            (self.publication.is_none() || self.manifest.driver == "web")
                && self.manifest.predicate()? == self.required_true
                && self.manifest.commitment()? == self.evidence_sha256,
            "acceptance or manifest mismatch",
        )
    }
}

impl Packet {
    fn propose(
        b: &Book,
        feed: &Path,
        path: &Path,
        ctx: &Context,
        publication: Option<customer::Criterion>,
    ) -> Result<Self> {
        let manifest: Manifest = read(path)?;
        let required_true = manifest.predicate()?.to_owned();
        let evidence_sha256 = manifest.commitment()?;
        let pair =
            discovery::exchange_pair(feed, &ctx.trust, ctx.at, &manifest.driver, &evidence_sha256)?;
        check(
            b.me.network == "regtest" && b.me.key == pair.requester,
            "requester identity required",
        )?;
        let order = Order {
            version: "ailee-work-order/1".into(),
            scope: SCOPE.into(),
            network: "regtest".into(),
            request_id: pair.request_id,
            requester_key: pair.requester,
            provider_id: pair.provider,
            issued_at: ctx.at,
            expires_at: pair.expiry,
            quote_sat: pair.quote,
            max_quote_sat: pair.ceiling,
            manifest,
            evidence_sha256,
            required_true,
            publication,
        };
        order.validate()?;
        let pin = id("exchange-order/1", &order)?;
        let requester_signature = b.sign(PROPOSAL, &pin)?;
        Ok(Self {
            order,
            pin,
            requester_signature,
            agreement: None,
            authorization: None,
            delivery: None,
        })
    }

    fn authenticate(&self) -> Result<()> {
        let o = &self.order;
        o.validate()?;
        check(
            self.pin == id("exchange-order/1", o)?,
            "wrong order commitment",
        )?;
        verify(
            &o.requester_key,
            PROPOSAL,
            &self.pin,
            &self.requester_signature,
        )?;
        let mut last = o.issued_at;
        if let Some(a) = &self.agreement {
            check((last..o.expires_at).contains(&a.at), "agreement time")?;
            verify(
                &o.provider_id,
                "exchange-agree/1",
                &(&self.pin, &self.requester_signature, a.at),
                &a.signature,
            )?;
            last = a.at;
        }
        if let Some(a) = &self.authorization {
            check(
                self.agreement.is_some() && (last..o.expires_at).contains(&a.at),
                "authorization sequence",
            )?;
            verify(
                &o.requester_key,
                "exchange-authorize/1",
                &(&self.pin, &self.agreement, a.at),
                &a.signature,
            )?;
        }
        if let Some(receipt) = &self.delivery {
            receipt.check(self)?;
        }
        Ok(())
    }

    fn trusted(&self, ctx: &Context) -> Result<()> {
        self.authenticate()?;
        discovery::exchange_roles(
            &ctx.trust,
            &self.order.requester_key,
            &self.order.provider_id,
        )
    }

    fn stage(&self) -> State {
        if self.delivery.is_some() {
            State::Completed
        } else if self.authorization.is_some() {
            State::Authorized
        } else if self.agreement.is_some() {
            State::Agreed
        } else {
            State::Proposed
        }
    }

    fn latest(&self) -> u64 {
        self.authorization
            .as_ref()
            .or(self.agreement.as_ref())
            .map_or(self.order.issued_at, |s| s.at)
    }

    pub(super) fn approved(&self, d: &Decision, stage: State) -> Result<()> {
        self.trusted(&d.ctx)?;
        check(
            self.pin == d.pin && self.stage() == stage,
            "unexpected message or approval pin",
        )
    }

    fn inspect(&self, ctx: &Context) -> Result<Value> {
        self.trusted(ctx)?;
        Ok(
            json!({"order":self.order,"pin":self.pin,"authenticated":true,"stage":self.stage(),
                  "within_window":(self.latest()..self.order.expires_at).contains(&ctx.at),
                  "delivery":self.delivery,
                  "rehearsal_authorization_signed":self.authorization.is_some(),
                  "work_authorized":false,"funding_status":"unfunded_rehearsal","funding_verified":false,"earned_sat":0,
                  "evidence_verified":false,"independent_administration_verified":false}),
        )
    }
}

pub(super) fn run(command: Command) -> Result<Value> {
    match command {
        Command::Manifest { path } => {
            let m: Manifest = read(&path)?;
            Ok(
                json!({"required_true":m.predicate()?,"evidence_sha256":m.commitment()?,"evidence_verified":false}),
            )
        }
        Command::Propose {
            feed,
            manifest,
            ctx,
        } => Book::with(|b| {
            let p = Packet::propose(b, &feed, &manifest, &ctx, None)?;
            Jobs::load(b)?.commit(b, &p.pin.clone(), ctx.at, Change::Proposed(p))
        }),
        Command::Inspect { path, ctx } => read::<Packet>(&path)?.inspect(&ctx),

        Command::Import {
            path,
            decision: d,
            policy,
        } => {
            let p: Packet = read(&path)?;
            admit(p, d, policy)
        }
        Command::Agree(d) => Book::with(|b| {
            let jobs = Jobs::load(b)?;
            let p = &jobs.get(&d.pin)?.packet;
            p.approved(&d, State::Proposed)?;
            let at = d.ctx.at;
            let seal = Seal {
                at,
                signature: b.sign("exchange-agree/1", &(&p.pin, &p.requester_signature, at))?,
            };
            jobs.commit(b, &d.pin, at, Change::Agreed(seal))
        }),
        Command::Authorize { path, decision: d } => Book::with(|b| {
            let p: Packet = read(&path)?;
            p.approved(&d, State::Agreed)?;
            let at = d.ctx.at;
            let authorization = Seal {
                at,
                signature: b.sign("exchange-authorize/1", &(&p.pin, &p.agreement, at))?,
            };
            Jobs::load(b)?.commit(
                b,
                &d.pin,
                at,
                Change::Authorized {
                    agreement: p.agreement.ok_or("agreement")?,
                    authorization,
                },
            )
        }),
        Command::Accept { path, decision: d } => Book::with(|b| {
            let p: Packet = read(&path)?;
            p.approved(&d, State::Authorized)?;
            let jobs = Jobs::load(b)?;
            check(
                p.agreement == jobs.get(&d.pin)?.packet.agreement,
                "conflicting agreement",
            )?;
            jobs.commit(
                b,
                &d.pin,
                d.ctx.at,
                Change::Accepted(p.authorization.ok_or("authorization")?),
            )
        }),
        Command::Deliver { decision, evidence } => delivery::deliver(decision, &evidence),
        Command::Verify(replay) => replay.run(false),
        Command::Review(replay) => replay.run(true),
        Command::Cancel { pin, at } => {
            Book::with(|b| Jobs::load(b)?.commit(b, &pin, at, Change::Cancelled))
        }
        Command::Expire { pin, at } => {
            Book::with(|b| Jobs::load(b)?.commit(b, &pin, at, Change::Expired))
        }
        Command::Inbox => Book::inspect(inbox_view),
        Command::Export { pin } => Book::inspect(|b| {
            let jobs = Jobs::load(b)?;
            let job = jobs.get(&pin)?;
            check(
                !matches!(
                    job.state,
                    State::Cancelled | State::Expired | State::Indeterminate
                ),
                "closed or indeterminate order",
            )?;
            value(&job.packet)
        }),
    }
}

impl Order {
    fn task(&self) -> Task {
        self.manifest.task(self.provider_id.clone())
    }
}
impl Manifest {
    fn task(&self, operator: String) -> Task {
        Task {
            driver: self.driver.clone(),
            operator,
            files: self.files.clone(),
            pins: self.pins.clone(),
        }
    }
}

pub(super) fn check_history(me: &Identity, log: &[book::Signed]) -> Result<()> {
    Jobs::replay(me, log).map(|_| ())
}

fn admit(p: Packet, d: Decision, policy: Policy) -> Result<Value> {
    p.approved(&d, State::Proposed)?;
    Book::with(|b| {
        Jobs::load(b)?.commit(
            b,
            &d.pin,
            d.ctx.at,
            Change::Admitted {
                proposal: p,
                policy,
            },
        )
    })
}

pub(super) fn inbox_view(b: &Book) -> Result<Value> {
    Jobs::load(b)?.inbox(b)
}
