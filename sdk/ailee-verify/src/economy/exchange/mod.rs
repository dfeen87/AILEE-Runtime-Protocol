//! Portable signatures are separate from local decisions and from funded batches.
use super::*;
mod manifest;
use manifest::Manifest;

const PROPOSAL: &str = "exchange-proposal/1";
const SCOPE: &str = "unpaid-offline-rehearsal";

#[derive(Args)]
pub struct Context {
    /// Independent local discovery role keys.
    #[arg(long)]
    trust: PathBuf,
    /// Caller reference seconds. This is not proof of freshness.
    #[arg(long)]
    at: u64,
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
}

fn read<T: DeserializeOwned + Serialize>(path: &Path) -> Result<T> {
    crate::web_io::named(&read_bounded(path, 16384, false)?)
        .ok_or_else(|| "invalid exchange message".into())
}

#[derive(Serialize, Deserialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
struct Order {
    version: String,
    scope: String,
    network: String,
    request_id: String,
    requester_key: String,
    provider_id: String,
    issued_at: u64,
    expires_at: u64,
    quote_sat: u64,
    max_quote_sat: u64,
    manifest: Manifest,
    evidence_sha256: String,
    required_true: String,
}

#[derive(Serialize, Deserialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
struct Packet {
    order: Order,
    pin: String,
    requester_signature: String,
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
            self.manifest.predicate()? == self.required_true
                && self.manifest.commitment()? == self.evidence_sha256,
            "acceptance or manifest mismatch",
        )
    }
}

impl Packet {
    fn propose(b: &Book, feed: &Path, path: &Path, ctx: &Context) -> Result<Self> {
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
        };
        order.validate()?;
        let pin = id("exchange-order/1", &order)?;
        let requester_signature = b.sign(PROPOSAL, &pin)?;
        Ok(Self {
            order,
            pin,
            requester_signature,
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
        )
    }

    fn trusted(&self, ctx: &Context) -> Result<()> {
        self.authenticate()?;
        discovery::exchange_roles(
            &ctx.trust,
            &self.order.requester_key,
            &self.order.provider_id,
        )
    }

    fn inspect(&self, ctx: &Context) -> Result<Value> {
        self.trusted(ctx)?;
        Ok(
            json!({"order":self.order,"pin":self.pin,"authenticated":true,"stage":"proposed",
                  "within_window":(self.order.issued_at..self.order.expires_at).contains(&ctx.at),
                  "work_authorized":false,"funding_verified":false,"earned_sat":0,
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
        } => Book::inspect(|b| value(&Packet::propose(b, &feed, &manifest, &ctx)?)),
        Command::Inspect { path, ctx } => read::<Packet>(&path)?.inspect(&ctx),
    }
}
