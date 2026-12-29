use super::*;
const LABEL: &str = "exchange-delivery/1";

// The attempt is committed before opening evidence. No resume command can obtain
// this in-process continuation. A crash leaves an indeterminate job forever.
pub(super) fn deliver(d: Decision, evidence: &Path) -> Result<Value> {
    let mut attempt = None;
    let marker = Book::with(|b| {
        let jobs = Jobs::load(b)?;
        let job = jobs.get(&d.pin)?;
        job.packet.approved(&d, State::Authorized)?;
        attempt = Some((job.clone(), b.me.clone()));
        jobs.commit(b, &d.pin, d.ctx.at, Change::Indeterminate)
    })?;
    let (job, me) = attempt.ok_or("no attempt")?;
    let (report, _) = job
        .packet
        .order
        .assess(
            evidence,
            job.policy.ok_or("missing local policy")?.max_input_bytes,
        )
        .map_err(|_| "replay did not complete successfully, order indeterminate. Do not retry")?;
    Book::with(|b| {
        check(b.me == me, "identity changed")?;
        let claim = Claim {
            dispatch_at: d.ctx.at,
            attempt_tick: marker["tick"].as_u64().ok_or("attempt tick")?,
            attempt_head: marker["head"].as_str().ok_or("attempt link")?.to_owned(),
            report,
        };
        let signature = b.sign(LABEL, &(&d.pin, &job.packet.authorization, &claim))?;
        Jobs::load(b)?.commit(
            b,
            &d.pin,
            d.ctx.at,
            Change::Completed(Receipt { claim, signature }),
        )
    })
}

#[derive(Serialize, Deserialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub(in crate::economy) struct Claim {
    pub dispatch_at: u64,
    pub attempt_tick: u64,
    pub attempt_head: String,
    pub report: String,
}

#[derive(Serialize, Deserialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub(in crate::economy) struct Receipt {
    pub claim: Claim,
    signature: String,
}

impl Receipt {
    pub(super) fn check(&self, p: &Packet) -> Result<()> {
        let c = &self.claim;
        check(
            p.authorization.is_some()
                && (p.latest()..p.order.expires_at).contains(&c.dispatch_at)
                && c.attempt_tick > 0
                && digest(&c.attempt_head)
                && digest(&c.report),
            "invalid delivery claim",
        )?;
        verify(
            &p.order.provider_id,
            LABEL,
            &(&p.pin, &p.authorization, c),
            &self.signature,
        )
    }
}

#[derive(Args)]
pub struct Replay {
    pub path: PathBuf,
    #[command(flatten)]
    pub decision: Decision,
    /// Locally supplied exact files. No paths or executables are taken from the receipt.
    #[arg(long)]
    pub evidence: PathBuf,
}

impl Replay {
    pub(super) fn run(&self, review: bool) -> Result<Value> {
        replay(read(&self.path)?, &self.decision, &self.evidence, review)
    }
}

pub(super) fn replay(mut p: Packet, d: &Decision, evidence: &Path, review: bool) -> Result<Value> {
    p.approved(d, State::Completed)?;
    let receipt = p.delivery.take().ok_or("missing delivery")?;
    check(receipt.claim.dispatch_at <= d.ctx.at, "future dispatch")?;
    // Expiry governs dispatch. Historical verification remains possible.
    let local = |b: &Book| -> Result<Jobs> {
        let jobs = Jobs::load(b)?;
        let job = jobs.get(&p.pin)?;
        check(
            job.state == State::Authorized && job.packet == p,
            "no matching local authorization",
        )?;
        Ok(jobs)
    };
    if review {
        Book::inspect(|b| local(b).map(|_| Value::Null))?;
    }
    let (report, native) = p.order.assess(evidence, 64 * 1024 * 1024)?;
    check(report == receipt.claim.report, "native report mismatch")?;
    let summary = p
        .order
        .publication
        .map(|c| c.summary(&p, &native, &report))
        .transpose()?;
    let record = if review {
        Some(Book::with(|b| {
            local(b)?.commit(b, &p.pin, d.ctx.at, Change::Reviewed(receipt))
        })?)
    } else {
        None
    };
    let mut result = json!({"pin":p.pin,"driver":p.order.manifest.driver,"predicate":p.order.required_true,
            "report":report,"evidence_sha256":p.order.evidence_sha256,"recipient_replay_verified":true,
            "local_review":record,"provider_journal_verified":false,"funding_verified":false,
            "settlement_verified":false,"earned_sat":0,"independent_administration_verified":false});
    if let Some(text) = summary {
        result["publication_summary"] = json!(text);
        result["native_report"] = native;
    }
    Ok(result)
}

impl Order {
    pub(in crate::economy) fn assess(&self, evidence: &Path, limit: u64) -> Result<(String, Value)> {
        let native = self.task().native_report(evidence, limit)?;
        if let Some(criterion) = self.publication {
            criterion.check(&native)?;
        }
        Ok((id("native-report", &native)?, native))
    }
}
