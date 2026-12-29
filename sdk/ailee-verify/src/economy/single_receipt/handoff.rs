//! Read-only checks at the customer/operator and external signer boundaries.
use super::*;

#[derive(Args)]
pub struct Reviewed {
    #[arg(long)]
    delivery: PathBuf,
    #[arg(long)]
    pin: String,
    #[command(flatten)]
    ctx: Context,
    #[arg(long)]
    evidence: PathBuf,
    #[arg(long)]
    customer_journal: PathBuf,
    #[arg(long)]
    customer_journal_head: String,
}

impl Reviewed {
    pub(super) fn check(&self) -> Result<Value> {
        let packet: Packet = load(&self.delivery)?;
        let (report, delivery) =
            check_delivery_replay(&packet, &self.pin, &self.ctx, &self.evidence)?;
        let log: Vec<Signed> = load(&self.customer_journal)?;
        let key = &packet.order.requester_key;
        verify_log(&log, key, &self.customer_journal_head)?;
        let (tick, head) = check_review_in_log(&log, &self.pin, &delivery, key)?;
        check(
            head == self.customer_journal_head,
            "send journal only through review",
        )?;
        Ok(
            json!({"review_verified":true, "order_pin":self.pin, "delivery_report":report,
            "customer_review_head":head, "customer_review_tick":tick, "settlement_evidence_verified":false}),
        )
    }
}

#[derive(Args)]
pub struct InspectInvoice {
    #[arg(long)]
    invoice: PathBuf,
    #[arg(long)]
    delivery: PathBuf,
    #[arg(long)]
    pin: String,
    #[command(flatten)]
    ctx: Context,
    #[arg(long)]
    evidence: PathBuf,
    /// Independently confirmed operator destination.
    #[arg(long)]
    payee: String,
    #[arg(long, default_value_t = 2)]
    minimum_confirmations: u32,
}

impl InspectInvoice {
    pub(super) fn check(self) -> Result<Value> {
        let inv: Invoice = load(&self.invoice)?;
        inv.verify()?;
        let ib = &inv.body;
        let p: Packet = load(&self.delivery)?;
        let (report, rec) = check_delivery_replay(&p, &self.pin, &self.ctx, &self.evidence)?;
        check(
            ib.payee_address == self.payee
                && self.minimum_confirmations > 0
                && ib.min_confirmations >= self.minimum_confirmations,
            "payee or depth differs from policy",
        )?;
        check(
            (ib.invoice_issued_at..ib.invoice_expires_at).contains(&self.ctx.at)
                && ib.invoice_issued_at >= rec.claim.dispatch_at,
            "invoice outside review window",
        )?;
        Book::inspect(|b| {
            b.matches(&ib.customer_registration)?;
            let jobs = Jobs::load(b)?;
            let job = jobs.get(&self.pin)?;
            check(
                job.state == State::Reviewed && job.packet == p,
                "local reviewed delivery required",
            )?;
            let (tick, head) = check_review_in_log(&b.log, &self.pin, &rec, &b.me.key)?;
            verify_invoice_delivery_binding(ib, &p, &self.pin, &report, &rec, tick, &head)?;
            Ok(
                json!({"stage":"invoice_verified", "invoice_id":inv.invoice_id, "terms":ib,
                "funding_reserved":false, "settlement_evidence_verified":false}),
            )
        })
    }
}

#[derive(Args)]
pub struct CheckPlan {
    #[arg(long)]
    invoice: PathBuf,
    #[arg(long)]
    acceptance: PathBuf,
    /// Exact base64 PSBT file to take to the external wallet.
    #[arg(long)]
    psbt: PathBuf,
    #[arg(long)]
    pin: String,
    #[arg(long)]
    payee: String,
    #[arg(long)]
    amount_sat: u64,
    #[arg(long)]
    funding_outpoint: String,
    #[arg(long)]
    funding_sat: u64,
    #[arg(long)]
    change_address: String,
    #[arg(long)]
    max_fee_sat: u64,
    #[arg(long)]
    max_rate: u64,
    #[arg(long)]
    at: u64,
    /// Additionally require live unspent funding on a local regtest observer.
    #[arg(long)]
    check_utxo: bool,
}

impl CheckPlan {
    pub(super) fn check(self) -> Result<Value> {
        let invoice: Invoice = load(&self.invoice)?;
        let acc: Acceptance = load(&self.acceptance)?;
        let plan = acc.verify(&invoice)?;
        let i = &invoice.body;
        let a = &acc.body;
        check(
            (a.accepted_at..i.invoice_expires_at).contains(&self.at),
            "plan expired or future",
        )?;
        check(
            i.order_pin == self.pin
                && i.payee_address == self.payee
                && i.amount_sat == self.amount_sat
                && a.funding_outpoint == self.funding_outpoint
                && a.funding_sat == self.funding_sat
                && a.change_address == self.change_address
                && a.funding_sat <= MONEY
                && a.max_fee_sat <= self.max_fee_sat
                && a.max_rate_sat_vb <= self.max_rate,
            "wallet policy mismatch",
        )?;
        // Exact canonical comparison also rejects extra metadata, sighash overrides,
        // unknown PSBT fields, reordered outputs, trailing data and alternate UTXOs.
        let encoded = String::from_utf8(read_bounded(&self.psbt, 16384, false)?)?;
        let canonical = plan.psbt_view()?;
        check(
            canonical["psbt"] == encoded.strip_suffix('\n').unwrap_or(&encoded),
            "different PSBT",
        )?;
        let tip = if self.check_utxo {
            Some(Node::new(&i.network)?.unspent(
                a.funding_outpoint.parse()?,
                a.funding_sat,
                &i.customer_registration.address,
                i.min_confirmations,
            )?)
        } else {
            None
        };
        Ok(
            json!({"stage":"unsigned_plan_verified", "network":i.network, "order_pin":self.pin,
            "invoice_id":invoice.invoice_id, "acceptance_id":acc.acceptance_id,
            "funding_address":i.customer_registration.address, "terms":a,
            "receipt_commitment":plan.receipt_commitment, "txid":plan.txid(),
            "psbt_sha256": hash(canonical["psbt"].as_str().ok_or("PSBT")?.as_bytes()),
            "sighash":"ALL", "funding_observation":tip, "wallet_ownership_verified":false,
            "broadcast":false,"settlement_evidence_verified":false}),
        )
    }
}

pub(super) fn recover(pin: String) -> Result<Value> {
    check(digest(&pin), "invalid order pin")?;
    Book::inspect(|b| {
        let invoice: Invoice = serde_json::from_value(
            b.last("single-invoice-copy", &pin)
                .ok_or("no 2.5 invoice or acceptance saved for this order")?
                .clone(),
        )?;
        invoice.verify()?;
        check(invoice.body.order_pin == pin, "different order")?;
        if let Some(payload) = b.last("single-accept-copy", &pin) {
            let acceptance: Acceptance = serde_json::from_value(payload.clone())?;
            let plan = acceptance.verify(&invoice)?;
            let txid = plan.txid();
            let attempted = b.last("single-intent", &txid).is_some();
            let unsigned = if attempted {
                Value::Null
            } else {
                plan.psbt_view()?
            };
            Ok(
                json!({"invoice":invoice, "acceptance":acceptance, "plan":unsigned,
                "txid":txid, "observe_only":attempted,"acknowledged":b.last("single-ack",&txid).is_some(),
                "settlement_evidence_verified":false}),
            )
        } else {
            Ok(json!({"invoice":invoice,"settlement_evidence_verified":false}))
        }
    })
}
