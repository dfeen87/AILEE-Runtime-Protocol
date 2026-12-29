//! Noncustodial single-order payment receipts (`ailee-single-receipt/1`).
//!
//! Strictly separate from `ailee-service/2` collective batches (`2..=5` drivers) and
//! from `rewards balance` (`position`/`claim` events). Reuses existing Ed25519 signing,
//! `exchange` replay, `Registration`, `payment::{witness, control}`, `proof::Inclusion`,
//! `core::Node`, and `Book::verify_log` — zero handwritten cryptography.
mod handoff;
use super::{
    book::{verify_log, Signed},
    exchange::{
        self,
        delivery::Receipt as ExchangeReceipt,
        journal::{Change, Jobs, Record, State},
        Context, Packet,
    },
    payment,
    proof::Inclusion,
    *,
};
use bitcoin::{
    absolute, transaction, Amount, EcdsaSighashType, Psbt, ScriptBuf, Sequence, TxIn, TxOut, Txid,
    Witness,
};

pub(super) const EVENT: &str = "single-receipt/1";
const DUST_SAT: u64 = 546;
const MAX_FEE_SAT_LIMIT: u64 = 1_000_000;
const MAX_RATE_LIMIT: u64 = 1_000;
const MAX_DEPTH_LIMIT: u32 = 100;
const MAX_LIFETIME_SECS: u64 = 7 * 86_400;
const WITNESS_OVERHEAD_VBYTES: u64 = 28; // ceil((marker+flag+wcnt+siglen+DER72+sighash+pklen+pk33=111)/4)

#[derive(Subcommand)]
pub enum Command {
    /// Authenticate a customer's signed review through its exact journal tick.
    CheckReview(handoff::Reviewed),
    /// Replay the local review and validate the invoice without reserving funds.
    InspectInvoice(handoff::InspectInvoice),
    /// Reconstruct the exact PSBT and compare customer policy before external signing.
    CheckPlan(handoff::CheckPlan),
    /// Retrieve the locally committed invoice or acceptance without signing or submitting.
    Recover {
        #[arg(long)]
        pin: String,
    },
    /// Operator signs a single-order invoice bound to one delivered exchange and registered addresses.
    Invoice {
        #[arg(long)]
        delivery: PathBuf,
        #[arg(long)]
        pin: String,
        #[command(flatten)]
        ctx: Context,
        #[arg(long)]
        evidence: PathBuf,
        #[arg(long)]
        customer_reg: PathBuf,
        #[arg(long)]
        customer_review_tick: u64,
        #[arg(long)]
        customer_review_head: String,
        #[arg(long)]
        fee_rate: u64,
        #[arg(long)]
        issued_at: u64,
        #[arg(long)]
        expires_at: u64,
        #[arg(long)]
        nonce: String,
        #[arg(long, default_value_t = 2)]
        min_confirmations: u32,
    },
    /// Customer accepts a signed invoice for a locally reviewed order and builds an unsigned PSBT.
    Accept {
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
        #[arg(long)]
        funding_outpoint: String,
        #[arg(long)]
        funding_sat: u64,
        #[arg(long)]
        change_address: String,
        #[arg(long)]
        fee_rate: u64,
        #[arg(long)]
        max_fee_sat: u64,
        #[arg(long)]
        max_rate: u64,
        #[arg(long)]
        accepted_at: u64,
        #[arg(long)]
        customer_control: Option<String>,
    },
    /// Offline check of an externally signed payment tx before broadcast (no RPC, no broadcast).
    CheckSigned {
        #[arg(long)]
        invoice: PathBuf,
        #[arg(long)]
        acceptance: PathBuf,
        #[arg(long)]
        signed: PathBuf,
    },
    /// Regtest-only submission with pre-broadcast intent commit (never retries lost ack).
    Submit {
        #[arg(long)]
        invoice: PathBuf,
        #[arg(long)]
        acceptance: PathBuf,
        #[arg(long)]
        signed: PathBuf,
        #[arg(long)]
        txid: String,
    },
    /// Build a portable receipt bundle from local Core inclusion proofs (zero wallet keys).
    BuildProof {
        #[arg(long)]
        delivery: PathBuf,
        #[arg(long)]
        pin: String,
        #[command(flatten)]
        ctx: Context,
        #[arg(long)]
        evidence: PathBuf,
        #[arg(long)]
        invoice: PathBuf,
        #[arg(long)]
        acceptance: PathBuf,
        #[arg(long)]
        customer_journal: PathBuf,
        #[arg(long)]
        customer_journal_head: String,
        #[arg(long)]
        customer_control: Option<String>,
    },
    /// Identity-free, zero-RPC offline verification of one single-order payment receipt.
    Verify(VerifySingleReceipt),
}

#[derive(Args)]
pub struct VerifySingleReceipt {
    /// Portable single-order receipt bundle JSON.
    pub receipt: PathBuf,
    /// Independently retained service exchange order pin.
    #[arg(long)]
    pub pin: String,
    /// Independent local discovery role keys.
    #[arg(long)]
    pub trust: PathBuf,
    /// Exact evidence files matching the order manifest.
    #[arg(long)]
    pub evidence: PathBuf,
    /// Independently selected active Bitcoin block hash (display hex).
    #[arg(long)]
    pub tip: String,
    /// Caller reference seconds for historical delivery verification.
    #[arg(long)]
    pub at: u64,
    #[arg(long, default_value_t = 2)]
    pub minimum_confirmations: u32,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct FeeEstimate {
    assumed_vbytes: u64,
    fee_rate_sat_vb: u64,
    estimated_fee_sat: u64,
    live_fee_quote: bool,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct InvoiceBody {
    version: String,
    classification: String,
    paid_batch_eligible: bool,
    native_batch_earned_sat: u64,
    network: String,
    order_pin: String,
    driver: String,
    evidence_sha256: String,
    delivery_report: String,
    delivery_attempt_head: String,
    customer_review_tick: u64,
    customer_review_head: String,
    customer_registration: Registration,
    operator_registration: Registration,
    payee_address: String,
    amount_sat: u64,
    min_confirmations: u32,
    invoice_issued_at: u64,
    invoice_expires_at: u64,
    fee_estimate: FeeEstimate,
    nonce: String,
    operator_deposit_sat: u64,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct Invoice {
    invoice_id: String,
    body: InvoiceBody,
    operator_signature: String,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct AcceptanceBody {
    version: String,
    invoice_id: String,
    order_pin: String,
    delivery_report: String,
    customer_review_head: String,
    funding_outpoint: String,
    funding_sat: u64,
    amount_sat: u64,
    payee_address: String,
    change_address: String,
    change_sat: u64,
    fee_sat: u64,
    assumed_vbytes: u64,
    max_fee_sat: u64,
    max_rate_sat_vb: u64,
    accepted_at: u64,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct Acceptance {
    acceptance_id: String,
    body: AcceptanceBody,
    customer_signature: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReceiptBundle {
    version: String,
    receipt_commitment: String,
    delivery: Packet,
    customer_journal: Vec<Signed>,
    customer_journal_head: String,
    customer_control: Option<String>,
    invoice: Invoice,
    acceptance: Acceptance,
    funding_inclusion: Inclusion,
    payment_inclusion: Inclusion,
}

struct PaymentPlan {
    unsigned: Transaction,
    prev: TxOut,
    receipt_commitment: String,
    fee_sat: u64,
    change_sat: u64,
    assumed_vbytes: u64,
}

// ---- Shared policy, fee, role, review & invoice-to-delivery binding validators ----

fn validate_depth_and_window(min_confirmations: u32, issued_at: u64, expires_at: u64) -> Result<()> {
    check(
        (1..=MAX_DEPTH_LIMIT).contains(&min_confirmations)
            && issued_at < expires_at
            && expires_at - issued_at <= MAX_LIFETIME_SECS,
        "invalid confirmation depth or invoice lifetime",
    )
}

fn validate_fee_rate(fee_rate: u64) -> Result<()> {
    check((1..=MAX_RATE_LIMIT).contains(&fee_rate), "fee rate out of bounds")
}

fn validate_fee_policy(fee_rate: u64, max_fee_sat: u64, max_rate: u64) -> Result<()> {
    validate_fee_rate(fee_rate)?;
    check(
        (1..=MAX_FEE_SAT_LIMIT).contains(&max_fee_sat)
            && (1..=MAX_RATE_LIMIT).contains(&max_rate)
            && fee_rate <= max_rate,
        "fee or rate policy out of bounds",
    )
}

fn check_funding_unreserved(b: &Book, funding_outpoint: &str, pin: &str, accept_stage: bool) -> Result<()> {
    check(
        b.last("reserve", funding_outpoint).is_none(),
        "already reserved by a collective batch offer",
    )?;
    if accept_stage {
        check(
            b.last("single-accept-pin", pin).is_none()
                && b.last("single-funding", funding_outpoint).is_none()
                && b.last("single-intent-funding", funding_outpoint).is_none(),
            "duplicate order acceptance or reused funding outpoint refused",
        )?;
    } else {
        check(
            b.last("single-intent-pin", pin).is_none()
                && b.last("single-intent-funding", funding_outpoint).is_none(),
            "already attempted; observe only",
        )?;
    }
    Ok(())
}

fn disjoint_regs(cust: &Registration, op: &Registration, network: &str) -> Result<()> {
    check(network == "regtest", "regtest only for single-receipt research")?;
    cust.validate(network)?;
    op.validate(network)?;
    check(
        cust.identity.principal != op.identity.principal
            && cust.identity.key != op.identity.key
            && cust.address != op.address,
        "overlapping customer and operator registration",
    )
}

fn verify_invoice_delivery_binding(
    inv: &InvoiceBody,
    p: &Packet,
    pin: &str,
    report: &str,
    rec: &ExchangeReceipt,
    rev_tick: u64,
    rev_link: &str,
) -> Result<()> {
    disjoint_regs(&inv.customer_registration, &inv.operator_registration, &p.order.network)?;
    check(
        inv.customer_registration.identity.key == p.order.requester_key
            && inv.operator_registration.identity.key == p.order.provider_id,
        "registration key mismatch against order roles",
    )?;
    check(
        inv.order_pin == pin
            && inv.driver == p.order.manifest.driver
            && inv.evidence_sha256 == p.order.evidence_sha256
            && inv.delivery_report == report
            && inv.delivery_attempt_head == rec.claim.attempt_head
            && inv.amount_sat == p.order.quote_sat
            && inv.customer_review_tick == rev_tick
            && inv.customer_review_head == rev_link,
        "invoice does not match delivered order, replay report, or reviewed event",
    )
}

fn p2wpkh_out(network: &str, addr: &str, sat: u64) -> Result<TxOut> {
    Ok(TxOut {
        value: Amount::from_sat(sat),
        script_pubkey: destination(network, addr)?.script_pubkey(),
    })
}

fn unsigned_tx(outpoint: &str, outputs: Vec<TxOut>) -> Result<Transaction> {
    let point = OutPoint::from_str(outpoint)?;
    check(point.to_string() == outpoint && !point.is_null(), "funding outpoint")?;
    Ok(Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: point,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: outputs,
    })
}

fn estimate_with_change_vbytes(network: &str, payee_addr: &str, cust_addr: &str, amount_sat: u64) -> Result<u64> {
    let est_tx = unsigned_tx(
        &format!("{}:0", "00".repeat(32)),
        vec![
            p2wpkh_out(network, payee_addr, amount_sat)?,
            TxOut { value: Amount::ZERO, script_pubkey: ScriptBuf::new_op_return([0u8; 32]) },
            p2wpkh_out(network, cust_addr, DUST_SAT)?,
        ],
    )?;
    Ok(est_tx.vsize() as u64 + WITNESS_OVERHEAD_VBYTES)
}

fn compute_payment_amounts(
    network: &str,
    funding_outpoint: &str,
    funding_sat: u64,
    payee_addr: &str,
    change_addr: &str,
    amount_sat: u64,
    fee_rate: u64,
    max_fee_sat: u64,
    max_rate: u64,
) -> Result<(u64, u64, u64)> {
    validate_fee_policy(fee_rate, max_fee_sat, max_rate)?;
    check(amount_sat >= DUST_SAT && change_addr != payee_addr, "amount or change address")?;
    destination(network, change_addr)?;
    let root_zero = [0u8; 32];
    let no_change_tx = unsigned_tx(
        funding_outpoint,
        vec![
            p2wpkh_out(network, payee_addr, amount_sat)?,
            TxOut { value: Amount::ZERO, script_pubkey: ScriptBuf::new_op_return(root_zero) },
        ],
    )?;
    let vb_nc = no_change_tx.vsize() as u64 + WITNESS_OVERHEAD_VBYTES;
    let fee_nc = vb_nc.checked_mul(fee_rate).ok_or("fee overflow")?;
    let (chg, fee, vb) = if funding_sat == amount_sat.checked_add(fee_nc).ok_or("amount overflow")? {
        (0, fee_nc, vb_nc)
    } else {
        let with_change_tx = unsigned_tx(
            funding_outpoint,
            vec![
                p2wpkh_out(network, payee_addr, amount_sat)?,
                TxOut { value: Amount::ZERO, script_pubkey: ScriptBuf::new_op_return(root_zero) },
                p2wpkh_out(network, change_addr, DUST_SAT)?,
            ],
        )?;
        let vb_c = with_change_tx.vsize() as u64 + WITNESS_OVERHEAD_VBYTES;
        let fee_c = vb_c.checked_mul(fee_rate).ok_or("fee overflow")?;
        let needed = amount_sat.checked_add(fee_c).ok_or("amount overflow")?;
        let chg = funding_sat.checked_sub(needed).ok_or("insufficient funding")?;
        check(chg == 0 || chg >= DUST_SAT, "dust change output")?;
        (chg, fee_c, vb_c)
    };
    check(fee > 0 && fee <= max_fee_sat && fee <= max_rate * vb, "fee exceeds customer policy")?;
    Ok((chg, fee, vb))
}

fn tx_bind_id(inv_id: &str, acc_id: &str, order_pin: &str, report: &str, rev_head: &str) -> Result<String> {
    id(
        "single-tx-bind/1",
        &json!({
            "invoice_id": inv_id,
            "acceptance_id": acc_id,
            "order_pin": order_pin,
            "delivery_report": report,
            "customer_review_head": rev_head,
        }),
    )
}

fn build_plan(inv: &InvoiceBody, acc: &AcceptanceBody, tx_bind: &str) -> Result<PaymentPlan> {
    let root: [u8; 32] = hex::decode(tx_bind)?.try_into().map_err(|_| "commitment")?;
    let mut outputs = vec![
        p2wpkh_out(&inv.network, &inv.payee_address, inv.amount_sat)?,
        TxOut {
            value: Amount::ZERO,
            script_pubkey: ScriptBuf::new_op_return(root),
        },
    ];
    if acc.change_sat > 0 {
        check(acc.change_sat >= DUST_SAT, "dust change output")?;
        outputs.push(p2wpkh_out(&inv.network, &acc.change_address, acc.change_sat)?);
    }
    let unsigned = unsigned_tx(&acc.funding_outpoint, outputs)?;
    let assumed_vbytes = unsigned.vsize() as u64 + WITNESS_OVERHEAD_VBYTES;
    check(
        assumed_vbytes == acc.assumed_vbytes
            && acc.funding_sat
                == inv
                    .amount_sat
                    .checked_add(acc.change_sat)
                    .and_then(|v| v.checked_add(acc.fee_sat))
                    .ok_or("amount overflow")?
            && acc.fee_sat > 0
            && acc.fee_sat <= acc.max_fee_sat
            && acc.fee_sat <= acc.max_rate_sat_vb * assumed_vbytes,
        "fee conservation or local policy mismatch",
    )?;
    let prev = p2wpkh_out(&inv.network, &inv.customer_registration.address, acc.funding_sat)?;
    Ok(PaymentPlan {
        unsigned,
        prev,
        receipt_commitment: tx_bind.to_owned(),
        fee_sat: acc.fee_sat,
        change_sat: acc.change_sat,
        assumed_vbytes,
    })
}

impl Invoice {
    fn verify(&self) -> Result<()> {
        let b = &self.body;
        check(
            b.version == "ailee-single-invoice/1"
                && b.classification == "direct-single-order-payment"
                && !b.paid_batch_eligible
                && b.native_batch_earned_sat == 0
                && b.operator_deposit_sat == 0
                && b.network == "regtest"
                && b.amount_sat >= DUST_SAT
                && b.amount_sat <= MONEY
                && digest(&b.order_pin)
                && digest(&b.evidence_sha256)
                && digest(&b.delivery_report)
                && digest(&b.delivery_attempt_head)
                && digest(&b.customer_review_head)
                && digest(&b.nonce)
                && b.customer_review_tick > 0
                && b.payee_address == b.operator_registration.address,
            "invalid invoice terms",
        )?;
        validate_depth_and_window(b.min_confirmations, b.invoice_issued_at, b.invoice_expires_at)?;
        validate_fee_rate(b.fee_estimate.fee_rate_sat_vb)?;
        disjoint_regs(&b.customer_registration, &b.operator_registration, &b.network)?;
        let expected_est_vb = estimate_with_change_vbytes(
            &b.network,
            &b.payee_address,
            &b.customer_registration.address,
            b.amount_sat,
        )?;
        check(
            !b.fee_estimate.live_fee_quote
                && b.fee_estimate.assumed_vbytes == expected_est_vb
                && b.fee_estimate.estimated_fee_sat == expected_est_vb * b.fee_estimate.fee_rate_sat_vb,
            "invalid invoice fee estimate",
        )?;
        check(
            self.invoice_id == id("single-invoice/1", b)?,
            "invoice digest mismatch",
        )?;
        verify(
            &b.operator_registration.identity.key,
            "single-invoice/1",
            &self.invoice_id,
            &self.operator_signature,
        )
    }
}

impl Acceptance {
    fn verify(&self, inv: &Invoice) -> Result<PaymentPlan> {
        inv.verify()?;
        let ib = &inv.body;
        let ab = &self.body;
        check(
            ab.version == "ailee-single-accept/1"
                && ab.invoice_id == inv.invoice_id
                && ab.order_pin == ib.order_pin
                && ab.delivery_report == ib.delivery_report
                && ab.customer_review_head == ib.customer_review_head
                && ab.amount_sat == ib.amount_sat
                && ab.payee_address == ib.payee_address
                && (ib.invoice_issued_at..ib.invoice_expires_at).contains(&ab.accepted_at)
                && (1..=MAX_FEE_SAT_LIMIT).contains(&ab.max_fee_sat)
                && (1..=MAX_RATE_LIMIT).contains(&ab.max_rate_sat_vb)
                && ab.change_address != ib.payee_address,
            "invalid acceptance terms",
        )?;
        destination(&ib.network, &ab.change_address)?;
        check(
            self.acceptance_id == id("single-accept/1", ab)?,
            "acceptance digest mismatch",
        )?;
        verify(
            &ib.customer_registration.identity.key,
            "single-accept/1",
            &self.acceptance_id,
            &self.customer_signature,
        )?;
        let tx_bind = tx_bind_id(
            &inv.invoice_id,
            &self.acceptance_id,
            &ib.order_pin,
            &ib.delivery_report,
            &ib.customer_review_head,
        )?;
        build_plan(ib, ab, &tx_bind)
    }
}

impl PaymentPlan {
    fn txid(&self) -> String {
        self.unsigned.compute_txid().to_string()
    }
    fn validate(&self, tx: &Transaction, max_fee: u64, max_rate: u64) -> Result<()> {
        check(!tx.is_coinbase() && tx.input.len() == 1, "single non-coinbase input required")?;
        let mut stripped = tx.clone();
        stripped.input[0].witness.clear();
        check(
            stripped == self.unsigned,
            "tx mismatch (ordinary transfer, missing OP_RETURN, wrong payee, amount, change or fee refused)",
        )?;
        check(
            self.fee_sat <= max_fee && self.fee_sat <= max_rate * (tx.vsize() as u64),
            "actual fee or rate exceeds customer policy",
        )?;
        payment::witness(tx, &self.prev)
    }
    fn psbt_view(&self) -> Result<Value> {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let mut psbt = Psbt::from_unsigned_tx(self.unsigned.clone())?;
        psbt.inputs[0].witness_utxo = Some(self.prev.clone());
        psbt.inputs[0].sighash_type = Some(EcdsaSighashType::All.into());
        Ok(json!({
            "stage": "awaiting_external_signature",
            "payment_ready": true,
            "broadcast": false,
            "txid": self.txid(),
            "receipt_commitment": self.receipt_commitment,
            "funding_outpoint": self.unsigned.input[0].previous_output.to_string(),
            "funding_sat": self.prev.value.to_sat(),
            "amount_sat": self.unsigned.output[0].value.to_sat(),
            "change_sat": self.change_sat,
            "fee_sat": self.fee_sat,
            "assumed_vbytes": self.assumed_vbytes,
            "psbt": STANDARD.encode(psbt.serialize()),
        }))
    }
}

/// Locate the exact `Reviewed` exchange event in an authenticated customer log.
/// Returns `(event_seq, event_link_hash)` so later unrelated orders in the same journal
/// never invalidate paying an earlier reviewed order.
fn check_review_in_log(log: &[Signed], pin: &str, deliv: &ExchangeReceipt, cust_key: &str) -> Result<(u64, String)> {
    let first = &log.first().ok_or("empty customer journal")?.event;
    let me: Identity = serde_json::from_value(first.payload.clone())?;
    check(first.kind == "init" && me.key == cust_key, "journal identity mismatch")?;
    let mut found = Vec::new();
    for s in log.iter().filter(|s| s.event.kind == exchange::EVENT && s.event.scope == pin) {
        let rec: Record = serde_json::from_value(s.event.payload.clone())?;
        if let Change::Reviewed(r) = rec.change {
            found.push((s.event.seq as u64, id("link", s)?, r));
        }
    }
    check(found.len() == 1 && &found[0].2 == deliv, "missing or mismatched customer review")?;
    Ok((found[0].0, found[0].1.clone()))
}

fn check_delivery_replay(p: &Packet, pin: &str, ctx: &Context, evidence: &Path) -> Result<(String, ExchangeReceipt)> {
    let d = exchange::Decision {
        pin: pin.to_owned(),
        ctx: Context {
            trust: ctx.trust.clone(),
            at: ctx.at,
        },
    };
    p.approved(&d, State::Completed)?;
    let receipt = p.delivery.as_ref().ok_or("missing delivery")?.clone();
    check(receipt.claim.dispatch_at <= ctx.at, "future dispatch")?;
    let (report, _) = p.order.assess(evidence, 64 * 1024 * 1024)?;
    check(report == receipt.claim.report, "native report mismatch")?;
    Ok((report, receipt))
}

fn accounting(
    stage: &str,
    payment_ready: bool,
    recovery_action: &str,
    quoted_sat: u64,
    funding_sat: u64,
    spent: bool,
    amount_sat: u64,
    change_sat: u64,
    fee_sat: u64,
    est_fee_sat: u64,
    vsize: u64,
    f_depth: usize,
    p_depth: usize,
    req_depth: u32,
    rollback: &str,
    evidence_verified: bool,
) -> Value {
    let no_rollback = rollback == "none" || rollback == "not_applicable";
    let meets_depth = spent && p_depth >= req_depth as usize && f_depth >= p_depth + req_depth as usize && no_rollback;
    let settled = if evidence_verified && meets_depth { amount_sat } else { 0 };
    json!({
        "stage": stage,
        "payment_ready": payment_ready,
        "recovery_action": recovery_action,
        "classification": "direct-single-order-payment",
        "paid_batch_eligible": false,
        "native_batch_earned_sat": 0,
        "ordinary_transfer_accepted": false,
        "custody": "none",
        "operator_deposit_sat": 0,
        "refund_sat": 0,
        "refund_policy": "no_escrow_overpayment_change_retained_by_customer_post_settlement_refund_out_of_protocol",
        "quoted_sat": quoted_sat,
        "authorized_funding_sat": funding_sat,
        "authorization_historical": spent,
        "delivered_payable_sat": 0,
        "confirmation_depth": {"required": req_depth, "funding": f_depth, "payment": p_depth, "meets_depth": meets_depth},
        "rollback_status": rollback,
        "settlement_evidence_verified": evidence_verified && meets_depth,
        "receipt_settled_sat": settled,
        "actually_earned_status": if evidence_verified && meets_depth {
            "unproven_requires_independent_tip_and_recipient_reconciliation"
        } else {
            "not_settled"
        },
        "fee_reconciliation": {
            "funding_sat": funding_sat,
            "amount_sat": amount_sat,
            "change_sat": change_sat,
            "fee_sat": fee_sat,
            "vsize": vsize,
            "estimated_fee_sat": est_fee_sat,
            "conserved": if vsize > 0 || spent { funding_sat == amount_sat + change_sat + fee_sat } else { true },
        }
    })
}

pub(super) fn run(cmd: Command) -> Result<Value> {
    match cmd {
        Command::CheckReview(args) => args.check(),
        Command::InspectInvoice(args) => args.check(),
        Command::CheckPlan(args) => args.check(),
        Command::Recover { pin } => handoff::recover(pin),
        Command::Invoice {
            delivery,
            pin,
            ctx,
            evidence,
            customer_reg,
            customer_review_tick,
            customer_review_head,
            fee_rate,
            issued_at,
            expires_at,
            nonce,
            min_confirmations,
        } => Book::with(|b| {
            let p: Packet = load(&delivery)?;
            let (report, rec) = check_delivery_replay(&p, &pin, &ctx, &evidence)?;
            let cust_reg: Registration = load(&customer_reg)?;
            let op_reg = b.registration()?;
            check(
                b.last("single-invoice-pin", &pin).is_none(),
                "duplicate invoice for order_pin refused",
            )?;
            let amount_sat = p.order.quote_sat;
            check(amount_sat >= DUST_SAT, "invoice amount below dust floor")?;
            validate_depth_and_window(min_confirmations, issued_at, expires_at)?;
            validate_fee_rate(fee_rate)?;
            check(
                customer_review_tick > 0 && digest(&customer_review_head) && digest(&nonce),
                "invalid review pin or nonce",
            )?;
            let assumed_vbytes = estimate_with_change_vbytes(
                &op_reg.identity.network,
                &op_reg.address,
                &cust_reg.address,
                amount_sat,
            )?;
            let body = InvoiceBody {
                version: "ailee-single-invoice/1".into(),
                classification: "direct-single-order-payment".into(),
                paid_batch_eligible: false,
                native_batch_earned_sat: 0,
                network: op_reg.identity.network.clone(),
                order_pin: pin.clone(),
                driver: p.order.manifest.driver.clone(),
                evidence_sha256: p.order.evidence_sha256.clone(),
                delivery_report: report.clone(),
                delivery_attempt_head: rec.claim.attempt_head.clone(),
                customer_review_tick,
                customer_review_head: customer_review_head.clone(),
                customer_registration: cust_reg,
                operator_registration: op_reg.clone(),
                payee_address: op_reg.address,
                amount_sat,
                min_confirmations,
                invoice_issued_at: issued_at,
                invoice_expires_at: expires_at,
                fee_estimate: FeeEstimate {
                    assumed_vbytes,
                    fee_rate_sat_vb: fee_rate,
                    estimated_fee_sat: assumed_vbytes * fee_rate,
                    live_fee_quote: false,
                },
                nonce,
                operator_deposit_sat: 0,
            };
            verify_invoice_delivery_binding(&body, &p, &pin, &report, &rec, customer_review_tick, &customer_review_head)?;
            let invoice_id = id("single-invoice/1", &body)?;
            let operator_signature = b.sign("single-invoice/1", &invoice_id)?;
            let inv = Invoice { invoice_id: invoice_id.clone(), body, operator_signature };
            inv.verify()?;
            b.append("single-invoice-copy", &pin, &inv, None)?;
            b.append("single-invoice-pin", &pin, &invoice_id, None)?;
            b.append(EVENT, &invoice_id, &json!({"state":"invoiced","order_pin":pin,"amount_sat":amount_sat}), None)?;
            value(&inv)
        }),
        Command::Accept {
            invoice,
            delivery,
            pin,
            ctx,
            evidence,
            funding_outpoint,
            funding_sat,
            change_address,
            fee_rate,
            max_fee_sat,
            max_rate,
            accepted_at,
            customer_control,
        } => Book::with(|b| {
            let inv: Invoice = load(&invoice)?;
            inv.verify()?;
            let ib = &inv.body;
            let p: Packet = load(&delivery)?;
            let (report, rec) = check_delivery_replay(&p, &pin, &ctx, &evidence)?;
            let cust_reg = b.registration()?;
            let jobs = Jobs::load(b)?;
            let job = jobs.get(&pin)?;
            check(job.state == State::Reviewed && job.packet == p, "local reviewed delivery required")?;
            let (rev_tick, rev_link) = check_review_in_log(&b.log, &pin, &rec, &cust_reg.identity.key)?;
            check(ib.customer_registration == cust_reg, "invoice customer registration mismatch")?;
            verify_invoice_delivery_binding(ib, &p, &pin, &report, &rec, rev_tick, &rev_link)?;
            check(
                (ib.invoice_issued_at..ib.invoice_expires_at).contains(&accepted_at),
                "acceptance outside invoice window",
            )?;
            if let Some(w) = &customer_control {
                payment::control(&cust_reg, w)?;
            }
            check_funding_unreserved(b, &funding_outpoint, &pin, true)?;
            let (change_sat, fee_sat, assumed_vbytes) = compute_payment_amounts(
                &ib.network,
                &funding_outpoint,
                funding_sat,
                &ib.payee_address,
                &change_address,
                ib.amount_sat,
                fee_rate,
                max_fee_sat,
                max_rate,
            )?;
            let body = AcceptanceBody {
                version: "ailee-single-accept/1".into(),
                invoice_id: inv.invoice_id.clone(),
                order_pin: pin.clone(),
                delivery_report: report,
                customer_review_head: rev_link,
                funding_outpoint: funding_outpoint.clone(),
                funding_sat,
                amount_sat: ib.amount_sat,
                payee_address: ib.payee_address.clone(),
                change_address,
                change_sat,
                fee_sat,
                assumed_vbytes,
                max_fee_sat,
                max_rate_sat_vb: max_rate,
                accepted_at,
            };
            let acceptance_id = id("single-accept/1", &body)?;
            let customer_signature = b.sign("single-accept/1", &acceptance_id)?;
            let acc = Acceptance { acceptance_id, body, customer_signature };
            let plan = acc.verify(&inv)?;
            let psbt = plan.psbt_view()?;
            b.append("single-invoice-copy", &pin, &inv, None)?;
            b.append("single-accept-copy", &pin, &acc, None)?;
            b.append("single-accept-pin", &pin, &acc.acceptance_id, None)?;
            b.append("single-funding", &funding_outpoint, &acc.acceptance_id, None)?;
            b.append(EVENT, &inv.invoice_id, &json!({"state":"awaiting_external_signature","order_pin":pin,"txid":plan.txid(),"amount_sat":ib.amount_sat}), None)?;
            Ok(json!({
                "acceptance": acc,
                "plan": psbt,
                "accounting": accounting(
                    "awaiting_external_signature", true, "sign_psbt_in_external_wallet",
                    ib.amount_sat, funding_sat, false, ib.amount_sat, change_sat, fee_sat,
                    ib.fee_estimate.estimated_fee_sat, 0, 0, 0, ib.min_confirmations, "not_applicable", false
                ),
            }))
        }),
        Command::CheckSigned { invoice, acceptance, signed } => {
            let inv: Invoice = load(&invoice)?;
            let acc: Acceptance = load(&acceptance)?;
            let plan = acc.verify(&inv)?;
            let raw = String::from_utf8(read_bounded(&signed, 16384, false)?)?.trim().to_owned();
            let tx: Transaction = deserialize(&hex::decode(&raw)?)?;
            plan.validate(&tx, acc.body.max_fee_sat, acc.body.max_rate_sat_vb)?;
            Ok(json!({
                "stage": "signed_ready_for_broadcast",
                "payment_ready": true,
                "valid_for_broadcast": true,
                "txid": plan.txid(),
                "receipt_commitment": plan.receipt_commitment,
                "vsize": tx.vsize(),
                "fee_sat": plan.fee_sat,
                "broadcast": false,
                "settlement_evidence_verified": false,
                "native_batch_earned_sat": 0,
            }))
        }
        Command::Submit { invoice, acceptance, signed, txid } => {
            let mut send = None;
            Book::with(|b| {
                check(b.me.network == "regtest", "mainnet submission disabled")?;
                let inv: Invoice = load(&invoice)?;
                let acc: Acceptance = load(&acceptance)?;
                let plan = acc.verify(&inv)?;
                b.matches(&inv.body.customer_registration)?;
                check(plan.txid() == txid, "wrong txid permit")?;
                check(b.last("single-intent", &txid).is_none(), "already attempted; observe only")?;
                check_funding_unreserved(b, &acc.body.funding_outpoint, &acc.body.order_pin, false)?;
                let raw = String::from_utf8(read_bounded(&signed, 16384, false)?)?.trim().to_owned();
                let tx: Transaction = deserialize(&hex::decode(&raw)?)?;
                plan.validate(&tx, acc.body.max_fee_sat, acc.body.max_rate_sat_vb)?;
                let node = Node::new(&inv.body.network)?;
                let tip = node.unspent(
                    acc.body.funding_outpoint.parse()?,
                    acc.body.funding_sat,
                    &inv.body.customer_registration.address,
                    inv.body.min_confirmations,
                )?;
                let verdict = node.json(&["testmempoolaccept", &json!([raw]).to_string()])?;
                check(
                    verdict[0]["allowed"] == true && verdict[0]["txid"] == txid && verdict[0]["vsize"] == tx.vsize(),
                    "not admitted by Core",
                )?;
                node.stable(&tip)?;
                b.append("single-intent", &txid, &json!({"invoice_id":inv.invoice_id,"order_pin":acc.body.order_pin,"raw":raw}), Some(tip.clone()))?;
                b.append("single-intent-pin", &acc.body.order_pin, &txid, None)?;
                b.append("single-intent-funding", &acc.body.funding_outpoint, &txid, None)?;
                send = Some((node, raw, tip));
                Ok(Value::Null)
            })?;
            let (node, raw, tip) = send.ok_or("missing intent")?;
            node.stable(&tip)?;
            check(node.call(&["sendrawtransaction", &raw])? == txid, "ambiguous broadcast; intent preserved, observe only")?;
            Book::with(|b| {
                b.append("single-ack", &txid, &true, None)?;
                Ok(json!({
                    "stage": "submitted_unconfirmed",
                    "payment_ready": false,
                    "recovery_action": "observe_only_never_retry_broadcast",
                    "txid": txid,
                    "acknowledged": true,
                    "confirmed": false,
                    "authorization_historical": true,
                    "settlement_evidence_verified": false,
                    "receipt_settled_sat": 0,
                    "native_batch_earned_sat": 0,
                }))
            })
        }
        Command::BuildProof {
            delivery,
            pin,
            ctx,
            evidence,
            invoice,
            acceptance,
            customer_journal,
            customer_journal_head,
            customer_control,
        } => {
            let p: Packet = load(&delivery)?;
            let (report, rec) = check_delivery_replay(&p, &pin, &ctx, &evidence)?;
            let inv: Invoice = load(&invoice)?;
            let acc: Acceptance = load(&acceptance)?;
            let plan = acc.verify(&inv)?;
            let log: Vec<Signed> = load(&customer_journal)?;
            verify_log(&log, &p.order.requester_key, &customer_journal_head)?;
            let (rev_tick, rev_link) = check_review_in_log(&log, &pin, &rec, &p.order.requester_key)?;
            verify_invoice_delivery_binding(&inv.body, &p, &pin, &report, &rec, rev_tick, &rev_link)?;
            if let Some(w) = &customer_control {
                payment::control(&inv.body.customer_registration, w)?;
            }
            let node = Node::new(&inv.body.network)?;
            let tip = node.tip()?;
            let tip_hash = tip["bestblockhash"].as_str().ok_or("tip")?.to_owned();
            let f_txid = OutPoint::from_str(&acc.body.funding_outpoint)?.txid;
            let p_txid = Txid::from_str(&plan.txid())?;
            let f_inc = match node.inclusion(f_txid, &tip) {
                Ok(x) => x,
                Err(_) => {
                    return Ok(json!({"status":"stale_or_missing_funding","payment_ready":false,"recovery_action":"observe_chain_do_not_retry","tip":tip_hash,"local_node_observed_depth_met":false,"settlement_evidence_verified":false,"receipt_settled_sat":0,"native_batch_earned_sat":0}));
                }
            };
            let p_inc = match node.inclusion(p_txid, &tip) {
                Ok(x) => x,
                Err(_) => {
                    return Ok(json!({"status":"pending_or_unconfirmed","payment_ready":false,"recovery_action":"wait_for_confirmations_do_not_retry","tip":tip_hash,"local_node_observed_depth_met":false,"settlement_evidence_verified":false,"receipt_settled_sat":0,"native_batch_earned_sat":0}));
                }
            };
            if node.stable(&tip).is_err() {
                return Ok(json!({"status":"stale_chain_view_changed","payment_ready":false,"recovery_action":"reobserve_stable_tip","tip":tip_hash,"local_node_observed_depth_met":false,"settlement_evidence_verified":false,"receipt_settled_sat":0,"native_batch_earned_sat":0}));
            }
            let (ftx, nf) = f_inc.verify(&inv.body.network, &tip_hash, 1)?;
            let (ptx, np) = p_inc.verify(&inv.body.network, &tip_hash, 1)?;
            let point: OutPoint = acc.body.funding_outpoint.parse()?;
            if ftx.compute_txid() != point.txid
                || ftx.output.get(point.vout as usize) != Some(&plan.prev)
                || plan.validate(&ptx, acc.body.max_fee_sat, acc.body.max_rate_sat_vb).is_err()
            {
                return Ok(json!({"status":"conflicting_or_invalid_spend","payment_ready":false,"recovery_action":"hold_and_reconcile_manually_do_not_retry","tip":tip_hash,"local_node_observed_depth_met":false,"settlement_evidence_verified":false,"receipt_settled_sat":0,"native_batch_earned_sat":0}));
            }
            if np < inv.body.min_confirmations as usize || nf < np + inv.body.min_confirmations as usize {
                return Ok(json!({
                    "status": "pending_below_depth",
                    "payment_ready": false,
                    "recovery_action": "wait_for_required_depth",
                    "tip": tip_hash,
                    "funding_depth": nf,
                    "payment_depth": np,
                    "required_depth": inv.body.min_confirmations,
                    "local_node_observed_depth_met": false,
                    "settlement_evidence_verified": false,
                    "receipt_settled_sat": 0,
                    "native_batch_earned_sat": 0,
                }));
            }
            let bundle = ReceiptBundle {
                version: "ailee-single-receipt/1".into(),
                receipt_commitment: plan.receipt_commitment,
                delivery: p,
                customer_journal: log,
                customer_journal_head,
                customer_control,
                invoice: inv,
                acceptance: acc,
                funding_inclusion: f_inc,
                payment_inclusion: p_inc,
            };
            Ok(json!({
                "status": "ready_for_offline_verify",
                "payment_ready": false,
                "recovery_action": "run_offline_verify_with_independent_tip",
                "tip": tip_hash,
                "funding_depth": nf,
                "payment_depth": np,
                "local_node_observed_depth_met": true,
                "settlement_evidence_verified": false,
                "receipt_settled_sat": 0,
                "actually_earned_status": "not_proven_by_build_proof",
                "native_batch_earned_sat": 0,
                "bundle": bundle,
            }))
        }
        Command::Verify(args) => verify_single_receipt(args),
    }
}

pub fn verify_single_receipt(cmd: VerifySingleReceipt) -> Result<Value> {
    check(digest(&cmd.pin) && digest(&cmd.tip) && cmd.minimum_confirmations >= 1 && cmd.minimum_confirmations <= MAX_DEPTH_LIMIT, "invalid pin, tip or confirmations")?;
    let bundle: ReceiptBundle = load(&cmd.receipt)?;
    check(bundle.version == "ailee-single-receipt/1", "unexpected receipt version")?;
    let ctx = Context { trust: cmd.trust, at: cmd.at };
    let (report, rec) = check_delivery_replay(&bundle.delivery, &cmd.pin, &ctx, &cmd.evidence)?;
    let plan = bundle.acceptance.verify(&bundle.invoice)?;
    verify_log(&bundle.customer_journal, &bundle.delivery.order.requester_key, &bundle.customer_journal_head)?;
    let (rev_tick, rev_link) = check_review_in_log(&bundle.customer_journal, &cmd.pin, &rec, &bundle.delivery.order.requester_key)?;
    let ib = &bundle.invoice.body;
    let ab = &bundle.acceptance.body;
    verify_invoice_delivery_binding(ib, &bundle.delivery, &cmd.pin, &report, &rec, rev_tick, &rev_link)?;
    check(bundle.receipt_commitment == plan.receipt_commitment, "receipt commitment mismatch")?;
    let mut control_proven = false;
    if let Some(w) = &bundle.customer_control {
        payment::control(&ib.customer_registration, w)?;
        control_proven = true;
    }
    let req_depth = cmd.minimum_confirmations.max(ib.min_confirmations);
    let (f_tx, nf) = bundle.funding_inclusion.verify(&ib.network, &cmd.tip, req_depth)?;
    let (p_tx, np) = bundle.payment_inclusion.verify(&ib.network, &cmd.tip, req_depth)?;
    check(nf >= np + ib.min_confirmations as usize, "insufficient funding depth prior to payment")?;
    let point: OutPoint = ab.funding_outpoint.parse()?;
    check(
        f_tx.compute_txid() == point.txid && f_tx.output.get(point.vout as usize) == Some(&plan.prev),
        "funding output mismatch",
    )?;
    plan.validate(&p_tx, ab.max_fee_sat, ab.max_rate_sat_vb)?;
    Ok(json!({
        "verified": true,
        "version": "ailee-single-receipt/1",
        "classification": "direct-single-order-payment",
        "driver": bundle.delivery.order.manifest.driver,
        "order_pin": cmd.pin,
        "delivery_report": report,
        "invoice_id": bundle.invoice.invoice_id,
        "acceptance_id": bundle.acceptance.acceptance_id,
        "receipt_commitment": plan.receipt_commitment,
        "txid": p_tx.compute_txid().to_string(),
        "tip": cmd.tip,
        "funding_depth": nf,
        "payment_depth": np,
        "customer_control_proven": control_proven,
        "accounting": accounting(
            "settlement_evidence_verified", false, "none_or_reconcile_with_independent_node",
            bundle.delivery.order.quote_sat, ab.funding_sat, true, ib.amount_sat, ab.change_sat,
            plan.fee_sat, ib.fee_estimate.estimated_fee_sat, p_tx.vsize() as u64,
            nf, np, req_depth, "none", true
        ),
        "paid_batch_eligible": false,
        "native_batch_earned_sat": 0,
        "ordinary_transfer_accepted": false,
        "active_tip_independently_selected": false,
        "independence_proven": false,
        "third_party_wallets_qualified": false,
        "mainnet_broadcast_enabled": false,
    }))
}
