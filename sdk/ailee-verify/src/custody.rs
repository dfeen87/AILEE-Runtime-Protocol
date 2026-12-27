//! Offline verification of v48 custodian receipts against a caller-retained pin.
//! This validates signed evidence and continuity, not live custodian state or
//! the correctness of the underlying execution and scheduler transitions.
use crate::crypto::{raw_json, sha256_hex, verify_ed25519};
use crate::error::{need, Result, VerifyError};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::path::Path;

mod transitions;
pub use transitions::{verify_custody_transitions, verify_custody_transitions_with_rows};

const RECEIPT_VERSION: &str = "ailee-continuity-receipt/1";
const RECORD_VERSION: &str = "ailee-continuity-record/1";
const RECORD_DOMAIN: &[u8] = b"ailee-continuity-1/record\0";
const RECEIPT_DOMAIN: &[u8] = b"ailee-continuity-1/receipt\0";
const MAX_RECORD_BYTES: usize = 16_384;
const MAX_RECEIPT_BYTES: usize = 20_480;
const MAX_RECEIPTS: usize = 65; // retained receipt + up to 64 extension steps
const MAX_CHAIN_BYTES: u64 = (MAX_RECEIPTS * MAX_RECEIPT_BYTES + 32_768) as u64;
const MAX_SEQ: u64 = 10_000;
const MAX_GENERATION: u64 = (1 << 31) - 1;
const MAX_EVENTS: u64 = 16;
const ZERO: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const SHAPE: &str = "ERR_CUSTODY_RECEIPT";
const PIN: &str = "ERR_CUSTODY_PIN";
const CHAIN: &str = "ERR_CUSTODY_CHAIN";
const AUTH: &str = "ERR_CUSTODY_SIGNATURE";

// A missing nullable field differs from an explicit JSON null. This custom
// deserializer prevents Serde's implicit missing-Option-as-None behavior.
fn required_option<'de, D: Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<String>, D::Error> {
    Option::<String>::deserialize(d)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WitnessHead {
    count: u64,
    head: String,
    checkpoint_digest: String,
    envelope_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AcceptedHead {
    version: u64,
    count: u64,
    head: String,
    #[serde(deserialize_with = "required_option")]
    checkpoint_digest: Option<String>,
    #[serde(deserialize_with = "required_option")]
    package_sha256: Option<String>,
    #[serde(deserialize_with = "required_option")]
    decision_sha256: Option<String>,
    policy: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    version: String,
    custodian_id: String,
    custodian_pub_hex: String,
    run_id: String,
    peer_id: String,
    history_id: String,
    trust_sha256: String,
    policy_digest: String,
    enrollment_digest: String,
    config_sha256: String,
    config_generation: u64,
    peer_generation: u64,
    seq: u64,
    predecessor_digest: String,
    transition: String,
    request_id: String,
    request_digest: String,
    prior_state_sha256: String,
    new_state_sha256: String,
    prior_witness_head: WitnessHead,
    new_witness_head: WitnessHead,
    prior_accepted_head: AcceptedHead,
    new_accepted_head: AcceptedHead,
    round: u64,
    attempts_consumed: u64,
    #[serde(deserialize_with = "required_option")]
    pending_intent_digest: Option<String>,
    #[serde(deserialize_with = "required_option")]
    package_sha256: Option<String>,
    #[serde(deserialize_with = "required_option")]
    decision_sha256: Option<String>,
    #[serde(deserialize_with = "required_option")]
    reason_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    version: String,
    record: Record,
    record_digest: String,
    signature: String,
}

/// Every pin must come from the verifier, outside the supplied chain.
#[derive(Debug, clap::Args)]
pub struct CustodyPins {
    /// Independently obtained Ed25519 custodian public key (64 lowercase hex).
    #[arg(long)]
    pub custodian_key: String,
    #[arg(long)]
    pub custodian_id: String,
    #[arg(long)]
    pub run_id: String,
    #[arg(long)]
    pub peer_id: String,
    #[arg(long)]
    pub enrollment_digest: String,
    /// First receipt must match this independently retained sequence.
    #[arg(long)]
    pub retained_seq: u64,
    /// Domain-separated record digest of that retained receipt.
    #[arg(long)]
    pub retained_digest: String,
    /// Optional independently known terminal sequence; requires its digest.
    #[arg(long, requires = "expected_head_digest")]
    pub expected_head_seq: Option<u64>,
    /// Optional independently known terminal record digest; requires its sequence.
    #[arg(long, requires = "expected_head_seq")]
    pub expected_head_digest: Option<String>,
}

fn lower_hex(s: &str, n: usize, allow_zero: bool) -> bool {
    s.len() == n
        && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        && (allow_zero || s.bytes().any(|b| b != b'0'))
}

fn node_id(s: &str) -> bool {
    (1..=32).contains(&s.len())
        && s.as_bytes()[0].is_ascii_lowercase()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn digest(s: &str, allow_zero: bool, label: &str) -> Result<()> {
    need(
        lower_hex(s, 64, allow_zero),
        SHAPE,
        format!("invalid {label}"),
    )
}

fn optional_digest(s: &Option<String>, label: &str) -> Result<()> {
    if let Some(s) = s {
        digest(s, false, label)?;
    }
    Ok(())
}

// Every admitted string is restricted to ASCII IDs, lowercase hex or a
// closed enum. Thus Python ensure_ascii=True, separators=(",", ":"), and
// sort_keys=True produce exactly these compact, recursively sorted bytes.
fn canonical<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let v = serde_json::to_value(value).map_err(|e| VerifyError::new(SHAPE, e.to_string()))?;
    let mut raw = raw_json(&v)?;
    raw.pop(); // raw_json includes a trailing LF; v48 signing preimages do not.
    Ok(raw)
}

fn preimage<T: Serialize>(domain: &[u8], value: &T) -> Result<Vec<u8>> {
    let mut bytes = domain.to_vec();
    bytes.extend(canonical(value)?);
    Ok(bytes)
}

fn witness_shape(w: &WitnessHead) -> Result<()> {
    need(w.count <= MAX_EVENTS, SHAPE, "witness count exceeds bound")?;
    digest(&w.head, true, "witness head")?;
    digest(&w.checkpoint_digest, false, "witness checkpoint")?;
    digest(&w.envelope_sha256, false, "witness envelope")?;
    need(
        w.count != 0 || w.head == ZERO,
        SHAPE,
        "nonzero genesis witness head",
    )
}

fn accepted_shape(a: &AcceptedHead) -> Result<()> {
    need(
        a.count <= MAX_EVENTS && a.version <= i64::MAX as u64,
        SHAPE,
        "accepted head bounds",
    )?;
    digest(&a.head, true, "accepted head")?;
    digest(&a.policy, false, "accepted policy")?;
    if a.count == 0 {
        need(
            a.version == 0
                && a.head == ZERO
                && a.checkpoint_digest.is_none()
                && a.package_sha256.is_none()
                && a.decision_sha256.is_none(),
            SHAPE,
            "invalid genesis accepted head",
        )?;
    } else {
        need(
            a.version >= 1,
            SHAPE,
            "populated accepted head needs version",
        )?;
        for d in [&a.checkpoint_digest, &a.package_sha256, &a.decision_sha256] {
            need(
                d.as_deref().is_some_and(|s| lower_hex(s, 64, false)),
                SHAPE,
                "populated accepted head needs nonzero digest",
            )?;
        }
    }
    Ok(())
}

fn record_shape(r: &Record) -> Result<()> {
    need(
        r.version == RECORD_VERSION && node_id(&r.custodian_id) && node_id(&r.peer_id),
        SHAPE,
        "record version or node ID",
    )?;
    need(
        lower_hex(&r.history_id, 32, true),
        SHAPE,
        "invalid history_id",
    )?;
    for (s, label) in [
        (&r.custodian_pub_hex, "custodian key"),
        (&r.run_id, "run ID"),
        (&r.trust_sha256, "trust"),
        (&r.policy_digest, "policy"),
        (&r.enrollment_digest, "enrollment"),
        (&r.config_sha256, "config"),
        (&r.request_id, "request ID"),
        (&r.request_digest, "request digest"),
    ] {
        digest(s, false, label)?;
    }
    for (s, label) in [
        (&r.predecessor_digest, "predecessor"),
        (&r.prior_state_sha256, "prior state"),
        (&r.new_state_sha256, "new state"),
    ] {
        digest(s, true, label)?;
    }
    for (s, label) in [
        (&r.pending_intent_digest, "intent"),
        (&r.package_sha256, "package"),
        (&r.decision_sha256, "decision"),
        (&r.reason_sha256, "reason"),
    ] {
        optional_digest(s, label)?;
    }
    need(
        matches!(
            r.transition.as_str(),
            "enroll"
                | "witness_signed"
                | "reserve_attempt"
                | "intent"
                | "commit_complete"
                | "state_sync"
                | "disable"
                | "reenable"
        ),
        SHAPE,
        "invalid transition",
    )?;
    need(
        (1..=MAX_GENERATION).contains(&r.config_generation)
            && (1..=MAX_GENERATION).contains(&r.peer_generation)
            && (1..=MAX_SEQ).contains(&r.seq)
            && r.round <= 128
            && r.attempts_consumed <= 1024,
        SHAPE,
        "record numeric bounds",
    )?;
    need(
        if r.seq == 1 {
            r.transition == "enroll" && r.predecessor_digest == ZERO
        } else {
            r.transition != "enroll" && r.predecessor_digest != ZERO
        },
        SHAPE,
        "invalid genesis/predecessor",
    )?;
    witness_shape(&r.prior_witness_head)?;
    witness_shape(&r.new_witness_head)?;
    accepted_shape(&r.prior_accepted_head)?;
    accepted_shape(&r.new_accepted_head)?;
    // Verify within-record monotonic counters as well as the cross-record links.
    need(
        r.new_witness_head.count >= r.prior_witness_head.count
            && r.new_accepted_head.count >= r.prior_accepted_head.count
            && r.new_accepted_head.version >= r.prior_accepted_head.version,
        CHAIN,
        "record head regression",
    )?;
    need(
        canonical(r)?.len() <= MAX_RECORD_BYTES,
        SHAPE,
        "record too large",
    )
}

fn validate_pins(p: &CustodyPins) -> Result<()> {
    need(
        node_id(&p.custodian_id)
            && node_id(&p.peer_id)
            && [
                &p.custodian_key,
                &p.run_id,
                &p.enrollment_digest,
                &p.retained_digest,
            ]
            .iter()
            .all(|s| lower_hex(s, 64, false))
            && (1..=MAX_SEQ).contains(&p.retained_seq),
        PIN,
        "invalid independent pin",
    )?;
    match (p.expected_head_seq, p.expected_head_digest.as_deref()) {
        (None, None) => Ok(()),
        (Some(seq), Some(d)) => need(
            (p.retained_seq..=MAX_SEQ).contains(&seq) && lower_hex(d, 64, false),
            PIN,
            "invalid expected head pin",
        ),
        _ => Err(VerifyError::new(
            PIN,
            "terminal sequence and digest must be supplied together",
        )),
    }
}

fn verify_receipt(r: &Receipt, p: &CustodyPins, key: &[u8]) -> Result<()> {
    need(
        r.version == RECEIPT_VERSION
            && lower_hex(&r.record_digest, 64, false)
            && lower_hex(&r.signature, 128, true),
        SHAPE,
        "receipt version or encoding",
    )?;
    record_shape(&r.record)?;
    need(
        r.record.custodian_pub_hex == p.custodian_key
            && r.record.custodian_id == p.custodian_id
            && r.record.run_id == p.run_id
            && r.record.peer_id == p.peer_id
            && r.record.enrollment_digest == p.enrollment_digest,
        PIN,
        "receipt scope differs from independent pins",
    )?;
    need(
        canonical(r)?.len() <= MAX_RECEIPT_BYTES,
        SHAPE,
        "receipt too large",
    )?;
    need(
        sha256_hex(&preimage(RECORD_DOMAIN, &r.record)?) == r.record_digest,
        CHAIN,
        "record digest mismatch",
    )?;
    let body = json!({"version": r.version,"record": r.record,"record_digest":r.record_digest});
    let sig = hex::decode(&r.signature)
        .map_err(|_| VerifyError::new(SHAPE, "invalid signature encoding"))?;
    verify_ed25519(key, &preimage(RECEIPT_DOMAIN, &body)?, &sig)
        .map_err(|_| VerifyError::new(AUTH, "custodian receipt signature invalid"))
}

fn check_step(prev: &Receipt, next: &Receipt) -> Result<()> {
    let a = &prev.record;
    let b = &next.record;
    need(
        b.seq == a.seq + 1 && b.predecessor_digest == prev.record_digest,
        CHAIN,
        "broken or noncontiguous predecessor",
    )?;
    need(
        b.history_id == a.history_id
            && b.trust_sha256 == a.trust_sha256
            && b.policy_digest == a.policy_digest
            && b.config_sha256 == a.config_sha256
            && b.config_generation == a.config_generation,
        CHAIN,
        "record scope changed",
    )?;
    need(
        b.peer_generation >= a.peer_generation
            && b.round >= a.round
            && b.attempts_consumed >= a.attempts_consumed
            && b.prior_witness_head == a.new_witness_head
            && b.prior_accepted_head == a.new_accepted_head
            && b.prior_state_sha256 == a.new_state_sha256,
        CHAIN,
        "record continuity regression",
    )
}

/// Verify a JSON array containing the pinned receipt and up to 64 consecutive
/// extension receipts. Duplicate fields and unrecognized schema versions fail
/// closed. This API performs no network access and writes no retained state.
pub fn verify_custody_chain(path: &Path, pins: &CustodyPins) -> Result<Value> {
    validate_pins(pins)?;
    let raw = crate::files::read_bounded(path, MAX_CHAIN_BYTES, false)
        .map_err(|e| VerifyError::new("ERR_CUSTODY_INPUT", e.to_string()))?;
    let receipts: Vec<Receipt> =
        serde_json::from_slice(&raw).map_err(|e| VerifyError::new(SHAPE, e.to_string()))?;
    authenticate(&receipts, pins)
}

fn authenticate(receipts: &[Receipt], pins: &CustodyPins) -> Result<Value> {
    need(
        (1..=MAX_RECEIPTS).contains(&receipts.len()),
        SHAPE,
        "receipt count outside 1..=65",
    )?;
    let first = &receipts[0];
    let last = receipts.last().unwrap();
    need(
        first.record.seq == pins.retained_seq && first.record_digest == pins.retained_digest,
        PIN,
        "first receipt does not match retained anchor",
    )?;
    if let (Some(seq), Some(d)) = (pins.expected_head_seq, pins.expected_head_digest.as_deref()) {
        need(
            last.record.seq == seq && last.record_digest == d,
            PIN,
            "terminal receipt does not match expected head",
        )?;
    }
    let key = hex::decode(&pins.custodian_key)
        .map_err(|_| VerifyError::new(PIN, "invalid custodian key"))?;
    let mut requests = HashSet::new();
    for (i, r) in receipts.iter().enumerate() {
        verify_receipt(r, pins, &key)?;
        need(
            requests.insert(&r.record.request_id),
            CHAIN,
            "duplicate request ID in supplied chain",
        )?;
        if i > 0 {
            check_step(&receipts[i - 1], r)?;
        }
    }
    Ok(json!({
        "receipt_format": RECEIPT_VERSION,
        "custody_chain_verified": true,
        "retained_anchor_matched": true,
        "retained_seq": pins.retained_seq,
        "retained_record_digest": pins.retained_digest,
        "head_seq": last.record.seq,
        "head_record_digest": last.record_digest,
        "receipts_verified": receipts.len(),
        "extension_steps": receipts.len()-1,
        "expected_head_matched": pins.expected_head_seq.is_some(),
        "custodian_id": pins.custodian_id,
        "run_id": pins.run_id,
        "peer_id": pins.peer_id,
        "enrollment_digest": pins.enrollment_digest,
        "history_id": last.record.history_id,
        "witness_head": last.record.new_witness_head,
        "accepted_head": last.record.new_accepted_head,
        "latest_head_proven": false,
        "live_freshness_verified": false,
        "transition_semantics_verified": false,
        "independence_proven": false,
        "rollback_against_joint_compromise": false,
        "execution_verified": false,
        "historical_execution_verified": false,
        "exact_execution_time_verified": false,
        "history_complete": false,
        "global_non_equivocation": false,
        "bitcoin_finality_verified": false,
        "operational_authority": false,
        "local_execution_authorized": false,
        "retained_state_modified": false
    }))
}
