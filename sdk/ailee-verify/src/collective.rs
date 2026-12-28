//! Read-only collective-interchange/1. All trust inputs come from the recipient.
mod native;
use ailee_verify::{
    crypto::sha256_hex as sha,
    error::{need, Result, VerifyError},
    files::read_bounded,
};
use aws_lc_rs::signature::{ParsedPublicKey as VerifyingKey, ECDSA_P256_SHA256_FIXED};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

const MAGIC: &[u8] = b"AILEE-COLLECTIVE\x01";
const CONTROL: usize = 8192;
const FRAME: usize = 1_400_000;
const MAX: u64 = i64::MAX as u64;
const VBYTES: u64 = 234;

#[derive(clap::Args)]
pub struct Verify {
    #[arg(long)]
    plan: PathBuf,
    #[arg(long)]
    package: PathBuf,
    #[arg(long)]
    policy_pin: String,
    #[arg(long)]
    commitment_pin: String,
    #[arg(long)]
    review_pin: String,
    /// Optional SHA-256 of the exact package, mandatory for peer receipts.
    #[arg(long)]
    package_pin: Option<String>,
    /// Optional isolated three-header carrier proof, with a separately selected regtest tip.
    #[arg(long, requires = "trusted_regtest_tip")]
    regtest_proof: Option<PathBuf>,
    #[arg(long, requires = "regtest_proof")]
    trusted_regtest_tip: Option<String>,
}

fn invalid() -> VerifyError {
    VerifyError::new(
        "ERR_COLLECTIVE",
        "invalid or unsupported collective evidence",
    )
}
fn check(ok: bool, what: &str) -> Result<()> {
    need(ok, "ERR_COLLECTIVE", what)
}
fn read(path: &Path, cap: usize) -> Result<Vec<u8>> {
    check(cfg!(unix), "requires Unix no-follow file opens")?;
    let absolute = std::env::current_dir().map_err(|_| invalid())?.join(path);
    read_bounded(&absolute, cap as u64, true).map_err(|_| invalid())
}
fn lower(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn pin(s: &str) -> bool {
    lower(s, 64) && s.bytes().any(|b| b != b'0')
}
fn part<'a>(rest: &mut &'a [u8], cap: usize) -> Result<&'a [u8]> {
    let (prefix, body) = rest.split_at_checked(4).ok_or_else(invalid)?;
    let len = u32::from_be_bytes(prefix.try_into().map_err(|_| invalid())?) as usize;
    check((1..=cap).contains(&len), "field length")?;
    let (data, tail) = body.split_at_checked(len).ok_or_else(invalid)?;
    *rest = tail;
    Ok(data)
}

// All legal strings are unescaped printable ASCII. Sorted re-encoding rejects
// duplicate keys at any depth, alternate numerics, and ambiguous wire bytes.
fn document(raw: &[u8], native: bool) -> Result<Value> {
    check(raw.is_ascii() && !raw.contains(&b'\\'), "character set")?;
    let value: Value = serde_json::from_slice(raw).map_err(|_| invalid())?;
    let canonical = serde_json::to_vec(&value).map_err(|_| invalid())?;
    let mut quoted = false;
    let bytes = raw.iter().copied().filter(|b| {
        if *b == b'"' {
            quoted = !quoted;
        }
        !native || quoted || !b.is_ascii_whitespace()
    });
    check(
        value.is_object() && bytes.eq(canonical),
        "noncanonical JSON",
    )?;
    Ok(value)
}
fn control(rest: &mut &[u8]) -> Result<Value> {
    document(part(rest, CONTROL)?, false)
}
fn domain(role: &str, value: &Value) -> Vec<u8> {
    format!("collective-lab/1/{role}\0{value}").into_bytes()
}
fn digest(role: &str, value: &Value) -> String {
    sha(&domain(role, value))
}
fn authenticate(key: &VerifyingKey, s: &str, role: &str, body: &Value) -> Result<()> {
    check(lower(s, 128), "signature encoding")?;
    // SEC 2 secp256r1 order divided by two, rounded down. The fixed-width
    // lowercase hex check above makes lexicographic comparison exact.
    const HALF_ORDER: &str = "7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8";
    let sig = hex::decode(s).map_err(|_| invalid())?;
    check(
        &s[64..] <= HALF_ORDER && key.verify_sig(&domain(role, body), &sig).is_ok(),
        "P-256 signature",
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    round_id: String,
    generation: u64,
    roster: Vec<Member>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Member {
    key: String,
    member: String,
    scope: String,
    raw_pin: String,
    meta_pin: String,
    sequence: u64,
    previous: String,
    max_age: u64,
    max_count: u64,
    max_fee: u64,
    max_rate: u64,
}
fn policy(args: &Verify) -> Result<(Plan, Vec<VerifyingKey>)> {
    let v = document(&read(&args.plan, CONTROL)?, false)?;
    check(
        [&args.policy_pin, &args.commitment_pin, &args.review_pin]
            .iter()
            .all(|x| pin(x))
            && digest("policy", &v) == args.policy_pin,
        "policy pin",
    )?;
    // Serde also accepts positional structs. Require named rows on the wire.
    let rows = v["roster"].as_array().ok_or_else(invalid)?;
    check(
        (1..=4).contains(&rows.len()) && rows.iter().all(Value::is_object),
        "roster",
    )?;
    let plan: Plan = serde_json::from_value(v).map_err(|_| invalid())?;
    check(
        pin(&plan.round_id) && (1..=MAX).contains(&plan.generation),
        "round",
    )?;
    let mut keys = vec![];
    for (i, p) in plan.roster.iter().enumerate() {
        let name = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
        check(
            (1..=64).contains(&p.member.len())
                && name(p.member.as_bytes()[0])
                && p.member.bytes().all(|b| name(b) || b"_.-".contains(&b))
                && pin(&p.scope)
                && pin(&p.raw_pin)
                && pin(&p.meta_pin)
                && (1..=MAX).contains(&p.sequence)
                && lower(&p.previous, 64)
                && (p.sequence == 1) == !pin(&p.previous)
                && (1..=300).contains(&p.max_age)
                && (1..=8).contains(&p.max_count)
                && (1..=5000).contains(&p.max_fee)
                && (1..=20000).contains(&p.max_rate)
                && lower(&p.key, 66)
                && matches!(&p.key[..2], "02" | "03"),
            "member policy",
        )?;
        check(
            plan.roster[..i].iter().all(|q| {
                q.member < p.member
                    && q.scope != p.scope
                    && q.key != p.key
                    && q.raw_pin != p.raw_pin
                    && q.meta_pin != p.meta_pin
            }),
            "duplicate or unordered member",
        )?;
        keys.push(
            VerifyingKey::new(
                &ECDSA_P256_SHA256_FIXED,
                &hex::decode(&p.key).map_err(|_| invalid())?,
            )
            .map_err(|_| invalid())?,
        );
    }
    Ok((plan, keys))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Terms {
    commitment: String,
    candidate: String,
    nonce: String,
    view: String,
    slot: String,
    issued: u64,
    expiry: u64,
    generation: u64,
    rate: u64,
    ceiling: u64,
}
fn consent(args: &Verify, plan: &Plan, keys: &[VerifyingKey], h: Value) -> Result<(Terms, u64)> {
    let body = &h["terms"];
    let approvals = h["approvals"].as_array().ok_or_else(invalid)?;
    check(
        h.as_object().is_some_and(|o| o.len() == 2)
            && body.is_object()
            && approvals.len() == keys.len()
            && digest("portable-review", body) == args.review_pin,
        "review",
    )?;
    let t: Terms = serde_json::from_value(body.clone()).map_err(|_| invalid())?;
    check(
        t.commitment == args.commitment_pin
            && t.generation == plan.generation
            && [&t.candidate, &t.nonce, &t.view, &t.slot]
                .iter()
                .all(|x| pin(x))
            && (1..=MAX - 60).contains(&t.issued)
            && (t.issued + 1..=t.issued + 60).contains(&t.expiry)
            && plan
                .roster
                .iter()
                .all(|p| (1..=p.max_rate).contains(&t.rate) && t.ceiling <= p.max_fee),
        "signed limits",
    )?;
    // At most 20,000 msat/vB and four shares. No floating point or unchecked large products.
    let total = (VBYTES * t.rate).div_ceil(1000);
    check(total <= t.ceiling, "fee ceiling")?;
    for (k, s) in keys.iter().zip(approvals) {
        authenticate(k, s.as_str().ok_or_else(invalid)?, "consent", body)?;
    }
    Ok((t, total))
}

fn membership(
    args: &Verify,
    plan: &Plan,
    manifest: Value,
    bodies: &[Value],
    proofs: &[Value],
) -> Result<()> {
    let n = bodies.len();
    let mut level: Vec<_> = bodies
        .iter()
        .enumerate()
        .map(|(i, b)| digest("leaf", &json!([i, b])))
        .collect();
    level.extend((n..n.next_power_of_two()).map(|i| digest("empty", &json!(i))));
    let mut paths = vec![Vec::new(); n];
    let mut depth = 0;
    while level.len() > 1 {
        for (i, path) in paths.iter_mut().enumerate() {
            path.push(level[(i >> depth) ^ 1].clone());
        }
        level = level
            .chunks_exact(2)
            .map(|pair| digest("node", &json!(pair)))
            .collect();
        depth += 1;
    }
    let expected = json!({"profile":"collective-lab/1","network":"simulation","minimum":3,
            "policy":args.policy_pin,"round":plan.round_id,"generation":plan.generation,
            "count":n,"root":level[0]});
    check(
        manifest == expected && digest("manifest", &expected) == args.commitment_pin,
        "manifest commitment",
    )?;
    for (i, proof) in proofs.iter().enumerate() {
        check(
            *proof
                == json!({"index":i,"member":plan.roster[i].member,"commitment":args.commitment_pin,
                         "siblings":paths[i]}),
            "ordered inclusion path",
        )?;
    }
    Ok(())
}

pub fn verify(args: Verify) -> Result<Value> {
    let (plan, keys) = policy(&args)?;
    let raw = read(&args.package, MAGIC.len() + 4 + CONTROL + FRAME)?;
    if let Some(d) = &args.package_pin {
        check(pin(d) && sha(&raw) == *d, "package pin")?;
    }
    let mut rest = raw.strip_prefix(MAGIC).ok_or_else(invalid)?;
    let (t, total) = consent(&args, &plan, &keys, control(&mut rest)?)?;
    check(rest.len() <= FRAME, "frame")?;
    let manifest = control(&mut rest)?;
    let (mut bodies, mut proofs) = (vec![], vec![]);
    let (mut payloads, mut roots, mut selections) =
        (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    let mut records = 0;
    let mut shares = json!({});
    let n = keys.len() as u64;
    for (i, (p, key)) in plan.roster.iter().zip(&keys).enumerate() {
        let sample = part(&mut rest, 262144)?;
        let meta = part(&mut rest, 65536)?;
        let offer = control(&mut rest)?;
        let signature = offer["signature"].as_str().ok_or_else(invalid)?;
        let history = native::replay(p, sample, meta, &mut payloads)?;
        let body = json!({"member":p.member,"scope":p.scope,"sequence":p.sequence,"previous":p.previous,
                    "generation":plan.generation,"round":plan.round_id,"sample":p.raw_pin,"snapshot":p.meta_pin,
                    "count":history.count,"age":history.age,"root":history.root,"selection":history.selection});
        check(
            offer == json!({"body":body,"signature":signature})
                && roots.insert(history.root)
                && selections.insert(history.selection),
            "signed history",
        )?;
        authenticate(key, signature, "offer", &body)?;
        bodies.push(body);
        proofs.push(control(&mut rest)?);
        records += history.count;
        shares[&p.member] = json!(total / n + u64::from((i as u64) < total % n));
    }
    check(rest.is_empty(), "trailing bytes")?;
    membership(&args, &plan, manifest, &bodies, &proofs)?;
    let mut result = json!({"profile":"collective-interchange/1","commitment":t.commitment,
        "policy_pin":args.policy_pin,"review_pin":args.review_pin,"scoped_records":records,
        "unique_payloads":payloads.len(),"estimated_carrier_vbytes":VBYTES,
        "modeled_rate_msat_per_vbyte":t.rate,"modeled_total_sat":total,"modeled_separate_sat":total*n,
        "modeled_savings_sat":total*(n-1),"modeled_fee_ceiling_sat":t.ceiling,
        "modeled_shares_sat":shares,"modeled_cost_per_unique_payload":{"numerator_sat":total,"denominator":payloads.len()},
        "signature_consent_verified":true,"immutable_prefix_replay_verified":true,
        "operational_authority":false,"bitcoin_inclusion_verified":false,"freshness_verified":false,
        "independent_administration_verified":false,"execution_verified":false,"broadcast":false,"mainnet_anchored":false,"bitcoin_finality_verified":false});
    if let (Some(path), Some(tip)) = (&args.regtest_proof, &args.trusted_regtest_tip) {
        result["regtest"] = regtest(path, tip, &t.commitment)?;
        result["bitcoin_inclusion_verified"] = json!(true);
    }
    Ok(result)
}

// Intentionally narrow. The recipient selects a regtest tip independently.
// This checks txid-bound inclusion only, never witness bytes, fees or freshness.
fn regtest(path: &Path, tip: &str, commitment: &str) -> Result<Value> {
    use ailee_verify::bitcoin::{double_sha256, verify_bitcoin_anchor_with_trusted_tip};
    let d = document(&read(path, CONTROL)?, false)?;
    let headers = d["headers_hex"].as_array().ok_or_else(invalid)?;
    let tx = d["anchor_tx_hex"].as_str().ok_or_else(invalid)?;
    check(
        pin(tip)
            && headers.len() == 3
            && lower(tx, tx.len())
            && d == json!({
                "headers_hex":headers,"anchor_tx_hex":tx,"commitment_hex":commitment,
                "anchor_header_index":0,"tx_index":0,"merkle_branch_hex":[],"required_confirmations":3
            }),
        "regtest profile",
    )?;
    for h in headers {
        let h = h.as_str().ok_or_else(invalid)?;
        check(
            lower(h, 160) && &h[144..152] == "ffff7f20",
            "regtest target",
        )?;
    }
    let mut hash = double_sha256(
        &hex::decode(headers[2].as_str().ok_or_else(invalid)?).map_err(|_| invalid())?,
    );
    hash.reverse();
    check(hex::encode(hash) == tip, "regtest tip")?;
    let mut report = verify_bitcoin_anchor_with_trusted_tip(&d, None, 3)?;
    report["trusted_regtest_tip"] = json!(tip);
    Ok(report)
}
