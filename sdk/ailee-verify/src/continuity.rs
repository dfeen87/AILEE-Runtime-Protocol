//! Finite offline association. Only the signed Ignite predecessor is a causal edge.
//! Re-selection of a recipient tip never edits the committed historical inputs.
use crate::{
    economy, ignite, ignite_graph, web_io,
    web_observation::{self, lower_digest},
};
use ailee_verify::{
    crypto::{raw_json, sha256_hex},
    error::{need, Result, VerifyError},
    files::read_bounded,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use clap::Args;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

mod chain;
const VERSION: &str = "ailee-continuity/1";
const ERR: &str = "ERR_CONTINUITY";

#[derive(Args)]
pub struct Verify {
    /// One bounded canonical envelope. No URLs are fetched.
    #[arg(long)]
    evidence: PathBuf,
    /// Separate recipient approvals and selected tip. Never take these from the sender.
    #[arg(long)]
    policy: PathBuf,
    /// Recipient evaluation instant in Unix seconds. No implicit wall clock.
    #[arg(long)]
    at: u64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Evidence {
    version: String,
    // Nested legacy records are replayed under their original closed types below.
    site: Value,
    feed: Value,
    status: Value,
    beacons: [String; 2],
    tips: [Value; 2],
    proof: chain::Proof,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    version: String,
    evidence_id: String,
    site_body_sha256: String,
    source_commit: String,
    provider: String,
    ignite: [Value; 2],
    checkpoint: chain::Tip,
    observed: chain::Tip,
    selected: chain::Tip,
    commitment_hex: String,
    txid: String,
    minimum_confirmations: u64,
    max_status_age: u64,
    max_capture_age: u64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Status {
    version: String,
    generated_at: u64,
    source_commit: String,
    public_feed_sha256: String,
    active_provider_listings: u64,
    active_request_listings: u64,
    expired_or_opted_out: u64,
    independent_administration_verified: bool,
    funding_verified: bool,
    work_authorized: bool,
}

fn err(reason: &'static str) -> VerifyError {
    VerifyError::new(ERR, format!("continuity: {reason}"))
}

// Whole-file comparison also catches duplicate keys in legacy subobjects
// temporarily represented as Value. Never pass a normalized duplicate onward.
fn load<T: DeserializeOwned + Serialize>(path: &Path, limit: u64) -> Result<(T, Vec<u8>)> {
    let bytes = read_bounded(path, limit, false).map_err(|_| err("missing or oversized input"))?;
    let record: T =
        web_io::named(&bytes).ok_or_else(|| err("invalid schema or incomplete input"))?;
    let value = serde_json::to_value(&record).map_err(|_| err("invalid schema"))?;
    need(
        raw_json(&value)? == bytes,
        ERR,
        "continuity: noncanonical input",
    )?;
    Ok((record, bytes))
}

fn snapshot(
    v: &Value,
    url: &str,
    media: &str,
    limit: usize,
) -> Result<web_observation::WebCapture> {
    let raw = raw_json(v)?;
    need(raw.len() <= limit, ERR, "snapshot too large")?;
    let checked = web_observation::snapshot_bytes(&raw, None)?;
    let o = &checked.report()["observation"];
    need(
        o["url"] == url
            && o["status_code"] == 200
            && o["media_type"].as_str().and_then(|s| s.split(';').next()) == Some(media),
        ERR,
        "unexpected capture",
    )?;
    Ok(checked)
}

fn timestamp(o: &Value) -> Result<u64> {
    o["observed_at_unix_seconds"]
        .as_u64()
        .ok_or_else(|| err("missing capture time"))
}

fn site(e: &Evidence, p: &Policy) -> Result<(Value, u64)> {
    let o = &e.site;
    let digest = web_observation::retained_claim(&raw_json(o)?)?;
    need(
        o["url"] == "https://calintio.com/"
            && o["status_code"] == 200
            && o["body_bytes"].as_u64().is_some_and(|n| n > 0)
            && o["body_sha256"] == p.site_body_sha256,
        ERR,
        "site pin mismatch",
    )?;
    let time = timestamp(o)?;
    Ok((
        json!({"url":o["url"],"body_sha256":p.site_body_sha256,
        "body_bytes":o["body_bytes"],"observation_sha256":digest,"observed_at":time,
        "body_rehashed":false,"live_https_peer_authenticated":false}),
        time,
    ))
}

fn heartbeat(e: &Evidence, p: &Policy) -> Result<Value> {
    let replay = |i: usize| -> Result<Value> {
        let raw = STANDARD
            .decode(&e.beacons[i])
            .map_err(|_| err("beacon encoding"))?;
        need(
            STANDARD.encode(&raw) == e.beacons[i],
            ERR,
            "beacon encoding",
        )?;
        let report = ignite::pinned_bytes(&raw, &raw_json(&p.ignite[i])?)?;
        need(
            report["publisher_key"] != p.provider,
            ERR,
            "overlapping issuer roles",
        )?;
        Ok(report)
    };
    let a = replay(0)?;
    let b = replay(1)?;
    ignite_graph::verify_pair(&a, &b)?;
    let run = |v: &Value| v["record"]["context"]["run_number"].as_u64();
    need(
        run(&a).and_then(|n| n.checked_add(1)) == run(&b),
        ERR,
        "nonconsecutive runs",
    )?;
    Ok(
        json!({"runs":[run(&a),run(&b)],"records":[a["record_sha256"],b["record_sha256"]],
        "heartbeat_sha256":[a["record"]["heartbeat_sha256"],b["record"]["heartbeat_sha256"]],
        "qualification_sha256":[a["record"]["qualification_sha256"],b["record"]["qualification_sha256"]],
        "synthetic":a["synthetic"],"predecessor_verified":true,"signatures_verified":true,
        "latest_run_verified":false,"github_attestation_verified":false,"association_signed_by_ci":false}),
    )
}

struct Review {
    at: u64,
    holds: Vec<&'static str>,
}
impl Review {
    fn time(&mut self, time: u64, max: u64, future: &'static str, stale: &'static str) {
        match self.at.checked_sub(time) {
            None => self.holds.push(future),
            Some(age) if age > max => self.holds.push(stale),
            _ => {}
        }
    }
}

fn directory(e: &Evidence, p: &Policy, review: &mut Review) -> Result<(Value, [u64; 2])> {
    let feed = snapshot(
        &e.feed,
        "https://dfeen87.github.io/AILEE-Service-Directory/feed.json",
        "application/json",
        65536,
    )
    .map_err(|_| err("directory feed snapshot or digest"))?;
    let status = snapshot(
        &e.status,
        "https://dfeen87.github.io/AILEE-Service-Directory/status.json",
        "application/json",
        8192,
    )
    .map_err(|_| err("directory status snapshot or digest"))?;
    let f = timestamp(&e.feed["observation"])?;
    let s = timestamp(&e.status["observation"])?;
    let (bytes, digest) = feed.content();
    let (metadata, status_hash) = status.content();
    let st: Status = web_io::named(metadata).ok_or_else(|| err("directory status schema"))?;
    need(
        st.public_feed_sha256 == digest,
        ERR,
        "directory publication digest mismatch",
    )?;
    need(
        st.generated_at <= s.min(f),
        ERR,
        "directory status postdates observation",
    )?;
    need(
        st.version == "ailee-directory-status/1"
            && st.source_commit.len() == 40
            && st
                .source_commit
                .bytes()
                .all(|c| matches!(c,b'0'..=b'9'|b'a'..=b'f'))
            && st.source_commit != "0".repeat(40)
            && st.source_commit == p.source_commit
            && st.active_provider_listings == 1
            && st.active_request_listings == 0
            && !st.funding_verified
            && !st.work_authorized
            && !st.independent_administration_verified,
        ERR,
        "directory status mismatch",
    )?;
    let (issued, expires) = economy::verify_directory_provider(bytes, &p.provider, st.generated_at)
        .map_err(|_| err("directory listing or approval"))?;
    let before = review.holds.len();
    review.time(f, p.max_capture_age, "future_feed", "stale_feed");
    review.time(
        s,
        p.max_capture_age,
        "future_status_capture",
        "stale_status_capture",
    );
    review.time(
        st.generated_at,
        p.max_status_age,
        "future_status",
        "stale_status",
    );
    if review.at < issued {
        review.holds.push("future_listing");
    }
    if review.at >= expires {
        review.holds.push("expired_listing");
    }
    Ok((
        json!({"feed_sha256":digest,"status_sha256":status_hash,"source_commit":p.source_commit,
        "feed_observation_sha256":e.feed["observation_sha256"],"status_observation_sha256":e.status["observation_sha256"],
        "feed_observed_at":f,"status_observed_at":s,"generated_at":st.generated_at,
        "issued_at":issued,"expires_at":expires,"signature_verified":true,"status_signed":false,
        "publisher_omissions_verified":false,"source_provenance_verified":false,"fresh":review.holds.len()==before}),
        [f, s],
    ))
}

pub fn verify(args: Verify) -> Result<Value> {
    let (p, pins) = load::<Policy>(&args.policy, 16384)?;
    let (e, raw) = load::<Evidence>(&args.evidence, 524288)?;
    need(
        e.version == VERSION
            && p.version == "ailee-continuity-policy/1"
            && args.at > 0
            && (1..=86400).contains(&p.max_status_age)
            && (1..=3600).contains(&p.max_capture_age)
            && lower_digest(&p.provider)
            && lower_digest(&p.evidence_id),
        ERR,
        "continuity: policy or version",
    )?;
    let id = ignite::digest(VERSION, &raw);
    need(
        id == p.evidence_id,
        ERR,
        "continuity: evidence pin mismatch",
    )?;
    let heartbeat =
        heartbeat(&e, &p).map_err(|_| err("heartbeat signature, role or predecessor"))?;
    let mut review = Review {
        at: args.at,
        holds: Vec::new(),
    };
    let (site, home) = site(&e, &p).map_err(|_| err("site observation or digest"))?;
    review.time(home, p.max_capture_age, "future_site", "stale_site");
    let (directory, [f, s]) = directory(&e, &p, &mut review)?;
    let (bitcoin, [t, u]) = chain::replay(&e, &p, &mut review)?;
    let mut times = [home, f, s, t, u];
    times.sort_unstable();
    Ok(json!({
        "version":"ailee-continuity-report/1","evidence_id":id,"evidence_sha256":sha256_hex(&raw),
        "policy_sha256":sha256_hex(&pins),"evaluated_at":args.at,
        "max_status_age":p.max_status_age,"max_capture_age":p.max_capture_age,
        "eligible":review.holds.is_empty(),"holds":review.holds,
        "scope":"offline_comparison_under_supplied_pins_and_time",
        "site":site,"directory":directory,"heartbeat":heartbeat,"bitcoin":bitcoin,
        "observation_span_seconds":times[4]-times[0],
        "simultaneity_verified":false,"historical_capture_authenticated":false,
        "publisher_identity_verified":false,"historical_time_verified":false,
        "pin_source_independence_verified":false,"independent_administration_verified":false,
        "physical_execution_verified":false,"elapsed_time_verified":false,
        "bitcoin_finality_verified":false,"continuity_anchored":false,
        "funding_verified":false,"settlement_verified":false,"operational_authority":false,
        "work_authorized":false,"earned_sat":0
    }))
}
