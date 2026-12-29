//! Ignite CI provenance. The recipient's key and run policy never come from
//! the transport. No signing key is loaded, persisted or exported.
use crate::{web_io, web_observation::lower_digest};
use ailee_verify::{
    crypto::{sha256_hex, verify_ed25519},
    error::{need, Result, VerifyError},
    files::read_bounded,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use clap::Args;
use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    fs,
    path::{Path, PathBuf},
};

const ERR: &str = "ERR_IGNITE";
const VERSION: &str = "ailee-ignite-beacon/1";
const MAX: u64 = 128 * 1024;
const HEARTBEAT: u64 = 4096;
const QUALIFICATION: u64 = 64 * 1024;

fn err(msg: &'static str) -> VerifyError {
    VerifyError::new(ERR, msg)
}
pub(super) fn read(path: &Path, max: u64) -> Result<Vec<u8>> {
    read_bounded(path, max, false).map_err(|_| err("expected bounded regular evidence file"))
}
pub(super) fn encode(v: &impl Serialize) -> Result<Vec<u8>> {
    serde_json::to_vec(v).map_err(|_| err("invalid record encoding"))
}
pub(super) fn digest(version: &str, raw: &[u8]) -> String {
    sha256_hex(&[version.as_bytes(), b"\0", raw].concat())
}
fn hex_field(s: &str, n: usize) -> bool {
    s.len() == n && s.bytes().all(|b| matches!(b,b'0'..=b'9'|b'a'..=b'f'))
}

#[derive(Args)]
pub struct Export {
    /// Explicit test-only coordinates. Omit to require the trusted Actions job.
    #[arg(long)]
    fixture_context: Option<PathBuf>,
    #[arg(long)]
    heartbeat: PathBuf,
    #[arg(long)]
    qualification: PathBuf,
    /// Existing, private staging directory. The run and attempt determine the new filename.
    #[arg(long)]
    directory: PathBuf,
}
#[derive(Args)]
pub struct Verify {
    #[arg(long)]
    beacon: PathBuf,
    /// Independently obtained job key, coordinates and expected record commitment.
    #[arg(long)]
    pin: PathBuf,
}

#[derive(Serialize, Deserialize, PartialEq, Clone)]
#[serde(deny_unknown_fields)]
struct Context {
    repository: String,
    repository_id: u64,
    owner_id: u64,
    workflow: String,
    git_ref: String,
    commit: String,
    event: String,
    run_id: u64,
    run_number: u64,
    attempt: u64,
    build: String,
    heartbeat: String,
    promotion_check: String,
    site_sha256: String,
    predecessor_sha256: Option<String>,
}
impl Context {
    fn from_job() -> Result<Self> {
        let env = |name: &str| {
            std::env::var(name).map_err(|_| err("required job environment unavailable"))
        };
        let number = |name| {
            env(name)?
                .parse::<u64>()
                .map_err(|_| err("invalid job number"))
        };
        let repository = env("GITHUB_REPOSITORY")?;
        let commit = env("GITHUB_SHA")?;
        let workflow = ".github/workflows/ci.yml";
        let git_ref = env("GITHUB_REF")?;
        let event = env("GITHUB_EVENT_NAME")?;
        let run_number = number("GITHUB_RUN_NUMBER")?;
        need(
            env("GITHUB_ACTIONS")? == "true"
                && env("GITHUB_JOB")? == "ignite-evidence"
                && env("GITHUB_WORKFLOW_SHA")? == commit
                && event != "synthetic"
                && env("GITHUB_WORKFLOW_REF")? == format!("{repository}/{workflow}@{git_ref}"),
            ERR,
            "unexpected job or workflow revision",
        )?;
        // A manually retained checkpoint must target this exact run number.
        // A stale setting fails closed instead of silently creating a fork.
        let prior = env("IGNITE_PREDECESSOR")?;
        let predecessor_sha256 = if prior.is_empty() {
            None
        } else {
            let (target, hash) = prior
                .split_once(':')
                .ok_or_else(|| err("expected RUN_NUMBER:SHA256"))?;
            need(
                target == run_number.to_string(),
                ERR,
                "stale predecessor setting",
            )?;
            Some(hash.to_owned())
        };
        Ok(Self {
            repository,
            repository_id: number("GITHUB_REPOSITORY_ID")?,
            owner_id: number("GITHUB_REPOSITORY_OWNER_ID")?,
            workflow: workflow.into(),
            git_ref,
            commit,
            event,
            run_id: number("GITHUB_RUN_ID")?,
            run_number,
            attempt: number("GITHUB_RUN_ATTEMPT")?,
            build: env("IGNITE_BUILD")?,
            heartbeat: env("IGNITE_HEARTBEAT")?,
            promotion_check: env("IGNITE_PROMOTION")?,
            site_sha256: env("IGNITE_SITE")?,
            predecessor_sha256,
        })
    }

    fn check(&self) -> Result<()> {
        let publisher = match self.event.as_str() {
            "synthetic" => {
                self.repository == "fixture/ignite" && self.repository_id == 0 && self.owner_id == 0
            }
            "push" | "schedule" | "workflow_dispatch" => {
                self.repository == "dfeen87/AILEE-Runtime-Protocol"
                    && self.repository_id == 1112431576
                    && self.owner_id == 158860247
            }
            _ => false,
        };
        need(
            publisher
                && self.workflow == ".github/workflows/ci.yml"
                && self.git_ref == "refs/heads/main",
            ERR,
            "unauthorized repository, event, ref or workflow",
        )?;
        need(
            hex_field(&self.commit, 40)
                && !self.commit.bytes().all(|b| b == b'0')
                && self.run_id > 0
                && self.run_number > 0
                && self.attempt > 0
                && lower_digest(&self.site_sha256)
                && self.predecessor_sha256.as_deref().is_none_or(lower_digest),
            ERR,
            "invalid workflow coordinates or digest",
        )?;
        need(
            [&self.build, &self.heartbeat, &self.promotion_check]
                .iter()
                .all(|v| v.as_str() == "success"),
            ERR,
            "required jobs must all succeed",
        )
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pin {
    version: String,
    context: Context,
    record_sha256: String,
    public_key: String,
}
#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Record {
    version: String,
    context: Context,
    heartbeat_sha256: String,
    qualification_sha256: String,
    snapshot_sha256: String,
    regtest_report_sha256: String,
    final_tick_root: String,
    ticks: u32,
    epochs: u32,
    controls_accepted: u32,
    mutations_rejected: u32,
    regtest_passed: u32,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    record: Record,
    signature: String,
    heartbeat_base64: String,
    qualification_base64: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Heartbeat {
    verified: bool,
    ticks_executed: u32,
    epochs_completed_in_run: u32,
    final_epoch_id: u32,
    total_completed_epochs: u32,
    rollover_ticks: Vec<u32>,
    genesis_root: String,
    final_state_root: String,
    final_local_anchor_commitment: String,
}

fn hash_field(value: &Value) -> Result<String> {
    value
        .as_str()
        .filter(|s| lower_digest(s))
        .map(str::to_owned)
        .ok_or_else(|| err("invalid artifact digest"))
}

fn fields(v: &Value, names: &str) -> bool {
    v.as_object().is_some_and(|o| {
        o.len() == names.split_whitespace().count()
            && names.split_whitespace().all(|name| o.contains_key(name))
    })
}

// The H.5 producer uses sorted compact ASCII JSON and a final LF. Requiring
// the same bytes rejects duplicate keys even in nested ancillary fields.
fn derive(c: Context, h: &[u8], q: &[u8]) -> Result<Record> {
    c.check()?;
    need(
        h.len() <= HEARTBEAT as usize && q.len() <= QUALIFICATION as usize,
        ERR,
        "artifact too large",
    )?;
    let hb: Heartbeat = web_io::named(h).ok_or_else(|| err("invalid heartbeat schema"))?;
    let doc: Value = serde_json::from_slice(q).map_err(|_| err("invalid qualification"))?;
    let mut wire = encode(&doc)?;
    wire.push(b'\n');
    need(
        wire == q
            && doc.as_object().is_some_and(|o| o.len() == 6)
            && doc["schema"] == "ailee-observatory-qualification-v1"
            && doc["scope"]
                == "FINITE_RESEARCH_EVIDENCE_ONLY_NOT_AUTHENTICATED_NOT_DEPLOYMENT_CERTIFICATION"
            && doc["source"]
                == json!({"checkout_sha":c.commit,"run_id":c.run_id.to_string(),
          "run_attempt":c.attempt.to_string(),"provenance":"DECLARED_CI_COORDINATES_NOT_AUTHENTICATED"}),
        ERR,
        "qualification encoding, scope or run mismatch",
    )?;
    let r = &doc["independent_reference"];
    let root = |s: &str| s.strip_prefix("0x").is_some_and(lower_digest);
    need(
        fields(r,"content_file_digests canonical_envelopes snapshot_addresses tick_roots
            empty_epoch_roots local_commitments wal_record_digests synthetic_block_and_journal_pairs
            graph_vertices graph_edges vertex_classes edge_classes domains final_tick_root snapshot_digest snapshot_id")
        && r["vertex_classes"]==json!({"INDEPENDENT_MODEL_RECONSTRUCTION":522,
            "RECORDED_CLAIM_NOT_INDEPENDENT_AUTHORIZATION":7,"HASH_CHAIN_CONSISTENT_NOT_AUTHENTICATED":6,
            "MODEL_CONTEXT_HASH_MATCH_NO_SIGNATURE_EVIDENCE":4,"SIMULATED_OBSERVATION_NOT_BITCOIN_SETTLEMENT":2})
        && r["edge_classes"]==json!({"INDEPENDENT_MODEL_RECONSTRUCTION":521,
            "RECORDED_CLAIM_NOT_INDEPENDENT_AUTHORIZATION":15,"HASH_CHAIN_CONSISTENT_NOT_AUTHENTICATED":6,
            "SIMULATED_OBSERVATION_NOT_BITCOIN_SETTLEMENT":1,"CROSS_RUN_CONTENT_MATCH_NOT_SHARED_IDENTITY":1})
        && r["domains"]==json!({"heartbeat":522,"governance":15,"observation":4})
        && r["graph_vertices"]==541 && r["graph_edges"]==544 && r["content_file_digests"]==6
        && r["canonical_envelopes"]==3 && r["snapshot_addresses"]==1
        && r["wal_record_digests"]==4 && r["synthetic_block_and_journal_pairs"]==2
        && hb.verified
            && hb.ticks_executed == 500
            && hb.epochs_completed_in_run == 10
            && hb.total_completed_epochs == 10
            && hb.final_epoch_id == 10
            && hb.rollover_ticks.len() == 10
            && hb.rollover_ticks.windows(2).all(|v| v[0] < v[1])
            && hb.rollover_ticks.iter().all(|x| (1..=500).contains(x))
            && root(&hb.final_state_root)
            && root(&hb.genesis_root)
            && root(&hb.final_local_anchor_commitment)
            && r["tick_roots"] == 500
            && r["empty_epoch_roots"] == 10
            && r["local_commitments"] == 10
            && r["final_tick_root"] == hb.final_state_root
            && r["snapshot_id"]
                .as_str()
                .is_some_and(|s| s.contains(&format!("-run-{}-attempt-{}-", c.run_id, c.attempt))),
        ERR,
        "inconsistent heartbeat or snapshot results",
    )?;
    let m = &doc["mutation_campaign"];
    let cases = m["cases"]
        .as_array()
        .ok_or_else(|| err("missing campaign"))?;
    let names = include_str!("ignite_cases.txt").lines();
    need(
        fields(m,"cases total positive_controls positive_controls_accepted negative_cases negative_cases_rejected discrepancies")
        && names.clone().count()==25 && m["discrepancies"] == 0
            && m["total"] == 25
            && cases.len() == 25
            && m["positive_controls"] == 2
            && m["positive_controls_accepted"] == 2
            && m["negative_cases"] == 23
            && m["negative_cases_rejected"] == 23
            && cases.iter().enumerate().zip(names).all(|((i, v), name)| {
                let result = if i < 2 { "ACCEPT" } else { "REJECT" };
                fields(v,"case mutation_layer expected observed reason")
                    && v["mutation_layer"].is_string()
                    && (v["reason"].is_null() || v["reason"].is_string())
                    && v["case"] == name && v["expected"] == result && v["observed"] == result
            }),
        ERR,
        "incomplete or failed mutation campaign",
    )?;
    let reg = &doc["regtest"];
    need(
        fields(reg,"declared_same_workflow_context_checked tests failures errors skipped test_names report_sha256")
            && reg["declared_same_workflow_context_checked"] == true
            && reg["tests"] == 2
            && reg["failures"] == 0
            && reg["errors"] == 0
            && reg["skipped"] == 0
            && reg["test_names"]
                == json!([
                    "test_dual_clock_cli_mode_guards_and_replay",
                    "test_regtest_observation_unavailable_and_controlled_reorg"
                ]),
        ERR,
        "failed regtest gate",
    )?;
    Ok(Record {
        version: VERSION.into(),
        context: c,
        heartbeat_sha256: sha256_hex(h),
        qualification_sha256: sha256_hex(q),
        snapshot_sha256: hash_field(&r["snapshot_digest"])?,
        regtest_report_sha256: hash_field(&reg["report_sha256"])?,
        final_tick_root: hb.final_state_root,
        ticks: 500,
        epochs: 10,
        controls_accepted: 2,
        mutations_rejected: 23,
        regtest_passed: 2,
    })
}
fn message(commitment: &str) -> Vec<u8> {
    [
        b"ailee-ignite-provenance/1\0".as_slice(),
        commitment.as_bytes(),
    ]
    .concat()
}
fn validate(raw: &[u8], pin: &Pin) -> Result<Value> {
    let e: Envelope = serde_json::from_slice(raw).map_err(|_| err("malformed beacon"))?;
    need(
        raw.len() <= MAX as usize && encode(&e)? == raw,
        ERR,
        "noncanonical beacon",
    )?;
    let id = digest(VERSION, &encode(&e.record)?);
    need(
        pin.version == "ailee-ignite-pin/1"
            && pin.context == e.record.context
            && pin.record_sha256 == id
            && hex_field(&pin.public_key, 64)
            && hex_field(&e.signature, 128),
        ERR,
        "independent run, key or commitment mismatch",
    )?;
    let decode = |s: &str| hex::decode(s).map_err(|_| err("invalid hex"));
    verify_ed25519(
        &decode(&pin.public_key)?,
        &message(&id),
        &decode(&e.signature)?,
    )?;
    let bytes = |s: &str| STANDARD.decode(s).map_err(|_| err("bad artifact encoding"));
    let record = derive(
        pin.context.clone(),
        &bytes(&e.heartbeat_base64)?,
        &bytes(&e.qualification_base64)?,
    )?;
    need(
        e.record == record,
        ERR,
        "artifact or qualification mismatch",
    )?;
    Ok(
        json!({"version":"ailee-ignite-assessment/1","record_sha256":id,"record":record,
        "pinned_publisher_signature_verified":true,"publisher_key":pin.public_key,
        "synthetic":pin.context.event=="synthetic","artifact_digests_matched":true,
        "pin_source_independence_verified":false,"github_attestation_verified":false,
        "predecessor_link_verified":false,"latest_run_verified":false,
        "test_truth_verified":false,"physical_execution_verified":false,
        "bitcoin_anchor_verified":false,"operational_authority":false}),
    )
}
#[cfg(unix)]
pub(super) fn pinned_bytes(raw: &[u8], pins: &[u8]) -> Result<Value> {
    need(
        pins.len() <= 4096 && raw.len() <= MAX as usize,
        ERR,
        "input too large",
    )?;
    let policy: Pin = web_io::named(pins).ok_or_else(|| err("invalid pin"))?;
    validate(raw, &policy)
}

pub(super) fn check(file: &Path, pin: &Path) -> Result<Value> {
    let policy: Pin = web_io::named(&read(pin, 4096)?)
        .ok_or_else(|| err("expected independent publisher pin"))?;
    validate(&read(file, MAX)?, &policy)
}
pub fn verify(args: Verify) -> Result<Value> {
    check(&args.beacon, &args.pin)
}

// Only complete, self-verified bytes reach the fixed run-attempt name.
// A crash may strand a hidden temporary file. Never promote or replace it.
fn publish(dir: &Path, pin: &Pin, raw: &[u8]) -> Result<()> {
    let name = format!("ignite-{}-{}.json", pin.context.run_id, pin.context.attempt);
    let temporary = dir.join(format!(".{name}.{}.pending", pin.public_key));
    web_io::create_new(&temporary, raw, ERR)?;
    let linked = fs::hard_link(&temporary, dir.join(name));
    let _ = fs::remove_file(&temporary);
    linked.map_err(|_| err("cannot install immutable beacon for run and attempt"))
}
pub fn export(args: Export) -> Result<Value> {
    let c = if let Some(path) = args.fixture_context {
        let c: Context =
            web_io::named(&read(&path, 4096)?).ok_or_else(|| err("invalid fixture context"))?;
        need(
            c.event == "synthetic",
            ERR,
            "fixtures cannot claim CI provenance",
        )?;
        c
    } else {
        Context::from_job()?
    };
    let h = read(&args.heartbeat, HEARTBEAT)?;
    let q = read(&args.qualification, QUALIFICATION)?;
    let record = derive(c, &h, &q)?;
    let id = digest(VERSION, &encode(&record)?);
    let mut seed = [0; 32];
    getrandom::getrandom(&mut seed).map_err(|_| err("publisher needs OS randomness"))?;
    let key = SigningKey::from_bytes(&seed);
    let pin = Pin {
        version: "ailee-ignite-pin/1".into(),
        context: record.context.clone(),
        record_sha256: id.clone(),
        public_key: hex::encode(key.verifying_key().to_bytes()),
    };
    let raw = encode(&Envelope {
        record,
        signature: hex::encode(key.sign(&message(&id)).to_bytes()),
        heartbeat_base64: STANDARD.encode(h),
        qualification_base64: STANDARD.encode(q),
    })?;
    validate(&raw, &pin)?;
    publish(&args.directory, &pin, &raw)?;
    serde_json::to_value(pin).map_err(|_| err("pin encoding"))
}
