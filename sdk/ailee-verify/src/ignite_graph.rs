//! Two pinned CI records over a strict, independently replayed 1.8G graph.
//! The backward pointer is signed. Web associations are chosen by the graph author.
use crate::{
    ignite::{check, digest, encode, read},
    web_graph, web_io,
};
use ailee_verify::error::{need, Result, VerifyError};
use clap::Args;
use serde_json::{json, Value};
use std::path::PathBuf;

const VERSION: &str = "ailee-ignite-graph/1";
const ERR: &str = "ERR_IGNITE_GRAPH";
const LIMIT: u64 = 4096;
#[derive(Args)]
struct Inputs {
    #[arg(long)]
    previous: PathBuf,
    #[arg(long)]
    previous_pin: PathBuf,
    #[arg(long)]
    current: PathBuf,
    #[arg(long)]
    current_pin: PathBuf,
    /// Named package in the separately pinned 1.8G graph.
    #[arg(long)]
    web_node: String,
    #[command(flatten)]
    web: web_graph::CheckedInputs,
}
#[derive(Args)]
pub struct Export {
    #[command(flatten)]
    inputs: Inputs,
    #[arg(long)]
    output: PathBuf,
}
#[derive(Args)]
pub struct Verify {
    #[command(flatten)]
    inputs: Inputs,
    #[arg(long)]
    connection: PathBuf,
    #[arg(long)]
    expected_connection_sha256: String,
}

fn edge(kind: &str, source: &Value, target: &Value, web_node: Option<&str>) -> Result<Value> {
    let mut e = json!({"relation":kind,"source_record_sha256":source,
        "target_sha256":target,"web_node":web_node});
    e["link_sha256"] = json!(digest("ailee-ignite-link/1", &encode(&e)?));
    Ok(e)
}

pub(super) fn verify_pair(first: &Value, second: &Value) -> Result<()> {
    let a = &first["record"]["context"];
    let b = &second["record"]["context"];
    need(
        a["repository"] == b["repository"]
            && first["publisher_key"] != second["publisher_key"]
            && a["run_id"] != b["run_id"]
            && a["run_number"].as_u64() < b["run_number"].as_u64(),
        ERR,
        "expected two distinct ordered runs with independent attempt keys",
    )?;
    need(
        a["predecessor_sha256"].is_null() && b["predecessor_sha256"] == first["record_sha256"],
        ERR,
        "missing or mismatched predecessor in two-record chain",
    )
}

fn reconstruct(inputs: Inputs) -> Result<(Vec<u8>, Value)> {
    let first = check(&inputs.previous, &inputs.previous_pin)?;
    let second = check(&inputs.current, &inputs.current_pin)?;
    verify_pair(&first, &second)?;
    let web = web_graph::strict(inputs.web)?;
    let package = web
        .packages
        .get(&inputs.web_node)
        .ok_or_else(|| VerifyError::new(ERR, "unknown web node"))?;
    let package_id = json!(package.commitment);
    let previous = &first["record_sha256"];
    let current = &second["record_sha256"];
    let links = [
        edge("predecessor", current, previous, None)?,
        edge(
            "associated_web_package",
            previous,
            &package_id,
            Some(&inputs.web_node),
        )?,
        edge(
            "associated_web_package",
            current,
            &package_id,
            Some(&inputs.web_node),
        )?,
    ];
    let manifest =
        json!({"version":VERSION,"web_graph_sha256":web.report["graph_sha256"],"links":links});
    let raw = encode(&manifest)?;
    need(raw.len() <= LIMIT as usize, ERR, "connection exceeds bound")?;
    let report = json!({"version":VERSION,"connection_sha256":digest(VERSION,&raw),
        "graph_verified":true,"predecessor_link_verified":true,"ordered_beacons":[first,second],
        "links":links,"web_graph_report":web.report,"web_associations_asserted_by_ci":false,
        "test_truth_verified":false,"historical_capture_authenticated":false,
        "physical_execution_verified":false,"bitcoin_anchor_verified":false,
        "latest_run_verified":false,"operational_authority":false});
    Ok((raw, report))
}

pub fn export(args: Export) -> Result<Value> {
    let (raw, report) = reconstruct(args.inputs)?;
    web_io::create_new(&args.output, &raw, ERR)?;
    Ok(
        json!({"version":VERSION,"connection_sha256":report["connection_sha256"],
        "recipient_trust_established":false,"operational_authority":false}),
    )
}

pub fn verify(args: Verify) -> Result<Value> {
    let supplied = read(&args.connection, LIMIT)?;
    need(
        digest(VERSION, &supplied) == args.expected_connection_sha256,
        ERR,
        "independent connection pin mismatch",
    )?;
    // Byte equality with the only permitted reconstruction also rejects
    // duplicate fields, arbitrary relations, paths and unrecognized claims.
    let (raw, report) = reconstruct(args.inputs)?;
    need(
        raw == supplied,
        ERR,
        "connection does not match independently verified endpoints",
    )?;
    Ok(report)
}
