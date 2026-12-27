//! Detached, recipient-pinned comparison graph. No file locations, proofs,
//! trust policies or supplied assessment labels are read from the graph.
use crate::{
    web_io,
    web_observation::lower_digest,
    web_package::{self, Policy, Verified},
};
use ailee_verify::{
    crypto::sha256_hex,
    error::{need, Result, VerifyError},
    files::read_bounded,
};
use clap::Args;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

const ERR: &str = "ERR_WEB_GRAPH";
const VERSION: &str = "ailee-web-graph/1";
const MAX_NODES: usize = 16;
const MAX_LINKS: usize = 32;
const MAX_GRAPH: u64 = 16 * 1024;
const MAX_PINS: u64 = 32 * 1024;

fn err(detail: &'static str) -> VerifyError {
    VerifyError::new(ERR, detail)
}

#[derive(Args)]
struct Sources {
    /// Local graph pins and per-package verification choices, obtained independently.
    #[arg(long)]
    pins: PathBuf,
    /// Supply each package by local alias and file path. Repeat for every node.
    #[arg(long = "package", value_name = "ID=FILE", required = true)]
    packages: Vec<String>,
}

#[derive(Args)]
pub struct Export {
    #[command(flatten)]
    sources: Sources,
    /// Undirected comparison between two package IDs. Repeat for multiple links.
    #[arg(long = "link", value_name = "LEFT:RIGHT", required = true)]
    links: Vec<String>,
    /// Create a new canonical graph file only after every package passes.
    #[arg(long)]
    output: PathBuf,
}

#[derive(Args)]
pub(crate) struct CheckedInputs {
    #[command(flatten)]
    sources: Sources,
    #[arg(long)]
    graph: PathBuf,
    /// Independent commitment to the exact graph including its membership.
    #[arg(long)]
    expected_graph_sha256: String,
}

#[derive(Args)]
pub struct Verify {
    #[command(flatten)]
    inputs: CheckedInputs,
    /// Show unaffected evidence on member failure. Incomplete graphs exit 3.
    #[arg(long)]
    diagnose: bool,
    /// Inspect the graph and its independently replayed packages offline.
    #[arg(long)]
    pub explore: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pins {
    version: String,
    nodes: Vec<Selection>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    id: String,
    policy: Policy,
}

type Inputs = BTreeMap<String, (PathBuf, Policy)>;

fn valid_id(id: &str) -> bool {
    (1..=32).contains(&id.len())
        && id.as_bytes()[0].is_ascii_lowercase()
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}
impl Sources {
    fn inputs(self) -> Result<Inputs> {
        need(
            (2..=MAX_NODES).contains(&self.packages.len()),
            ERR,
            "supply 2 to 16 packages",
        )?;
        let raw = read_bounded(&self.pins, MAX_PINS, false)
            .map_err(|_| err("cannot read bounded graph pins"))?;
        let pins: Pins = web_io::named(&raw).ok_or_else(|| err("invalid graph pins schema"))?;
        need(
            pins.version == "ailee-web-graph-pins/1" && pins.nodes.len() == self.packages.len(),
            ERR,
            "expected one local policy per node",
        )?;
        let mut policies = BTreeMap::new();
        for node in pins.nodes {
            need(
                valid_id(&node.id) && policies.insert(node.id, node.policy).is_none(),
                ERR,
                "invalid or duplicate local node ID",
            )?;
        }
        let mut inputs = Inputs::new();
        for arg in self.packages {
            let (id, path) = arg.split_once('=').ok_or_else(|| err("expected ID=FILE"))?;
            let policy = policies
                .remove(id)
                .ok_or_else(|| err("duplicate or unpinned package ID"))?;
            need(
                !path.is_empty() && path.len() <= 4096 && !path.chars().any(char::is_control),
                ERR,
                "invalid explicit package path",
            )?;
            inputs.insert(id.into(), (PathBuf::from(path), policy));
        }
        Ok(inputs)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: String,
    nodes: Vec<Node>,
    links: Vec<Link>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Node {
    id: String,
    package_sha256: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Link {
    left: String,
    right: String,
    link_sha256: String,
}

fn graph_hash(raw: &[u8]) -> String {
    sha256_hex(&[b"ailee-web-graph/1\0".as_slice(), raw].concat())
}
// A link commits to exactly two named package commitments. No global index,
// graph digest or neighboring edge influences this value.
fn comparison_hash(left: &Node, right: &Node) -> Result<String> {
    let endpoints = serde_json::to_vec(&[left, right]).map_err(|_| err("link encoding"))?;
    Ok(sha256_hex(
        &[b"ailee-web-comparison/1\0".as_slice(), &endpoints].concat(),
    ))
}

impl Manifest {
    fn encode(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(self).map_err(|_| err("graph encoding"))
    }
    fn validate(&self, inputs: &Inputs) -> Result<()> {
        need(
            self.version == VERSION
                && self.nodes.len() == inputs.len()
                && (1..=MAX_LINKS).contains(&self.links.len()),
            ERR,
            "invalid graph version or size",
        )?;
        let mut unique = BTreeSet::new();
        let mut nodes = BTreeMap::new();
        for (node, id) in self.nodes.iter().zip(inputs.keys()) {
            need(
                node.id == *id
                    && lower_digest(&node.package_sha256)
                    && unique.insert(&node.package_sha256),
                ERR,
                "expected unique sorted nodes and distinct package commitments matching local IDs",
            )?;
            nodes.insert(node.id.as_str(), node);
        }
        let mut previous = None;
        for link in &self.links {
            let key = (&link.left, &link.right);
            need(
                link.left < link.right && previous.is_none_or(|p| p < key),
                ERR,
                "duplicate, reversed, self or unsorted link",
            )?;
            previous = Some(key);
            let (Some(a), Some(b)) = (
                nodes.get(link.left.as_str()),
                nodes.get(link.right.as_str()),
            ) else {
                return Err(err("link endpoint absent from graph"));
            };
            need(
                link.link_sha256 == comparison_hash(a, b)?,
                ERR,
                "link commitment mismatch",
            )?;
        }
        Ok(())
    }
}

fn load(path: &Path, expected: &str) -> Result<Manifest> {
    let raw = read_bounded(path, MAX_GRAPH, false).map_err(|_| err("cannot read bounded graph"))?;
    need(
        lower_digest(expected) && graph_hash(&raw) == expected,
        ERR,
        "independent graph commitment mismatch",
    )?;
    let manifest: Manifest =
        serde_json::from_slice(&raw).map_err(|_| err("invalid graph schema"))?;
    need(manifest.encode()? == raw, ERR, "noncanonical graph")?;
    Ok(manifest)
}

pub fn export(args: Export) -> Result<Value> {
    need(
        (1..=MAX_LINKS).contains(&args.links.len()),
        ERR,
        "supply 1 to 32 links",
    )?;
    let inputs = args.sources.inputs()?;
    let nodes: BTreeMap<_, _> = inputs
        .iter()
        .map(|(id, (_, policy))| {
            (
                id.as_str(),
                Node {
                    id: id.clone(),
                    package_sha256: policy.expected_package_sha256.clone(),
                },
            )
        })
        .collect();
    let mut links = Vec::new();
    for pair in args.links {
        let (a, b) = pair
            .split_once(':')
            .ok_or_else(|| err("expected LEFT:RIGHT"))?;
        let (left, right) = (a.min(b), a.max(b));
        let get = |id: &str| nodes.get(id).ok_or_else(|| err("unknown link endpoint"));
        links.push(Link {
            left: left.into(),
            right: right.into(),
            link_sha256: comparison_hash(get(left)?, get(right)?)?,
        });
    }
    links.sort_by(|a, b| (&a.left, &a.right).cmp(&(&b.left, &b.right)));
    let manifest = Manifest {
        version: VERSION.into(),
        nodes: nodes.into_values().collect(),
        links,
    };
    manifest.validate(&inputs)?;
    let raw = manifest.encode()?;
    need(raw.len() as u64 <= MAX_GRAPH, ERR, "graph exceeds bound")?;
    for (path, policy) in inputs.values() {
        web_package::verify_path(path, policy)?;
    }
    web_io::create_new(&args.output, &raw, ERR)?;
    Ok(json!({
        "version": VERSION, "assessment": "exported_comparison_graph",
        "graph_sha256": graph_hash(&raw),
        "node_count": manifest.nodes.len(), "link_count": manifest.links.len(),
        "recipient_trust_established": false, "operational_authority": false
    }))
}

pub struct Assessment {
    pub report: Value,
    pub packages: BTreeMap<String, Verified>,
}

fn verified_node(id: &str, p: &Verified) -> Result<Value> {
    let observation = p.capture.report();
    let receipt = p.receipt.to_json()?;
    let binding = p.anchor.as_ref().unwrap_or(&Value::Null);
    Ok(json!({
        "id": id, "expected_package_sha256": p.commitment,
        "package_sha256": p.commitment,
        "package_verified": true, "status": "verified", "url": observation["observation"]["url"],
        "observation_assessment": observation["assessment"], "observation_sha256": observation["observation_sha256"],
        "body_sha256": p.capture.content().1, "body_bytes": p.capture.content().0.len(),
        "independent_content_digest_matched": observation["independent_content_digest_matched"],
        "live_https_peer_authenticated": observation["live_https_peer_authenticated"],
        "receipt_sha256": p.receipt.digest(), "receipt_replay_verified": true,
        "workload": receipt["request"]["workload"], "chunk_bytes": receipt["request"]["chunk_bytes"],
        "anchor_target": binding["binding_target"], "anchor_digest": binding["expected_digest"],
        "anchor_assessment": binding["assessment"],
        "digest_binding_verified": binding["digest_binding_verified"],
        "mainnet_anchored": binding["native_anchor_verification"]["mainnet_anchored"],
        "separate_anchor_assessment": p.anchor, "operational_authority": false
    }))
}

pub fn verify(args: Verify) -> Result<Assessment> {
    evaluate(args.inputs, args.diagnose)
}

pub(crate) fn strict(args: CheckedInputs) -> Result<Assessment> {
    evaluate(args, false)
}

fn evaluate(args: CheckedInputs, diagnose: bool) -> Result<Assessment> {
    let manifest = load(&args.graph, &args.expected_graph_sha256)?;
    let inputs = args.sources.inputs()?;
    // Structural failures never enter diagnostic mode.
    manifest.validate(&inputs)?;
    let mut packages = BTreeMap::new();
    let mut nodes = Vec::new();
    for node in &manifest.nodes {
        let (path, policy) = &inputs[&node.id];
        let result = if node.package_sha256 != policy.expected_package_sha256 {
            Err(err("local package pin conflicts with graph"))
        } else {
            web_package::verify_path(path, policy)
        };
        match result {
            Ok(package) => {
                nodes.push(verified_node(&node.id, &package)?);
                packages.insert(node.id.clone(), package);
            }
            Err(e) if diagnose => {
                // Only the expected identity and refusal are retained. No
                // observations or receipt claims escape from a failed package.
                nodes.push(json!({
                    "id": node.id, "expected_package_sha256": node.package_sha256,
                    "package_verified": false, "status": "rejected", "error_code": e.code,
                    "operational_authority": false
                }));
            }
            Err(e) => {
                return Err(VerifyError::new(
                    ERR,
                    format!("node {} refused ({e})", node.id),
                ))
            }
        }
    }
    let commitments: BTreeMap<_, _> = manifest
        .nodes
        .iter()
        .map(|n| (&n.id, &n.package_sha256))
        .collect();
    let mut links = Vec::new();
    for link in &manifest.links {
        let mut row = json!({
            "left_id": link.left, "right_id": link.right, "link_sha256": link.link_sha256,
            "left_package_sha256": commitments[&link.left],
            "right_package_sha256": commitments[&link.right],
            "link_verified": false, "status": "invalid_endpoint", "same_url": null,
            "same_body": null, "same_observation": null, "same_receipt": null,
            "bitcoin_anchor_verified": false, "operational_authority": false
        });
        if let (Some(a), Some(b)) = (packages.get(&link.left), packages.get(&link.right)) {
            let (oa, ob) = (a.capture.report(), b.capture.report());
            row["status"] = json!("verified");
            row["link_verified"] = json!(true);
            row["same_url"] = json!(oa["observation"]["url"] == ob["observation"]["url"]);
            row["same_body"] = json!(a.capture.content().0 == b.capture.content().0);
            row["same_observation"] = json!(oa["observation_sha256"] == ob["observation_sha256"]);
            row["same_receipt"] = json!(a.receipt.digest() == b.receipt.digest());
        }
        links.push(row);
    }
    let complete = packages.len() == nodes.len();
    let verified_links = links.iter().filter(|l| l["link_verified"] == true).count();
    let report = json!({
        "version": VERSION, "graph_sha256": args.expected_graph_sha256,
        "assessment": if complete {"verified_comparison_graph"} else {"incomplete_graph_diagnostic"},
        "graph_commitment_matched": true, "graph_verified": complete,
        "verified_node_count": packages.len(), "verified_link_count": verified_links,
        "nodes": nodes, "links": links, "historical_capture_authenticated": false,
        "publisher_claims_verified": false, "publisher_identity_verified": false,
        "historical_time_verified": false,
        "original_remote_execution_verified": false, "physical_execution_verified": false,
        "pin_source_independence_verified": false, "independent_administration_verified": false,
        "bitcoin_anchor_verified": false, "bitcoin_finality_verified": false, "operational_authority": false
    });
    Ok(Assessment { report, packages })
}
