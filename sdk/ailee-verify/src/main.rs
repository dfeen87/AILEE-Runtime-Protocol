use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};
use serde_json::{json, Value};

use ailee_verify::bitcoin::verify_bitcoin_anchor_with_trusted_tip;
use ailee_verify::cbor::decode_cbor;
use ailee_verify::conformance::run_conformance_suite;
use ailee_verify::crypto::{assert_raw_keys_distinct, decode_hex_exact};
use ailee_verify::dual_clock::verify_dual_clock_with_trusted_tip;
use ailee_verify::error::{need, VerifyError};
use ailee_verify::federated::verify_federated_round_bundle;
use ailee_verify::graph::{
    analyze_manifests, validate_dependency_report_epistemics, verify_manifest_payload_binding,
    verify_opening, verify_public_bundle,
};
use ailee_verify::wire::{verify_wire_frame_message_with_metrics, PreAuthMetrics};

#[cfg(unix)]
mod economy;
#[cfg(unix)]
mod control_window;
#[cfg(unix)]
mod terminal_config;
#[cfg(unix)]
mod continuity;
mod evidence_query;
mod explorer;
mod web_observation;
mod web_compute;
mod web_io;
mod web_anchor;
mod web_package;
mod web_graph;
mod ignite;
mod collective;
mod ignite_graph;
mod report;

const MAX_CLI_FILE_BYTES: u64 = 16 * 1024 * 1024;

fn read_cli_file(path: &Path) -> ailee_verify::error::Result<Vec<u8>> {
    ailee_verify::files::read_bounded(path, MAX_CLI_FILE_BYTES, false)
        .map_err(|e| VerifyError::new("ERR_SCHEMA", format!("read {}: {e}", path.display())))
}

#[derive(Parser)]
#[command(name = "ailee-verify", version, about = "Independent Rust verifier for execution evidence, cryptographic continuity, and Bitcoin checkpoint proofs.")]
#[cfg_attr(unix, command(before_help = "START HERE  ·  ailee-verify serve
  Review free checks for one paired customer over an approved private route.

OPERATOR SETUP
  operator-status --human    Check readiness and see what to do next.
  dashboard     Choose an existing identity, see status or locate the companion.
  onboard       Create or resume a local identity. Pairing works without one.

PAIRED SERVICE
  serve         Review requests, reserve capacity and authorize one check at a time.
  dashboard     Choose 9 for the paired graphical operator or the older local window.

OFFLINE WORK
  dashboard     Choose 8 for an example. C and I handle signed files separately.
  explore       Inspect web evidence. Use render-report for readable results.

TECHNICAL CHECKS
  conformance   Replay frozen vectors. verify-wire checks one protocol frame.
  verify-bitcoin-anchor   Check a saved proof offline. No payment or wallet needed.
  Use COMMAND --help for options and required inputs."))]
struct Cli {
    #[command(subcommand)]
    cmd: Commands,
}

#[derive(Subcommand)]
enum Commands {
    #[cfg(unix)]
    /// Guided private operator setup; never publishes listings or spends Bitcoin.
    Onboard,
    #[cfg(unix)]
    /// Inspect local operator readiness and last-observed rewards, without networking.
    OperatorStatus {
        /// Print an actionable local checklist. Default output remains JSON.
        #[arg(long)]
        human: bool,
        /// Reviewed kit folder for this check only.
        #[arg(long,requires="human")]
        companion: Option<PathBuf>,
        /// Read an already-open private operator case on this computer.
        #[arg(long,requires="human")]
        case: Option<PathBuf>,
    },
    #[cfg(unix)]
    #[command(hide=true,disable_help_flag=true)]
    Pilot {
        #[arg(trailing_var_arg=true,allow_hyphen_values=true)]
        args: Vec<std::ffi::OsString>,
    },
    #[cfg(unix)]
    #[command(hide=true,disable_help_flag=true)]
    Control {
        #[arg(trailing_var_arg=true,allow_hyphen_values=true)]
        args: Vec<std::ffi::OsString>,
    },
    #[cfg(unix)]
    /// Interactive operator dashboard: private setup, rewards and explicit service discovery.
    Dashboard {
        /// Independently authenticated issuer keys; never downloaded automatically.
        #[arg(long)]
        trust: Option<PathBuf>,
        /// Reviewed kit or pilot folder. Option 9 can remember it for future terminals.
        #[arg(long)]
        companion: Option<PathBuf>,
        /// Loopback port for paired operator launches from this menu.
        #[arg(long, value_parser = clap::value_parser!(u16).range(1024..))]
        port: Option<u16>,
    },
    #[cfg(unix)]
    /// Open the older same-host AILEE Operator Control Center. For the paired pilot choose 9 in dashboard.
    Window(control_window::WindowArgs),
    #[cfg(unix)]
    /// Guide free checks with a paired customer via the reviewed private kit.
    ///
    /// Choose 1 for private pairing or 4 for a signed listing in the Connected kit.
    /// Use the matching Ready kit for macOS arm64 or Ubuntu ARM64. Open Start Connected Customer on the customer computer.
    /// Each acceptance and run needs separate consent. No payments.
    Serve(control_window::ServeArgs),
    #[cfg(unix)]
    /// Local service identities, funded requests, signed delivery and audit.
    #[command(subcommand)]
    Service(economy::Service),
    #[cfg(unix)]
    /// Private operator registration and bounded PSBT lifecycle.
    #[command(subcommand)]
    Wallet(economy::Wallet),
    #[cfg(unix)]
    /// Service compensation and reconciliation, separate from wallet funds.
    #[command(subcommand)]
    Rewards(economy::Rewards),
    #[cfg(unix)]
    /// Offline replay of funded delivery, claims, exact transactions and inclusion.
    VerifySettlement(economy::VerifySettlement),
    /// Connect two authenticated Ignite records to a replayed web graph.
    ExportIgniteGraph(ignite_graph::Export),
    /// Check the complete pinned connection offline.
    VerifyIgniteGraph(ignite_graph::Verify),
    /// Stage a signed Ignite record and print its separate run pin.
    ExportIgniteBeacon(ignite::Export),
    /// Check one signed CI record against independently supplied job pins.
    VerifyIgniteBeacon(ignite::Verify),
    /// Create a pinned comparison graph over independently replayed packages.
    ExportWebGraph(web_graph::Export),
    /// Check the pinned graph and replay every package offline.
    VerifyWebGraph(web_graph::Verify),
    /// Export checked exact snapshot, receipt and optional proof bytes to a new offline package.
    ExportWebPackage(web_package::Export),
    /// Verify a portable package offline using caller-selected pins and workload.
    VerifyWebPackage(web_package::Verify),
    /// Compare baseline, fixed FIFO and research adaptive caching on explicit synthetic mixed traces.
    BenchmarkWebEfficiency {
        #[arg(long, value_enum, default_value = "mixed")]
        scenario: web_compute::efficiency::Scenario,
        #[arg(long, default_value_t = 65536)]
        body_bytes: u32,
        #[arg(long, default_value_t = 6)]
        rounds: u32,
        #[arg(long, default_value_t = 2)]
        repetitions: u32,
    },
    /// Integrate a bounded, operator-supplied power-meter pair bound to exact benchmark windows.
    AssessWebEnergy {
        #[arg(long)]
        benchmark: PathBuf,
        #[arg(long)]
        meter: PathBuf,
    },
    /// Compute a closed deterministic byte profile for a checked offline web snapshot.
    ComputeWeb {
        #[arg(long)]
        snapshot: PathBuf,
        #[arg(long)]
        expected_sha256: Option<String>,
        #[arg(long, default_value_t = web_compute::DEFAULT_CHUNK)]
        chunk_bytes: u32,
    },
    /// Independently replay an imported computation receipt against a checked snapshot.
    VerifyWebComputation {
        #[arg(long)]
        snapshot: PathBuf,
        #[arg(long)]
        receipt: PathBuf,
        #[arg(long)]
        expected_sha256: Option<String>,
        #[arg(long, default_value_t = web_compute::DEFAULT_CHUNK)]
        chunk_bytes: u32,
    },
    /// Paired local recomputation vs content-cache benchmark; no energy measurement.
    BenchmarkWebComputation {
        #[arg(long)]
        snapshot: PathBuf,
        #[arg(long)]
        expected_sha256: Option<String>,
        #[arg(long, default_value_t = web_compute::DEFAULT_CHUNK)]
        chunk_bytes: u32,
        #[arg(long, default_value_t = 16)]
        requests: u32,
        #[arg(long, default_value_t = 5)]
        rounds: u32,
    },
    /// Interactive web evidence explorer; no SQL knowledge required.
    Explore {
        /// Optional explicit public HTTPS URL to observe once at startup.
        #[arg(conflicts_with = "snapshot")]
        url: Option<String>,
        /// Start entirely offline from a saved response-byte snapshot.
        #[arg(long, conflicts_with = "url")]
        snapshot: Option<PathBuf>,
        /// Independently obtained response-body digest for the starting snapshot.
        #[arg(long, requires = "snapshot")]
        expected_sha256: Option<String>,
    },
    /// Observe exactly one public HTTPS URL (no redirects, page execution, or wallet access).
    InspectUrl {
        url: String,
        /// Explicitly export bounded response bytes in a portable snapshot on stdout.
        #[arg(long)]
        snapshot: bool,
    },
    /// Rehash a portable web snapshot offline; does not authenticate its historical fetch.
    InspectWebSnapshot {
        #[arg(long)]
        snapshot: PathBuf,
        /// Independently obtained expected digest of the exact response bytes.
        #[arg(long)]
        expected_sha256: Option<String>,
    },
    /// Compare independently rehashed snapshots of the same URL; no authenticated historical ordering.
    CompareWebSnapshots {
        #[arg(long)]
        first: PathBuf,
        #[arg(long)]
        second: PathBuf,
        #[arg(long)]
        first_expected_sha256: Option<String>,
        #[arg(long)]
        second_expected_sha256: Option<String>,
    },
    /// Run bounded read-only SQL over native verification or explicit web observation.
    /// Example: query --sql "SELECT * FROM verification_fields" -- verify-custody-transitions [pins...]
    Query {
        #[arg(long)]
        sql: String,
        /// A supported existing verification command and its independent pins, after --.
        #[arg(last = true, required = true, num_args = 1..)]
        verification: Vec<String>,
    },
    /// Run all frozen conformance/v1 fixtures
    Conformance {
        #[arg(long)]
        conformance_dir: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Verify an exported public-only evidence bundle offline
    VerifyPublicBundle {
        #[arg(long)]
        bundle_dir: PathBuf,
        #[arg(long)]
        canaries_file: Option<PathBuf>,
    },
    /// Verify signed DependencyManifests and emit overlap warnings (independence_proven: false)
    AnalyzeManifests {
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        #[arg(long)]
        epoch: Option<u64>,
    },
    /// Verify selective or full authorized opening against published public vertex commitments
    VerifyOpening {
        #[arg(long)]
        public_graph: PathBuf,
        #[arg(long)]
        public_context: PathBuf,
        #[arg(long)]
        opening: PathBuf,
        #[arg(long)]
        private_keys_context: Option<PathBuf>,
    },
    /// Verify framed CBOR + dual-profile wire message against allowlist and transport bindings
    VerifyWire {
        #[arg(long, conflicts_with = "frame_hex_file", required_unless_present = "frame_hex_file")]
        frame_bin: Option<PathBuf>,
        #[arg(long, conflicts_with = "frame_bin", required_unless_present = "frame_bin")]
        frame_hex_file: Option<PathBuf>,
        #[arg(long)]
        allowlist: PathBuf,
        #[arg(long)]
        protocol_version: Option<String>,
        #[arg(long)]
        peer_node_id: Option<String>,
        #[arg(long)]
        peer_spki_sha256: Option<String>,
        #[arg(long)]
        expected_receiver_id: Option<String>,
        #[arg(long, default_value_t = 1)]
        min_epoch: u64,
        #[arg(long)]
        now: Option<u64>,
    },
    /// Verify offline Bitcoin evidence; optionally bind to an independently obtained mainnet tip.
    VerifyBitcoinAnchor {
        #[arg(long)]
        bundle: PathBuf,
        /// Block hash in display order from an independently trusted validating mainnet node.
        #[arg(long)]
        trusted_mainnet_tip: Option<String>,
        /// Verifier-controlled minimum confirmation policy.
        #[arg(long, default_value_t = 1)]
        minimum_confirmations: u64,
    },
    /// Verify a v49 regtest anchor attachment against an independently pinned commitment and tip.
    VerifyBridgeAnchor {
        #[arg(long)]
        attachment: PathBuf,
        #[arg(long)]
        commitment: String,
        #[arg(long)]
        tip: PathBuf,
        #[arg(long)]
        tip_sha256: String,
        #[arg(long)]
        minimum_confirmations: u64,
    },
    /// Verify two v49 regtest anchor attachments at one independently pinned tip; not execution order.
    VerifyBridgePairAnchors {
        #[arg(long)]
        a_attachment: PathBuf,
        #[arg(long)]
        a_commitment: String,
        #[arg(long)]
        b_attachment: PathBuf,
        #[arg(long)]
        b_commitment: String,
        #[arg(long)]
        tip: PathBuf,
        #[arg(long)]
        tip_sha256: String,
        #[arg(long)]
        minimum_confirmations: u64,
    },
    /// Replay signed collective-interchange/1 evidence and historical modeled fees offline.
    VerifyCollectivePackage(collective::Verify),
    /// Verify both compact evidence member paths against an independent manifest commitment; not execution replay.
    VerifyCompactEvidencePair {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long = "member-0")]
        member_0: PathBuf,
        #[arg(long = "member-1")]
        member_1: PathBuf,
        /// Domain-separated batch commitment obtained outside the supplied files.
        #[arg(long)]
        commitment: String,
    },
    /// Verify Paper 1 dual-clock epochs, ObservationJournal hash chain, and CheckpointStateMachine invariants
    VerifyDualClock {
        #[arg(long)]
        bundle: PathBuf,
        /// Block hash from an independently trusted validating mainnet node.
        #[arg(long)]
        trusted_mainnet_tip: Option<String>,
        #[arg(long, default_value_t = 1)]
        minimum_confirmations: u64,
    },
    /// Check synthetic signed history only. No execution replay or operational authority.
    VerifyExecutionAssertions {
        #[arg(long)]
        bundle: PathBuf,
        /// Independently selected 32-digit lowercase hexadecimal history ID.
        #[arg(long)]
        history_id: String,
        /// Explicitly opt into public fixture keys.
        #[arg(long)]
        qualification: bool,
    },
    /// Authenticate and independently replay the bounded synthetic Wasm prefix offline.
    VerifyExecutionReplay {
        #[arg(long)]
        bundle: PathBuf,
        /// Independently selected 32-digit lowercase hexadecimal history ID.
        #[arg(long)]
        history_id: String,
        /// Explicitly opt into public fixture keys.
        #[arg(long)]
        qualification: bool,
    },
    /// Replay a local operator's synthetic history against independently selected trust pins.
    VerifyOperatorHistory {
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long)]
        history_id: String,
        /// Local public key pins and signed policy digest. Never part of the evidence.
        #[arg(long)]
        trust: PathBuf,
        /// Lowercase SHA-256 of trust.cbor obtained independently of the publisher.
        #[arg(long)]
        trust_sha256: String,
        #[command(flatten)]
        checks: ailee_verify::history::HistoryChecks,
    },
    /// Independently authenticate and replay a complete bounded v47 history interchange package offline.
    VerifyHistoryInterchange {
        #[arg(long)]
        package: PathBuf,
        #[arg(long)]
        history_id: String,
        #[arg(long)]
        trust: PathBuf,
        #[arg(long)]
        trust_sha256: String,
        #[command(flatten)]
        checks: ailee_verify::history::InterchangeChecks,
    },
    /// Verify a complete v1 offline custody recovery trace, including exact state bytes.
    VerifyCustodyTransitions {
        #[arg(long)]
        evidence: PathBuf,
        /// Independent SHA-256 of the compact canonical expected import row.
        #[arg(long)]
        target_sha256: String,
        #[command(flatten)]
        pins: ailee_verify::custody::CustodyPins,
    },
    /// Verify a bounded offline v48 receipt chain against independent custody pins.
    VerifyCustodyChain {
        /// JSON array: retained receipt followed by at most 64 contiguous receipts.
        #[arg(long)]
        receipts: PathBuf,
        #[command(flatten)]
        pins: ailee_verify::custody::CustodyPins,
    },
    /// Verify deterministic FL round aggregation, DP bounds, proofs, and model hash transition offline
    VerifyFederatedRound {
        #[arg(long)]
        bundle: PathBuf,
    },
    /// Render a derived, deterministic human-readable report (`ailee-evidence-report/1`).
    RenderReport(report::RenderArgs),
}

fn run_analyze_manifests(paths: &[PathBuf], cli_epoch: Option<u64>) -> ailee_verify::error::Result<Value> {
    if let Some(ep) = cli_epoch {
        need(ep >= 1, "ERR_EPOCH_SHAPE", "--epoch must be >= 1")?;
    }
    if paths.len() == 1 {
        let raw = read_cli_file(&paths[0])?;
        let val: Value = serde_json::from_slice(&raw)
            .map_err(|e| VerifyError::new("ERR_SCHEMA", e.to_string()))?;
        if let Some(reports_arr) = val.get("reports").and_then(|v| v.as_array()) {
            let mut out_reports = Vec::new();
            for item in reports_arr {
                let exp_roles: BTreeMap<String, Value> = item["expected_roles"]
                    .as_object()
                    .ok_or_else(|| VerifyError::new("ERR_SCHEMA", "missing expected_roles"))?
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect();
                let mans = item["manifests"]
                    .as_array()
                    .ok_or_else(|| VerifyError::new("ERR_SCHEMA", "missing manifests"))?;
                for m in mans {
                    verify_manifest_payload_binding(m)?;
                }
                let ep = cli_epoch.unwrap_or_else(|| item["epoch"].as_u64().unwrap_or(1));
                let obs_r = item.get("observed_rounds").and_then(|v| v.as_array()).map(|v| v.as_slice());
                let prefixes: Option<BTreeMap<String, String>> = item
                    .get("observed_endpoint_prefixes")
                    .and_then(|v| v.as_object())
                    .map(|o| o.iter().filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string()))).collect());
                let rep = analyze_manifests(&exp_roles, mans, ep, obs_r, prefixes.as_ref())?;
                validate_dependency_report_epistemics(&rep)?;
                out_reports.push(rep);
            }
            return Ok(json!({
                "reports": out_reports,
                "independence_proven": false,
            }));
        }
        if val.get("expected_roles").is_some() && val.get("manifests").is_some() {
            let exp_roles: BTreeMap<String, Value> = val["expected_roles"]
                .as_object()
                .ok_or_else(|| VerifyError::new("ERR_SCHEMA", "bad expected_roles"))?
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            let mans = val["manifests"]
                .as_array()
                .ok_or_else(|| VerifyError::new("ERR_SCHEMA", "bad manifests"))?;
            for m in mans {
                verify_manifest_payload_binding(m)?;
            }
            let ep = cli_epoch.unwrap_or_else(|| val["epoch"].as_u64().unwrap_or(1));
            let obs_r = val.get("observed_rounds").and_then(|v| v.as_array()).map(|v| v.as_slice());
            let prefixes: Option<BTreeMap<String, String>> = val
                .get("observed_endpoint_prefixes")
                .and_then(|v| v.as_object())
                .map(|o| o.iter().filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string()))).collect());
            let rep = analyze_manifests(&exp_roles, mans, ep, obs_r, prefixes.as_ref())?;
            validate_dependency_report_epistemics(&rep)?;
            return Ok(rep);
        }
    }

    // Multiple individual manifest envelopes (or single manifest file)
    let mut manifests = Vec::new();
    let mut expected_roles: BTreeMap<String, Value> = BTreeMap::new();
    let mut role_keys_list = Vec::new();
    let mut detected_epoch = cli_epoch;

    for p in paths {
        let raw = read_cli_file(p)?;
        let m: Value = serde_json::from_slice(&raw)
            .map_err(|e| VerifyError::new("ERR_SCHEMA", e.to_string()))?;
        let rid = m
            .get("role_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| VerifyError::new("ERR_SCHEMA", "manifest missing role_id"))?
            .to_string();
        let _pobj = m
            .get("payload_obj")
            .ok_or_else(|| VerifyError::new("ERR_SCHEMA", "manifest missing payload_obj"))?;
        let cbor_obj = verify_manifest_payload_binding(&m)?;
        need(
            cbor_obj.get("role_id").and_then(|v| v.as_str()) == Some(rid.as_str()),
            "ERR_MANIFEST_BINDING",
            format!("manifest role_id {rid:?} != decoded CBOR role_id"),
        )?;
        let ed_hex = cbor_obj
            .get("ed25519_pub_hex")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let pq_hex = cbor_obj
            .get("mldsa65_pub_hex")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let sig_fmt = m.get("sig_format").and_then(|v| v.as_str()).unwrap_or("ailee_cose");
        if detected_epoch.is_none() {
            detected_epoch = cbor_obj.get("epoch").and_then(|v| v.as_u64());
        }
        let signer_key_id = m
            .get("vcp_bundle")
            .and_then(|vb| vb.get("signer_key_id"))
            .cloned()
            .unwrap_or(Value::Null);
        need(
            !expected_roles.contains_key(&rid),
            "ERR_SCHEMA",
            format!("duplicate role_id {rid:?} in manifest inputs"),
        )?;
        expected_roles.insert(
            rid,
            json!({
                "ed_raw_hex": ed_hex,
                "pq_raw_hex": pq_hex,
                "sig_format": sig_fmt,
                "signer_key_id": signer_key_id,
            }),
        );
        role_keys_list.push(json!({
            "ed25519_pub_hex": ed_hex,
            "mldsa65_pub_hex": pq_hex,
        }));
        manifests.push(m);
    }
    need(!manifests.is_empty(), "ERR_SCHEMA", "no manifests supplied")?;
    assert_raw_keys_distinct(&role_keys_list)?;
    let ep = cli_epoch.or(detected_epoch).unwrap_or(1);
    let rep = analyze_manifests(&expected_roles, &manifests, ep, None, None)?;
    validate_dependency_report_epistemics(&rep)?;
    Ok(rep)
}

fn run_verify_public_bundle(
    bundle_dir: &Path,
    canaries_file: Option<&Path>,
) -> ailee_verify::error::Result<Value> {
    let canaries = match canaries_file {
        Some(p) => {
            let s = String::from_utf8(read_cli_file(p)?)
                .map_err(|e| VerifyError::new("ERR_SCHEMA", format!("invalid utf-8 canaries file: {e}")))?;
            Some(
                s.lines()
                    .filter(|l| !l.trim().is_empty())
                    .map(|l| l.to_string())
                    .collect::<Vec<_>>(),
            )
        }
        None => None,
    };
    verify_public_bundle(bundle_dir, canaries.as_deref())
}

fn run_verify_opening(
    public_graph: &Path,
    public_context: &Path,
    opening: &Path,
    private_keys_context: Option<&Path>,
) -> ailee_verify::error::Result<Value> {
    let pg: Value = serde_json::from_slice(&read_cli_file(public_graph)?)
        .map_err(|e| VerifyError::new("ERR_SCHEMA", e.to_string()))?;
    let pc: Value = serde_json::from_slice(&read_cli_file(public_context)?)
        .map_err(|e| VerifyError::new("ERR_SCHEMA", e.to_string()))?;
    let op: Value = serde_json::from_slice(&read_cli_file(opening)?)
        .map_err(|e| VerifyError::new("ERR_SCHEMA", e.to_string()))?;
    let pctx: Option<Value> = match private_keys_context {
        Some(p) => Some(
            serde_json::from_slice(&read_cli_file(p)?)
                .map_err(|e| VerifyError::new("ERR_SCHEMA", e.to_string()))?,
        ),
        None => None,
    };
    verify_opening(&pg, &pc, &op, pctx.as_ref())
}

#[allow(clippy::too_many_arguments)]
fn run_verify_wire(
    frame_bin: Option<&Path>,
    frame_hex_file: Option<&Path>,
    allowlist_path: &Path,
    protocol_version: Option<&str>,
    peer_node_id: Option<&str>,
    peer_spki_sha256: Option<&str>,
    expected_receiver_id: Option<&str>,
    min_epoch: u64,
    now: Option<u64>,
) -> ailee_verify::error::Result<Value> {
    need(min_epoch >= 1, "ERR_EPOCH_SHAPE", "--min-epoch must be >= 1")?;
    for (flag, val) in [
        ("--protocol-version", protocol_version),
        ("--peer-node-id", peer_node_id),
        ("--peer-spki-sha256", peer_spki_sha256),
        ("--expected-receiver-id", expected_receiver_id),
    ] {
        if let Some(s) = val {
            need(!s.is_empty(), "ERR_SCHEMA", format!("{flag} must not be empty"))?;
        }
    }
    if let Some(spki) = peer_spki_sha256 {
        decode_hex_exact(spki, Some(32))
            .map_err(|_| VerifyError::new("ERR_TLS_SPKI_BINDING_MISMATCH", "invalid --peer-spki-sha256 hex"))?;
        need(
            spki.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
            "ERR_TLS_SPKI_BINDING_MISMATCH",
            "--peer-spki-sha256 must be lowercase hex",
        )?;
    }

    let framed = if let Some(p) = frame_hex_file {
        let txt = String::from_utf8(read_cli_file(p)?)
            .map_err(|e| VerifyError::new("ERR_SCHEMA", format!("invalid utf-8 frame hex: {e}")))?;
        decode_hex_exact(txt.trim(), None)?
    } else if let Some(p) = frame_bin {
        read_cli_file(p)?
    } else {
        return Err(VerifyError::new("ERR_SCHEMA", "missing --frame-bin or --frame-hex-file"));
    };
    let allowlist: Value = serde_json::from_slice(&read_cli_file(allowlist_path)?)
        .map_err(|e| VerifyError::new("ERR_ALLOWLIST_SCHEMA", e.to_string()))?;
    let mut metrics = PreAuthMetrics::default();
    let (verified, detail) = verify_wire_frame_message_with_metrics(
        &framed,
        &allowlist,
        protocol_version,
        peer_node_id,
        peer_spki_sha256,
        expected_receiver_id,
        min_epoch,
        now,
        &mut metrics,
    )?;
    let outer = decode_cbor(&framed[4..], true)?;
    let msg_type = outer.map_get_str("msg_type").and_then(|v| v.as_str()).map(|s| s.to_string());
    let ver = outer.map_get_str("protocol_version").and_then(|v| v.as_str()).map(|s| s.to_string());
    let prof = outer.map_get_str("profile_id").and_then(|v| v.as_str()).map(|s| s.to_string());
    if !verified {
        return Ok(json!({
            "verified": false,
            "pre_auth_reject": true,
            "error_code": detail,
            "msg_type": msg_type,
            "protocol_version": ver,
            "crypto_verifications": metrics.crypto_verifications,
        }));
    }
    let payload = decode_cbor(
        outer.map_get_str("payload_cbor").and_then(|v| v.as_bytes()).unwrap_or(&[]),
        false,
    )?;
    let sender_node_id = payload.map_get_str("sender_node_id").and_then(|v| v.as_str()).map(|s| s.to_string());
    let epoch = payload
        .map_get_str("epoch")
        .and_then(|v| v.as_int())
        .and_then(|i| u64::try_from(i).ok());
    Ok(json!({
        "verified": true,
        "pre_auth_reject": false,
        "msg_type": msg_type,
        "protocol_version": ver,
        "profile_id": prof,
        "sender_node_id": sender_node_id,
        "epoch": epoch,
        "crypto_verifications": metrics.crypto_verifications,
    }))
}

fn run_verification(cmd: Commands) -> ailee_verify::error::Result<Value> {
    match cmd {
        #[cfg(unix)]
        Commands::Wallet(cmd) => economy::wallet(cmd).map_err(economy::error),
        #[cfg(unix)]
        Commands::OperatorStatus { human:false,.. } => economy::onboarding::terminal_status().map_err(economy::error),
        #[cfg(unix)]
        Commands::OperatorStatus {..} | Commands::Pilot {..} | Commands::Control {..} | Commands::Onboard | Commands::Dashboard { .. } | Commands::Window(_) | Commands::Serve(_) => Err(VerifyError::new("ERR_QUERY_SOURCE", "interactive mode is not a query source")),
        #[cfg(unix)]
        Commands::Rewards(cmd) => economy::rewards(cmd).map_err(economy::error),
        #[cfg(unix)]
        Commands::VerifySettlement(cmd) => economy::verify_settlement(cmd).map_err(economy::error),
        #[cfg(unix)]
        Commands::Service(cmd) => economy::run(cmd).map_err(economy::error),
        Commands::ExportIgniteGraph(args) => ignite_graph::export(args),
        Commands::VerifyIgniteGraph(args) => ignite_graph::verify(args),
        Commands::ExportIgniteBeacon(args) => ignite::export(args),
        Commands::VerifyIgniteBeacon(args) => ignite::verify(args),
        Commands::ExportWebGraph(args) => web_graph::export(args),
        Commands::VerifyWebGraph(args) => {
            need(!args.explore, "ERR_QUERY_SOURCE", "interactive mode is not a query source")?;
            Ok(web_graph::verify(args)?.report)
        }
        Commands::ExportWebPackage(args) => web_package::export(args),
        Commands::VerifyWebPackage(args) => {
            need(!args.explore, "ERR_QUERY_SOURCE", "interactive mode is not a query source")?;
            web_package::verify(&args)?.report()
        }
        Commands::BenchmarkWebEfficiency { scenario, body_bytes, rounds, repetitions } =>
            web_compute::efficiency::benchmark(scenario,body_bytes,rounds,repetitions),
        Commands::AssessWebEnergy { benchmark, meter } =>
            web_compute::efficiency::assess_energy(&benchmark,&meter),
        Commands::ComputeWeb { snapshot, expected_sha256, chunk_bytes } =>
            web_compute::compute_snapshot(&snapshot,expected_sha256.as_deref(),chunk_bytes),
        Commands::VerifyWebComputation { snapshot, receipt, expected_sha256, chunk_bytes } =>
            web_compute::verify_snapshot_computation(&snapshot,expected_sha256.as_deref(),&receipt,chunk_bytes),
        Commands::BenchmarkWebComputation { snapshot, expected_sha256, chunk_bytes, requests, rounds } =>
            web_compute::benchmark(&snapshot,expected_sha256.as_deref(),chunk_bytes,requests,rounds),
        Commands::Explore { .. } => Err(VerifyError::new("ERR_QUERY_SOURCE", "interactive explorer is not a query source")),
        Commands::InspectUrl { url, snapshot } => web_observation::inspect_url(&url, snapshot),
        Commands::InspectWebSnapshot { snapshot, expected_sha256 } =>
            web_observation::inspect_snapshot(&snapshot, expected_sha256.as_deref()),
        Commands::CompareWebSnapshots { first, second, first_expected_sha256, second_expected_sha256 } =>
            web_observation::compare_snapshots(&first, &second, first_expected_sha256.as_deref(), second_expected_sha256.as_deref()),
        Commands::Query { .. } => Err(VerifyError::new("ERR_QUERY_SOURCE", "nested query denied")),
        Commands::RenderReport(_) => Err(VerifyError::new("ERR_QUERY_SOURCE", "report renderer is not a query source")),
        Commands::Conformance {
            conformance_dir,
            output,
        } => match run_conformance_suite(&conformance_dir) {
            Ok(rep) => {
                if let Some(out_p) = output {
                    if let Err(e) = std::fs::write(&out_p, serde_json::to_string_pretty(&rep).unwrap() + "\n") {
                        eprintln!("write output failed: {e}");
                        std::process::exit(1);
                    }
                }
                let mut summary = rep.clone();
                if let Some(obj) = summary.as_object_mut() {
                    obj.remove("results");
                }
                Ok(summary)
            }
            Err(e) => Err(e),
        },
        Commands::VerifyPublicBundle {
            bundle_dir,
            canaries_file,
        } => run_verify_public_bundle(&bundle_dir, canaries_file.as_deref()),
        Commands::AnalyzeManifests { paths, epoch } => run_analyze_manifests(&paths, epoch),
        Commands::VerifyOpening {
            public_graph,
            public_context,
            opening,
            private_keys_context,
        } => run_verify_opening(
            &public_graph,
            &public_context,
            &opening,
            private_keys_context.as_deref(),
        ),
        Commands::VerifyWire {
            frame_bin,
            frame_hex_file,
            allowlist,
            protocol_version,
            peer_node_id,
            peer_spki_sha256,
            expected_receiver_id,
            min_epoch,
            now,
        } => run_verify_wire(
            frame_bin.as_deref(),
            frame_hex_file.as_deref(),
            &allowlist,
            protocol_version.as_deref(),
            peer_node_id.as_deref(),
            peer_spki_sha256.as_deref(),
            expected_receiver_id.as_deref(),
            min_epoch,
            now,
        ),
        Commands::VerifyBitcoinAnchor { bundle, trusted_mainnet_tip, minimum_confirmations } => {
            read_cli_file(&bundle).and_then(|raw| {
                let doc = web_anchor::native_document(&raw)?;
                verify_bitcoin_anchor_with_trusted_tip(&doc, trusted_mainnet_tip.as_deref(), minimum_confirmations)
            })
        }
        Commands::VerifyBridgeAnchor { attachment, commitment, tip, tip_sha256, minimum_confirmations } => {
            ailee_verify::bridge::verify_bridge_anchor(&attachment, &commitment, &tip, &tip_sha256, minimum_confirmations)
        }
        Commands::VerifyBridgePairAnchors { a_attachment, a_commitment, b_attachment, b_commitment, tip, tip_sha256, minimum_confirmations } => {
            ailee_verify::bridge::verify_bridge_pair_anchors(&a_attachment, &a_commitment, &b_attachment, &b_commitment, &tip, &tip_sha256, minimum_confirmations)
        }
        Commands::VerifyCollectivePackage(args) => collective::verify(args),
        Commands::VerifyCompactEvidencePair { manifest, member_0, member_1, commitment } => {
            ailee_verify::compact_evidence::verify_compact_evidence_pair(&manifest, &member_0, &member_1, &commitment)
        }
        Commands::VerifyDualClock { bundle, trusted_mainnet_tip, minimum_confirmations } => {
            read_cli_file(&bundle).and_then(|raw| {
                let doc: Value = serde_json::from_slice(&raw)
                    .map_err(|e| VerifyError::new("ERR_SCHEMA", e.to_string()))?;
                verify_dual_clock_with_trusted_tip(&doc, trusted_mainnet_tip.as_deref(), minimum_confirmations)
            })
        }
        Commands::VerifyExecutionAssertions { bundle, history_id, qualification } => {
            ailee_verify::history::verify_execution_assertions(&bundle, &history_id, qualification)
        }
        Commands::VerifyExecutionReplay { bundle, history_id, qualification } => {
            ailee_verify::history::verify_execution_replay(&bundle, &history_id, qualification)
        }
        Commands::VerifyOperatorHistory { bundle, history_id, trust, trust_sha256, checks } => {
            ailee_verify::history::verify_operator_history(&bundle, &history_id, &trust, &trust_sha256, &checks)
        }
        Commands::VerifyHistoryInterchange { package, history_id, trust, trust_sha256, checks } => {
            ailee_verify::history::verify_history_interchange(&package, &history_id, &trust, &trust_sha256, &checks)
        }
        Commands::VerifyCustodyTransitions { evidence, target_sha256, pins } => {
            ailee_verify::custody::verify_custody_transitions(&evidence, &pins, &target_sha256)
        }
        Commands::VerifyCustodyChain { receipts, pins } => {
            ailee_verify::custody::verify_custody_chain(&receipts, &pins)
        }
        Commands::VerifyFederatedRound { bundle } => {
            read_cli_file(&bundle).and_then(|raw| {
                let doc: Value = serde_json::from_slice(&raw)
                    .map_err(|e| VerifyError::new("ERR_SCHEMA", e.to_string()))?;
                verify_federated_round_bundle(&doc)
            })
        }
    }
}

fn run_query(sql: &str, args: Vec<String>) -> ailee_verify::error::Result<Value> {
    evidence_query::validate_sql(sql)?;
    let name = args.first().cloned().ok_or_else(|| VerifyError::new("ERR_QUERY_SOURCE", "missing verification command"))?;
    // Exclude conformance (can write output), wire (can return rejection reports),
    // and all unrelated commands. Only native verification or explicit web observations enter the projection.
    need(matches!(name.as_str(),
        "inspect-url" | "inspect-web-snapshot" | "compare-web-snapshots" | "verify-web-computation" | "verify-web-package" | "verify-web-graph" | "verify-ignite-graph" |
        "verify-custody-transitions" | "verify-custody-chain" |
        "verify-bitcoin-anchor" | "verify-bridge-anchor" | "verify-bridge-pair-anchors" |
        "verify-history-interchange" | "verify-operator-history" |
        "verify-execution-replay" | "verify-execution-assertions" |
        "verify-dual-clock" | "verify-compact-evidence-pair" | "verify-collective-package"
    ), "ERR_QUERY_SOURCE", "unsupported verification command")?;
    let cmd = Cli::try_parse_from(std::iter::once("ailee-verify".to_owned()).chain(args))
        .map_err(|e| VerifyError::new("ERR_QUERY_SOURCE", e.to_string()))?.cmd;
    let (report, rows) = match cmd {
        Commands::InspectUrl { snapshot: true, .. } =>
            return Err(VerifyError::new("ERR_QUERY_SOURCE", "raw snapshot export is not a SQL source")),
        Commands::VerifyCustodyTransitions { evidence, target_sha256, pins } =>
            ailee_verify::custody::verify_custody_transitions_with_rows(&evidence, &pins, &target_sha256)?,
        other => (run_verification(other)?, Vec::new()),
    };
    evidence_query::query(&name, report, rows, sql)
}

fn main() {
    let cli = Cli::try_parse().unwrap_or_else(|e| {
        if e.use_stderr() {
            eprintln!("{}", explorer::terminal_text(&e.to_string()));
            std::process::exit(e.exit_code());
        }
        e.exit()
    });
    let res = match cli.cmd {
        #[cfg(unix)]
        Commands::OperatorStatus { human:true, companion, case } => {
            if let Err(e) = economy::onboarding::human(companion.as_deref(),case.as_deref(),&mut std::io::stdout().lock()){
                eprintln!("{}", explorer::terminal_text(&e.to_string()));
                std::process::exit(1);
            }
            return;
        }
        #[cfg(unix)]
        Commands::Pilot { args } => control_window::dispatch(args,false),
        #[cfg(unix)]
        Commands::Control { args } => control_window::dispatch(args,true),
        #[cfg(unix)]
        Commands::Dashboard { trust, companion, port } => {
            if let Err(err) = economy::onboarding::dashboard(
                trust.as_deref(), companion, port, &mut std::io::stdin().lock(), &mut std::io::stdout().lock()
            ) {
                eprintln!("ERR_DASHBOARD: {}", explorer::terminal_text(&err.to_string()).replace('\n', "\\n"));
                std::process::exit(1);
            }
            return;
        }
        #[cfg(unix)]
        Commands::Serve(args) => {
            if let Err(err) = control_window::serve(args) {
                eprintln!("ERR_SERVE: {}", explorer::terminal_text(&err));
                std::process::exit(1);
            }
            return;
        }
        #[cfg(unix)]
        Commands::Window(args) => {
            if let Err(err) = control_window::launch(args) {
                eprintln!("ERR_CONTROL_CENTER: {}", explorer::terminal_text(&err));
                std::process::exit(1);
            }
            return;
        }
        #[cfg(unix)]
        Commands::Onboard => {
            if let Err(err) = economy::onboarding::run(
                &mut std::io::stdin().lock(), &mut std::io::stdout().lock()
            ) {
                eprintln!("ERR_ONBOARDING: {}", explorer::terminal_text(&err.to_string()).replace('\n', "\\n"));
                std::process::exit(1);
            }
            return;
        }
        Commands::VerifyWebGraph(args) if args.explore => {
            let result = web_graph::verify(args).and_then(|graph| {
                let complete = graph.report["graph_verified"] == true;
                explorer::open_graph(graph, &mut std::io::stdin().lock(), &mut std::io::stdout().lock())?;
                Ok(complete)
            });
            match result {
                Ok(true) => return,
                Ok(false) => std::process::exit(3),
                Err(err) => {
                    eprintln!("{}", explorer::terminal_text(&err.to_string()));
                    std::process::exit(1);
                }
            }
        }
        Commands::VerifyWebPackage(args) if args.explore => {
            let result = web_package::verify(&args).and_then(|package| explorer::open_package(
                package, &mut std::io::stdin().lock(), &mut std::io::stdout().lock()
            ));
            if let Err(err) = result {
                eprintln!("{}", explorer::terminal_text(&err.to_string()));
                std::process::exit(1);
            }
            return;
        }
        Commands::Explore { url, snapshot, expected_sha256 } => {
            let result = explorer::run(
                url.as_deref(), snapshot.as_deref(), expected_sha256.as_deref(),
                &mut std::io::stdin().lock(), &mut std::io::stdout().lock()
            );
            if let Err(err) = result {
                eprintln!("{}", explorer::terminal_text(&err.to_string()).replace('\n', "\\n"));
                std::process::exit(1);
            }
            return;
        }
        Commands::RenderReport(args) => {
            match report::run(args) {
                Ok(text) => {
                    print!("{text}");
                    return;
                }
                Err(err) => {
                    eprintln!("{}", explorer::terminal_text(&err.to_string()).replace('\n', "\\n"));
                    std::process::exit(1);
                }
            }
        }
        Commands::Query { sql, verification } => run_query(&sql, verification),
        cmd => run_verification(cmd),
    };
    match res {
        Ok(val) => {
            println!("{}", explorer::terminal_text(&serde_json::to_string_pretty(&val).unwrap()));
            if val["version"] == "ailee-continuity-report/1" && val["eligible"] != true {
                std::process::exit(3);
            }
            if matches!(val["version"].as_str(), Some("ailee-web-graph/1" | "ailee-web-graph-query/1"))
                && val["graph_verified"] == false {
                std::process::exit(3);
            }
        }
        Err(err) => {
            eprintln!("{}", explorer::terminal_text(&err.to_string()).replace('\n', "\\n"));
            std::process::exit(1);
        }
    }
}
