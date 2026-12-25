use std::collections::BTreeMap;
use std::path::PathBuf;

use clap::{Parser, Subcommand};
use serde_json::{json, Value};

use ailee_verify::conformance::run_conformance_suite;
use ailee_verify::crypto::assert_raw_keys_distinct;
use ailee_verify::error::{VerifyError, need};
use ailee_verify::graph::{
    analyze_manifests, validate_dependency_report_epistemics, verify_manifest_payload_binding,
    verify_public_bundle,
};

#[derive(Parser)]
#[command(name = "ailee-verify", version, about = "Independent Rust verifier for AILEE Protocol Wire Spec v1")]
struct Cli {
    #[command(subcommand)]
    cmd: Commands,
}

#[derive(Subcommand)]
enum Commands {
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
}

fn run_analyze_manifests(paths: &[PathBuf], cli_epoch: Option<u64>) -> ailee_verify::error::Result<Value> {
    if paths.len() == 1 {
        let raw = std::fs::read(&paths[0])
            .map_err(|e| VerifyError::new("ERR_SCHEMA", format!("read {}: {e}", paths[0].display())))?;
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
                let ep = item["epoch"].as_u64().unwrap_or(1);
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
        let raw = std::fs::read(p)
            .map_err(|e| VerifyError::new("ERR_SCHEMA", format!("read {}: {e}", p.display())))?;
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
    let ep = detected_epoch.unwrap_or(1);
    let rep = analyze_manifests(&expected_roles, &manifests, ep, None, None)?;
    validate_dependency_report_epistemics(&rep)?;
    Ok(rep)
}

fn main() {
    let cli = Cli::parse();
    let res = match cli.cmd {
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
        } => {
            let canaries = canaries_file.and_then(|p| {
                std::fs::read_to_string(p).ok().map(|s| {
                    s.lines()
                        .filter(|l| !l.trim().is_empty())
                        .map(|l| l.to_string())
                        .collect::<Vec<_>>()
                })
            });
            verify_public_bundle(&bundle_dir, canaries.as_deref())
        }
        Commands::AnalyzeManifests { paths, epoch } => run_analyze_manifests(&paths, epoch),
    };

    match res {
        Ok(val) => {
            println!("{}", serde_json::to_string_pretty(&val).unwrap());
        }
        Err(err) => {
            eprintln!("{err}");
            std::process::exit(1);
        }
    }
}
