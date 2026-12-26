//! Standalone CLI checks with an offline, versioned Python-generated fixture.
use std::path::Path;
use std::process::{Command, Output};

use ailee_verify::cbor::{encode_cbor, CborValue as Cbor};
use ailee_verify::crypto::{cose_key_thumbprint, sha256_bytes, sha256_hex, ED_ALG};
use ailee_verify::wire::{idempotency_key_hex, slot_key_hex};
use ed25519_dalek::{Signer as _, SigningKey};
use serde_json::{json, Value};

const FIXTURE: &str = "tests/fixtures/execution-history-v1/two-events.cbor";
const HISTORY_ID: &str = "0123456789abcdef0123456789abcdef";
const ADD_HEX: &str =
    "0061736d0100000001070160027f7f017f030201000707010361646400000a09010700200020016a0b";
const MUL_HEX: &str =
    "0061736d0100000001070160027f7f017f03020100070701036d756c00000a09010700200020016c0b";
const ADD_DIGEST: &str = "f61fd62f57c41269c3c23f360eeaf1090b1db9c38651106674d48bc65dba88ba";
const MUL_DIGEST: &str = "887740eb3ee4bdebda9e3c13e06046464ae634f6e66cb537acb5fd2131ed2cf0";

fn run(path: &Path, id: &str, opt_in: bool) -> Output {
    invoke("verify-execution-assertions", path, id, opt_in)
}

fn replay(path: &Path, id: &str, opt_in: bool) -> Output {
    invoke("verify-execution-replay", path, id, opt_in)
}

fn invoke(command: &str, path: &Path, id: &str, opt_in: bool) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ailee-verify"));
    cmd.env_clear()
        .env("PATH", "")
        .args([command, "--history-id", id, "--bundle"])
        .arg(path);
    if opt_in {
        cmd.arg("--qualification");
    }
    cmd.output().unwrap()
}

fn rejects(output: Output, code: &str) {
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8(output.stderr).unwrap().starts_with(code));
}

#[test]
fn authenticates_only_the_supplied_qualification_prefix() {
    let path = Path::new(FIXTURE);
    assert_eq!(
        sha256_hex(&std::fs::read(path).unwrap()),
        "af520b9aa768f28903c127604699a9db3e028508c6cf5dd62bc6bd26f01c94dd"
    );
    let output = run(path, HISTORY_ID, true);
    assert!(output.status.success(), "{:?}", output.stderr);
    let v: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(v["assessment"], "authenticated_fixture_assertions");
    assert_eq!(v["count"], 2);
    assert_eq!(v["epoch"], 1);
    assert_eq!(v["operation"], "add");
    assert_eq!(v["network"], "synthetic-offline");
    assert_eq!(v["prefix_linked"], true);
    assert_eq!(
        v["artifact_sha256"],
        "f61fd62f57c41269c3c23f360eeaf1090b1db9c38651106674d48bc65dba88ba"
    );
    assert_ne!(v["root_kid"], v["issuer_kid"]);
    assert_ne!(v["issuer_kid"], v["executor_kid"]);
    assert_eq!(
        v["head"],
        "27a2118ed805e7d7cf3b0808a43a20fae6c9567fde4d5a3c5e46036c9fde16e9"
    );
    assert_eq!(v["assertions"][0]["reported_output_hex"], "2a000000");
    assert_eq!(v["assertions"][1]["reported_output_hex"], "00000000");
    for key in [
        "execution_verified",
        "operational_authority",
        "history_complete",
        "proof_verified",
    ] {
        assert_eq!(v[key], false);
    }
    for key in ["time_evidence", "witness_evidence", "bitcoin_evidence"] {
        assert_eq!(v[key], "missing");
    }
    assert_eq!(v["replay"], "not_performed");
    assert!(v.get("replay_verified").is_none());
    assert!(v["assertions"][0].get("replayed_output_hex").is_none());
    assert!(v.get("verified").is_none());
}

#[test]
fn requires_local_mode_and_history_id() {
    let path = Path::new(FIXTURE);
    rejects(
        run(path, HISTORY_ID, false),
        "ERR_HISTORY_QUALIFICATION_REQUIRED",
    );
    rejects(run(path, &"1".repeat(32), true), "ERR_HISTORY_INVALID");
    rejects(
        run(path, &HISTORY_ID.to_uppercase(), true),
        "ERR_HISTORY_INVALID",
    );
}

#[test]
fn distinguishes_missing_files_from_malformed_or_oversized_evidence() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("history.cbor");
    rejects(run(&path, HISTORY_ID, true), "ERR_HISTORY_MISSING");
    std::fs::write(&path, [0xff]).unwrap();
    rejects(run(&path, HISTORY_ID, true), "ERR_CBOR");
    std::fs::write(&path, [0; 32769]).unwrap();
    rejects(run(&path, HISTORY_ID, true), "ERR_HISTORY_READ");
}

#[cfg(unix)]
#[test]
fn refuses_symlink_to_valid_evidence() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("alias.cbor");
    std::os::unix::fs::symlink(Path::new(FIXTURE).canonicalize().unwrap(), &path).unwrap();
    rejects(run(&path, HISTORY_ID, true), "ERR_HISTORY_READ");
    rejects(replay(&path, HISTORY_ID, true), "ERR_HISTORY_READ");
}

#[test]
fn deterministic_replay_matches_only_the_supplied_calls() {
    let path = Path::new(FIXTURE);
    let output = replay(path, HISTORY_ID, true);
    assert!(output.status.success(), "{:?}", output.stderr);
    let again = replay(path, HISTORY_ID, true);
    assert!(again.status.success());
    assert_eq!(output.stdout, again.stdout);
    let v: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(v["assessment"], "matched_fixture_replay");
    assert_eq!(v["mode"], "qualification");
    assert_eq!(v["public_test_keys"], true);
    assert_eq!(v["replay_verified"], true);
    assert_eq!(v["replay_engine"], "ailee-wasm-i32/1");
    assert_eq!(v["count"], 2);
    assert_eq!(v["assertions"][0]["replayed_output_hex"], "2a000000");
    assert_eq!(v["assertions"][1]["replayed_output_hex"], "00000000");
    assert_eq!(v["assertions"].as_array().unwrap().len(), 2);
    for event in v["assertions"].as_array().unwrap() {
        assert_eq!(event["reported_output_hex"], event["replayed_output_hex"]);
    }
    for key in [
        "historical_execution_verified",
        "execution_verified",
        "proof_verified",
        "operational_authority",
        "history_complete",
    ] {
        assert_eq!(v[key], false);
    }
    for key in ["time_evidence", "witness_evidence", "bitcoin_evidence"] {
        assert_eq!(v[key], "missing");
    }
    assert!(v.get("verified").is_none());
}

#[test]
fn valid_fixture_signatures_cannot_rescue_a_false_output() {
    let path = Path::new("tests/fixtures/execution-history-v1/signed-false-output.cbor");
    let assertion = run(path, HISTORY_ID, true);
    assert!(assertion.status.success());
    let v: Value = serde_json::from_slice(&assertion.stdout).unwrap();
    assert_eq!(v["assertions"][1]["reported_output_hex"], "6c696521");
    assert_eq!(v["replay"], "not_performed");
    assert!(v.get("replay_verified").is_none());
    rejects(replay(path, HISTORY_ID, true),
        "ERR_REPLAY_OUTPUT_MISMATCH: event 2 signed output 6c696521 differs from replayed output 00000000");
}

#[test]
fn replay_rejects_changed_code_before_evaluation() {
    let path = Path::new("tests/fixtures/execution-history-v1/altered-module.cbor");
    for result in [run(path, HISTORY_ID, true), replay(path, HISTORY_ID, true)] {
        rejects(
            result,
            "ERR_HISTORY_INVALID: artifact outside signed catalog",
        );
    }
}

#[test]
fn replay_shares_the_assertion_preconditions() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("evidence.cbor");
    rejects(
        replay(Path::new(FIXTURE), HISTORY_ID, false),
        "ERR_HISTORY_QUALIFICATION_REQUIRED",
    );
    rejects(
        replay(Path::new(FIXTURE), &"f".repeat(32), true),
        "ERR_HISTORY_INVALID",
    );
    rejects(replay(&path, HISTORY_ID, true), "ERR_HISTORY_MISSING");
    std::fs::write(&path, [0xff]).unwrap();
    rejects(replay(&path, HISTORY_ID, true), "ERR_CBOR");
    std::fs::write(&path, [0; 32769]).unwrap();
    rejects(replay(&path, HISTORY_ID, true), "ERR_HISTORY_READ");
}

fn history_msg(kind: &str, obj: &Cbor) -> Vec<u8> {
    let mut raw = format!("ailee-history-1/{kind}\0").into_bytes();
    raw.extend(encode_cbor(obj).unwrap());
    raw
}

fn cbor_map(entries: Vec<(&str, Cbor)>) -> Cbor {
    Cbor::Map(
        entries
            .into_iter()
            .map(|(k, v)| (Cbor::Text(k.to_owned()), v))
            .collect(),
    )
}

type CallSpec<'a> = (&'a [u8], &'a [u8], &'a [u8], &'a str);

fn build_operator_case(catalog: bool, calls: &[CallSpec<'_>]) -> Value {
    let root = SigningKey::from_bytes(&[0x11u8; 32]);
    let issuer = SigningKey::from_bytes(&[0x22u8; 32]);
    let executor = SigningKey::from_bytes(&[0x33u8; 32]);
    let root_pub = root.verifying_key().to_bytes();
    let issuer_pub = issuer.verifying_key().to_bytes();
    let executor_pub = executor.verifying_key().to_bytes();
    let add = hex::decode(ADD_HEX).unwrap();
    let mul = hex::decode(MUL_HEX).unwrap();

    let mut policy_pairs = vec![
        ("profile", Cbor::Text(if catalog {
            "ailee-runtime-execution/operator-v1"
        } else {
            "ailee-execution-history/operator-v1"
        }.into())),
        ("history_id", Cbor::Text(HISTORY_ID.into())),
        ("mode", Cbor::Text("offline_operator".into())),
        ("network", Cbor::Text("synthetic-offline".into())),
        ("epoch", Cbor::Int(1)),
        ("max_events", Cbor::Int(16)),
        ("algorithm", Cbor::Text("Ed25519".into())),
        ("abi", Cbor::Text("i32le,i32le->i32le".into())),
        ("engine", Cbor::Text("node:WebAssembly".into())),
        ("node_majors", Cbor::Array([20, 22, 24, 26].into_iter().map(Cbor::Int).collect())),
        ("limits", Cbor::from_json(&json!({
            "guest_pages": 0, "imports": 0, "calls": 1, "input_bytes": 8,
            "output_bytes": 4, "timeout_ms": 3000
        })).unwrap()),
        ("root", Cbor::Bytes(root_pub.to_vec())),
        ("issuer", Cbor::Bytes(issuer_pub.to_vec())),
        ("executor", Cbor::Bytes(executor_pub.to_vec())),
    ];
    if catalog {
        policy_pairs.push(("catalog_version", Cbor::Text("ailee-bounded-i32/catalog-v1".into())));
        policy_pairs.push(("catalog", Cbor::Array(vec![
            cbor_map(vec![
                ("sha256", Cbor::Bytes(sha256_bytes(&add).to_vec())),
                ("export", Cbor::Text("add".into())),
            ]),
            cbor_map(vec![
                ("sha256", Cbor::Bytes(sha256_bytes(&mul).to_vec())),
                ("export", Cbor::Text("mul".into())),
            ]),
        ])));
    } else {
        policy_pairs.push(("operation", Cbor::Text("add".into())));
        policy_pairs.push(("artifact_sha256", Cbor::Bytes(sha256_bytes(&add).to_vec())));
    }
    let policy = cbor_map(policy_pairs);
    let policy_msg = history_msg("policy", &policy);
    let policy_digest = sha256_bytes(&policy_msg);
    let policy_sig = root.sign(&policy_msg).to_bytes();

    let trust = cbor_map(vec![
        ("version", Cbor::Text(if catalog {
            "ailee-runtime-operator-trust/1"
        } else {
            "ailee-operator-trust/1"
        }.into())),
        ("history_id", Cbor::Text(HISTORY_ID.into())),
        ("root", Cbor::Bytes(root_pub.to_vec())),
        ("issuer", Cbor::Bytes(issuer_pub.to_vec())),
        ("executor", Cbor::Bytes(executor_pub.to_vec())),
        ("policy_digest", Cbor::Bytes(policy_digest.to_vec())),
        ("policy_signature", Cbor::Bytes(policy_sig.to_vec())),
    ]);
    let trust_raw = encode_cbor(&trust).unwrap();
    let trust_pin = sha256_hex(&trust_raw);

    let issuer_id = hex::encode(cose_key_thumbprint(ED_ALG, &issuer_pub).unwrap());
    let executor_id = hex::encode(cose_key_thumbprint(ED_ALG, &executor_pub).unwrap());
    let mut head = [0u8; 32];
    let mut events = Vec::new();
    for (idx, (module, input, output, nonce)) in calls.iter().enumerate() {
        let mut req_pairs = vec![
            ("history_id", Cbor::Text(HISTORY_ID.into())),
            ("nonce", Cbor::Text((*nonce).into())),
            ("policy_digest", Cbor::Bytes(policy_digest.to_vec())),
            ("input", Cbor::Bytes(input.to_vec())),
            ("input_sha256", Cbor::Bytes(sha256_bytes(input).to_vec())),
        ];
        let mod_hash = sha256_bytes(module);
        if catalog {
            req_pairs.push(("module_sha256", Cbor::Bytes(mod_hash.to_vec())));
        }
        let req = cbor_map(req_pairs);
        let req_msg = history_msg("request", &req);
        let grant = cbor_map(vec![
            ("request", req),
            ("signature", Cbor::Bytes(issuer.sign(&req_msg).to_bytes().to_vec())),
        ]);
        let scoped = format!("{HISTORY_ID}/{nonce}");
        let mut rec_pairs = vec![
            ("sequence", Cbor::Int((idx + 1) as i128)),
            ("previous", Cbor::Bytes(head.to_vec())),
            ("grant_digest", Cbor::Bytes(sha256_bytes(&history_msg("grant", &grant)).to_vec())),
            ("slot_key", Cbor::Text(slot_key_hex(&issuer_id, &executor_id, 1, &scoped).unwrap())),
            ("idempotency_key", Cbor::Text(idempotency_key_hex(&issuer_id, &executor_id, &sha256_hex(&req_msg), 1, &scoped).unwrap())),
            ("node_version", Cbor::Text("24.3.0".into())),
            ("outcome", Cbor::Text("reported_output".into())),
            ("output", Cbor::Bytes(output.to_vec())),
            ("output_sha256", Cbor::Bytes(sha256_bytes(output).to_vec())),
        ];
        if catalog {
            rec_pairs.push(("module_sha256", Cbor::Bytes(mod_hash.to_vec())));
        }
        let rec = cbor_map(rec_pairs);
        let rec_sig = executor.sign(&history_msg("receipt", &rec)).to_bytes();
        let event = cbor_map(vec![
            ("grant", grant),
            ("receipt", rec),
            ("signature", Cbor::Bytes(rec_sig.to_vec())),
        ]);
        head = sha256_bytes(&history_msg("event", &event));
        events.push(event);
    }

    let mut bundle_pairs = vec![
        ("history_id", Cbor::Text(HISTORY_ID.into())),
        ("policy", policy),
        ("policy_signature", Cbor::Bytes(policy_sig.to_vec())),
        ("events", Cbor::Array(events)),
        ("head", Cbor::Bytes(head.to_vec())),
    ];
    if catalog {
        bundle_pairs.push(("artifacts", Cbor::Array(vec![Cbor::Bytes(add), Cbor::Bytes(mul)])));
    } else {
        bundle_pairs.push(("artifact", Cbor::Bytes(add)));
    }
    let bundle_raw = encode_cbor(&cbor_map(bundle_pairs)).unwrap();

    let dir = tempfile::tempdir().unwrap();
    let trust_path = dir.path().join("trust.cbor");
    let bundle_path = dir.path().join("bundle.cbor");
    std::fs::write(&trust_path, trust_raw).unwrap();
    std::fs::write(&bundle_path, bundle_raw).unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_ailee-verify"))
        .env_clear()
        .env("PATH", "")
        .args([
            "verify-operator-history",
            "--history-id",
            HISTORY_ID,
            "--trust",
        ])
        .arg(&trust_path)
        .args(["--trust-sha256", &trust_pin, "--bundle"])
        .arg(&bundle_path)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(out.stderr.is_empty());
    serde_json::from_slice(&out.stdout).unwrap()
}

#[test]
fn catalog_reports_include_authenticated_per_event_module_identity() {
    let add = hex::decode(ADD_HEX).unwrap();
    let mul = hex::decode(MUL_HEX).unwrap();
    let same_input = hex::decode("1100000019000000").unwrap();
    let add_out = hex::decode("2a000000").unwrap();
    let mul_out = hex::decode("a9010000").unwrap();
    let report = build_operator_case(
        true,
        &[
            (&add, &same_input, &add_out, "00000000000000000000000000000001"),
            (&mul, &same_input, &mul_out, "00000000000000000000000000000002"),
        ],
    );
    assert_eq!(report["operation"], "catalog");
    assert!(report["artifact_sha256"].is_null());
    assert_eq!(report["replay_engine"], "ailee-catalog-i32/1");
    assert_eq!(report["replay_verified"], true);
    let assertions = report["assertions"].as_array().unwrap();
    assert_eq!(assertions.len(), 2);
    assert_eq!(assertions[0]["input_hex"], "1100000019000000");
    assert_eq!(assertions[1]["input_hex"], "1100000019000000");
    assert_eq!(assertions[0]["reported_output_hex"], "2a000000");
    assert_eq!(assertions[0]["replayed_output_hex"], "2a000000");
    assert_eq!(assertions[0]["module_sha256"], ADD_DIGEST);
    assert_eq!(assertions[0]["operation"], "add");
    assert_eq!(assertions[1]["reported_output_hex"], "a9010000");
    assert_eq!(assertions[1]["replayed_output_hex"], "a9010000");
    assert_eq!(assertions[1]["module_sha256"], MUL_DIGEST);
    assert_eq!(assertions[1]["operation"], "mul");
}

#[test]
fn legacy_operator_reports_preserve_assertion_shape() {
    let add = hex::decode(ADD_HEX).unwrap();
    let input = hex::decode("1100000019000000").unwrap();
    let output = hex::decode("2a000000").unwrap();
    let report = build_operator_case(
        false,
        &[(&add, &input, &output, "00000000000000000000000000000001")],
    );
    assert_eq!(report["operation"], "add");
    assert_eq!(report["artifact_sha256"], ADD_DIGEST);
    assert_eq!(report["replay_engine"], "ailee-wasm-i32/1");
    assert_eq!(report["replay_verified"], true);
    let assertion = &report["assertions"][0];
    assert_eq!(assertion["reported_output_hex"], "2a000000");
    assert_eq!(assertion["replayed_output_hex"], "2a000000");
    assert!(assertion.get("module_sha256").is_none());
    assert!(assertion.get("operation").is_none());
}
