//! Standalone CLI checks with an offline, versioned Python-generated fixture.
use std::path::Path;
use std::process::{Command, Output};

use ailee_verify::crypto::sha256_hex;
use serde_json::Value;

const FIXTURE: &str = "tests/fixtures/execution-history-v1/two-events.cbor";
const HISTORY_ID: &str = "0123456789abcdef0123456789abcdef";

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
