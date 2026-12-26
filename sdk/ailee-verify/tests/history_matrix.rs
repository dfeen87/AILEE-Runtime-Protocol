//! Offline qualification corpus. No signing keys, producer or network needed.
use ailee_verify::crypto::sha256_hex;
use serde_json::Value;
use std::path::Path;
use std::process::{Command, Output};

fn invoke(command: &str, bundle: &Path, history: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ailee-verify"))
        .env_clear()
        .env("PATH", "")
        .args([
            command,
            "--qualification",
            "--history-id",
            history,
            "--bundle",
        ])
        .arg(bundle)
        .output()
        .unwrap()
}

#[test]
fn public_matrix_distinguishes_authentication_replay_and_refusals() {
    let dir = Path::new("tests/fixtures/execution-history-matrix-v1");
    let manifest = std::fs::read(dir.join("manifest.json")).unwrap();
    assert_eq!(
        sha256_hex(&manifest),
        "10a99bc386d329b2c041ad71463c01252223e85d26bd82321fda9219c21ccda5"
    );
    let matrix: Value = serde_json::from_slice(&manifest).unwrap();
    assert_eq!(matrix["version"], "ailee-execution-history-matrix/1");
    assert_eq!(matrix["public_qualification_only"], true);
    let history = matrix["history_id"].as_str().unwrap();
    let cases = matrix["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 17);
    for case in cases {
        let name = case["case"].as_str().unwrap();
        let bundle = dir.join(format!("{name}.cbor"));
        let raw = std::fs::read(&bundle).unwrap();
        assert_eq!(case["bytes"], raw.len());
        assert_eq!(case["sha256"], sha256_hex(&raw), "{name}");
        for (kind, command) in [
            ("assertions", "verify-execution-assertions"),
            ("replay", "verify-execution-replay"),
        ] {
            let result = invoke(command, &bundle, history);
            let expected = case[kind].as_str().unwrap();
            if expected != "ok" {
                assert_eq!(result.status.code(), Some(1), "{name} {kind}");
                assert!(result.stdout.is_empty(), "{name} {kind}");
                assert!(
                    result.stderr.starts_with(format!("{expected}:").as_bytes()),
                    "{name} {kind}: {:?}",
                    String::from_utf8_lossy(&result.stderr)
                );
                continue;
            }
            assert!(
                result.status.success() && result.stderr.is_empty(),
                "{name} {kind}"
            );
            let report: Value = serde_json::from_slice(&result.stdout).unwrap();
            assert_eq!(report["head"], case["head"]);
            assert_eq!(report["history_id"], history);
            assert_eq!(report["public_test_keys"], true);
            for flag in [
                "execution_verified",
                "operational_authority",
                "history_complete",
                "proof_verified",
            ] {
                assert_eq!(report[flag], false);
            }
            if kind == "replay" {
                assert_eq!(report["replay_verified"], true);
                assert_eq!(report["historical_execution_verified"], false);
            } else {
                assert!(report.get("replay_verified").is_none());
            }
            let expected = case["outputs"].as_array().unwrap();
            let actual = report["assertions"].as_array().unwrap();
            assert_eq!(actual.len(), expected.len());
            for (event, output) in actual.iter().zip(expected) {
                assert_eq!(&event["reported_output_hex"], output);
                if kind == "replay" {
                    assert_eq!(&event["replayed_output_hex"], output);
                }
            }
        }
    }
}

#[test]
fn original_qualification_reports_are_byte_stable() {
    let original = Path::new("tests/fixtures/execution-history-v1/two-events.cbor");
    for (command, digest) in [
        (
            "verify-execution-assertions",
            "3918701c468679e8690a7805b4cad3b918db3da83816d4370054514e07a46024",
        ),
        (
            "verify-execution-replay",
            "1b9cab8d0c773703afec1c4746fbf2ce967a28d368243ebf3058fbb306c55e2b",
        ),
    ] {
        let result = invoke(command, original, "0123456789abcdef0123456789abcdef");
        assert!(result.status.success() && result.stderr.is_empty());
        assert_eq!(sha256_hex(&result.stdout), digest);
    }
}
