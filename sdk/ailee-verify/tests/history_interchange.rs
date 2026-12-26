//! Native CLI tests from the unchanged v47 interchange corpus.
use ailee_verify::cbor::{decode_cbor_with_bounds, CborValue as Cbor};
use serde_json::Value;
use std::path::Path;
use std::process::{Command, Output};

const ROOT: &str = "tests/fixtures/interchange-v1";
const ID: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90";
const CAT: &str = "52a5a3744d69f4837263884622e62e52e0400db5fea9ecea7d54d44385909f94";
const SINGLE: &str = "5c317db73c2bfb6f47313d1bdb3c27739b2d1802c8693d0251ad65b02d3a4f12";
const WITNESS: &str = "64b3007f462bd72363961d75151428ddcab9ad04eced009cebd2396f2d59d198";

fn command(name: &str, profile: &str, digest: &str, extra: &[&str]) -> Output {
    let file = format!("{ROOT}/{name}.cbor");
    let trust = format!("{ROOT}/{profile}-trust.cbor");
    Command::new(env!("CARGO_BIN_EXE_ailee-verify"))
        .env_clear()
        .env("PATH", "")
        .args([
            "verify-history-interchange",
            "--package",
            &file,
            "--history-id",
            ID,
            "--trust",
            &trust,
            "--trust-sha256",
            digest,
        ])
        .args(extra)
        .output()
        .unwrap()
}
fn good(o: Output) -> Value {
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let j: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(j["interchange_format"], "ailee-history-interchange/1");
    assert_eq!(j["replay_verified"], true);
    for k in [
        "execution_verified",
        "historical_execution_verified",
        "operational_authority",
        "local_execution_authorized",
        "independence_proven",
        "history_complete",
        "global_non_equivocation",
        "trust_policy_modified",
    ] {
        assert_eq!(j[k], false, "{k}");
    }
    assert!(j.get("verified").is_none());
    j
}
fn bad(o: Output, code: &str) {
    assert!(
        !o.status.success(),
        "unexpected success: {}",
        String::from_utf8_lossy(&o.stdout)
    );
    assert!(o.stdout.is_empty());
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.starts_with(code), "expected {code}, got {err}");
}
fn decoded(name: &str) -> Cbor {
    let bytes = std::fs::read(format!("{ROOT}/{name}.cbor")).unwrap();
    decode_cbor_with_bounds(&bytes, false, 307200, 16, 32).unwrap()
}
#[test]
fn native_positive_profiles_and_witness_policy() {
    let a = good(command("single-add-one", "single-add", SINGLE, &[]));
    assert_eq!(a["count"], 1);
    let b = good(command("catalog-two", "catalog", CAT, &[]));
    assert_eq!(b["count"], 2);
    assert_eq!(b["retained_relation"], "unpinned");
    let c = good(command("catalog-two-witnessed", "catalog", CAT, &[]));
    assert_eq!(c["witness_evidence"], "unpinned_evidence_not_trusted");
    let d = good(command(
        "catalog-two-witnessed",
        "catalog",
        CAT,
        &["--witness-key", WITNESS],
    ));
    assert_eq!(d["witness_evidence"], "pinned_signature_matched");
    bad(
        command("catalog-two", "catalog", CAT, &["--witness-key", WITNESS]),
        "ERR_INTERCHANGE_WITNESS_REQUIRED",
    );
    bad(
        command(
            "catalog-two-witnessed",
            "catalog",
            CAT,
            &["--witness-key", &"00".repeat(32)],
        ),
        "ERR_",
    );
}
#[test]
fn independently_pinned_history_rejects_forks_rollbacks_and_false_outputs() {
    let scratch = tempfile::tempdir().unwrap();
    let old = decoded("catalog-one-prefix");
    let checkpoint = old.map_get_str("checkpoint").unwrap().as_bytes().unwrap();
    let digest = hex::encode(
        old.map_get_str("manifest")
            .unwrap()
            .map_get_str("checkpoint_digest")
            .unwrap()
            .as_bytes()
            .unwrap(),
    );
    let path = scratch.path().join("previous.cbor");
    std::fs::write(&path, checkpoint).unwrap();
    let previous = [
        "--previous",
        path.to_str().unwrap(),
        "--previous-digest",
        &digest,
    ];
    assert_eq!(
        good(command("catalog-two", "catalog", CAT, &previous))["retained_relation"],
        "extension"
    );
    bad(
        command("fork-at-event-1", "catalog", CAT, &previous),
        "ERR_HISTORY_FORK",
    );
    bad(
        command("signed-false-output", "catalog", CAT, &[]),
        "ERR_REPLAY_OUTPUT_MISMATCH",
    );
    bad(
        command(
            "signed-false-witnessed",
            "catalog",
            CAT,
            &["--witness-key", WITNESS],
        ),
        "ERR_REPLAY_OUTPUT_MISMATCH",
    );
    let full = decoded("catalog-two");
    let full_digest = hex::encode(
        full.map_get_str("manifest")
            .unwrap()
            .map_get_str("checkpoint_digest")
            .unwrap()
            .as_bytes()
            .unwrap(),
    );
    std::fs::write(
        &path,
        full.map_get_str("checkpoint").unwrap().as_bytes().unwrap(),
    )
    .unwrap();
    bad(
        command(
            "catalog-one-prefix",
            "catalog",
            CAT,
            &[
                "--previous",
                path.to_str().unwrap(),
                "--previous-digest",
                &full_digest,
            ],
        ),
        "ERR_HISTORY_ROLLBACK",
    );
    bad(
        command("catalog-two", "single-add", SINGLE, &[]),
        "ERR_INTERCHANGE_TRUST_MISMATCH",
    );
    bad(
        command("wrong-trust-authority", "catalog", CAT, &[]),
        "ERR_INTERCHANGE_HISTORY_MISMATCH",
    );
}
#[test]
fn native_cli_refuses_every_structural_negative_vector() {
    let m: Value =
        serde_json::from_slice(&std::fs::read(Path::new(ROOT).join("manifest.json")).unwrap())
            .unwrap();
    let mut count = 0;
    for case in m["cases"].as_array().unwrap() {
        let expected = case["parse"].as_str().unwrap();
        if expected != "ok" {
            bad(
                command(case["case"].as_str().unwrap(), "catalog", CAT, &[]),
                expected,
            );
            count += 1;
        }
    }
    assert_eq!(count, 23);
}
#[test]
fn inclusion_and_independent_anchor_policy() {
    let v = good(command("catalog-two", "catalog", CAT, &[]));
    let digest = v["assertions"][0]["event_digest"].as_str().unwrap();
    let included = good(command(
        "catalog-two",
        "catalog",
        CAT,
        &["--event-index", "1", "--event-digest", digest],
    ));
    assert_eq!(included["event_inclusion"], "matched");
    bad(
        command(
            "catalog-two",
            "catalog",
            CAT,
            &["--event-index", "1", "--event-digest", &"00".repeat(32)],
        ),
        "ERR_HISTORY_INCLUSION",
    );
    bad(
        command(
            "catalog-two",
            "catalog",
            CAT,
            &["--trusted-mainnet-tip", &"00".repeat(32)],
        ),
        "ERR_INTERCHANGE_BITCOIN_REQUIRED",
    );
    bad(
        command(
            "catalog-two",
            "catalog",
            CAT,
            &["--minimum-confirmations", "1"],
        ),
        "ERR_INTERCHANGE_ANCHOR_INVALID",
    );
}
