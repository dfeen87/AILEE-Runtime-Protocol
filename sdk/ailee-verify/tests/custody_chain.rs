//! Cross-language v48 fixture and fail-closed native CLI checks.
use ailee_verify::crypto::{raw_json, sha256_hex};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use std::path::Path;
use std::process::{Command, Output};

const FIXTURE: &str = "tests/fixtures/custody-v1/chain.json";
const PINS: &str = "tests/fixtures/custody-v1/fixture-pins.json";
fn fixture() -> Vec<Value> {
    serde_json::from_slice(&std::fs::read(FIXTURE).unwrap()).unwrap()
}
fn pins() -> Value {
    serde_json::from_slice(&std::fs::read(PINS).unwrap()).unwrap()
}
fn strv<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap()
}
fn command(file: &Path, p: &Value, tip: bool) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_ailee-verify"));
    c.env_clear()
        .env("PATH", "")
        .arg("verify-custody-chain")
        .arg("--receipts")
        .arg(file);
    for (flag, field) in [
        ("--custodian-key", "custodian_key"),
        ("--custodian-id", "custodian_id"),
        ("--run-id", "run_id"),
        ("--peer-id", "peer_id"),
        ("--enrollment-digest", "enrollment_digest"),
        ("--retained-digest", "retained_digest"),
    ] {
        c.arg(flag).arg(strv(p, field));
    }
    c.arg("--retained-seq").arg(p["retained_seq"].to_string());
    if tip {
        c.arg("--expected-head-seq")
            .arg(p["expected_head_seq"].to_string())
            .arg("--expected-head-digest")
            .arg(strv(p, "expected_head_digest"));
    }
    c
}
fn good(o: Output) -> Value {
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["custody_chain_verified"], true);
    assert_eq!(v["retained_anchor_matched"], true);
    for k in [
        "latest_head_proven",
        "live_freshness_verified",
        "transition_semantics_verified",
        "independence_proven",
        "rollback_against_joint_compromise",
        "execution_verified",
        "historical_execution_verified",
        "exact_execution_time_verified",
        "history_complete",
        "global_non_equivocation",
        "bitcoin_finality_verified",
        "operational_authority",
        "local_execution_authorized",
        "retained_state_modified",
    ] {
        assert_eq!(v[k], false, "{k}");
    }
    assert!(v.get("verified").is_none());
    v
}
fn bad(o: Output, code: &str) {
    assert!(
        !o.status.success(),
        "unexpected success: {}",
        String::from_utf8_lossy(&o.stdout)
    );
    assert!(o.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&o.stderr).starts_with(code),
        "expected {code}, got {}",
        String::from_utf8_lossy(&o.stderr)
    );
}
fn run_bytes(bytes: &[u8], p: &Value, tip: bool) -> Output {
    let d = tempfile::tempdir().unwrap();
    let file = d.path().join("receipts.json");
    std::fs::write(&file, bytes).unwrap();
    let out = command(&file, p, tip).output().unwrap();
    assert_eq!(std::fs::read(&file).unwrap(), bytes);
    out
}
fn run(v: &[Value], p: &Value, tip: bool) -> Output {
    run_bytes(&serde_json::to_vec(v).unwrap(), p, tip)
}
fn preimage(domain: &[u8], v: &Value) -> Vec<u8> {
    let mut raw = raw_json(v).unwrap();
    raw.pop();
    let mut out = domain.to_vec();
    out.extend(raw);
    out
}
fn resign(r: &mut Value) {
    r["record_digest"] = json!(sha256_hex(&preimage(
        b"ailee-continuity-1/record\0",
        &r["record"]
    )));
    let body =
        json!({"version":r["version"],"record":r["record"],"record_digest":r["record_digest"]});
    let key = SigningKey::from_bytes(&[0x42; 32]);
    r["signature"] = json!(hex::encode(
        key.sign(&preimage(b"ailee-continuity-1/receipt\0", &body))
            .to_bytes()
    ));
}
fn relink(v: &mut [Value], start: usize) {
    for i in start..v.len() {
        if i > 0 {
            v[i]["record"]["predecessor_digest"] = v[i - 1]["record_digest"].clone();
        }
        resign(&mut v[i]);
    }
}
#[test]
fn python_signed_fixture_and_mid_chain_pin() {
    let p = pins();
    let v = fixture();
    let result = good(command(Path::new(FIXTURE), &p, true).output().unwrap());
    assert_eq!(result["receipts_verified"], 3);
    assert_eq!(result["extension_steps"], 2);
    assert_eq!(result["expected_head_matched"], true);
    assert_eq!(result["head_record_digest"], p["expected_head_digest"]);
    let mut mid = p.clone();
    mid["retained_seq"] = json!(2);
    mid["retained_digest"] = v[1]["record_digest"].clone();
    assert_eq!(good(run(&v[1..], &mid, true))["extension_steps"], 1);
    let anchor = good(run(&v[..1], &p, false));
    assert_eq!(anchor["extension_steps"], 0);
    assert_eq!(anchor["expected_head_matched"], false);
    bad(run(&v[..1], &p, true), "ERR_CUSTODY_PIN");
}
#[test]
fn wrong_independent_pins_and_unpinned_tip() {
    let v = fixture();
    let p = pins();
    for field in [
        "custodian_key",
        "run_id",
        "enrollment_digest",
        "retained_digest",
        "expected_head_digest",
    ] {
        let mut q = p.clone();
        q[field] = json!("ab".repeat(32));
        bad(run(&v, &q, true), "ERR_CUSTODY_PIN");
    }
    let mut q = p.clone();
    q["peer_id"] = json!("b");
    bad(run(&v, &q, true), "ERR_CUSTODY_PIN");
    let mut q = p.clone();
    q["custodian_id"] = json!("different");
    bad(run(&v, &q, true), "ERR_CUSTODY_PIN");
    let mut q = p.clone();
    q["retained_seq"] = json!(0);
    bad(run(&v, &q, true), "ERR_CUSTODY_PIN");
    bad(run(&v[1..], &p, false), "ERR_CUSTODY_PIN");
    let mut q = p.clone();
    q["expected_head_seq"] = json!(4);
    bad(run(&v, &q, true), "ERR_CUSTODY_PIN");
    let result = good(run(&v, &p, false));
    assert_eq!(result["expected_head_matched"], false);
    let partial = command(Path::new(FIXTURE), &p, false)
        .args(["--expected-head-seq", "3"])
        .output()
        .unwrap();
    assert!(!partial.status.success());
    assert!(partial.stdout.is_empty());
}
#[test]
fn malformed_closed_schema_and_duplicate_fields() {
    let p = pins();
    let original = fixture();
    for (field, value) in [
        ("seq", json!(true)),
        ("seq", json!(2.0)),
        ("seq", json!(-1)),
        ("seq", json!(10001)),
        ("round", json!(129)),
        ("attempts_consumed", json!(1025)),
        ("peer_generation", json!(0)),
        ("history_id", json!("AB".repeat(16))),
        ("transition", json!("other")),
        ("version", json!("ailee-continuity-record/2")),
    ] {
        let mut v = original.clone();
        v[1]["record"][field] = value;
        resign(&mut v[1]);
        bad(run(&v, &p, false), "ERR_CUSTODY_RECEIPT");
    }
    let mut v = original.clone();
    v[1]["record"]
        .as_object_mut()
        .unwrap()
        .remove("pending_intent_digest");
    resign(&mut v[1]);
    bad(run(&v, &p, false), "ERR_CUSTODY_RECEIPT");
    let mut v = original.clone();
    v[1]["record"]["extra"] = json!(false);
    resign(&mut v[1]);
    bad(run(&v, &p, false), "ERR_CUSTODY_RECEIPT");
    let mut v = original.clone();
    v[1]["record"]["prior_witness_head"]["count"] = json!(17);
    resign(&mut v[1]);
    bad(run(&v, &p, false), "ERR_CUSTODY_RECEIPT");
    let mut v = original.clone();
    v[1]["record"]["new_accepted_head"]["package_sha256"] = json!("a".repeat(64));
    resign(&mut v[1]);
    bad(run(&v, &p, false), "ERR_CUSTODY_RECEIPT");
    let raw = std::fs::read_to_string(FIXTURE).unwrap();
    let dup = raw.replacen("\"signature\":", "\"signature\":null,\"signature\":", 1);
    bad(run_bytes(dup.as_bytes(), &p, false), "ERR_CUSTODY_RECEIPT");
    let dup = raw.replacen("\"count\": 0", "\"count\": 0,\"count\": 0", 1);
    bad(run_bytes(dup.as_bytes(), &p, false), "ERR_CUSTODY_RECEIPT");
    bad(run_bytes(b"[]", &p, false), "ERR_CUSTODY_RECEIPT");
    bad(run_bytes(b"{}", &p, false), "ERR_CUSTODY_RECEIPT");
    bad(
        run_bytes(format!("{raw} {{}}").as_bytes(), &p, false),
        "ERR_CUSTODY_RECEIPT",
    );
}
#[test]
fn signature_digest_order_and_duplicate_requests() {
    let p = pins();
    let initial = fixture();
    let mut v = initial.clone();
    v[1]["signature"] = json!("00".repeat(64));
    bad(run(&v, &p, false), "ERR_CUSTODY_SIGNATURE");
    let mut v = initial.clone();
    v[1]["record_digest"] = json!("ab".repeat(32));
    bad(run(&v, &p, false), "ERR_CUSTODY_CHAIN");
    let mut v = initial.clone();
    v.swap(1, 2);
    bad(run(&v, &p, false), "ERR_CUSTODY_CHAIN");
    let mut v = initial.clone();
    v.remove(1);
    bad(run(&v, &p, false), "ERR_CUSTODY_CHAIN");
    let mut v = initial.clone();
    v[1]["record"]["predecessor_digest"] = json!("ab".repeat(32));
    resign(&mut v[1]);
    bad(run(&v, &p, false), "ERR_CUSTODY_CHAIN");
    let mut v = initial.clone();
    v[1]["record"]["request_id"] = v[0]["record"]["request_id"].clone();
    relink(&mut v, 1);
    bad(run(&v, &p, false), "ERR_CUSTODY_CHAIN");
}
#[test]
fn correctly_resigned_forks_and_continuity_failures() {
    let p = pins();
    let original = fixture();
    for (field, value) in [
        ("history_id", json!("cd".repeat(16))),
        ("trust_sha256", json!("ab".repeat(32))),
        ("config_generation", json!(2)),
        ("config_sha256", json!("ab".repeat(32))),
        ("policy_digest", json!("ab".repeat(32))),
        ("prior_state_sha256", json!("ab".repeat(32))),
    ] {
        let mut v = original.clone();
        v[1]["record"][field] = value;
        relink(&mut v, 1);
        bad(run(&v, &p, false), "ERR_CUSTODY_CHAIN");
    }
    let mut v = original.clone();
    v[1]["record"]["new_state_sha256"] = json!("ab".repeat(32));
    v[2]["record"]["prior_state_sha256"] = json!("ab".repeat(32));
    relink(&mut v, 1);
    assert_eq!(good(run(&v, &p, false))["custody_chain_verified"], true); // individually valid alternative above anchor, not global non-equivocation
    bad(run(&v, &p, true), "ERR_CUSTODY_PIN"); // independently retained terminal digest catches it
    let mut v = original.clone();
    v[2]["record"]["prior_witness_head"]["envelope_sha256"] = json!("ab".repeat(32));
    relink(&mut v, 2);
    bad(run(&v, &p, false), "ERR_CUSTODY_CHAIN");
}
#[test]
fn bounded_input_and_maximum_extension() {
    let p = pins();
    let mut v = fixture();
    while v.len() < 66 {
        let mut next = v.last().unwrap().clone();
        let n = v.len() + 1;
        next["record"]["seq"] = json!(n);
        next["record"]["transition"] = json!("state_sync");
        next["record"]["predecessor_digest"] = v.last().unwrap()["record_digest"].clone();
        next["record"]["prior_state_sha256"] = next["record"]["new_state_sha256"].clone();
        next["record"]["request_id"] = json!(format!("{n:064x}"));
        resign(&mut next);
        v.push(next);
    }
    assert_eq!(good(run(&v[..65], &p, false))["extension_steps"], 64);
    bad(run(&v, &p, false), "ERR_CUSTODY_RECEIPT");
    bad(
        run_bytes(&vec![b' '; 1_500_000], &p, false),
        "ERR_CUSTODY_INPUT",
    );
    #[cfg(unix)]
    {
        let d = tempfile::tempdir().unwrap();
        let link = d.path().join("link.json");
        std::os::unix::fs::symlink(std::fs::canonicalize(FIXTURE).unwrap(), &link).unwrap();
        bad(
            command(&link, &p, false).output().unwrap(),
            "ERR_CUSTODY_INPUT",
        );
    }
}
