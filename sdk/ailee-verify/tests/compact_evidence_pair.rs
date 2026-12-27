use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::PathBuf,
    process::{Command, Output},
};
use tempfile::tempdir;

const PIN: &str = "bed7877f6523a93174e47ebc5088b5c7f31ae1d8caff16dcea9a56758df24979";
const MANIFEST: &[u8] = include_bytes!("fixtures/compact-evidence-pair-v1/manifest.json");
const A: &[u8] = include_bytes!("fixtures/compact-evidence-pair-v1/member-0.json");
const B: &[u8] = include_bytes!("fixtures/compact-evidence-pair-v1/member-1.json");

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/compact-evidence-pair-v1")
        .join(name)
}

fn cli(manifest: &std::path::Path, a: &std::path::Path, b: &std::path::Path, pin: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ailee-verify"))
        .env_clear()
        .arg("verify-compact-evidence-pair")
        .arg("--manifest")
        .arg(manifest)
        .arg("--member-0")
        .arg(a)
        .arg("--member-1")
        .arg(b)
        .args(["--commitment", pin])
        .output()
        .unwrap()
}

fn run(m: &[u8], a: &[u8], b: &[u8], pin: &str) -> Output {
    let dir = tempdir().unwrap();
    let mp = dir.path().join("manifest");
    let ap = dir.path().join("a");
    let bp = dir.path().join("b");
    fs::write(&mp, m).unwrap();
    fs::write(&ap, a).unwrap();
    fs::write(&bp, b).unwrap();
    cli(&mp, &ap, &bp, pin)
}

fn reject(out: Output) {
    assert!(
        !out.status.success(),
        "unexpected success: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(out.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("ERR_COMPACT"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn canonical(v: &Value) -> Vec<u8> {
    serde_json::to_vec(v).unwrap()
}
fn domain(d: &[u8], raw: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(d);
    h.update(raw);
    hex::encode(h.finalize())
}
fn parse(raw: &[u8]) -> Value {
    serde_json::from_slice(raw).unwrap()
}
fn leaf(v: &Value) -> String {
    domain(b"ailee-compact-evidence-batch-1/leaf\0", &canonical(v))
}

// Rebuild all dependent hashes to ensure the semantic checks also refuse a
// malformed profile even if its digest is presented as the independent pin.
fn rehash(mut m: Value, mut a: Value, mut b: Value) -> (Vec<u8>, Vec<u8>, Vec<u8>, String) {
    let la = leaf(&a["member"]);
    let lb = leaf(&b["member"]);
    let mut preimage = hex::decode(&la).unwrap();
    preimage.extend(hex::decode(&lb).unwrap());
    m["member_root"] = json!(domain(b"ailee-compact-evidence-batch-1/node\0", &preimage));
    let raw = canonical(&m);
    let pin = domain(b"ailee-compact-evidence-batch-1/manifest\0", &raw);
    a["commitment"] = json!(pin);
    b["commitment"] = json!(pin);
    a["sibling"] = json!(lb);
    b["sibling"] = json!(la);
    (raw, canonical(&a), canonical(&b), pin)
}

#[test]
fn real_public_pair_is_verified_offline() {
    let out = cli(
        &fixture("manifest.json"),
        &fixture("member-0.json"),
        &fixture("member-1.json"),
        PIN,
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let r = parse(&out.stdout);
    assert_eq!(r["pair_membership_verified"], true);
    assert_eq!(r["manifest_commitment_matched"], true);
    assert_eq!(r["commitment"], PIN);
    assert_eq!(r["member_count"], 2);
    assert_eq!(r["declared_execution_record_count"], 4);
    assert_eq!(
        r["history_ids"],
        json!([
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        ])
    );
    for field in [
        "execution_replay_verified",
        "custody_chain_verified",
        "peer_reconciliation_verified",
        "native_continuity_verified",
        "mainnet_anchored",
        "bitcoin_finality_verified",
        "operational_authority",
        "independence_proven",
        "local_execution_authorized",
        "broadcast_authorized",
        "signing_authorized",
    ] {
        assert_eq!(r[field], false, "{field}");
    }
}

#[test]
fn wrong_pin_and_wrong_order_fail() {
    reject(run(MANIFEST, A, B, &"00".repeat(32)));
    reject(run(MANIFEST, A, B, &PIN.to_uppercase()));
    reject(run(MANIFEST, B, A, PIN));
    reject(run(MANIFEST, A, A, PIN));
}

#[test]
fn canonical_json_and_closed_fields() {
    let mut trailing = A.to_vec();
    trailing.push(b'\n');
    reject(run(MANIFEST, &trailing, B, PIN));
    let mut dup = br#"{"index":0,"#.to_vec();
    dup.extend_from_slice(&A[1..]);
    reject(run(MANIFEST, &dup, B, PIN));
    let mut a = parse(A);
    a["unknown"] = json!(true);
    reject(run(MANIFEST, &canonical(&a), B, PIN));
    let mut a = parse(A);
    a["member"]["history"]["extra"] = json!(true);
    let (m, a, b, p) = rehash(parse(MANIFEST), a, parse(B));
    reject(run(&m, &a, &b, &p));
}

#[test]
fn bad_sibling_member_and_commitment_are_refused() {
    for (key, val) in [
        ("sibling", json!("11".repeat(32))),
        ("commitment", json!("22".repeat(32))),
        ("index", json!(1)),
        ("index", json!(true)),
    ] {
        let mut a = parse(A);
        a[key] = val;
        reject(run(MANIFEST, &canonical(&a), B, PIN));
    }
    let mut a = parse(A);
    a["member"]["history"]["execution_count"] = json!(3);
    reject(run(MANIFEST, &canonical(&a), B, PIN));
}

#[test]
fn self_consistently_rehashed_bad_counts_profiles_and_roles_refused() {
    for (key, val) in [
        ("distinct_replayed_histories", json!(3)),
        ("independently_replayed_execution_records", json!(5)),
        ("selected_native_checkpoint_count", json!(0)),
        ("local_only_checkpoint_count", json!(12)),
        ("replayed_signed_epoch_count", json!(2)),
        ("network", json!("regtest")),
        ("genesis", json!("11".repeat(32))),
        ("profile", json!("production")),
        ("reconciliation_required", json!(false)),
        ("reconciliation_status", json!("invented")),
    ] {
        let mut m = parse(MANIFEST);
        m[key] = val;
        let (m, a, b, p) = rehash(m, parse(A), parse(B));
        reject(run(&m, &a, &b, &p));
    }
    let mut a = parse(A);
    a["member"]["history"]["peer_id"] = json!("b");
    let (m, a, b, p) = rehash(parse(MANIFEST), a, parse(B));
    reject(run(&m, &a, &b, &p));
}

#[test]
fn rehashed_duplicates_and_context_mismatch_refused() {
    for key in [
        "history_id",
        "execution_head",
        "stage_sha256",
        "package_sha256",
        "approval_sha256",
        "witness_key",
        "witness_envelope_sha256",
        "receipt_head_digest",
    ] {
        let mut b = parse(B);
        b["member"]["history"][key] = parse(A)["member"]["history"][key].clone();
        let (m, a, b, p) = rehash(parse(MANIFEST), parse(A), b);
        reject(run(&m, &a, &b, &p));
    }
    let mut a = parse(A);
    a["member"]["capsule_commitment"] = json!("33".repeat(32));
    let (m, a, b, p) = rehash(parse(MANIFEST), a, parse(B));
    reject(run(&m, &a, &b, &p));
}

#[test]
fn file_and_size_bounds_fail_closed() {
    reject(run(&vec![b'x'; 16385], A, B, PIN));
    reject(run(MANIFEST, &vec![b'x'; 16385], B, PIN));
    reject(cli(
        &fixture("absent"),
        &fixture("member-0.json"),
        &fixture("member-1.json"),
        PIN,
    ));
    #[cfg(unix)]
    {
        let dir = tempdir().unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(fixture("member-0.json"), &link).unwrap();
        reject(cli(
            &fixture("manifest.json"),
            &link,
            &fixture("member-1.json"),
            PIN,
        ));
    }
}
