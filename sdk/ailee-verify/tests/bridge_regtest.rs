use serde_json::Value;
use std::{
    fs,
    path::PathBuf,
    process::{Command, Output},
};
use tempfile::tempdir;

const A: &str = "0e4a987cf84fc686040405134c65768dac73c5624ea5a7919e63f23ae2f1a536";
const B: &str = "7d7ea8a0a6c28c05de04735a934ef3d7d196472622b0745c8a729038ea17700e";
const OLD: &str = "f7c0cece7c0635b6a4575c93c9ac26adf4128fba34a8635d3111ea67c5b0bbeb";
const FORK: &str = "3215964b939cc44a55fb8a6e7f798a43c1d012024c118e05e35d58873765570b";
const NEW: &str = "6fefbd35d7fc440ce86fedb1ba8926bb6c81fc0ccac1d3ae1b52b1827905f2cd";

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/bridge-regtest-v1")
        .join(name)
}
fn cli() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_ailee-verify"));
    c.env_clear();
    c
}
fn accept(o: Output) -> Value {
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    serde_json::from_slice(&o.stdout).unwrap()
}
fn reject(o: Output) {
    assert!(
        !o.status.success(),
        "unexpected success: {}",
        String::from_utf8_lossy(&o.stdout)
    );
    assert!(o.stdout.is_empty());
}
fn single(
    a: &std::path::Path,
    commitment: &str,
    tip: &std::path::Path,
    pin: &str,
    min: &str,
) -> Output {
    cli()
        .arg("verify-bridge-anchor")
        .arg("--attachment")
        .arg(a)
        .args(["--commitment", commitment, "--tip"])
        .arg(tip)
        .args(["--tip-sha256", pin, "--minimum-confirmations", min])
        .output()
        .unwrap()
}
fn pair(a: &str, ac: &str, b: &str, bc: &str, tip: &str, pin: &str, min: &str) -> Output {
    cli()
        .arg("verify-bridge-pair-anchors")
        .arg("--a-attachment")
        .arg(fixture(a))
        .args(["--a-commitment", ac, "--b-attachment"])
        .arg(fixture(b))
        .args(["--b-commitment", bc, "--tip"])
        .arg(fixture(tip))
        .args(["--tip-sha256", pin, "--minimum-confirmations", min])
        .output()
        .unwrap()
}
#[test]
fn authentic_pair_and_conditional_order() {
    let r = accept(pair(
        "requalified-a.json",
        A,
        "requalified-b.json",
        B,
        "requalified-tip.json",
        NEW,
        "3",
    ));
    assert_eq!(r["anchor_order"], "a_before_b");
    assert_eq!(r["a"]["confirmations"], 6);
    assert_eq!(r["b"]["confirmations"], 3);
    assert_eq!(r["pair_confirmation_qualified"], true);
    for key in [
        "mainnet_anchored",
        "bitcoin_finality_verified",
        "execution_order_verified",
        "bridge_history_verified",
        "heartbeat_replayed",
        "reorganization_history_verified",
        "live_freshness_verified",
        "operational_authority",
        "independence_proven",
    ] {
        assert_eq!(r[key], false, "{key}");
    }
    let swapped = accept(pair(
        "requalified-b.json",
        B,
        "requalified-a.json",
        A,
        "requalified-tip.json",
        NEW,
        "3",
    ));
    assert_eq!(swapped["anchor_order"], "b_before_a");
}
#[test]
fn shallow_pair_does_not_claim_order() {
    let r = accept(pair(
        "requalified-a.json",
        A,
        "requalified-b.json",
        B,
        "requalified-tip.json",
        NEW,
        "4",
    ));
    assert_eq!(r["pair_inclusion_verified"], true);
    assert_eq!(r["pair_confirmation_qualified"], false);
    assert_eq!(r["anchor_order"], "unresolved");
    assert_eq!(r["b"]["status"], "regtest_included");
}
#[test]
fn old_proof_rejected_by_replacement_tip_while_a_survives() {
    let old = accept(pair(
        "original-a.json",
        A,
        "original-b.json",
        B,
        "original-tip.json",
        OLD,
        "3",
    ));
    assert_eq!(old["anchor_order"], "a_before_b");
    let survivor = accept(single(
        &fixture("fork-a.json"),
        A,
        &fixture("fork-tip.json"),
        FORK,
        "3",
    ));
    assert_eq!(survivor["anchor_block_hash"], old["a"]["anchor_block_hash"]);
    reject(single(
        &fixture("original-b.json"),
        B,
        &fixture("fork-tip.json"),
        FORK,
        "3",
    ));
    reject(pair(
        "fork-a.json",
        A,
        "original-b.json",
        B,
        "fork-tip.json",
        FORK,
        "3",
    ));
    let new = accept(pair(
        "requalified-a.json",
        A,
        "requalified-b.json",
        B,
        "requalified-tip.json",
        NEW,
        "3",
    ));
    assert_eq!(new["b"]["txid"], old["b"]["txid"]);
    assert_ne!(new["b"]["anchor_block_hash"], old["b"]["anchor_block_hash"]);
}
#[test]
fn independent_pins_and_bounds_are_mandatory() {
    let a = fixture("requalified-a.json");
    let t = fixture("requalified-tip.json");
    reject(single(&a, B, &t, NEW, "3"));
    reject(single(&a, A, &t, OLD, "3"));
    reject(single(&a, &A.to_uppercase(), &t, NEW, "3"));
    reject(single(&a, A, &t, NEW, "2"));
    reject(single(&a, A, &t, NEW, "17"));
    reject(pair(
        "requalified-a.json",
        A,
        "requalified-a.json",
        A,
        "requalified-tip.json",
        NEW,
        "3",
    ));
    reject(pair(
        "requalified-a.json",
        A,
        "requalified-b.json",
        B,
        "original-tip.json",
        OLD,
        "3",
    ));
}
#[test]
fn canonical_schema_and_cryptographic_mutations_fail_closed() {
    let dir = tempdir().unwrap();
    let p = dir.path().join("mutation.json");
    let orig = fs::read(fixture("requalified-a.json")).unwrap();
    let t = fixture("requalified-tip.json");
    let doc: Value = serde_json::from_slice(&orig).unwrap();
    for (key, value) in [
        ("network", serde_json::json!("mainnet")),
        ("tx_index", serde_json::json!(0)),
        ("version", serde_json::json!("unknown")),
        ("anchor_height", serde_json::json!(0)),
        ("txid", serde_json::json!("00".repeat(32))),
        ("anchor_block_hash", serde_json::json!("00".repeat(32))),
        ("merkle_branch_hex", serde_json::json!(["00".repeat(32)])),
        ("headers_hex", serde_json::json!([])),
        ("publisher_minimum", serde_json::json!(1)),
    ] {
        let mut m = doc.clone();
        m[key] = value;
        fs::write(&p, serde_json::to_vec(&m).unwrap()).unwrap();
        reject(single(&p, A, &t, NEW, "3"));
    }
    let mut m = doc.clone();
    let mut headers = m["headers_hex"].as_array().unwrap().clone();
    let mut h = headers[0].as_str().unwrap().to_owned();
    h.replace_range(144..152, "ffff001d");
    headers[0] = serde_json::json!(h);
    m["headers_hex"] = Value::Array(headers);
    fs::write(&p, serde_json::to_vec(&m).unwrap()).unwrap();
    reject(single(&p, A, &t, NEW, "3"));
    let mut duplicate = b"{\"network\":\"regtest\",".to_vec();
    duplicate.extend(&orig[1..]);
    for bytes in [
        duplicate,
        [orig.clone(), b"\n".to_vec()].concat(),
        vec![b' '; 24577],
    ] {
        fs::write(&p, bytes).unwrap();
        reject(single(&p, A, &t, NEW, "3"));
    }
    let mut tip: Value = serde_json::from_slice(&fs::read(&t).unwrap()).unwrap();
    tip["genesis"] = serde_json::json!("00".repeat(32));
    let bytes = serde_json::to_vec(&tip).unwrap();
    let hash = ailee_verify::crypto::sha256_hex(&bytes);
    fs::write(&p, bytes).unwrap();
    reject(single(&fixture("requalified-a.json"), A, &p, &hash, "3"));
}
