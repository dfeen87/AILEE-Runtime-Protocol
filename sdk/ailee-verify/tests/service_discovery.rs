#![cfg(unix)]
use serde_json::{json, Value};
use std::{fs, process::Command};
fn run(requests: Value, providers: Value) -> Value {
    let d = tempfile::tempdir().unwrap();
    let r = d.path().join("r.json");
    let p = d.path().join("p.json");
    fs::write(&r, requests.to_string()).unwrap();
    fs::write(&p, providers.to_string()).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_ailee-verify"))
        .env_clear()
        .env("PATH", "")
        .args([
            "service",
            "discover",
            "--requests",
            r.to_str().unwrap(),
            "--providers",
            p.to_str().unwrap(),
            "--at",
            "10",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{:?}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}
fn req(id: &str, driver: &str, price: u64, expires: u64, opt_in: bool) -> Value {
    json!({"request_id":id.repeat(32),"driver":driver,"evidence_sha256":"ab".repeat(32),
        "max_quote_sat":price,"expires_at":expires,"opt_in":opt_in})
}
fn provider(
    id: &str,
    driver: &str,
    quote: u64,
    capacity: u16,
    expires: u64,
    opt_in: bool,
) -> Value {
    json!({"provider_id":id.repeat(32),"opt_in":opt_in,"expires_at":expires,
        "capacity":capacity,"offers":[{"driver":driver,"quote_sat":quote}]})
}
fn catalogs(r: Vec<Value>, p: Vec<Value>) -> (Value, Value) {
    (
        json!({"version":"ailee-request-catalog/1","requests":r}),
        json!({"version":"ailee-provider-catalog/1","providers":p}),
    )
}
#[test]
fn matches_supported_work_at_lowest_quote() {
    let (r, p) = catalogs(
        vec![req("01", "web", 10, 20, true)],
        vec![
            provider("02", "web", 9, 1, 20, true),
            provider("01", "web", 5, 1, 20, true),
        ],
    );
    let v = run(r, p);
    assert_eq!(v["matches"][0]["provider_id"], "01".repeat(32));
    assert_eq!(v["matches"][0]["proposed_quote_sat"], 5);
    assert_eq!(v["earned_sat"], 0);
    assert_eq!(v["operational_authority"], false);
    assert_eq!(v["matches"][0]["funding_verified"], false);
}
#[test]
fn filters_expiry_consent_price_capability_and_capacity() {
    let (r, p) = catalogs(
        vec![
            req("01", "web", 10, 20, true),
            req("02", "web", 10, 21, true),
            req("03", "web", 10, 10, true),
            req("04", "web", 10, 30, false),
            req("05", "history", 10, 30, true),
            req("06", "custody", 1, 30, true),
        ],
        vec![
            provider("01", "web", 9, 1, 20, true),
            provider("02", "web", 1, 3, 10, true),
            provider("03", "history", 1, 1, 20, false),
            provider("04", "custody", 2, 1, 30, true),
        ],
    );
    let v = run(r, p);
    assert_eq!(v["matches"].as_array().unwrap().len(), 1);
    assert_eq!(v["unmatched"].as_array().unwrap().len(), 5);
}
#[test]
fn catalog_permutation_is_deterministic() {
    let mut r = vec![
        req("01", "web", 10, 20, true),
        req("02", "web", 10, 20, true),
    ];
    let mut p = vec![
        provider("01", "web", 9, 1, 20, true),
        provider("02", "web", 9, 1, 20, true),
    ];
    let first = catalogs(r.clone(), p.clone());
    r.reverse();
    p.reverse();
    let second = catalogs(r, p);
    assert_eq!(run(first.0, first.1), run(second.0, second.1));
}
