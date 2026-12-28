//! Offline invariants. Core-backed qualification lives in qualification/settlement.py.
#![cfg(unix)]
use bitcoin::{hashes::Hash, Address, Network, ScriptBuf, WPubkeyHash};
use serde_json::{json, Value};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Command, Output},
};

fn cli(home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ailee-verify"))
        .env_clear()
        .env("PATH", "")
        .env("AILEE_HOME", home)
        .args(args)
        .output()
        .unwrap()
}
fn ok(home: &Path, args: &[&str]) -> Value {
    let result = cli(home, args);
    assert!(
        result.status.success(),
        "{:?}",
        String::from_utf8_lossy(&result.stderr)
    );
    serde_json::from_slice(&result.stdout).unwrap()
}
fn refuse(home: &Path, args: &[&str]) {
    let result = cli(home, args);
    assert_eq!(result.status.code(), Some(1));
    assert!(result.stdout.is_empty() && result.stderr.starts_with(b"ERR_"));
}
fn recipient(home: &Path, name: &str, tag: u8) -> Value {
    ok(home, &["service", "init", name, "--network", "regtest"]);
    let script = ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([tag; 20]));
    let addr = Address::from_script(&script, Network::Regtest).unwrap();
    ok(home, &["service", "enroll", &addr.to_string()])
}
#[test]
fn tick_cannot_earn_and_operator_state_is_private() {
    let root = tempfile::tempdir().unwrap();
    let h = root.path().join("account");
    let r = recipient(&h, "auditor", 1);
    assert_eq!(ok(&h, &["service", "tick"])["earned_sat"], 0);
    let status = ok(&h, &["wallet", "status"]);
    assert!(status["destination"].is_null() && status["bitcoin_wallet_balance_sat"].is_null());
    assert_eq!(status["rewards"]["confirmed_sat"], 0);
    assert_ne!(r["address"], status["destination"]);
    refuse(&h, &["wallet", "register", r["address"].as_str().unwrap()]);
    fs::set_permissions(h.join("operator"), fs::Permissions::from_mode(0o644)).unwrap();
    refuse(&h, &["wallet", "status"]);
}
#[test]
fn never_derive_money_from_savings_or_identity_count() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path();
    let a = recipient(&path.join("a"), "one", 1);
    let b = recipient(&path.join("b"), "two", 2);
    let c = recipient(&path.join("c"), "client", 3);
    let d = recipient(&path.join("d"), "audit", 4);
    let mut t = json!({
        "customer":c,"auditor":d,"operators":[a,b],
        "funding":format!("{}:0","ab".repeat(32)),"funded_sat":100000,
        "anchor_sat":401,"service_sat":96000,"settlement_sat":500,"review_sat":1200,
        "min_payout_sat":546,"depth":3,"share_savings":false,
        "tasks":[]
    });
    let f = path.join("proposal");
    let cmd = ["service", "quote", f.to_str().unwrap()];
    for driver in ["history", "web", "custody", "reuse", "collective"] {
        let n = t["tasks"].as_array().unwrap().len() + 1;
        let key = t["operators"][n % 2]["identity"]["key"].clone();
        t["tasks"]
            .as_array_mut()
            .unwrap()
            .push(json!({"driver":driver,"operator":key,"pins":{},"files":{}}));
        if n < 2 {
            continue;
        }
        for share in [false, true] {
            t["share_savings"] = json!(share);
            fs::write(&f, t.to_string()).unwrap();
            let q = ok(path, &cmd);
            let weights = q["payouts"].as_object().unwrap();
            let total = weights.values().map(|x| x.as_u64().unwrap()).sum::<u64>();
            let unit = (96000 + if share { (n as u64 - 1) * 401 } else { 0 } - 1700) / n as u64;
            assert_eq!(q["earned"], false);
            assert_eq!(q["unit_net_sat"], unit);
            assert_eq!(total, unit * n as u64);
            assert_eq!(
                total + 401 + 1700 + q["refund_sat"].as_u64().unwrap(),
                100000
            );
        }
    }
    for bad in [0, 1, 95000, u64::MAX] {
        t["funded_sat"] = json!(bad);
        fs::write(&f, t.to_string()).unwrap();
        refuse(path, &cmd);
    }
}
#[test]
fn mainnet_cannot_send_even_without_a_node_or_signed_file() {
    let root = tempfile::tempdir().unwrap();
    let h = root.path().join("private");
    ok(&h, &["service", "init", "receiver", "--network", "mainnet"]);
    let out = cli(
        &h,
        &[
            "wallet",
            "submit",
            "not-read",
            "--evidence",
            ".",
            "--pin",
            "abc",
            "--txid",
            "def",
            "--signed",
            "missing",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("mainnet submission disabled"));
}
#[test]
fn mutation_fails_before_projecting_an_event() {
    let root = tempfile::tempdir().unwrap();
    let h = root.path().join("private");
    recipient(&h, "recipient", 1);
    let db = rusqlite::Connection::open(h.join("book.sqlite")).unwrap();
    assert!(db.execute("DELETE FROM entries", []).is_err());
    db.execute_batch("DROP TRIGGER no_update; UPDATE entries SET body=x'7b7d' WHERE seq=1;")
        .unwrap();
    drop(db);
    refuse(&h, &["rewards", "balance"]);
}
