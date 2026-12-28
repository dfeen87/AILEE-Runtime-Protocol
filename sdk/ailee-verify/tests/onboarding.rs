#![cfg(unix)]
use bitcoin::{hashes::Hash, Address, Network, ScriptBuf, WPubkeyHash};
use serde_json::Value;
use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Output, Stdio},
};

fn cli(home: Option<&Path>, args: &[&str], input: &str) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_ailee-verify"));
    c.env_clear()
        .env("PATH", "")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(h) = home {
        c.env("AILEE_HOME", h);
    }
    let mut child = c.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}
fn status(home: Option<&Path>) -> Value {
    let o = cli(home, &["operator-status"], "");
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    serde_json::from_slice(&o.stdout).unwrap()
}
#[test]
fn fresh_status_and_cancelled_setup_are_non_mutating() {
    let d = tempfile::tempdir().unwrap();
    let h = d.path().join("new");
    let s = status(Some(&h));
    assert_eq!(s["identity_initialized"], false);
    assert!(s["rewards"].is_null() && s["bitcoin_wallet_balance_sat"].is_null());
    assert_eq!(status(None)["home_configured"], false);
    let o = cli(Some(&h), &["onboard"], "operator\nregtest\nno\n");
    assert!(o.status.success());
    assert!(!h.exists());
    let o = cli(Some(&h), &["onboard"], "operator\nregtest\ncreate");
    assert!(o.status.success());
    assert!(!h.exists());
}
#[test]
fn guided_registration_keeps_existing_identity_and_masks_address() {
    let d = tempfile::tempdir().unwrap();
    let h = d.path().join("new");
    let address = Address::from_script(
        &ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([3; 20])),
        Network::Regtest,
    )
    .unwrap()
    .to_string();
    let input = format!("operator\nregtest\ncreate\nregister\n{address}\n");
    let o = cli(Some(&h), &["onboard"], &input);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(!String::from_utf8_lossy(&o.stdout).contains(&address));
    let s = status(Some(&h));
    assert_eq!(s["registration_authenticated"], true);
    assert_eq!(s["control_proven"], false);
    assert_eq!(s["rewards"]["confirmed_sat"], 0);
    assert_eq!(s["mainnet_broadcast_enabled"], false);
    assert_eq!(s["work_authorized"], false);
    let key = fs::read(h.join("operator")).unwrap();
    let o = cli(Some(&h), &["onboard"], "other\nmainnet\ncreate\n");
    assert!(o.status.success());
    assert_eq!(fs::read(h.join("operator")).unwrap(), key);
    assert_eq!(status(Some(&h)), s);
}
#[test]
fn wrong_network_does_not_register_or_replace_the_identity() {
    let d = tempfile::tempdir().unwrap();
    let h = d.path().join("new");
    let address = Address::from_script(
        &ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([4; 20])),
        Network::Bitcoin,
    )
    .unwrap()
    .to_string();
    let o = cli(
        Some(&h),
        &["onboard"],
        &format!("operator\nregtest\ncreate\nregister\n{address}\n"),
    );
    assert!(!o.status.success());
    assert!(!String::from_utf8_lossy(&o.stderr).contains(&address));
    let s = status(Some(&h));
    assert_eq!(s["identity_initialized"], true);
    assert_eq!(s["registration_authenticated"], false);
}
#[test]
fn invalid_existing_state_is_not_reset() {
    let d = tempfile::tempdir().unwrap();
    let h = d.path().join("new");
    fs::create_dir(&h).unwrap();
    fs::write(h.join("sentinel"), "keep").unwrap();
    let o = cli(Some(&h), &["onboard"], "operator\nregtest\ncreate\n");
    assert!(!o.status.success());
    assert_eq!(fs::read_to_string(h.join("sentinel")).unwrap(), "keep");
    assert!(!h.join("operator").exists());
}

#[test]
fn dashboard_starts_offline_and_displays_unknown_not_zero_wallet() {
    let d = tempfile::tempdir().unwrap();
    let h = d.path().join("missing");
    let o = cli(Some(&h), &["dashboard"], "1\n4\n6\n0\n");
    assert!(o.status.success());
    let s = String::from_utf8(o.stdout).unwrap();
    assert!(s.contains("Bitcoin wallet balance: unknown"));
    assert!(s.contains("Rewards unavailable"));
    assert!(s.contains("Mainnet broadcast: disabled"));
    assert!(!h.exists());
}
#[test]
fn dashboard_cancels_live_observation_without_network() {
    let d = tempfile::tempdir().unwrap();
    let trust = d.path().join("nonexistent.json");
    let o = cli(
        None,
        &["dashboard", "--trust", trust.to_str().unwrap()],
        "3\nno\n0\n",
    );
    assert!(o.status.success());
    let s = String::from_utf8(o.stdout).unwrap();
    assert!(s.contains("Fetch directory now?"));
    assert!(!s.contains("Catalog not verified"));
    assert!(!s.contains("Catalog checked"));
}
#[test]
fn dashboard_replays_empty_offline_catalog_and_never_credits_earnings() {
    let d = tempfile::tempdir().unwrap();
    let feed = d.path().join("feed.json");
    let trust = d.path().join("trust.json");
    fs::write(&feed, "[]").unwrap();
    fs::write(&trust, r#"{"version":"ailee-discovery-trust/1","network":"regtest","requesters":[],"providers":[]}"#).unwrap();
    let o = cli(
        None,
        &["dashboard", "--trust", trust.to_str().unwrap()],
        &format!("5\n{}\n10\n0\n", feed.display()),
    );
    assert!(o.status.success());
    let s = String::from_utf8(o.stdout).unwrap();
    assert!(s.contains("Catalog checked against supplied keys"));
    assert!(s.contains("\"earned_sat\": 0"));
    assert!(s.contains("\"work_authorized\": false"));
    assert!(s.contains("\"funding_verified\": false"));
}
#[test]
fn dashboard_refuses_unreadable_catalog_and_does_not_retain_a_plan() {
    let d = tempfile::tempdir().unwrap();
    let trust = d.path().join("trust.json");
    let o = cli(
        None,
        &["dashboard", "--trust", trust.to_str().unwrap()],
        "5\nmissing.json\n10\n0\n",
    );
    assert!(o.status.success());
    let s = String::from_utf8(o.stdout).unwrap();
    assert!(s.contains("Catalog not verified"));
    assert!(!s.contains("\"earned_sat\""));
}
