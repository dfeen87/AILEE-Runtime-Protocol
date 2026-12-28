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

#[test]
fn listing_wizard_exports_native_signed_listing_with_all_drivers() {
    use serde_json::json;
    let d = tempfile::tempdir().unwrap();
    let h = d.path().join("operator");
    let o = cli(
        Some(&h),
        &["service", "init", "alice", "--network", "regtest"],
        "",
    );
    assert!(o.status.success());
    let identity: Value = serde_json::from_slice(&o.stdout).unwrap();
    let output = d.path().join("offer.json");
    let input = format!("7\nhistory,custody,web,reuse,collective\n1100\n1200\n1300\n1400\n1500\n5\n24\n{}\nexport\n0\n", output.display());
    let o = cli(Some(&h), &["dashboard"], &input);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let listing: Value = serde_json::from_slice(&fs::read(&output).unwrap()).unwrap();
    assert_eq!(listing["body"]["listing"]["entry"]["capacity"], 5);
    assert_eq!(
        listing["body"]["listing"]["entry"]["offers"]
            .as_array()
            .unwrap()
            .len(),
        5
    );
    assert_eq!(listing["body"]["issuer_key"], identity["key"]);
    assert!(listing["body"]["listing"]["entry"].get("address").is_none());
    let feed = d.path().join("feed.json");
    let trust = d.path().join("trust.json");
    fs::write(&feed, json!([listing]).to_string()).unwrap();
    fs::write(&trust, json!({"version":"ailee-discovery-trust/1","network":"regtest","requesters":[],"providers":[identity["key"]]}).to_string()).unwrap();
    let at = listing["body"]["issued_at"].as_u64().unwrap().to_string();
    let o = cli(
        None,
        &[
            "service",
            "discover-signed",
            "--feed",
            feed.to_str().unwrap(),
            "--trust",
            trust.to_str().unwrap(),
            "--at",
            &at,
        ],
        "",
    );
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let plan: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(plan["authenticated_listing_count"], 1);
    assert_eq!(plan["work_authorized"], false);
}

#[test]
fn listing_wizard_cancel_and_existing_file_do_not_export() {
    let d = tempfile::tempdir().unwrap();
    let h = d.path().join("operator");
    assert!(cli(
        Some(&h),
        &["service", "init", "alice", "--network", "regtest"],
        ""
    )
    .status
    .success());
    let output = d.path().join("offer.json");
    let input = format!("7\nweb\n1000\n1\n24\n{}\nno\n0\n", output.display());
    assert!(cli(Some(&h), &["dashboard"], &input).status.success());
    assert!(!output.exists());
    fs::write(&output, "keep").unwrap();
    let input = format!("7\nweb\n1000\n1\n24\n{}\n0\n", output.display());
    assert!(cli(Some(&h), &["dashboard"], &input).status.success());
    assert_eq!(fs::read_to_string(&output).unwrap(), "keep");
}

#[test]
fn connectivity_overview_distinguishes_archive_success_and_later_failure() {
    let d = tempfile::tempdir().unwrap();
    let feed = d.path().join("feed.json");
    let trust = d.path().join("trust.json");
    fs::write(&feed, "[]").unwrap();
    fs::write(&trust, r#"{"version":"ailee-discovery-trust/1","network":"regtest","requesters":[],"providers":[]}"#).unwrap();
    let input = format!(
        "1\n5\n{}\n10\n1\n5\nmissing.json\n10\n1\n0\n",
        feed.display()
    );
    let o = cli(
        None,
        &["dashboard", "--trust", trust.to_str().unwrap()],
        &input,
    );
    assert!(o.status.success());
    let s = String::from_utf8(o.stdout).unwrap();
    assert!(s.contains("directory not checked in this session"));
    assert!(s.contains("offline catalog, last signature check succeeded"));
    assert!(s.contains("expiry reference time: 10"));
    assert!(s.contains("Authenticated listings (including expired): 0"));
    assert!(s.contains("Independent freshness and administration: unverified"));
    assert!(s.contains("last offline catalog check failed"));
    let last = s.split("last offline catalog check failed").last().unwrap();
    assert!(!last.contains("last signature check succeeded"));
    assert!(!last.contains("Catalog proposals at reference time"));
}

#[test]
fn guided_tutorial_replays_fixture_without_identity_or_files() {
    let o = cli(None, &["dashboard"], "8\n1\n0\n");
    assert!(o.status.success());
    let s = String::from_utf8(o.stdout).unwrap();
    assert!(s.contains("Synthetic fixture: expected body digest is bundled"));
    assert!(s.contains("PASS: snapshot bytes match"));
    assert!(s.contains("deterministic receipt independently replayed here"));
    assert!(s.contains("No authority, payment, or earnings established"));
    assert!(s.contains("Bitcoin anchoring"));
}
#[test]
fn guided_own_evidence_verifies_only_the_expected_input_and_workload() {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/web-observation-v1");
    let snapshot = base.join("synthetic-snapshot.json");
    let receipt = base.join("byte-profile-256-receipt.json");
    let pin = "92eeec3de829c1ea4c18edb811928707781d4a3cc85941ac2d39186cd673b796";
    let input = format!(
        "8\n2\n{}\n{}\n{pin}\n256\n0\n",
        snapshot.display(),
        receipt.display()
    );
    let o = cli(None, &["dashboard"], &input);
    assert!(o.status.success());
    assert!(String::from_utf8_lossy(&o.stdout).contains("PASS: snapshot bytes match"));
    let input = format!(
        "8\n2\n{}\n{}\n{}\n256\n0\n",
        snapshot.display(),
        receipt.display(),
        "0".repeat(64)
    );
    let o = cli(None, &["dashboard"], &input);
    let s = String::from_utf8(o.stdout).unwrap();
    assert!(s.contains("Verification did not qualify"));
    assert!(!s.contains("PASS: snapshot bytes match"));
    assert!(!s.contains("Receipt SHA-256:"));
}

#[test]
fn listing_wizard_rejects_duplicate_drivers_before_any_export() {
    let d = tempfile::tempdir().unwrap();
    let h = d.path().join("operator");
    assert!(cli(
        Some(&h),
        &["service", "init", "alice", "--network", "regtest"],
        ""
    )
    .status
    .success());
    let o = cli(Some(&h), &["dashboard"], "7\nweb,web\n");
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("invalid or duplicate driver"));
    assert!(!String::from_utf8_lossy(&o.stdout).contains("Signed listing exported"));
}

#[test]
fn overview_counts_proposals_only_for_the_matching_operator_key() {
    use serde_json::json;
    let d = tempfile::tempdir().unwrap();
    let provider = d.path().join("provider");
    let requester = d.path().join("requester");
    let worker = cli(
        Some(&provider),
        &["service", "init", "worker", "--network", "regtest"],
        "",
    );
    let buyer = cli(
        Some(&requester),
        &["service", "init", "buyer", "--network", "regtest"],
        "",
    );
    let wk: Value = serde_json::from_slice(&worker.stdout).unwrap();
    let bk: Value = serde_json::from_slice(&buyer.stdout).unwrap();
    let p = d.path().join("provider.json");
    let r = d.path().join("requester.json");
    fs::write(&p,json!({"kind":"provider","entry":{"provider_id":wk["key"],"opt_in":true,"expires_at":20,"capacity":1,"offers":[{"driver":"web","quote_sat":1000}]}}).to_string()).unwrap();
    fs::write(&r,json!({"kind":"request","entry":{"request_id":"ab".repeat(32),"driver":"web","evidence_sha256":"cd".repeat(32),"max_quote_sat":1000,"expires_at":20,"opt_in":true}}).to_string()).unwrap();
    let signed: Vec<Value> = [
        (provider.as_path(), p.as_path()),
        (requester.as_path(), r.as_path()),
    ]
    .iter()
    .map(|(home, path)| {
        let o = cli(
            Some(home),
            &[
                "service",
                "sign-listing",
                path.to_str().unwrap(),
                "--issued-at",
                "1",
            ],
            "",
        );
        assert!(o.status.success());
        serde_json::from_slice(&o.stdout).unwrap()
    })
    .collect();
    let feed = d.path().join("feed.json");
    let trust = d.path().join("trust.json");
    fs::write(&feed, json!(signed).to_string()).unwrap();
    fs::write(&trust,json!({"version":"ailee-discovery-trust/1","network":"regtest","requesters":[bk["key"]],"providers":[wk["key"]]}).to_string()).unwrap();
    let input = format!("5\n{}\n10\n1\n0\n", feed.display());
    for (home, count) in [(&provider, 1), (&requester, 0)] {
        let o = cli(
            Some(home),
            &["dashboard", "--trust", trust.to_str().unwrap()],
            &input,
        );
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        let text = String::from_utf8(o.stdout).unwrap();
        assert!(text.contains("Catalog proposals at reference time: 1"));
        assert!(text.contains(&format!(
            "Proposals for this operator at reference time: {count}"
        )));
        assert!(text.contains("\"funding_verified\": false"));
    }
}
