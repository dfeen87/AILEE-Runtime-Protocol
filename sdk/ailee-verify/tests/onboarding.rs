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

fn initialized(home: &Path) {
    let result = cli(
        Some(home),
        &["service", "init", "demo", "--network", "regtest"],
        "",
    );
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
}

fn regtest_address() -> String {
    Address::from_script(
        &ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([8; 20])),
        Network::Regtest,
    )
    .unwrap()
    .to_string()
}

#[test]
fn interrupted_registration_resumes_without_replacing_identity() {
    let d = tempfile::tempdir().unwrap();
    let home = d.path().join("new");
    let first = cli(
        Some(&home),
        &["onboard"],
        "demo\nregtest\ncreate\nregister\n",
    );
    assert!(first.status.success());
    let before = status(Some(&home));
    assert_eq!(before["registration_authenticated"], false);
    let addr = regtest_address();
    let retry = cli(Some(&home), &["onboard"], &format!("register\n{addr}\n"));
    assert!(retry.status.success());
    let after = status(Some(&home));
    assert_eq!(after["operator_public_key"], before["operator_public_key"]);
    assert_eq!(after["registration_authenticated"], true);
    assert!(String::from_utf8_lossy(&first.stdout).contains("resume"));
    assert!(!String::from_utf8_lossy(&retry.stdout).contains(&addr));
}

#[test]
fn registration_is_bound_to_the_identity_shown_before_input() {
    use std::io::Read;
    let d = tempfile::tempdir().unwrap();
    let home = d.path().join("original");
    let other = d.path().join("other");
    let saved = d.path().join("saved");
    initialized(&home);
    initialized(&other);
    let mut child = Command::new(env!("CARGO_BIN_EXE_ailee-verify"))
        .env_clear()
        .env("AILEE_HOME", &home)
        .arg("onboard")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    input.write_all(b"register\n").unwrap();
    let mut buf = Vec::new();
    let mut byte = [0];
    let output = child.stdout.as_mut().unwrap();
    while !buf.ends_with(b"key): ") {
        output.read_exact(&mut byte).unwrap();
        buf.push(byte[0]);
    }
    fs::rename(&home, &saved).unwrap();
    fs::rename(&other, &home).unwrap();
    writeln!(input, "{}", regtest_address()).unwrap();
    drop(input);
    let result = child.wait_with_output().unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("operator changed"));
    for path in [&home, &saved] {
        assert_eq!(status(Some(path))["registration_authenticated"], false);
    }
}

#[test]
fn status_reads_committed_journal_while_a_writer_is_reserved() {
    let d = tempfile::tempdir().unwrap();
    let h = d.path().join("operator");
    initialized(&h);
    let expected = status(Some(&h));
    let writer = rusqlite::Connection::open(h.join("book.sqlite")).unwrap();
    writer.execute_batch("BEGIN IMMEDIATE").unwrap();
    assert_eq!(status(Some(&h)), expected);
    writer.execute_batch("ROLLBACK").unwrap();
    assert_eq!(expected["reward_observations_recorded"], false);
    let o = cli(Some(&h), &["dashboard"], "4\n0\n");
    let s = String::from_utf8(o.stdout).unwrap();
    assert!(s.contains("regtest") && s.contains("No reward observations"));
    assert!(s.contains("wallet balance: unknown") && !s.contains("Confirmed: 0"));
}

#[test]
fn invalid_configuration_explains_recovery_and_preserves_state() {
    use std::os::unix::fs::symlink;
    let d = tempfile::tempdir().unwrap();
    let incomplete = d.path().join("incomplete");
    fs::create_dir(&incomplete).unwrap();
    fs::write(incomplete.join("operator"), "keep").unwrap();
    let link = d.path().join("link");
    symlink(&incomplete, &link).unwrap();
    for path in [
        Path::new("relative"),
        &d.path().join("missing/operator"),
        &incomplete,
        &link,
    ] {
        let result = cli(Some(path), &["onboard"], "demo\nregtest\ncreate\n");
        assert!(!result.status.success());
        assert!(String::from_utf8_lossy(&result.stderr).contains("AILEE_HOME"));
        let result = cli(Some(path), &["dashboard"], "1\n4\n8\n1\n0\n");
        let output = String::from_utf8(result.stdout).unwrap();
        assert!(output.contains("Rewards unavailable") && output.contains("PASS: snapshot"));
        assert!(!output.contains("Confirmed: 0"));
    }
    assert_eq!(fs::read(incomplete.join("operator")).unwrap(), b"keep");
    assert!(!incomplete.join("book.sqlite").exists());
    assert!(link.is_symlink());
}

#[test]
fn existing_directory_is_never_claimed_even_if_empty() {
    let d = tempfile::tempdir().unwrap();
    let h = d.path().join("empty");
    fs::create_dir(&h).unwrap();
    let o = cli(
        Some(&h),
        &["service", "init", "demo", "--network", "regtest"],
        "",
    );
    assert!(!o.status.success());
    assert_eq!(fs::read_dir(&h).unwrap().count(), 0);
    assert_eq!(fs::read_dir(d.path()).unwrap().count(), 1);
}
