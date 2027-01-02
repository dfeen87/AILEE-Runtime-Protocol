#![cfg(unix)]
use bitcoin::{hashes::Hash, Address, Network, ScriptBuf, WPubkeyHash};
use serde_json::Value;
use std::{
    fs,
    io::{Seek, Write},
    path::Path,
    process::{Command, Output, Stdio},
};

fn cli(home: Option<&Path>, args: &[&str], input: &str) -> Output {
    // Preload scripted input so a child that correctly rejects invalid setup
    // before reading stdin cannot race a parent write to a closed pipe.
    let mut scripted = tempfile::tempfile().unwrap();
    scripted.write_all(input.as_bytes()).unwrap();
    scripted.rewind().unwrap();
    let mut c = Command::new(env!("CARGO_BIN_EXE_ailee-verify"));
    c.env_clear()
        .env("PATH", "")
        .args(args)
        .stdin(Stdio::from(scripted))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(h) = home {
        c.env("AILEE_HOME", h);
    }
    c.output().unwrap()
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
        &format!("5\n{}\n10\n1\n0\n", feed.display()),
    );
    assert!(o.status.success());
    let s = String::from_utf8(o.stdout).unwrap();
    assert!(s.contains("Empty catalog"));
    assert!(s.contains("no signatures to verify"));
    assert!(
        !s.contains("signature check succeeded") && !s.contains("catalog_authenticity_verified")
    );
    assert!(!s.contains("earned_sat") && !s.contains("Proposals for this operator"));
    assert!(s.contains("No work authorized") && s.contains("funding unverified"));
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
    let h = d.path().join("worker");
    initialized(&h);
    let offer = d.path().join("offer.json");
    let o = cli(
        Some(&h),
        &["dashboard"],
        &format!("7\nweb\n12\n1\n1\n{}\nexport\n0\n", offer.display()),
    );
    assert!(o.status.success());
    let signed: Value = serde_json::from_slice(&fs::read(offer).unwrap()).unwrap();
    let at = signed["body"]["issued_at"].as_u64().unwrap();
    fs::write(&trust, serde_json::json!({"version":"ailee-discovery-trust/1","network":"regtest","requesters":[],"providers":[status(Some(&h))["operator_public_key"]]}).to_string()).unwrap();
    fs::write(&feed, serde_json::json!([signed]).to_string()).unwrap();
    let input = format!(
        "1\n5\n{}\n{at}\n1\n5\n{}\nbad\n1\n5\nmissing.json\n10\n1\n0\n",
        feed.display(),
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
    assert!(s.contains(&format!("expiry reference time: {at}")));
    let after_bad_time = s.split_once("Invalid reference time").unwrap().1;
    assert!(!after_bad_time.contains("last signature check succeeded"));
    assert!(!after_bad_time.contains("Catalog proposals at reference time"));
    assert!(s.contains("Authenticated listings (including expired): 1"));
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
        assert!(text.contains("funding unverified") && text.contains("No work authorized"));
        assert!(!text.contains("earned_sat"));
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

#[test]
fn listing_quotes_follow_input_order_and_renewal_is_a_new_export() {
    let d = tempfile::tempdir().unwrap();
    let h = d.path().join("identity");
    initialized(&h);
    let first = d.path().join("first.json");
    let next = d.path().join("next.json");
    let mut original = Vec::new();
    for (path, hours) in [(&first, 1), (&next, 168)] {
        let o = cli(
            Some(&h),
            &["dashboard"],
            &format!(
                "7\nweb,custody\n101\n202\n2\n{hours}\n{}\nexport\n0\n",
                path.display()
            ),
        );
        assert!(o.status.success());
        let data = fs::read(path).unwrap();
        if path == &first {
            original = data.clone();
        }
        let signed: Value = serde_json::from_slice(&data).unwrap();
        let body = &signed["body"];
        let entry = &body["listing"]["entry"];
        let expiry = entry["expires_at"].as_u64().unwrap();
        assert_eq!(expiry - body["issued_at"].as_u64().unwrap(), hours * 3600);
        assert_eq!(
            entry["offers"][0],
            serde_json::json!({"driver":"web","quote_sat":101})
        );
        assert_eq!(
            entry["offers"][1],
            serde_json::json!({"driver":"custody","quote_sat":202})
        );
        let s = String::from_utf8(o.stdout).unwrap();
        assert!(s.contains(&expiry.to_string()) && s.contains("To renew"));
        assert!(s.contains("https://github.com/dfeen87/AILEE-Service-Directory"));
        assert!(s.contains("No listing published"));
    }
    assert_eq!(fs::read(first).unwrap(), original);
}

#[test]
fn listing_stays_out_of_private_state_and_invalid_input_never_exports() {
    let d = tempfile::tempdir().unwrap();
    let h = d.path().join("identity");
    initialized(&h);
    let alias = d.path().join("alias");
    std::os::unix::fs::symlink(&h, &alias).unwrap();
    let private = alias.join("listing.json");
    let o = cli(
        Some(&h),
        &["dashboard"],
        &format!("7\nweb\n10\n1\n24\n{}\nexport\n0\n", private.display()),
    );
    assert!(!private.exists());
    assert!(String::from_utf8_lossy(&o.stdout).contains("outside AILEE_HOME"));
    let dest = d.path().join("listing.json");
    for answers in [
        "0\n1\n24",
        "1\n129\n24",
        "1\n1\n169",
        "2100000000000001\n1\n1",
    ] {
        let o = cli(
            Some(&h),
            &["dashboard"],
            &format!("7\nweb\n{answers}\n{}\nexport\n0\n", dest.display()),
        );
        assert!(!o.status.success());
        assert!(!dest.exists());
    }
    let o = cli(
        Some(&h),
        &["dashboard"],
        &format!("7\nweb\n1\n1\n24\n{}\nexport", dest.display()),
    );
    assert!(o.status.success() && !dest.exists());
}

#[test]
fn blank_fields_cancel_wizards_and_return_to_menu() {
    let d = tempfile::tempdir().unwrap();
    let h = d.path().join("operator");
    initialized(&h);
    for prefix in [
        "2\nregister\n",
        "7\nweb\n",
        "7\nweb\n1\n",
        "7\nweb\n1\n1\n",
        "8\n2\na\nb\n",
    ] {
        let o = cli(Some(&h), &["dashboard"], &format!("{prefix}\n8\n1\n0\n"));
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        let out = String::from_utf8(o.stdout).unwrap();
        assert!(out.contains("PASS: snapshot") && !out.contains("Signed listing exported"));
    }
    assert_eq!(status(Some(&h))["registration_authenticated"], false);
}

#[test]
fn trust_is_checked_before_url_processing_without_network() {
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("trust.json");
    fs::write(&path,serde_json::json!({"version":"ailee-discovery-trust/1","network":"regtest","requesters":["a".repeat(64)],"providers":["a".repeat(64)]}).to_string()).unwrap();
    let o = cli(
        None,
        &[
            "service",
            "discover-url",
            "--url",
            "invalid-url",
            "--trust",
            path.to_str().unwrap(),
            "--at",
            "10",
        ],
        "",
    );
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("trust roles"));
}

#[test]
fn bounded_input_and_action_limit_never_trigger_the_following_command() {
    let d = tempfile::tempdir().unwrap();
    let h = d.path().join("operator");
    for input in ["a".repeat(20), "x\u{1b}".into()] {
        let result = cli(
            Some(&h),
            &["dashboard"],
            &format!("{input}\n2\ndemo\nregtest\ncreate\n"),
        );
        assert!(!result.status.success());
        assert!(!h.exists());
    }
    let result = cli(
        Some(&h),
        &["dashboard"],
        &format!("{}2\ndemo\nregtest\ncreate\n", "9\n".repeat(128)),
    );
    assert!(String::from_utf8_lossy(&result.stdout).contains("Session action limit reached"));
    assert!(!h.exists());
}

#[test]
fn wrong_workload_and_oversized_inputs_never_show_a_receipt() {
    let d = tempfile::tempdir().unwrap();
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/web-observation-v1");
    let snapshot = base.join("synthetic-snapshot.json");
    let receipt = base.join("byte-profile-256-receipt.json");
    let pin = "92eeec3de829c1ea4c18edb811928707781d4a3cc85941ac2d39186cd673b796";
    let oversized = d.path().join("oversized");
    fs::File::create(&oversized)
        .unwrap()
        .set_len(4_194_305)
        .unwrap();
    for (snap, proof, chunk) in [
        (&snapshot, &receipt, 512),
        (&snapshot, &receipt, 257),
        (&snapshot, &oversized, 256),
        (&oversized, &receipt, 256),
    ] {
        let input = format!(
            "8\n2\n{}\n{}\n{pin}\n{chunk}\n0\n",
            snap.display(),
            proof.display()
        );
        let o = cli(None, &["dashboard"], &input);
        let text = String::from_utf8(o.stdout).unwrap();
        assert!(
            text.contains("Verification did not qualify") || text.contains("Invalid chunk size")
        );
        assert!(!text.contains("PASS:") && !text.contains("Receipt SHA-256:"));
    }
    let trust = d.path().join("trust.json");
    fs::write(&trust,r#"{"version":"ailee-discovery-trust/1","network":"regtest","requesters":[],"providers":[]}"#).unwrap();
    let o = cli(
        None,
        &["dashboard", "--trust", trust.to_str().unwrap()],
        &format!("5\n{}\n10\n1\n0\n", oversized.display()),
    );
    let text = String::from_utf8(o.stdout).unwrap();
    assert!(
        text.contains("Catalog not verified") && text.contains("No verified observation retained")
    );
}

#[test]
fn control_center_discovery_without_companion_keeps_terminal_available() {
    let d = tempfile::tempdir().unwrap();
    let home = d.path().join("unused");
    let help = cli(Some(&home), &["--help"], "");
    assert!(help.status.success());
    let text = String::from_utf8_lossy(&help.stdout);
    assert!(text.contains("window") && text.contains("Operator Control Center"));
    let missing = d.path().join("missing");
    let window = cli(
        Some(&home),
        &["window", "--companion", missing.to_str().unwrap()],
        "",
    );
    assert!(!window.status.success());
    assert!(
        String::from_utf8_lossy(&window.stderr).contains("optional AILEE Operator Control Center")
    );
    let menu = cli(Some(&home), &["dashboard"], "9\n0\n");
    assert!(menu.status.success());
    let text = String::from_utf8_lossy(&menu.stdout);
    assert!(text.contains("9. Open AILEE Operator Control Center"));
    assert!(text.contains("terminal dashboard remains available"));
    let error = String::from_utf8_lossy(&window.stderr);
    assert!(error.contains("Cargo installs the verifier CLI only"));
    assert!(error.contains("ailee-verify dashboard"));
    assert!(error.contains("Extract the complete Ready 2.9.0 folder"));
    assert!(text.contains("No customer connected by this menu"));
    assert!(!home.exists());
}

#[test]
fn standalone_control_center_folder_prompt_explains_the_next_step_without_mutating() {
    let d = tempfile::tempdir().unwrap();
    let missing = d.path().join("missing kit");
    let result = fresh_terminal(d.path(), "dashboard", &format!("9\n{}\n0\n0\n", missing.display()));
    let text = String::from_utf8_lossy(&result.stdout);
    assert!(result.status.success());
    assert!(text.contains("Paste the full path to the extracted Ready folder"));
    assert!(text.contains("not the ZIP file"));
    assert!(text.contains("No customer connected by this menu"));
    assert!(!text.contains("Launching "));
    assert!(!d.path().join(".ailee-terminal").exists());
    assert!(!d.path().join(".ailee").exists());
}

#[test]
fn numbered_customer_and_inbox_choices_preserve_legacy_shortcuts() {
    let d = tempfile::tempdir().unwrap();
    let home = d.path().join("unused");
    for (number, letter, title) in [
        ("10", "C", "CUSTOMER SERVICES"),
        ("11", "I", "SERVICE INBOX"),
    ] {
        let numeric = cli(Some(&home), &["dashboard"], &format!("{number}\n0\n0\n"));
        let legacy = cli(Some(&home), &["dashboard"], &format!("{letter}\n0\n0\n"));
        assert!(numeric.status.success() && legacy.status.success());
        assert_eq!(numeric.stdout, legacy.stdout);
        assert!(String::from_utf8_lossy(&numeric.stdout).contains(title));
    }
    assert!(!home.exists());
}

#[test]
fn serve_is_discoverable_and_requires_a_reviewed_install() {
    let d = tempfile::tempdir().unwrap();
    let h = d.path().join("missing");
    let help = cli(Some(&h), &["serve", "--help"], "");
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("paired customer"));
    for args in [
        vec!["serve"],
        vec!["serve", "--port", "80"],
        vec!["serve", "--companion", "."],
    ] {
        assert!(!cli(Some(&h), &args, "").status.success());
    }
    let menu = cli(Some(&h), &["dashboard"], "H\nS\n12\nX\n");
    assert!(menu.status.success());
    assert_eq!(
        String::from_utf8_lossy(&menu.stdout)
            .matches("No case opened")
            .count(),
        2
    );
    assert!(!h.exists());
}

#[test]
fn field_navigation_cannot_authorize_or_consume_later_commands_after_exit() {
    let d = tempfile::tempdir().unwrap();
    let h = d.path().join("missing");
    let menu = cli(Some(&h), &["dashboard"], "2\noperator\nregtest\n:help\n:back\nI\nh\nb\nC\nhelp\nback\n8\nh\n2\n:back\n3\n:back\nI\n1\n:exit\n8\n1\n0\n");
    assert!(menu.status.success());
    let text = String::from_utf8(menu.stdout).unwrap();
    for line in [
        "Start with 1",
        "1 prepares",
        "Choose 1 for a sample",
        "Saved records remain",
    ] {
        assert!(text.contains(line));
    }
    assert!(!text.contains("Synthetic fixture:"));
    assert!(!h.exists());
}

fn fresh_terminal(dir: &Path, action: &str, input: &str) -> Output {
    let mut file = tempfile::tempfile().unwrap();
    file.write_all(input.as_bytes()).unwrap();
    file.rewind().unwrap();
    Command::new(env!("CARGO_BIN_EXE_ailee-verify"))
        .env_clear()
        .env("HOME", dir)
        .arg(action)
        .stdin(file)
        .output()
        .unwrap()
}

#[test]
fn fresh_identity_selection_is_pinned_and_never_replaces_a_saved_home() {
    use std::os::unix::fs::PermissionsExt;
    let d = tempfile::tempdir().unwrap();
    let base = d.path();
    let home = base.join(".ailee");
    initialized(&home);
    let key = fs::read(home.join("operator")).unwrap();
    let before = status(Some(&home));
    let pick = fresh_terminal(base, "dashboard", "2\n3\n2\n0\n");
    assert!(pick.status.success());
    let config = base.join(".ailee-terminal/identity.json");
    assert_eq!(
        fs::metadata(&config).unwrap().permissions().mode() & 0o077,
        0
    );
    let read = fresh_terminal(base, "operator-status", "");
    assert_eq!(
        serde_json::from_slice::<Value>(&read.stdout).unwrap(),
        before
    );
    let attempt = format!("2\n2\n{}\n0\n", home.display());
    let no = fresh_terminal(base, "dashboard", &attempt);
    assert!(String::from_utf8_lossy(&no.stdout).contains("Nothing replaced"));
    assert_eq!(fs::read(home.join("operator")).unwrap(), key);
    fs::rename(&home, base.join("original")).unwrap();
    assert!(!fresh_terminal(base, "operator-status", "").status.success());
    let no = fresh_terminal(base, "dashboard", &attempt);
    assert!(String::from_utf8_lossy(&no.stdout).contains("No replacement created"));
    assert!(!home.exists());
    initialized(&home);
    assert!(!fresh_terminal(base, "operator-status", "").status.success());
    assert_eq!(fs::read(base.join("original/operator")).unwrap(), key);
}

#[test]
fn guided_onboarding_creates_only_after_confirmation_and_can_save_selection() {
    let d = tempfile::tempdir().unwrap();
    let home = d.path().join("new operator");
    let prefix = format!("2\n2\n{}\norchard\nregtest\n", home.display());
    let cancel = fresh_terminal(d.path(), "dashboard", &format!("{prefix}:back\n0\n"));
    assert!(cancel.status.success() && !home.exists());
    let ok = fresh_terminal(d.path(), "dashboard", &format!("{prefix}create\n2\n1\n0\n"));
    let text = String::from_utf8_lossy(&ok.stdout);
    assert!(
        ok.status.success()
            && text.contains("Operator: orchard")
            && !text.contains("Type register")
    );
    assert_eq!(status(Some(&home))["registration_authenticated"], false);
    assert_eq!(
        serde_json::from_slice::<Value>(&fresh_terminal(d.path(), "operator-status", "").stdout)
            .unwrap(),
        status(Some(&home))
    );
}

#[test]
fn inbox_cancel_and_invalid_file_do_not_advance_to_trust_or_time() {
    for name in ["0", "B", "Cancel", ":back", "missing.json"] {
        let out = cli(None, &["dashboard"], &format!("I\n1\n{name}\n0\n"));
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success() && text.contains("Signed message path"));
        assert!(
            !text.contains("Independent role trust file")
                && !text.contains("Reference Unix seconds")
        );
        assert_eq!(text.contains("Unverified message"), name == "missing.json");
    }
}

#[test]
fn free_listing_requires_export_and_preserves_identity_and_paid_syntax() {
    let base = tempfile::tempdir().unwrap();
    let h = base.path().join("identity");
    initialized(&h);
    let key = fs::read(h.join("operator")).unwrap();
    let file = base.path().join("ad.json");
    let prefix = format!("7\n1\nweb,reuse\n1\n2\n{}\n", file.display());
    let cancelled = cli(Some(&h), &["dashboard"], &format!("{prefix}:back\n0\n"));
    assert!(cancelled.status.success() && !file.exists());
    let ok = cli(Some(&h), &["dashboard"], &format!("{prefix}export\n0\n"));
    assert!(ok.status.success());
    let output = String::from_utf8(ok.stdout).unwrap();
    assert!(output.contains("Required fee 0 sat") && !output.contains("positive whole number"));
    let raw = fs::read(&file).unwrap();
    let ad: Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(ad["body"]["version"], "ailee-service-listing/1");
    assert_eq!(
        ad["body"]["listing"]["entry"]["offers"],
        serde_json::json!([
            {"driver":"web","quote_sat":0},{"driver":"reuse","quote_sat":0}
        ])
    );
    let collision = cli(
        Some(&h),
        &["dashboard"],
        &format!("7\n2\nweb\n100\n1\n2\n{}\n0\n", file.display()),
    );
    assert!(collision.status.success());
    assert_eq!(raw, fs::read(file).unwrap());
    assert_eq!(key, fs::read(h.join("operator")).unwrap());
}

#[test]
fn serve_retries_and_cancels_discovery_without_creating_state() {
    let d = tempfile::tempdir().unwrap();
    let home = d.path().join("absent");
    let o = cli(Some(&home), &["serve"], "H\n1\n/absent/kit\nB\n2\nX\n");
    let screen = String::from_utf8(o.stdout).unwrap();
    // The private companion is qualified only for these two targets. The
    // standalone verifier also runs on other Unix targets (including CI x86-64),
    // where serving must fail closed before presenting the companion guide.
    if cfg!(any(
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "linux", target_arch = "aarch64", target_env = "gnu")
    )) {
        assert!(o.status.success() && screen.contains("Files are verified"));
        assert!(screen.matches("Locate extracted kit").count() >= 3);
    } else {
        let error = String::from_utf8(o.stderr).unwrap();
        assert!(!o.status.success());
        assert!(error.contains("Private pairing requires Apple Silicon macOS or Ubuntu 24.04 ARM64"));
        assert!(error.contains("Use dashboard 8 for offline examples"));
        assert!(!screen.contains("Locate extracted kit"));
    }
    assert!(!home.exists());
}

#[test]
fn human_is_opt_in_and_an_unavailable_companion_leaves_the_journal_alone() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("absent");
    let before = cli(Some(&home), &["operator-status"], "");
    let raw: Value = serde_json::from_slice(&before.stdout).unwrap();
    assert_eq!(raw["version"],"ailee-operator-status/1");
    assert!(raw.get("readiness").is_none());
    let args = ["operator-status","--human","--companion",home.to_str().unwrap()];
    let check = cli(Some(&home), &args, "");
    assert!(check.status.success());
    let text = String::from_utf8(check.stdout).unwrap();
    for field in ["Operator readiness", "Signing", "Directory", "No open case", "Live offers unknown",
                  "1,048,576", "ailee-verify serve", "wallet access"] {
        assert!(text.to_lowercase().contains(&field.to_lowercase()),"{field}");
    }
    assert_eq!(cli(Some(&home), &["operator-status"], "").stdout, before.stdout);
    assert!(!home.exists());
}
