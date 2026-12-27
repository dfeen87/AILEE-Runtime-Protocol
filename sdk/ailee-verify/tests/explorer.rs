use ailee_verify::bitcoin::{compact_bits_to_target, double_sha256};
use serde_json::{json, Value};
use std::{
    io::{BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};
const PIN: &str = "92eeec3de829c1ea4c18edb811928707781d4a3cc85941ac2d39186cd673b796";
const OBS: &str = "dbb31eaa56f593c69e5e7800bfb9985209d926979ed1b9814ec00511710425e6";

fn fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/web-observation-v1/synthetic-snapshot.json")
}
fn cli() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_ailee-verify"));
    c.env_clear().env("PATH", "");
    c
}
fn start(snapshot: Option<&Path>) -> Command {
    let mut c = cli();
    c.arg("explore");
    if let Some(p) = snapshot {
        c.arg("--snapshot").arg(p);
    }
    c.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    c
}
fn run(mut cmd: Command, input: &str) -> Output {
    let mut child = cmd.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}
fn ok(o: Output) -> String {
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    String::from_utf8(o.stdout).unwrap()
}
fn read(path: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

// Synthetic isolated easy-target headers over a dummy legacy transaction.
// These are not broadcast transactions and are never mainnet qualified.
fn proof(commitment: &str) -> (Value, String) {
    let bytes = hex::decode(commitment).unwrap();
    let mut tx = Vec::new();
    tx.extend(2u32.to_le_bytes());
    tx.push(1);
    tx.extend([0x11; 32]);
    tx.extend(0u32.to_le_bytes());
    tx.push(0);
    tx.extend(u32::MAX.to_le_bytes());
    tx.push(1);
    tx.extend(0u64.to_le_bytes());
    tx.push(34);
    tx.extend([0x6a, 0x20]);
    tx.extend(bytes);
    tx.extend(0u32.to_le_bytes());
    let merkle = double_sha256(&tx);
    let bits = 0x207f_ffffu32;
    let target = compact_bits_to_target(bits).unwrap();
    for nonce in 0..100_000u32 {
        let mut h = Vec::new();
        h.extend(1i32.to_le_bytes());
        h.extend([0u8; 32]);
        h.extend(merkle);
        h.extend(1_700_000_000u32.to_le_bytes());
        h.extend(bits.to_le_bytes());
        h.extend(nonce.to_le_bytes());
        let mut hash = double_sha256(&h);
        hash.reverse();
        if hash <= target {
            return (
                json!({"headers_hex":[hex::encode(h)],"anchor_header_index":0,"anchor_tx_hex":hex::encode(tx),
              "tx_index":0,"merkle_branch_hex":[],"commitment_hex":commitment,"required_confirmations":1}),
                hex::encode(hash),
            );
        }
    }
    panic!("synthetic header not found")
}

#[test]
fn no_source_menu_then_open_snapshot_and_show_limits() {
    let input = format!(
        "3\n1\nhttps://127.0.0.1/\n2\n{}\n{PIN}\n3\n4\n7\n0\n",
        fixture().display()
    );
    let text = ok(run(start(None), &input));
    assert!(text.contains("open a URL or saved snapshot first"));
    assert!(text.contains("IP literals"));
    assert!(text.contains(PIN));
    assert!(text.contains("offline_snapshot_consistency"));
    assert!(text.contains("Independent body digest: MATCHED"));
    assert!(text.contains("Live HTTPS peer authentication: NOT AVAILABLE (offline snapshot)"));
    assert!(text.contains("Historical capture: NOT VERIFIED"));
    assert!(text.contains("Dual-clock execution history: NOT VERIFIED"));
}

#[test]
fn comparison_queries_and_explicit_exports_share_one_assessment() {
    let d = tempfile::tempdir().unwrap();
    let report = d.path().join("report.json");
    let snap = d.path().join("snapshot.json");
    let input=format!("8\nSELECT status_code,body_sha256 FROM web_evidence\n5\n{}\n{PIN}\n9\n{}\nSAVE\n10\n{}\nSAVE\n0\n",fixture().display(),report.display(),snap.display());
    let text = ok(run(start(Some(&fixture())), &input));
    assert!(text.contains("ailee-web-evidence-query/1"));
    let r = read(&report);
    assert_eq!(r["observation_report"]["observation"]["body_sha256"], PIN);
    assert_eq!(r["snapshot_comparison"]["same_body_digest"], true);
    assert_eq!(
        r["snapshot_comparison"]["website_continuity_verified"],
        false
    );
    assert!(r.get("body_base64").is_none());
    assert!(r["separate_anchor_assessment"].is_null());
    assert_eq!(read(&snap), read(&fixture()));
    let result = ok(cli()
        .args(["inspect-web-snapshot", "--snapshot"])
        .arg(&snap)
        .args(["--expected-sha256", PIN])
        .output()
        .unwrap());
    assert!(result.contains("\"independent_content_digest_matched\": true"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&snap).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[test]
fn current_capture_remains_immutable_even_if_source_file_disappears() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("input.json");
    let export = d.path().join("snapshot.json");
    std::fs::copy(fixture(), &p).unwrap();
    let mut child = start(Some(&p)).spawn().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    // Wait until the initial capture and first menu are printed. The prompt has
    // no newline, so read until the preceding current-capture line.
    let mut seen = String::new();
    loop {
        let mut line = String::new();
        assert!(stdout.read_line(&mut line).unwrap() > 0);
        seen.push_str(&line);
        if line.starts_with("Current capture:") {
            break;
        }
    }
    std::fs::remove_file(&p).unwrap();
    let mut input = child.stdin.take().unwrap();
    write!(
        input,
        "3\n8\nSELECT body_sha256 FROM web_evidence\n10\n{}\nSAVE\n0\n",
        export.display()
    )
    .unwrap();
    drop(input);
    stdout.read_to_string(&mut seen).unwrap();
    assert!(child.wait().unwrap().success());
    assert!(seen.contains(PIN));
    assert_eq!(read(&export), read(&fixture()));
    assert!(!p.exists());
}

#[test]
fn bad_sql_and_failed_new_source_leave_existing_capture_usable() {
    let missing = "/nonexistent-ailee-example-snapshot.json";
    let input = format!(
        "8\nDELETE FROM web_evidence\n2\n{missing}\n\n8\nSELECT count(*) FROM web_evidence\n3\n0\n"
    );
    let t = ok(run(start(Some(&fixture())), &input));
    assert!(t.contains("Refused:"));
    assert!(t.contains("cannot read bounded snapshot"));
    assert!(t.contains("\"row_count\": 1"));
    assert!(t.contains(PIN));
}

#[test]
fn exports_require_confirmation_and_never_overwrite() {
    let d = tempfile::tempdir().unwrap();
    let existing = d.path().join("existing.json");
    let cancelled = d.path().join("cancelled.json");
    let partial = d.path().join("partial.json");
    std::fs::write(&existing, "retain").unwrap();
    let input = format!(
        "9\n{}\nSAVE\n10\n{}\nNO\n9\n{}\nSAVE",
        existing.display(),
        cancelled.display(),
        partial.display()
    );
    let t = ok(run(start(Some(&fixture())), &input));
    assert!(t.contains("existing files are never overwritten"));
    assert!(t.contains("Export cancelled."));
    assert_eq!(std::fs::read_to_string(existing).unwrap(), "retain");
    assert!(!cancelled.exists());
    assert!(!partial.exists()); // unterminated confirmation at EOF is not consent
    #[cfg(unix)]
    {
        let link = d.path().join("link.json");
        let target = d.path().join("link-target.json");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let t = ok(run(
            start(Some(&fixture())),
            &format!("9\n{}\nSAVE\n0\n", link.display()),
        ));
        assert!(t.contains("existing files are never overwritten"));
        assert!(!target.exists());
    }
}

#[test]
fn anchor_checks_exact_digest_and_never_promote_synthetic_chain_to_mainnet() {
    let d = tempfile::tempdir().unwrap();
    let body = d.path().join("body-proof.json");
    let wrong = d.path().join("wrong-proof.json");
    let observation = d.path().join("observation-proof.json");
    let report = d.path().join("report.json");
    let (body_proof, tip) = proof(PIN);
    std::fs::write(&body, body_proof.to_string()).unwrap();
    std::fs::write(&wrong, proof(&"a".repeat(64)).0.to_string()).unwrap();
    std::fs::write(&observation, proof(OBS).0.to_string()).unwrap();
    let t = ok(run(
        start(Some(&fixture())),
        &format!(
            "6\n1\n{}\n\n1\n6\n1\n{}\n\n1\n6\n1\n{}\n{tip}\n1\n6\n2\n{}\n\n1\n9\n{}\nSAVE\n0\n",
            body.display(),
            wrong.display(),
            body.display(),
            observation.display(),
            report.display()
        ),
    ));
    assert!(t.contains("digest_inclusion_in_supplied_unqualified_chain"));
    assert!(t.contains("proof commitment does not match selected evidence digest"));
    assert!(t.contains("ERR_BTC_TRUST"));
    let r = read(&report);
    let a = &r["separate_anchor_assessment"];
    assert_eq!(a["binding_target"], "observation");
    assert_eq!(a["expected_digest"], OBS);
    assert_eq!(a["digest_binding_verified"], true);
    assert_eq!(a["native_anchor_verification"]["mainnet_anchored"], false);
    assert_eq!(
        a["native_anchor_verification"]["consensus_or_freshness_independently_verified"],
        false
    );
    assert_eq!(a["dual_clock_execution_history_verified"], false);
    assert_eq!(r["observation_report"]["bitcoin_anchor_verified"], false);
    assert_eq!(r["operational_authority"], false);
}

#[test]
fn replacing_capture_clears_associations_and_failed_anchor_clears_old_binding() {
    let d = tempfile::tempdir().unwrap();
    let good = d.path().join("good.json");
    let wrong = d.path().join("wrong.json");
    let r1 = d.path().join("r1.json");
    let r2 = d.path().join("r2.json");
    std::fs::write(&good, proof(PIN).0.to_string()).unwrap();
    std::fs::write(&wrong, proof(&"b".repeat(64)).0.to_string()).unwrap();
    let t=ok(run(start(Some(&fixture())),&format!(
        "6\n1\n{}\n\n1\n6\n1\n{}\n\n1\n9\n{}\nSAVE\n6\n1\n{}\n\n1\n5\n{}\n\n2\n{}\n\n9\n{}\nSAVE\n0\n",
        good.display(),wrong.display(),r1.display(),good.display(),fixture().display(),fixture().display(),r2.display())));
    assert!(t.contains("proof commitment does not match"));
    assert!(read(&r1)["separate_anchor_assessment"].is_null());
    assert!(read(&r2)["separate_anchor_assessment"].is_null());
    assert!(read(&r2)["snapshot_comparison"].is_null());
}

#[test]
fn oversized_or_terminal_control_input_ends_session_and_eof_is_safe() {
    for input in [
        "1".repeat(17) + "\n",
        "3\x1b[31m\n".into(),
        format!("8\n{}\n", "x".repeat(8193)),
    ] {
        let o = run(start(Some(&fixture())), &input);
        assert!(!o.status.success());
        assert!(String::from_utf8_lossy(&o.stderr).contains("ERR_EVIDENCE_EXPLORER"));
        assert!(!o.stdout.contains(&0x1b));
    }
    assert!(run(start(None), "").status.success());
    assert!(run(start(None), "2\n").status.success());
    let o = run(start(None), &"3\n".repeat(128));
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("session action limit reached"));
}

#[test]
fn computation_receipt_anchor_is_bound_and_workload_change_clears_it() {
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("compute-proof.json");
    let first = d.path().join("first.json");
    let second = d.path().join("second.json");
    let computed = cli()
        .args(["compute-web", "--snapshot"])
        .arg(fixture())
        .args(["--chunk-bytes", "256"])
        .output()
        .unwrap();
    assert!(computed.status.success());
    let computed: Value = serde_json::from_slice(&computed.stdout).unwrap();
    let digest = computed["receipt_sha256"].as_str().unwrap();
    std::fs::write(&path, proof(digest).0.to_string()).unwrap();
    let input = format!(
        "11\n256\n6\n3\n{}\n\n1\n9\n{}\nSAVE\n11\n512\n9\n{}\nSAVE\n0\n",
        path.display(),
        first.display(),
        second.display()
    );
    let txt = ok(run(start(Some(&fixture())), &input));
    assert!(txt.contains("digest_inclusion_in_supplied_unqualified_chain"));
    let first = read(&first);
    assert_eq!(
        first["separate_anchor_assessment"]["binding_target"],
        "computation"
    );
    assert_eq!(
        first["separate_anchor_assessment"]["expected_digest"],
        digest
    );
    assert_eq!(
        first["separate_anchor_assessment"]["native_anchor_verification"]["mainnet_anchored"],
        false
    );
    assert_eq!(
        first["content_computation_assessment"]["bitcoin_anchor_verified"],
        false
    );
    assert_eq!(first["operational_authority"], false);
    let second = read(&second);
    assert!(second["separate_anchor_assessment"].is_null());
    assert_ne!(
        second["content_computation_assessment"]["receipt"]["receipt_sha256"],
        digest
    );
}

#[test]
fn review_bad_parameter_does_not_reexport_old_result_or_binding() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("proof");
    let r = d.path().join("assessment");
    let hash = read(&fixture().with_file_name("byte-profile-256-receipt.json"))["receipt_sha256"]
        .as_str()
        .unwrap()
        .to_owned();
    std::fs::write(&p, proof(&hash).0.to_string()).unwrap();
    for bad in ["11\n257\n", "12\nmissing\nno\n"] {
        let out = ok(run(
            start(Some(&fixture())),
            &format!(
                "11\n256\n6\n3\n{}\n\n1\n{bad}9\n{}\nSAVE\n0\n",
                p.display(),
                r.display()
            ),
        ));
        assert!(out.contains("digest_inclusion_in_supplied_unqualified_chain"));
        assert!(out.contains("Refused:"));
        assert!(read(&r)["content_computation_assessment"].is_null());
        assert!(read(&r)["separate_anchor_assessment"].is_null());
        std::fs::remove_file(&r).unwrap();
    }
}

#[test]
fn review_bad_minimum_or_target_invalidates_old_anchor() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("proof");
    std::fs::write(&p, proof(PIN).0.to_string()).unwrap();
    for (i, bad) in ["1\nfile\n\n0\n", "1\nfile\n\nNaN\n", "3\n", "x\n"]
        .iter()
        .enumerate()
    {
        let r = d.path().join(i.to_string());
        let out = ok(run(
            start(Some(&fixture())),
            &format!(
                "6\n1\n{}\n\n1\n6\n{bad}9\n{}\nSAVE\n0\n",
                p.display(),
                r.display()
            ),
        ));
        assert!(out.contains("Refused:"));
        assert!(read(&r)["separate_anchor_assessment"].is_null());
    }
}

#[test]
fn review_web_anchor_denies_duplicate_keys_and_embedded_trust() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("proof");
    let raw = proof(PIN).0.to_string();
    for extra in [
        r#""commitment_\u0068ex":"00","#,
        r#""trusted_mainnet_tip":"self","#,
        r#""mainnet_anchored":true,"#,
    ] {
        std::fs::write(&p, raw.replacen('{', &format!("{{{extra}"), 1)).unwrap();
        let out = ok(run(
            start(Some(&fixture())),
            &format!("6\n1\n{}\n\n1\n0\n", p.display()),
        ));
        assert!(out.contains("Refused:"));
        assert!(!out.contains("digest_inclusion_in_supplied"));
    }
}

#[test]
fn review_terminal_safe_sql_remains_valid_json() {
    let out = ok(run(
        start(Some(&fixture())),
        "8\nSELECT '\u{202e}\u{1f310}' AS operational_authority\n0\n",
    ));
    assert!(!out.contains('\u{202e}'));
    let raw = out.split_once("{\n  \"columns\"").unwrap().1;
    let raw = format!("{{\n  \"columns\"{}", raw.split_once("\n}").unwrap().0);
    let report: Value = serde_json::from_str(&(raw + "\n}")).unwrap();
    assert_eq!(report["rows"][0][0], "\u{202e}\u{1f310}");
    assert_eq!(report["operational_authority"], false);
}

#[test]
fn review_direct_anchor_and_its_query_deny_duplicate_commitments() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("proof");
    let raw = proof(PIN).0.to_string();
    std::fs::write(
        &p,
        raw.replacen('{', r#"{"commitment_\u0068ex":"dead","#, 1),
    )
    .unwrap();
    for source in [false, true] {
        let mut cmd = cli();
        if source {
            cmd.args(["query", "--sql", "SELECT * FROM anchors", "--"]);
        }
        let o = cmd
            .args(["verify-bitcoin-anchor", "--bundle"])
            .arg(&p)
            .output()
            .unwrap();
        assert!(!o.status.success() && o.stdout.is_empty());
    }
}
