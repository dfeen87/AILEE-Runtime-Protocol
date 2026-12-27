use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    process::{Command, Output},
};
const PIN: &str = "92eeec3de829c1ea4c18edb811928707781d4a3cc85941ac2d39186cd673b796";

fn fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/web-observation-v1/synthetic-snapshot.json")
}
fn sample() -> Value {
    serde_json::from_str(include_str!(
        "fixtures/web-observation-v1/synthetic-snapshot.json"
    ))
    .unwrap()
}
fn cli() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_ailee-verify"));
    c.env_clear().env("PATH", "");
    c
}
fn inspect(path: &Path, pin: Option<&str>) -> Output {
    let mut c = cli();
    c.args(["inspect-web-snapshot", "--snapshot"]).arg(path);
    if let Some(pin) = pin {
        c.args(["--expected-sha256", pin]);
    }
    c.output().unwrap()
}
fn accept(o: Output) -> Value {
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    serde_json::from_slice(&o.stdout).unwrap()
}
fn reject(o: Output) {
    assert!(!o.status.success(), "unexpected success");
    assert!(o.stdout.is_empty());
    assert!(String::from_utf8_lossy(&o.stderr).contains("ERR_"));
}
fn inspect_modified(s: &Value) -> Output {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("snapshot.json");
    std::fs::write(&p, s.to_string()).unwrap();
    inspect(&p, None)
}
// Independent canonical typed field order from the documented v1 format.
fn rehash(s: &mut Value) {
    let o = &s["observation"];
    let fields = [
        "profile",
        "url",
        "observed_at_unix_seconds",
        "remote_ip",
        "status_code",
        "media_type",
        "body_bytes",
        "body_sha256",
        "tls_leaf_certificate_sha256",
        "redirect_not_followed",
    ];
    let text = format!(
        "{{{}}}",
        fields
            .iter()
            .map(|k| format!("\"{}\":{}", k, o[k]))
            .collect::<Vec<_>>()
            .join(",")
    );
    let preimage = format!("ailee-web-observation/1\0{text}");
    s["observation_sha256"] = json!(hex::encode(Sha256::digest(preimage.as_bytes())));
}
#[test]
fn offline_fixture_rehash_matches_known_content_pin_without_origin_claim() {
    let r = accept(inspect(&fixture(), Some(PIN)));
    assert_eq!(r["assessment"], "offline_snapshot_consistency");
    assert_eq!(r["body_digest_matched"], true);
    assert_eq!(r["independent_content_digest_matched"], true);
    for key in [
        "live_https_peer_authenticated",
        "historical_capture_authenticated",
        "historical_time_verified",
        "publisher_identity_verified",
        "publisher_claims_verified",
        "bitcoin_anchor_verified",
        "operational_authority",
    ] {
        assert_eq!(r[key], false, "{key}");
    }
    assert_eq!(r["observation"]["body_sha256"], PIN);
    assert_eq!(
        accept(inspect(&fixture(), None))["independent_content_digest_matched"],
        Value::Null
    );
    reject(inspect(&fixture(), Some(&"f".repeat(64))));
}
#[test]
fn tampered_body_and_metadata_are_refused() {
    let mut s = sample();
    s["body_base64"] = json!("YQ==");
    reject(inspect_modified(&s));
    let mut s = sample();
    s["observation"]["status_code"] = json!(404);
    reject(inspect_modified(&s));
    let mut s = sample();
    s["observation"]["body_bytes"] = json!(999);
    rehash(&mut s);
    reject(inspect_modified(&s));
    let mut s = sample();
    s["observation"]["body_sha256"] = json!("b".repeat(64));
    rehash(&mut s);
    reject(inspect_modified(&s));
}
#[test]
fn coherent_rehash_can_never_authenticate_a_historical_capture() {
    let mut s = sample();
    s["observation"]["url"] = json!("https://another-public-domain.org/");
    s["observation"]["observed_at_unix_seconds"] = json!(1);
    s["observation"]["tls_leaf_certificate_sha256"] = json!("c".repeat(64));
    rehash(&mut s);
    let r = accept(inspect_modified(&s));
    assert_eq!(r["body_digest_matched"], true);
    assert_eq!(r["live_https_peer_authenticated"], false);
    assert_eq!(r["historical_capture_authenticated"], false);
    assert_eq!(r["historical_time_verified"], false);
    assert_eq!(r["publisher_claims_verified"], false);
}
#[test]
fn closed_schema_and_bounds_refuse_invalid_snapshots() {
    let mut s = sample();
    s["observation"]
        .as_object_mut()
        .unwrap()
        .remove("media_type");
    reject(inspect_modified(&s));
    let mut s = sample();
    s["trusted"] = json!(true);
    reject(inspect_modified(&s));
    let mut s = sample();
    s["observation"]["remote_ip"] = json!("127.0.0.1");
    rehash(&mut s);
    reject(inspect_modified(&s));
    let mut s = sample();
    s["observation"]["url"] = json!("https://localhost/");
    rehash(&mut s);
    reject(inspect_modified(&s));
    let mut s = sample();
    s["body_base64"] = json!("A".repeat(1024 * 1024 * 2));
    reject(inspect_modified(&s));
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("duplicate.json");
    let raw = include_str!("fixtures/web-observation-v1/synthetic-snapshot.json").replacen(
        "\"version\":",
        "\"version\":\"ailee-web-snapshot/1\",\"version\":",
        1,
    );
    std::fs::write(&p, raw).unwrap();
    reject(inspect(&p, None));
}
#[test]
fn web_sql_is_observation_not_native_verification() {
    let output=cli().args(["query","--sql",
        "SELECT url,status_code,body_sha256,live_https_peer_authenticated,publisher_claims_verified,bitcoin_anchor_verified FROM web_evidence",
        "--","inspect-web-snapshot","--snapshot"]).arg(fixture()).output().unwrap();
    let r = accept(output);
    assert_eq!(r["version"], "ailee-web-evidence-query/1");
    assert!(r.get("verification").is_none());
    assert_eq!(
        r["rows"],
        json!([["https://example.org/", 200, PIN, 0, 0, 0]])
    );
    assert_eq!(
        r["observation_report"]["historical_capture_authenticated"],
        false
    );
    for sql in [
        "SELECT count(*) FROM verification_fields",
        "SELECT count(*) FROM anchors",
    ] {
        let r = accept(
            cli()
                .args([
                    "query",
                    "--sql",
                    sql,
                    "--",
                    "inspect-web-snapshot",
                    "--snapshot",
                ])
                .arg(fixture())
                .output()
                .unwrap(),
        );
        assert_eq!(r["rows"], json!([[0]]));
    }
    let r = accept(
        cli()
            .args([
                "query",
                "--sql",
                "SELECT value_json FROM observation_fields WHERE path='/bitcoin_anchor_verified'",
                "--",
                "inspect-web-snapshot",
                "--snapshot",
            ])
            .arg(fixture())
            .output()
            .unwrap(),
    );
    assert_eq!(r["rows"], json!([["false"]]));
}
#[test]
fn invalid_sql_and_unsafe_web_sources_do_not_produce_results() {
    for sql in [
        "DELETE FROM web_evidence",
        "ATTACH DATABASE ':memory:' AS other",
        "SELECT load_extension('bad')",
        "SELECT 1;SELECT 2",
    ] {
        reject(
            cli()
                .args([
                    "query",
                    "--sql",
                    sql,
                    "--",
                    "inspect-web-snapshot",
                    "--snapshot",
                ])
                .arg(fixture())
                .output()
                .unwrap(),
        );
    }
    for url in [
        "http://example.org",
        "https://127.0.0.1",
        "https://[::1]",
        "https://169.254.169.254",
        "https://example.org/?secret=1",
    ] {
        reject(cli().args(["inspect-url", url]).output().unwrap());
    }
    reject(
        cli()
            .args([
                "query",
                "--sql",
                "SELECT 1",
                "--",
                "inspect-url",
                "https://example.org",
                "--snapshot",
            ])
            .output()
            .unwrap(),
    );
}

#[test]
fn comparison_distinguishes_claimed_changes_from_verified_continuity() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("second.json");
    let mut s = sample();
    let changed = b"Different synthetic body\n";
    s["body_base64"] = json!(STANDARD.encode(changed));
    s["observation"]["body_bytes"] = json!(changed.len());
    s["observation"]["body_sha256"] = json!(hex::encode(Sha256::digest(changed)));
    s["observation"]["observed_at_unix_seconds"] = json!(1798400001);
    rehash(&mut s);
    std::fs::write(&p, s.to_string()).unwrap();
    let mut args = vec![
        "compare-web-snapshots".to_owned(),
        "--first".into(),
        fixture().to_string_lossy().into(),
        "--second".into(),
        p.to_string_lossy().into(),
    ];
    let r = accept(cli().args(&args).output().unwrap());
    assert_eq!(r["same_body_digest"], false);
    assert_eq!(r["same_tls_leaf_digest"], true);
    assert_eq!(r["claimed_timestamp_order"], "first_claims_earlier");
    assert_eq!(r["website_continuity_verified"], false);
    assert_eq!(r["historical_time_verified"], false);
    let query=accept(cli().args(["query","--sql","SELECT observation_role,live_https_peer_authenticated,bitcoin_anchor_verified FROM web_evidence ORDER BY observation_role","--"])
        .args(&args).output().unwrap());
    assert_eq!(query["rows"], json!([["first", 0, 0], ["second", 0, 0]]));
    assert_eq!(query["observation_report"]["same_body_digest"], false);
    args[4] = fixture().to_string_lossy().into();
    let same = accept(cli().args(&args).output().unwrap());
    assert_eq!(same["same_body_digest"], true);
    assert_eq!(same["website_continuity_verified"], false);
    s["observation"]["url"] = json!("https://different-public-site.org/");
    rehash(&mut s);
    std::fs::write(&p, s.to_string()).unwrap();
    args[4] = p.to_string_lossy().into();
    reject(cli().args(&args).output().unwrap());
}

#[test]
fn review_snapshot_requires_named_objects_even_when_digests_match() {
    let s = sample();
    reject(inspect_modified(&json!([
        s["version"],
        s["observation"],
        s["observation_sha256"],
        s["body_base64"]
    ])));
    let mut s = sample();
    let o = &s["observation"];
    s["observation"] = json!([
        o["profile"],
        o["url"],
        o["observed_at_unix_seconds"],
        o["remote_ip"],
        o["status_code"],
        o["media_type"],
        o["body_bytes"],
        o["body_sha256"],
        o["tls_leaf_certificate_sha256"],
        o["redirect_not_followed"]
    ]);
    reject(inspect_modified(&s));
}

#[test]
fn review_snapshot_rejects_impossible_body_even_with_rehashed_metadata() {
    for status in [204, 205, 304] {
        let mut s = sample();
        s["observation"]["status_code"] = json!(status);
        rehash(&mut s);
        reject(inspect_modified(&s));
    }
}

#[test]
fn review_malformed_body_encoding_and_escaped_duplicate_are_refused() {
    for encoded in ["YQ", "YQ==\n", "YR==", "YQ__", "YQ==="] {
        let mut s = sample();
        s["observation"]["body_bytes"] = json!(1);
        s["observation"]["body_sha256"] = json!(hex::encode(Sha256::digest(b"a")));
        s["body_base64"] = json!(encoded);
        rehash(&mut s);
        reject(inspect_modified(&s));
    }
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("duplicate");
    std::fs::write(
        &path,
        sample().to_string().replace(
            "\"status_code\":",
            r#""status_cod\u0065":404,"status_code":"#,
        ),
    )
    .unwrap();
    reject(inspect(&path, None));
}

#[test]
fn review_sql_does_not_round_claimed_seconds_to_float() {
    let mut s = sample();
    s["observation"]["observed_at_unix_seconds"] = json!(u64::MAX);
    rehash(&mut s);
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("large");
    std::fs::write(&path, s.to_string()).unwrap();
    let r = accept(
        cli()
            .args([
                "query",
                "--sql",
                "SELECT observed_at_unix_seconds FROM web_evidence",
                "--",
                "inspect-web-snapshot",
                "--snapshot",
            ])
            .arg(path)
            .output()
            .unwrap(),
    );
    assert_eq!(r["rows"], json!([[u64::MAX.to_string()]]));
}
