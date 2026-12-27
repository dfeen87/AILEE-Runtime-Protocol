use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

const PIN: &str = "92eeec3de829c1ea4c18edb811928707781d4a3cc85941ac2d39186cd673b796";
fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/web-observation-v1")
        .join(name)
}
fn snapshot() -> PathBuf {
    fixture("synthetic-snapshot.json")
}
fn golden() -> PathBuf {
    fixture("byte-profile-256-receipt.json")
}
fn read(path: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}
fn cli() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_ailee-verify"));
    c.env_clear().env("PATH", "");
    c
}
fn accept(o: Output) -> Value {
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    serde_json::from_slice(&o.stdout).unwrap()
}
fn reject(o: Output) -> String {
    assert!(
        !o.status.success(),
        "unexpected success: {}",
        String::from_utf8_lossy(&o.stdout)
    );
    assert!(o.stdout.is_empty());
    let err = String::from_utf8(o.stderr).unwrap();
    assert!(err.contains("ERR_"));
    err
}
fn compute(path: &Path, chunk: &str) -> Output {
    cli()
        .args(["compute-web", "--snapshot"])
        .arg(path)
        .args(["--chunk-bytes", chunk])
        .output()
        .unwrap()
}
fn verify(path: &Path, receipt: &Path, chunk: &str) -> Output {
    cli()
        .args(["verify-web-computation", "--snapshot"])
        .arg(path)
        .arg("--receipt")
        .arg(receipt)
        .args(["--chunk-bytes", chunk])
        .output()
        .unwrap()
}
fn typed(v: &Value, fields: &[&str]) -> String {
    format!(
        "{{{}}}",
        fields
            .iter()
            .map(|k| format!("\"{}\":{}", k, v[k]))
            .collect::<Vec<_>>()
            .join(",")
    )
}
fn domain(label: &str, bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(format!("ailee-web-compute/1/{label}\0").as_bytes());
    h.update(bytes);
    hex::encode(h.finalize())
}
fn coherent_rehash(v: &mut Value) {
    let request = typed(
        &v["request"],
        &[
            "workload",
            "policy_sha256",
            "body_sha256",
            "body_bytes",
            "chunk_bytes",
        ],
    );
    let result = typed(
        &v["result"],
        &[
            "byte_count",
            "ascii_printable_bytes",
            "ascii_whitespace_bytes",
            "non_ascii_bytes",
            "line_feed_count",
            "nul_bytes",
            "distinct_byte_values",
            "utf8_valid",
            "byte_histogram",
            "chunk_count",
            "chunk_root_sha256",
        ],
    );
    v["request_sha256"] = json!(domain("request", request.as_bytes()));
    v["result_sha256"] = json!(domain("result", result.as_bytes()));
    let mut joined = hex::decode(v["request_sha256"].as_str().unwrap()).unwrap();
    joined.extend(hex::decode(v["result_sha256"].as_str().unwrap()).unwrap());
    v["receipt_sha256"] = json!(domain("receipt", &joined));
}
fn modified_snapshot(path: &Path, url: &str, body: Option<&[u8]>) {
    let mut s = read(&snapshot());
    s["observation"]["url"] = json!(url);
    s["observation"]["observed_at_unix_seconds"] = json!(1);
    if let Some(body) = body {
        s["body_base64"] = json!(STANDARD.encode(body));
        s["observation"]["body_bytes"] = json!(body.len());
        s["observation"]["body_sha256"] = json!(hex::encode(Sha256::digest(body)));
    }
    let o = typed(
        &s["observation"],
        &[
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
        ],
    );
    s["observation_sha256"] = json!(hex::encode(Sha256::digest(
        format!("ailee-web-observation/1\0{o}").as_bytes()
    )));
    std::fs::write(path, s.to_string()).unwrap();
}
fn explore(path: &Path, input: &str) -> String {
    let mut child = cli()
        .args(["explore", "--snapshot"])
        .arg(path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let o = child.wait_with_output().unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    String::from_utf8(o.stdout).unwrap()
}
#[test]
fn profile_matches_independent_python_vector_and_replays() {
    let expected = read(&golden());
    let computed = accept(compute(&snapshot(), "256"));
    assert_eq!(computed, expected);
    assert_eq!(computed["request"]["body_sha256"], PIN);
    let r = accept(verify(&snapshot(), &golden(), "256"));
    assert_eq!(r["receipt"], expected);
    assert_eq!(r["independent_replay_performed_this_action"], true);
    for key in [
        "original_remote_execution_verified",
        "historical_capture_authenticated",
        "publisher_claims_verified",
        "bitcoin_anchor_verified",
        "dual_clock_execution_history_verified",
        "operational_authority",
        "energy_effect_measured",
    ] {
        assert_eq!(r[key], false, "{key}");
    }
}

#[test]
fn coherently_rehashed_wrong_result_cannot_pass() {
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("poisoned.json");
    let mut r = read(&golden());
    r["result"]["chunk_root_sha256"] = json!("a".repeat(64));
    coherent_rehash(&mut r);
    std::fs::write(&path, r.to_string()).unwrap();
    assert!(reject(verify(&snapshot(), &path, "256")).contains("differs from deterministic replay"));
    let mut r = read(&golden());
    r["result"]["ascii_printable_bytes"] = json!(0);
    coherent_rehash(&mut r);
    std::fs::write(&path, r.to_string()).unwrap();
    assert!(reject(verify(&snapshot(), &path, "256")).contains("differs from deterministic replay"));
}

#[test]
fn independently_selected_policy_parameters_and_body_are_bound() {
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("policy.json");
    reject(verify(&snapshot(), &golden(), "512"));
    reject(compute(&snapshot(), "257"));
    let mut r = read(&golden());
    r["request"]["policy_sha256"] = json!("b".repeat(64));
    coherent_rehash(&mut r);
    std::fs::write(&path, r.to_string()).unwrap();
    assert!(reject(verify(&snapshot(), &path, "256")).contains("request differs"));
    let changed = d.path().join("changed.json");
    modified_snapshot(&changed, "https://example.org/", Some(b"different bytes"));
    assert!(reject(verify(&changed, &golden(), "256")).contains("request differs"));
    let result = cli()
        .args(["compute-web", "--snapshot"])
        .arg(snapshot())
        .args(["--expected-sha256", &"0".repeat(64)])
        .output()
        .unwrap();
    reject(result);
}

#[test]
fn same_content_reuses_result_without_assuming_origin_identity() {
    let d = tempfile::tempdir().unwrap();
    let other = d.path().join("other.json");
    modified_snapshot(&other, "https://another-public-domain.org/", None);
    assert_eq!(accept(compute(&other, "256")), read(&golden()));
    assert_eq!(
        accept(verify(&other, &golden(), "256"))["historical_capture_authenticated"],
        false
    );
    let changed = d.path().join("changed.json");
    modified_snapshot(&changed, "https://example.org/", Some(b"new bytes"));
    let r = d.path().join("report.json");
    let output = explore(
        &snapshot(),
        &format!(
            "11\n256\n11\n256\n2\n{}\n\n11\n256\n11\n512\n2\n{}\n\n11\n256\n9\n{}\nSAVE\n0\n",
            other.display(),
            changed.display(),
            r.display()
        ),
    );
    assert_eq!(
        output
            .matches("Assessment: locally_verified_content_cache_hit")
            .count(),
        2
    );
    assert_eq!(output.matches("Assessment: computed_here").count(), 3);
    let r = read(&r);
    assert_eq!(
        r["content_computation_assessment"]["assessment"],
        "computed_here"
    );
    assert_ne!(
        r["content_computation_assessment"]["receipt"]["request"]["body_sha256"],
        PIN
    );
    assert_eq!(
        r["content_computation_assessment"]["original_remote_execution_verified"],
        false
    );
}

#[test]
fn imported_receipt_replay_once_then_cache_reuse_and_sql() {
    let d = tempfile::tempdir().unwrap();
    let exported = d.path().join("export.json");
    let t=explore(&snapshot(),&format!("12\n{}\n256\n11\n256\n14\nSELECT SUM(byte_count) FROM byte_histogram\n13\n{}\nSAVE\n0\n",golden().display(),exported.display()));
    assert!(t.contains("Assessment: independently_replayed_here"));
    assert!(t.contains("Assessment: locally_verified_content_cache_hit"));
    assert!(t.contains("ailee-web-computation-query/1"));
    assert_eq!(read(&exported), read(&golden()));
    let r = accept(
        cli()
            .args([
                "query",
                "--sql",
                "SELECT SUM(byte_count),COUNT(*) FROM byte_histogram",
                "--",
                "verify-web-computation",
                "--snapshot",
            ])
            .arg(snapshot())
            .arg("--receipt")
            .arg(golden())
            .args(["--chunk-bytes", "256"])
            .output()
            .unwrap(),
    );
    assert_eq!(
        r["rows"],
        json!([[read(&golden())["request"]["body_bytes"], 256]])
    );
    assert!(r.get("verification").is_none());
    assert_eq!(
        r["computation_report"]["original_remote_execution_verified"],
        false
    );
    let r = accept(
        cli()
            .args([
                "query",
                "--sql",
                "SELECT count(*) FROM web_evidence",
                "--",
                "verify-web-computation",
                "--snapshot",
            ])
            .arg(snapshot())
            .arg("--receipt")
            .arg(golden())
            .args(["--chunk-bytes", "256"])
            .output()
            .unwrap(),
    );
    assert_eq!(r["rows"], json!([[0]]));
}

#[test]
fn closed_receipt_schema_and_query_refusal() {
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("invalid.json");
    let mut r = read(&golden());
    r["operational_authority"] = json!(true);
    std::fs::write(&path, r.to_string()).unwrap();
    reject(verify(&snapshot(), &path, "256"));
    let mut r = read(&golden());
    r["result"]["byte_histogram"] = json!([1]);
    coherent_rehash(&mut r);
    std::fs::write(&path, r.to_string()).unwrap();
    reject(verify(&snapshot(), &path, "256"));
    let raw = std::fs::read_to_string(golden()).unwrap().replacen(
        "\"version\":",
        "\"version\":\"ailee-web-computation-receipt/1\",\"version\":",
        1,
    );
    std::fs::write(&path, raw).unwrap();
    reject(verify(&snapshot(), &path, "256"));
    std::fs::write(&path, " ".repeat(32769)).unwrap();
    reject(verify(&snapshot(), &path, "256"));
    reject(
        cli()
            .args([
                "query",
                "--sql",
                "DELETE FROM web_computations",
                "--",
                "verify-web-computation",
                "--snapshot",
            ])
            .arg(snapshot())
            .arg("--receipt")
            .arg(golden())
            .args(["--chunk-bytes", "256"])
            .output()
            .unwrap(),
    );
}

#[test]
fn paired_benchmark_counters_and_output_match_no_energy_claim() {
    let r = accept(
        cli()
            .args(["benchmark-web-computation", "--snapshot"])
            .arg(snapshot())
            .args(["--chunk-bytes", "256", "--requests", "4", "--rounds", "3"])
            .output()
            .unwrap(),
    );
    assert_eq!(r["all_outputs_identical"], true);
    assert_eq!(r["baseline_full_analysis_runs"], 12);
    assert_eq!(r["reuse_full_analysis_runs"], 3);
    assert_eq!(r["avoided_full_analysis_runs"], 9);
    assert_eq!(r["network_requests_during_benchmark"], 0);
    assert_eq!(r["energy_joules"], Value::Null);
    assert_eq!(r["physical_energy_harvested"], false);
    assert_eq!(r["energy_effect_measured"], false);
    assert_eq!(r["rounds"][1]["order"], "reuse_then_baseline");
    assert_eq!(r["rounds"][0]["reuse"]["content_cache_hits"], 3);
    reject(
        cli()
            .args(["benchmark-web-computation", "--snapshot"])
            .arg(snapshot())
            .args(["--requests", "65"])
            .output()
            .unwrap(),
    );
}

#[test]
fn cache_capacity_evicts_old_verified_content_and_never_uses_stale_result() {
    let d = tempfile::tempdir().unwrap();
    let mut input = "11\n256\n".to_owned();
    for n in 0..16 {
        let path = d.path().join(format!("snapshot-{n}.json"));
        let body = format!("different synthetic bytes {n}");
        modified_snapshot(&path, "https://example.org/", Some(body.as_bytes()));
        input.push_str(&format!("2\n{}\n\n11\n256\n", path.display()));
    }
    input.push_str(&format!(
        "2\n{}\n\n11\n256\n11\n256\n0\n",
        snapshot().display()
    ));
    let t = explore(&snapshot(), &input);
    assert_eq!(t.matches("Assessment: computed_here").count(), 18);
    assert_eq!(
        t.matches("Assessment: locally_verified_content_cache_hit")
            .count(),
        1
    );
}

#[test]
fn review_receipt_requires_named_request_and_no_escaped_duplicates() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("receipt.json");
    let mut r = read(&golden());
    std::fs::write(
        &p,
        r.to_string().replace(
            "\"chunk_bytes\":",
            r#""chunk_\u0062ytes":512,"chunk_bytes":"#,
        ),
    )
    .unwrap();
    reject(verify(&snapshot(), &p, "256"));
    let req = &r["request"];
    r["request"] = json!([
        req["workload"],
        req["policy_sha256"],
        req["body_sha256"],
        req["body_bytes"],
        req["chunk_bytes"]
    ]);
    std::fs::write(&p, r.to_string()).unwrap();
    reject(verify(&snapshot(), &p, "256"));
}

#[test]
fn review_rejected_import_never_enters_cache_even_on_existing_hit() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("bad");
    let dest = d.path().join("assessment");
    let mut bad = read(&golden());
    bad["result"]["byte_histogram"][1] = json!(777);
    coherent_rehash(&mut bad);
    std::fs::write(&p, bad.to_string()).unwrap();
    let text = explore(
        &snapshot(),
        &format!(
            "12\n{0}\n256\n11\n256\n12\n{0}\n256\n11\n256\n9\n{1}\nSAVE\n0\n",
            p.display(),
            dest.display()
        ),
    );
    assert_eq!(text.matches("differs from deterministic replay").count(), 2);
    assert_eq!(text.matches("Assessment: computed_here").count(), 1);
    assert_eq!(
        text.matches("Assessment: locally_verified_content_cache_hit")
            .count(),
        1
    );
    let r = read(&dest);
    let a = &r["content_computation_assessment"];
    assert_eq!(a["receipt"], read(&golden()));
    for k in [
        "operational_authority",
        "independent_replay_performed_this_action",
        "original_remote_execution_verified",
        "bitcoin_anchor_verified",
    ] {
        assert_eq!(a[k], false);
    }
}
