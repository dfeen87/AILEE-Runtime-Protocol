//! Only detached manifests and opaque 1.8F files cross to the recipient.
//! No subprocess can depend on a helper in PATH.
#[path = "support/proof.rs"]
mod synthetic;
#[path = "support/receipt.rs"]
mod vectors;

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Output, Stdio},
};
use tempfile::{tempdir, TempDir};

fn hash(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}
fn canonical_link(link: &Value) -> String {
    vectors::typed(link, &["left", "right", "link_sha256"])
}
fn root(bytes: &[u8]) -> String {
    hash(&[b"ailee-web-graph/1\0".as_slice(), bytes].concat())
}
fn cli(p: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_ailee-verify"));
    c.current_dir(p).env_clear().env("PATH", "");
    c
}
fn read(p: &Path) -> Value {
    serde_json::from_slice(&fs::read(p).unwrap()).unwrap()
}
fn save(p: &Path, v: &Value) {
    fs::write(p, v.to_string()).unwrap();
}
fn output(c: &mut Command, code: i32) -> Value {
    let o = c.output().unwrap();
    assert_eq!(
        o.status.code(),
        Some(code),
        "{c:?} {}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(o.stderr.is_empty());
    serde_json::from_slice(&o.stdout).unwrap()
}
fn ok(c: &mut Command) -> Value {
    output(c, 0)
}
fn reject(c: &mut Command) -> String {
    let o = c.output().unwrap();
    assert!(
        matches!(o.status.code(), Some(1 | 2)) && o.stdout.is_empty(),
        "{c:?} {}",
        String::from_utf8_lossy(&o.stdout)
    );
    let msg = String::from_utf8(o.stderr).unwrap();
    assert!(!msg.contains("panicked") && !msg.is_empty());
    msg
}
fn interactive(c: &mut Command, input: &str, code: i32) -> String {
    let mut child = c
        .arg("--explore")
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
    let Output {
        status,
        stdout,
        stderr,
    } = child.wait_with_output().unwrap();
    assert_eq!(
        status.code(),
        Some(code),
        "{}",
        String::from_utf8_lossy(&stderr)
    );
    String::from_utf8(stdout).unwrap()
}
fn make(p: &Path, id: &str, host: &str, body: &[u8], chunk: &str, anchor: Option<&str>) -> Value {
    let mut s: Value = serde_json::from_slice(include_bytes!(
        "fixtures/web-observation-v1/synthetic-snapshot.json"
    ))
    .unwrap();
    let o = &mut s["observation"];
    o["url"] = json!(format!("https://{host}.example.org/"));
    o["body_bytes"] = json!(body.len());
    o["body_sha256"] = json!(hash(body));
    let fields = vectors::typed(
        o,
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
    s["observation_sha256"] = json!(hash(
        format!("ailee-web-observation/1\0{fields}").as_bytes()
    ));
    s["body_base64"] = json!(STANDARD.encode(body));
    save(&p.join("s.json"), &s);
    let receipt = ok(cli(p).args([
        "compute-web",
        "--snapshot",
        "s.json",
        "--chunk-bytes",
        chunk,
    ]));
    save(&p.join("r.json"), &receipt);
    let mut c = cli(p);
    c.args([
        "export-web-package",
        "--snapshot",
        "s.json",
        "--receipt",
        "r.json",
        "--chunk-bytes",
        chunk,
        "--output",
        id,
    ]);
    let mut policy = json!({"workload":"ailee-web-byte-profile/1","chunk_bytes":chunk.parse::<u32>().unwrap(),
        "expected_sha256":hash(body)});
    if let Some(target) = anchor {
        let digest = if target == "receipt" {
            &receipt["receipt_sha256"]
        } else {
            &s["observation_sha256"]
        };
        let (proof, tip) = synthetic::proof(digest.as_str().unwrap());
        save(&p.join("proof.json"), &proof);
        c.args(["--anchor-target", target, "--anchor-proof", "proof.json"]);
        policy["anchor_target"] = json!(target);
        policy["minimum_confirmations"] = json!(1);
        policy["expected_synthetic_tip"] = json!(tip);
    }
    let exported = ok(&mut c);
    let raw = fs::read(p.join(id)).unwrap();
    let n = u32::from_be_bytes(raw[10..14].try_into().unwrap()) as usize;
    let expected = hash(&[b"ailee-web-package/1\0".as_slice(), &raw[14..14 + n]].concat());
    assert_eq!(exported["package_sha256"], expected);
    policy["expected_package_sha256"] = json!(expected);
    json!({"id":id,"policy":policy})
}
fn inputs(c: &mut Command) -> &mut Command {
    c.args([
        "--pins",
        "pins.json",
        "--package",
        "c=c",
        "--package",
        "a=a",
        "--package",
        "d=d",
        "--package",
        "b=b",
    ])
}
fn export(p: &Path, name: &str) -> Command {
    let mut c = cli(p);
    c.args(["export-web-graph", "--output", name]);
    inputs(&mut c);
    c
}
fn build(p: &Path, name: &str) -> String {
    let result = ok(export(p, name).args(["--link", "b:c", "--link", "d:c", "--link", "b:a"]));
    let expected = root(&fs::read(p.join(name)).unwrap());
    assert_eq!(result["graph_sha256"], expected);
    expected
}
fn scenario() -> (TempDir, String) {
    let sender = tempdir().unwrap();
    let p = sender.path();
    let pins = json!({"version":"ailee-web-graph-pins/1","nodes":[
        make(p,"a","alpha",b"first","256",Some("receipt")),
        make(p,"b","beta",b"first","256",None),
        make(p,"c","beta",b"second","256",Some("observation")),
        make(p,"d","delta",b"second","512",None)
    ]});
    save(&p.join("pins.json"), &pins);
    let pin = build(p, "g");
    let receiver = tempdir().unwrap();
    for name in ["a", "b", "c", "d", "g"] {
        fs::copy(p.join(name), receiver.path().join(name)).unwrap();
    }
    // Only synthetic tests use shared, known pins.
    save(&receiver.path().join("pins.json"), &pins);
    (receiver, pin)
}
fn verify(p: &Path, pin: &str, sql: Option<&str>) -> Command {
    let mut c = cli(p);
    if let Some(sql) = sql {
        c.args(["query", "--sql", sql, "--"]);
    }
    c.args([
        "verify-web-graph",
        "--graph",
        "g",
        "--expected-graph-sha256",
        pin,
    ]);
    inputs(&mut c);
    c
}

#[test]
fn canonical_graph_has_independent_pair_digests_and_no_paths_or_trust() {
    let (d, pin) = scenario();
    let p = d.path();
    let raw = fs::read_to_string(p.join("g")).unwrap();
    let m = read(&p.join("g"));
    let nodes = m["nodes"].as_array().unwrap();
    let links = m["links"].as_array().unwrap();
    assert_eq!((nodes.len(), links.len()), (4, 3));
    for (i, l) in links.iter().enumerate() {
        // Manually encode the two exact endpoint objects.
        let pair = format!("[{},{}]", nodes[i], nodes[i + 1]);
        assert_eq!(
            l["link_sha256"],
            hash(format!("ailee-web-comparison/1\0{pair}").as_bytes())
        );
    }
    for forbidden in [
        "https://",
        "expected_sha256",
        "tip",
        "workload",
        "file",
        "path",
        "body_base64",
        "verified",
    ] {
        assert!(!raw.contains(forbidden));
    }
    let b = ok(export(p, "reordered").args(["--link", "c:d", "--link", "a:b", "--link", "b:c"]));
    assert_eq!(b["graph_sha256"], pin);
    assert_eq!(fs::read_to_string(p.join("reordered")).unwrap(), raw);
    reject(export(p, "g").args(["--link", "a:c"]));
    assert_eq!(fs::read_to_string(p.join("g")).unwrap(), raw);
}

#[test]
fn offline_replay_and_inclusion_do_not_propagate_across_same_receipt() {
    let (d, pin) = scenario();
    let p = d.path();
    let r = ok(&mut verify(p, &pin, None));
    assert_eq!(r["graph_verified"], true);
    assert_eq!(r["verified_node_count"], 4);
    assert_eq!(r["verified_link_count"], 3);
    assert!(!r.to_string().contains("body_base64"));
    for key in [
        "operational_authority",
        "bitcoin_anchor_verified",
        "bitcoin_finality_verified",
        "original_remote_execution_verified",
        "publisher_claims_verified",
        "independent_administration_verified",
        "historical_capture_authenticated",
    ] {
        assert_eq!(r[key], false, "{key}");
    }
    let n = &r["nodes"];
    for item in n.as_array().unwrap() {
        assert_eq!(
            item["observation_assessment"],
            "offline_snapshot_consistency"
        );
        assert_eq!(item["independent_content_digest_matched"], true);
        assert_eq!(item["live_https_peer_authenticated"], false);
        assert_eq!(item["receipt_replay_verified"], true);
    }
    assert_eq!(n[0]["anchor_digest"], n[0]["receipt_sha256"]);
    assert_eq!(n[0]["mainnet_anchored"], false);
    assert!(n[1]["separate_anchor_assessment"].is_null());
    assert_eq!(n[2]["anchor_digest"], n[2]["observation_sha256"]);
    assert_eq!(n[2]["anchor_target"], "observation");
    let sql = "SELECT left_id, right_id, same_url, same_body, same_receipt,
                      bitcoin_anchor_verified FROM web_graph_links ORDER BY left_id";
    let rows = ok(&mut verify(p, &pin, Some(sql)));
    assert_eq!(rows["graph_report"], r);
    assert_eq!(
        rows["rows"],
        json!([
            ["a", "b", 0, 1, 1, 0],
            ["b", "c", 1, 0, 0, 0],
            ["c", "d", 0, 1, 0, 0]
        ])
    );
    let sql = "SELECT l.node_id,r.node_id,l.anchor_target,r.anchor_target,1 AS operational_authority
                 FROM web_graph_links e JOIN web_graph_nodes l ON e.left_id=l.node_id
                 JOIN web_graph_nodes r ON e.right_id=r.node_id
                WHERE e.link_verified=1 AND e.same_receipt=1 AND l.independent_content_digest_matched";
    let rows = ok(&mut verify(p, &pin, Some(sql)));
    assert_eq!(rows["rows"], json!([["a", "b", "computation", null, 1]]));
    assert_eq!(rows["operational_authority"], false);
    assert_eq!(rows["query_result_is_derived_not_proof"], true);
}

#[test]
fn replacement_with_valid_new_package_breaks_only_incident_links() {
    let (d, pin) = scenario();
    let p = d.path();
    let before = ok(&mut verify(p, &pin, None));
    // Same bytes, same receipt, new URL, new package commitment.
    let mut replacement = make(p, "replacement", "other", b"first", "256", None);
    fs::rename(p.join("replacement"), p.join("b")).unwrap();
    reject(&mut verify(p, &pin, None));
    reject(&mut verify(p, &pin, Some("SELECT 1")));
    let damaged = output(verify(p, &pin, None).arg("--diagnose"), 3);
    assert_eq!(damaged["graph_verified"], false);
    assert_eq!(damaged["graph_commitment_matched"], true);
    assert_eq!(damaged["verified_node_count"], 3);
    assert_eq!(damaged["verified_link_count"], 1);
    assert_eq!(before["links"][2], damaged["links"][2]);
    for i in [0, 2, 3] {
        assert_eq!(before["nodes"][i], damaged["nodes"][i]);
    }
    assert!(damaged["nodes"][1].get("url").is_none());
    for i in [0, 1] {
        assert_eq!(damaged["links"][i]["link_verified"], false);
        assert!(damaged["links"][i]["same_body"].is_null());
    }
    let sql = "SELECT left_id,right_id,link_verified,same_receipt,1 AS graph_verified
                 FROM web_graph_links ORDER BY left_id";
    let q = output(verify(p, &pin, Some(sql)).arg("--diagnose"), 3);
    assert_eq!(q["graph_report"], damaged);
    assert_eq!(q["graph_verified"], false);
    assert_eq!(
        q["rows"],
        json!([
            ["a", "b", 0, null, 1],
            ["b", "c", 0, null, 1],
            ["c", "d", 1, 0, 1]
        ])
    );
    let sql = "SELECT package_sha256,receipt_sha256,receipt_replay_verified,url
                 FROM web_graph_nodes WHERE node_id='b'";
    let bad = output(verify(p, &pin, Some(sql)).arg("--diagnose"), 3);
    assert_eq!(bad["rows"], json!([[null, null, null, null]]));
    let mut pins = read(&p.join("pins.json"));
    replacement["id"] = json!("b");
    pins["nodes"][1] = replacement;
    save(&p.join("pins.json"), &pins);
    // Updating local trust alone cannot retarget an existing graph.
    reject(&mut verify(p, &pin, None));
    let conflict = output(verify(p, &pin, None).arg("--diagnose"), 3);
    assert_eq!(conflict["links"], damaged["links"]);
    let updated = build(p, "fresh");
    assert_ne!(updated, pin);
    fs::rename(p.join("fresh"), p.join("g")).unwrap();
    reject(verify(p, &pin, None).arg("--diagnose"));
    let after = ok(&mut verify(p, &updated, None));
    assert_eq!(
        before["nodes"][1]["receipt_sha256"],
        after["nodes"][1]["receipt_sha256"]
    );
    for i in [0, 1] {
        assert_ne!(
            before["links"][i]["link_sha256"],
            after["links"][i]["link_sha256"]
        );
    }
    assert_eq!(before["links"][2], after["links"][2]);
}

#[test]
fn graph_structure_is_indivisible_even_with_rehashed_root_and_diagnostics() {
    let (d, pin) = scenario();
    let p = d.path();
    reject(verify(p, &"a".repeat(64), None).arg("--diagnose"));
    let raw = fs::read_to_string(p.join("g")).unwrap();
    let m = read(&p.join("g"));
    let first = canonical_link(&m["links"][0]);
    let second = canonical_link(&m["links"][1]);
    let l0 = m["links"][0]["link_sha256"].as_str().unwrap();
    let n0 = m["nodes"][0]["package_sha256"].as_str().unwrap();
    let n1 = m["nodes"][1]["package_sha256"].as_str().unwrap();
    for bad in [
        raw.replace(l0, &"0".repeat(64)),
        raw.replace(n0, n1),
        raw.replace(&first, &second),
        raw.replace(&first, &format!("{first},{first}")),
        raw.replacen("\"left\":\"a\"", "\"left\":\"b\"", 1),
        raw.replacen("\"right\":\"b\"", "\"right\":\"z\"", 1),
        raw.replace("\"id\":\"a\"", "\"id\":\"b\""),
        raw.replacen('{', r#"{"version":"ailee-web-graph/1","#, 1),
        raw.replacen('{', r#"{"trusted_mainnet_tip":"00","#, 1),
        raw.replacen('{', r#"{"package_path":"../other","#, 1),
        raw.replace("graph/1", "graph/2"),
        format!("{raw}\n"),
        " ".repeat(16385),
    ] {
        let altered = root(bad.as_bytes());
        assert_ne!(altered, pin);
        fs::write(p.join("g"), bad).unwrap();
        reject(verify(p, &altered, None).arg("--diagnose"));
    }
}

#[test]
fn independent_policy_is_mandatory_for_each_package_and_anchor() {
    let (d, pin) = scenario();
    let p = d.path();
    let pins = read(&p.join("pins.json"));
    for (ptr, change) in [
        (
            "/nodes/0/policy/expected_synthetic_tip",
            json!("0".repeat(64)),
        ),
        ("/nodes/0/policy/anchor_target", json!("observation")),
        ("/nodes/0/policy/minimum_confirmations", json!(2)),
        ("/nodes/1/policy/expected_sha256", json!("1".repeat(64))),
        ("/nodes/2/policy/chunk_bytes", json!(512)),
        ("/nodes/3/policy/workload", json!("remote-script")),
    ] {
        let mut v = pins.clone();
        *v.pointer_mut(ptr).unwrap() = change;
        save(&p.join("pins.json"), &v);
        reject(&mut verify(p, &pin, None));
        reject(export(p, "bad").args(["--link", "c:d"]));
        assert!(!p.join("bad").exists());
    }
    let mut bad = pins.clone();
    let policy = bad["nodes"][0]["policy"].as_object_mut().unwrap();
    let tip = policy.remove("expected_synthetic_tip").unwrap();
    save(&p.join("pins.json"), &bad);
    reject(&mut verify(p, &pin, None));
    bad["nodes"][0]["policy"]["trusted_mainnet_tip"] = tip;
    save(&p.join("pins.json"), &bad);
    assert!(reject(&mut verify(p, &pin, None)).contains("ERR_BTC_TRUST"));
    for bad in [
        pins.to_string().replace("\"id\":\"b\"", "\"id\":\"a\""),
        pins.to_string()
            .replace("\"id\":\"b\"", "\"id\":\"../other\""),
        pins.to_string()
            .replace("\"id\":\"b\"", "\"id\":\"b\\u001b\""),
        pins.to_string().replace(
            "\"chunk_bytes\":256",
            "\"chunk_bytes\":256,\"chunk_bytes\":256",
        ),
        pins.to_string()
            .replace("\"workload\":", "\"path\":\"extra\",\"workload\":"),
        pins.to_string()
            .replace("\"policy\":", "\"trusted\":true,\"policy\":"),
        " ".repeat(32769),
    ] {
        fs::write(p.join("pins.json"), bad).unwrap();
        reject(verify(p, &pin, None).arg("--diagnose"));
    }
}

#[test]
fn malformed_links_duplicate_inputs_and_sql_writes_are_refused() {
    let (d, pin) = scenario();
    let p = d.path();
    for links in [
        vec!["a:a"],
        vec!["a:b", "b:a"],
        vec!["a:z"],
        vec!["a:b:c"],
        vec!["a:b"; 33],
    ] {
        let mut c = export(p, "bad");
        for l in links {
            c.args(["--link", l]);
        }
        reject(&mut c);
    }
    reject(export(p, "bad").args(["--link", "a:b", "--package", "a=a"]));
    reject(cli(p).args([
        "export-web-graph",
        "--pins",
        "pins.json",
        "--package",
        "a=a",
        "--package",
        "a=b",
        "--package",
        "c=c",
        "--package",
        "d=d",
        "--link",
        "a:c",
        "--output",
        "bad",
    ]));
    reject(cli(p).args([
        "query",
        "--sql",
        "SELECT 1",
        "--",
        "export-web-graph",
        "--output",
        "bad",
    ]));
    reject(verify(p, &pin, Some("SELECT 1")).arg("--explore"));
    for sql in [
        "SELECT * FROM sqlite_master",
        "ATTACH DATABASE 'bad' AS db",
        "SELECT 1; SELECT 2",
        "DELETE FROM web_graph_links",
        "SELECT readfile('g')",
    ] {
        reject(&mut verify(p, &pin, Some(sql)));
    }
    assert!(!p.join("bad").exists());
}

#[test]
fn graph_explorer_navigates_immutable_nodes_and_clears_failed_selection() {
    let (d, pin) = scenario();
    let p = d.path();
    let text = interactive(&mut verify(p, &pin, None),
        "1\n16\na\n9\na-report\nSAVE\n16\nb\n9\nb-report\nSAVE\n16\nunknown\n3\n17\nSELECT count(*) FROM web_graph_links\n15\n0\n",0);
    assert!(text.contains("network observation disabled"));
    assert!(text.contains("a <-> b [verified]") && text.contains("ailee-web-graph-query/1"));
    assert!(text.contains("selection cleared") && text.contains("Current capture: none"));
    assert_eq!(
        read(&p.join("a-report"))["separate_anchor_assessment"]["binding_target"],
        "computation"
    );
    let b = read(&p.join("b-report"));
    assert!(b["separate_anchor_assessment"].is_null());
    assert_eq!(
        b["content_computation_assessment"]["independent_replay_performed_this_action"],
        false
    );
    fs::write(p.join("b"), b"refused").unwrap();
    let text = interactive(
        verify(p, &pin, None).arg("--diagnose"),
        "16\nb\n16\nc\n0\n",
        3,
    );
    assert!(text.contains("a <-> b [invalid_endpoint]") && text.contains("c <-> d [verified]"));
    assert!(text.contains("incomplete_graph_diagnostic") && text.contains("rejected node"));
}

#[test]
fn honest_outer_hashes_cannot_replace_inner_replay() {
    let (d, pin) = scenario();
    let p = d.path();
    let old = fs::read(p.join("b")).unwrap();
    let n = u32::from_be_bytes(old[10..14].try_into().unwrap()) as usize;
    let m = std::str::from_utf8(&old[14..14 + n]).unwrap();
    let snapshot_size = serde_json::from_str::<Value>(m).unwrap()["snapshot"]["bytes"]
        .as_u64()
        .unwrap() as usize;
    let offset = 14 + n + snapshot_size;
    let mut receipt: Value = serde_json::from_slice(&old[offset..]).unwrap();
    receipt["result"]["byte_count"] = json!(6);
    vectors::coherent_rehash(&mut receipt);
    let forged = receipt.to_string();
    assert_eq!(forged.len(), old.len() - offset);
    let m = m.replace(&hash(&old[offset..]), &hash(forged.as_bytes()));
    let new_package = hash(format!("ailee-web-package/1\0{m}").as_bytes());
    fs::write(
        p.join("b"),
        [
            &old[..14],
            m.as_bytes(),
            &old[14 + n..offset],
            forged.as_bytes(),
        ]
        .concat(),
    )
    .unwrap();
    let mut pins = read(&p.join("pins.json"));
    pins["nodes"][1]["policy"]["expected_package_sha256"] = json!(new_package);
    save(&p.join("pins.json"), &pins);
    assert!(reject(export(p, "bad").args(["--link", "a:b"])).contains("deterministic replay"));
    let mut graph = read(&p.join("g"));
    graph["nodes"][1]["package_sha256"] = json!(new_package);
    for i in 0..2 {
        let pair = format!("[{},{}]", graph["nodes"][i], graph["nodes"][i + 1]);
        graph["links"][i]["link_sha256"] =
            json!(hash(format!("ailee-web-comparison/1\0{pair}").as_bytes()));
    }
    let links = graph["links"]
        .as_array()
        .unwrap()
        .iter()
        .map(canonical_link)
        .collect::<Vec<_>>()
        .join(",");
    let raw = format!(
        r#"{{"version":"ailee-web-graph/1","nodes":{},"links":[{}]}}"#,
        graph["nodes"], links
    );
    let new_pin = root(raw.as_bytes());
    assert_ne!(pin, new_pin);
    fs::write(p.join("g"), raw).unwrap();
    let msg = reject(&mut verify(p, &new_pin, None));
    assert!(msg.contains("deterministic replay"), "{msg}");
    let diag = output(verify(p, &new_pin, None).arg("--diagnose"), 3);
    assert_eq!(diag["verified_link_count"], 1);
    assert_eq!(diag["nodes"][1]["error_code"], "ERR_WEB_COMPUTATION");
}

#[test]
fn missing_isolated_package_prevents_complete_success_without_hiding_valid_links() {
    let (d, _) = scenario();
    let p = d.path();
    let pin = ok(export(p, "pair").args(["--link", "a:b"]))["graph_sha256"]
        .as_str()
        .unwrap()
        .to_owned();
    fs::rename(p.join("pair"), p.join("g")).unwrap();
    fs::rename(p.join("d"), p.join("unavailable")).unwrap();
    reject(&mut verify(p, &pin, None));
    let report = output(verify(p, &pin, None).arg("--diagnose"), 3);
    assert_eq!(report["graph_verified"], false);
    assert_eq!(report["verified_node_count"], 3);
    assert_eq!(report["links"][0]["link_verified"], true);
    assert_eq!(report["nodes"][3]["status"], "rejected");
    reject(cli(p).args([
        "verify-web-graph",
        "--pins",
        "pins.json",
        "--graph",
        "g",
        "--expected-graph-sha256",
        &pin,
        "--package",
        "a=a",
        "--package",
        "b=b",
        "--package",
        "c=c",
        "--diagnose",
    ]));
    reject(cli(p).args([
        "verify-web-graph",
        "--pins",
        "pins.json",
        "--graph",
        "g",
        "--package",
        "a=a",
        "--package",
        "b=b",
        "--package",
        "c=c",
        "--package",
        "d=d",
    ]));
}

#[test]
fn maximum_graph_fits_bounded_sql_projection_and_excess_is_rejected() {
    let d = tempdir().unwrap();
    let p = d.path();
    let ids: Vec<_> = (0..16)
        .map(|n| format!("n{n:02}{}", "x".repeat(29)))
        .collect();
    let mut pins = Vec::new();
    let mut sources = vec!["--pins".to_owned(), "pins.json".to_owned()];
    let mut links = Vec::new();
    for (i, id) in ids.iter().enumerate() {
        pins.push(make(p, id, id, b"same bytes", "256", Some("observation")));
        sources.extend(["--package".to_owned(), format!("{id}={id}")]);
        for other in &ids[..i] {
            if links.len() < 64 {
                links.extend(["--link".to_owned(), format!("{id}:{other}")]);
            }
        }
    }
    save(
        &p.join("pins.json"),
        &json!({"version":"ailee-web-graph-pins/1","nodes":pins}),
    );
    let manifest = ok(cli(p)
        .args(["export-web-graph", "--output", "g"])
        .args(&sources)
        .args(&links));
    let pin = manifest["graph_sha256"].as_str().unwrap();
    let sql =
        "SELECT count(*) FROM web_graph_links WHERE same_body AND same_receipt AND NOT same_url";
    let q = ok(cli(p)
        .args([
            "query",
            "--sql",
            sql,
            "--",
            "verify-web-graph",
            "--graph",
            "g",
            "--expected-graph-sha256",
            pin,
        ])
        .args(&sources));
    assert_eq!(q["rows"], json!([[32]]));
    assert_eq!(q["graph_report"]["verified_node_count"], 16);
    assert_eq!(q["graph_report"]["verified_link_count"], 32);
    assert!(reject(
        cli(p)
            .args(["export-web-graph", "--output", "bad"])
            .args(&sources)
            .args(&links)
            .args(["--package", "extra=file"])
    )
    .contains("2 to 16"));
    assert!(reject(
        cli(p)
            .args(["export-web-graph", "--output", "bad"])
            .args(&sources)
            .args(&links)
            .args(["--link", &format!("{}:{}", ids[0], ids[15])])
    )
    .contains("1 to 32"));
    assert!(!p.join("bad").exists());
}

#[test]
fn graph_menu_displays_distinct_actions_and_eof_cancels_selection() {
    let (d, pin) = scenario();
    let text = interactive(&mut verify(d.path(), &pin, None), "16\na", 0);
    assert!(text.contains("comparison links\n16. Select"));
    assert!(text.contains("neighbors\n17. Query graph"));
    assert!(!text.contains("Working capture from node a"));
}

#[test]
fn published_two_url_vector_and_byte_only_change() {
    const ROOT: &str = "bf53c3869aa59bf5f12f3dc823c36245f96efd6d3cf8aab3030f10d2ba114ece";
    const LINK: &str = "98b52e002415456b5d1983335c32844c2462b71dabccc6e10a175c84d39b1661";
    let d = tempdir().unwrap();
    let p = d.path();
    let origin = include_bytes!("fixtures/web-observation-v1/synthetic-snapshot.json");
    let mirror = include_bytes!("fixtures/web-graph-v1/mirror-snapshot.json");
    fs::write(
        p.join("pins"),
        include_bytes!("fixtures/web-graph-v1/pins.json"),
    )
    .unwrap();
    fs::write(
        p.join("receipt"),
        include_bytes!("fixtures/web-observation-v1/byte-profile-256-receipt.json"),
    )
    .unwrap();
    let package = |id: &str, snapshot: &[u8]| {
        fs::write(p.join("snapshot"), snapshot).unwrap();
        ok(cli(p).args([
            "export-web-package",
            "--snapshot",
            "snapshot",
            "--receipt",
            "receipt",
            "--chunk-bytes",
            "256",
            "--output",
            id,
        ]))
    };
    package("origin", origin);
    package("mirror", mirror);
    let inputs = [
        "--pins",
        "pins",
        "--package",
        "origin=origin",
        "--package",
        "mirror=mirror",
    ];
    let graph = ok(cli(p)
        .args([
            "export-web-graph",
            "--link",
            "origin:mirror",
            "--output",
            "graph",
        ])
        .args(inputs));
    assert_eq!(graph["graph_sha256"], ROOT);
    let check = || {
        let mut c = cli(p);
        c.args([
            "verify-web-graph",
            "--graph",
            "graph",
            "--expected-graph-sha256",
            ROOT,
        ])
        .args(inputs);
        c
    };
    let r = ok(&mut check());
    let edge = &r["links"][0];
    assert_eq!(edge["link_sha256"], LINK);
    assert_eq!(edge["same_url"], false);
    assert_eq!(edge["same_observation"], false);
    assert_eq!(edge["same_body"], true);
    assert_eq!(edge["same_receipt"], true);
    // Identical observation, content and receipt. One extra JSON whitespace byte
    // changes the exact package and must prevent link verification.
    package("reencoded", &[mirror.as_slice(), b" "].concat());
    fs::rename(p.join("reencoded"), p.join("mirror")).unwrap();
    reject(&mut check());
    let incomplete = output(check().arg("--diagnose"), 3);
    assert_eq!(incomplete["verified_node_count"], 1);
    assert_eq!(incomplete["verified_link_count"], 0);
    assert_eq!(incomplete["links"][0]["same_receipt"], Value::Null);
}
