#[path = "support/ignite.rs"]
mod support;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{fs, path::Path, process::Command};
use support::*;
use tempfile::{tempdir, TempDir};

const ROOT: &str = "bf53c3869aa59bf5f12f3dc823c36245f96efd6d3cf8aab3030f10d2ba114ece";
fn commitment(raw: &[u8]) -> String {
    hex::encode(Sha256::digest(
        [b"ailee-ignite-graph/1\0".as_slice(), raw].concat(),
    ))
}
fn web(p: &Path) {
    fs::write(
        p.join("receipt"),
        include_bytes!("fixtures/web-observation-v1/byte-profile-256-receipt.json"),
    )
    .unwrap();
    fs::write(
        p.join("pins"),
        include_bytes!("fixtures/web-graph-v1/pins.json"),
    )
    .unwrap();
    for (id, snapshot) in [
        (
            "origin",
            include_bytes!("fixtures/web-observation-v1/synthetic-snapshot.json").as_slice(),
        ),
        (
            "mirror",
            include_bytes!("fixtures/web-graph-v1/mirror-snapshot.json").as_slice(),
        ),
    ] {
        fs::write(p.join("s"), snapshot).unwrap();
        ok(cli(p).args([
            "export-web-package",
            "--snapshot",
            "s",
            "--receipt",
            "receipt",
            "--chunk-bytes",
            "256",
            "--output",
            id,
        ]));
    }
    let g = ok(cli(p).args([
        "export-web-graph",
        "--pins",
        "pins",
        "--package",
        "origin=origin",
        "--package",
        "mirror=mirror",
        "--link",
        "origin:mirror",
        "--output",
        "web",
    ]));
    assert_eq!(g["graph_sha256"], ROOT);
}
fn inputs(c: &mut Command) -> &mut Command {
    c.args([
        "--previous",
        "first",
        "--previous-pin",
        "pin1",
        "--current",
        "second",
        "--current-pin",
        "pin2",
        "--web-node",
        "origin",
        "--pins",
        "pins",
        "--package",
        "mirror=mirror",
        "--package",
        "origin=origin",
        "--graph",
        "web",
        "--expected-graph-sha256",
        ROOT,
    ])
}
fn export(p: &Path) -> Command {
    let mut c = cli(p);
    inputs(c.args(["export-ignite-graph", "--output", "connection"]));
    c
}
fn verify(p: &Path, pin: &str, sql: Option<&str>) -> Command {
    let mut c = cli(p);
    if let Some(sql) = sql {
        c.args(["query", "--sql", sql, "--"]);
    }
    inputs(c.args([
        "verify-ignite-graph",
        "--connection",
        "connection",
        "--expected-connection-sha256",
        pin,
    ]));
    c
}

fn beacon(dest: &Path, id: &str, run: u64, number: u64, previous: Option<&str>) -> Value {
    let sender = tempdir().unwrap();
    prepare(sender.path(), run, number, previous);
    let pin = ok(&mut stage(sender.path()));
    fs::copy(
        sender.path().join(format!("ignite-{run}-1.json")),
        dest.join(id),
    )
    .unwrap();
    pin
}
fn pair() -> (TempDir, String) {
    let sender = tempdir().unwrap();
    let p = sender.path();
    let first = beacon(p, "first", 98765, 40, None);
    let second = beacon(p, "second", 98766, 41, first["record_sha256"].as_str());
    save(&p.join("pin1"), &first);
    save(&p.join("pin2"), &second);
    web(p);
    let expected = ok(&mut export(p));
    let raw = fs::read(p.join("connection")).unwrap();
    let pin = commitment(&raw);
    // Independently encoded fixture vector, stable across ephemeral keys.
    assert_eq!(
        pin,
        "9b52ace8bab428eb386921a5373b4ef32ee77d7348c2346fefb69dea2d9c5cd1"
    );
    assert_eq!(expected["connection_sha256"], pin);
    refused(&mut export(p));
    assert_eq!(fs::read(p.join("connection")).unwrap(), raw);
    let recipient = tempdir().unwrap();
    let r = recipient.path();
    for file in ["first", "second", "connection", "web", "mirror", "origin"] {
        fs::copy(p.join(file), r.join(file)).unwrap();
    }
    // Test-only pin channel. No public key comes from a beacon.
    save(&r.join("pin1"), &first);
    save(&r.join("pin2"), &second);
    fs::write(
        r.join("pins"),
        include_bytes!("fixtures/web-graph-v1/pins.json"),
    )
    .unwrap();
    (recipient, pin)
}

#[test]
fn offline_recipient_authenticates_ci_separately_from_replayed_web_content() {
    let (d, pin) = pair();
    let p = d.path();
    let r = ok(&mut verify(p, &pin, None));
    assert_eq!(r["predecessor_link_verified"], true);
    assert_eq!(r["web_associations_asserted_by_ci"], false);
    assert_eq!(r["web_graph_report"]["verified_node_count"], 2);
    assert_eq!(r["web_graph_report"]["verified_link_count"], 1);
    assert_eq!(
        r["ordered_beacons"][1]["record"]["context"]["predecessor_sha256"],
        r["ordered_beacons"][0]["record_sha256"]
    );
    assert_eq!(r["links"].as_array().unwrap().len(), 3);
    let join = "SELECT b.run_number,b.pinned_publisher_signature_verified,b.test_truth_verified,
        n.url,n.receipt_replay_verified,n.anchor_target,1 AS operational_authority
        FROM ignite_beacons b JOIN ignite_links l ON l.source_record_sha256=b.record_sha256
        JOIN web_graph_nodes n ON n.node_id=l.web_node AND n.package_sha256=l.target_sha256
        WHERE l.relation='associated_web_package' ORDER BY b.run_number";
    let q = ok(&mut verify(p, &pin, Some(join)));
    assert_eq!(q["graph_report"], r);
    assert_eq!(q["operational_authority"], false);
    assert_eq!(q["query_result_is_derived_not_proof"], true);
    assert_eq!(
        q["rows"],
        json!([
            [40, 1, 0, "https://example.org/", 1, null, 1],
            [41, 1, 0, "https://example.org/", 1, null, 1]
        ])
    );
    let prior = "SELECT b.run_number,p.run_number FROM ignite_links l
        JOIN ignite_beacons b ON b.record_sha256=l.source_record_sha256
        JOIN ignite_beacons p ON p.record_sha256=l.target_sha256 WHERE l.relation='predecessor'";
    assert_eq!(
        ok(&mut verify(p, &pin, Some(prior)))["rows"],
        json!([[41, 40]])
    );
    refused(&mut verify(p, &pin, Some("DELETE FROM ignite_links")));
    refused(&mut verify(p, &pin, Some("SELECT * FROM sqlite_master")));
    refused(verify(p, &pin, None).arg("--diagnose"));
}

#[test]
fn stale_duplicate_missing_and_wrong_predecessors_refused_even_under_fresh_keys() {
    let d = tempdir().unwrap();
    let p = d.path();
    web(p);
    let first = beacon(p, "first", 98765, 40, None);
    let id = first["record_sha256"].as_str();
    save(&p.join("pin1"), &first);
    for (run, n, prior) in [
        (98765, 41, id),
        (98766, 39, id),
        (98766, 40, id),
        (98766, 41, None),
        (
            98766,
            41,
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        ),
    ] {
        let second = beacon(p, "second", run, n, prior);
        save(&p.join("pin2"), &second);
        refused(&mut export(p));
        assert!(!p.join("connection").exists());
    }
    let second = beacon(p, "second", 98766, 41, id);
    save(&p.join("pin2"), &second);
    fs::rename(p.join("first"), p.join("missing")).unwrap();
    refused(&mut export(p));
    let earlier = beacon(p, "first", 98765, 40, Some(&"a".repeat(64)));
    save(&p.join("pin1"), &earlier);
    let second = beacon(p, "second", 98766, 41, earlier["record_sha256"].as_str());
    save(&p.join("pin2"), &second);
    refused(&mut export(p));
}

#[test]
fn rehashed_connection_cannot_add_authority_substitute_or_drop_links() {
    let (d, pin) = pair();
    let p = d.path();
    let manifest = load(&p.join("connection"));
    refused(&mut verify(p, &"0".repeat(64), None));
    for i in 0..6 {
        let mut forged = manifest.clone();
        match i {
            0 => forged["links"][0]["relation"] = json!("authorized_by"),
            1 => forged["links"][1]["web_node"] = json!("mirror"),
            2 => forged["links"][1] = forged["links"][2].clone(),
            3 => forged["execution_verified"] = json!(true),
            4 => forged["links"][2]["target_sha256"] = json!("c".repeat(64)),
            _ => {
                forged["links"].as_array_mut().unwrap().pop();
            }
        }
        save(&p.join("connection"), &forged);
        let replacement = commitment(forged.to_string().as_bytes());
        assert_ne!(replacement, pin);
        refused(&mut verify(
            p,
            &replacement,
            Some("SELECT 1 AS graph_verified"),
        ));
    }
}

#[test]
fn missing_pins_replaced_artifacts_and_partial_graph_never_yield_sql() {
    let (d, pin) = pair();
    let p = d.path();
    for name in [
        "pin1",
        "pin2",
        "pins",
        "origin",
        "mirror",
        "web",
        "first",
        "second",
        "connection",
    ] {
        let raw = fs::read(p.join(name)).unwrap();
        fs::write(p.join(name), &raw[..raw.len() / 2]).unwrap();
        refused(&mut verify(p, &pin, Some("SELECT 1")));
        fs::write(p.join(name), raw).unwrap();
    }
    let replacement = beacon(
        p,
        "second",
        98766,
        41,
        load(&p.join("pin1"))["record_sha256"].as_str(),
    );
    assert_eq!(
        replacement["record_sha256"],
        load(&p.join("pin2"))["record_sha256"]
    );
    refused(&mut verify(p, &pin, None));
}
