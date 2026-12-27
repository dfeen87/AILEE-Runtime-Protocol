#[path = "support/ignite.rs"]
mod support;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::Path,
    process::{Command, Stdio},
};
use support::*;
use tempfile::tempdir;
const FILE: &str = "ignite-98765-1.json";

fn verify(p: &Path) -> Command {
    let mut c = cli(p);
    c.args(["verify-ignite-beacon", "--pin", "pin", "--beacon", FILE]);
    c
}

#[test]
fn stable_record_independent_key_and_no_authority() {
    let d = tempdir().unwrap();
    let p = d.path();
    let other = tempdir().unwrap();
    prepare(p, 98765, 5, None);
    prepare(other.path(), 98765, 5, None);
    let pin = ok(&mut stage(p));
    let second = ok(&mut stage(other.path()));
    assert_eq!(pin["record_sha256"], second["record_sha256"]);
    assert_ne!(pin["public_key"], second["public_key"]);
    let raw = fs::read_to_string(p.join(FILE)).unwrap();
    assert!(!raw.contains("public_key"));
    let record = raw
        .strip_prefix("{\"record\":")
        .unwrap()
        .split_once(",\"signature\":")
        .unwrap()
        .0;
    assert_eq!(
        pin["record_sha256"],
        hex::encode(Sha256::digest(format!("ailee-ignite-beacon/1\0{record}")))
    );
    save(&p.join("pin"), &pin);
    let r = ok(&mut verify(p));
    assert_eq!(r["pinned_publisher_signature_verified"], true);
    assert_eq!(r["record"]["mutations_rejected"], 23);
    for key in [
        "test_truth_verified",
        "physical_execution_verified",
        "operational_authority",
        "github_attestation_verified",
        "latest_run_verified",
        "bitcoin_anchor_verified",
        "predecessor_link_verified",
    ] {
        assert_eq!(r[key], false);
    }
    save(&p.join("pin"), &second);
    refused(&mut verify(p));
    for (path, v) in [
        ("/context/commit", json!("f".repeat(40))),
        ("/context/attempt", json!(2)),
        ("/context/run_number", json!(6)),
        ("/record_sha256", json!("0".repeat(64))),
    ] {
        let mut bad = pin.clone();
        *bad.pointer_mut(path).unwrap() = v;
        save(&p.join("pin"), &bad);
        refused(&mut verify(p));
    }
}

#[test]
fn reject_tampering_truncation_duplicate_fields_and_unrecognized_claims() {
    let d = tempdir().unwrap();
    let p = d.path();
    prepare(p, 98765, 5, None);
    let pin = ok(&mut stage(p));
    refused(&mut verify(p));
    save(&p.join("pin"), &pin);
    let raw = fs::read_to_string(p.join(FILE)).unwrap();
    let e = load(&p.join(FILE));
    for bad in [
        raw[..raw.len() - 1].to_owned(),
        raw.clone() + "\n",
        " ".repeat(131073),
        raw.replace("\"ticks\":500", "\"ticks\":501"),
        raw.replace("\"run_id\":98765", "\"run_id\":98765,\"run_id\":98765"),
        raw.replacen('{', "{\"operational_authority\":true,", 1),
        raw.replace(e["signature"].as_str().unwrap(), &"0".repeat(128)),
        raw.replace(e["heartbeat_base64"].as_str().unwrap(), "AAAA"),
        raw.replace(e["qualification_base64"].as_str().unwrap(), "AAAA"),
    ] {
        assert_ne!(raw, bad);
        fs::write(p.join(FILE), bad).unwrap();
        refused(&mut verify(p));
    }
}

#[test]
fn false_qualification_and_attempt_mismatch_never_reach_output() {
    let d = tempdir().unwrap();
    let p = d.path();
    prepare(p, 98765, 5, None);
    let q = fs::read_to_string(p.join("q")).unwrap();
    for (a, b) in [
        ("\"errors\":0", "\"errors\":0,\"execution_proven\":true"),
        (
            "\"empty_epoch_roots\":10",
            "\"empty_epoch_roots\":10,\"execution_proven\":true",
        ),
        ("\"discrepancies\":0", "\"discrepancies\":1"),
        ("\"observed\":\"REJECT\"", "\"observed\":\"ACCEPT\""),
        ("\"skipped\":0", "\"skipped\":1"),
        ("\"run_attempt\":\"1\"", "\"run_attempt\":\"2\""),
        ("\"tick_roots\":500", "\"tick_roots\":499"),
        ("\"tests\":2", "\"tests\":0,\"tests\":2"),
        ("\"schema\":", "\"execution_verified\":true,\"schema\":"),
    ] {
        let bad = q.replace(a, b);
        assert_ne!(bad, q);
        fs::write(p.join("q"), bad).unwrap();
        refused(&mut stage(p));
    }
    fs::write(p.join("q"), q).unwrap();
    let mut h = load(&p.join("hb"));
    h["verified"] = json!(false);
    save(&p.join("hb"), &h);
    refused(&mut stage(p));
    assert!(!p.join(FILE).exists());
}

fn job(p: &Path) -> Command {
    let mut c = cli(p);
    c.args([
        "export-ignite-beacon",
        "--heartbeat",
        "hb",
        "--qualification",
        "q",
        "--directory",
        ".",
    ]);
    c.envs([
        ("GITHUB_ACTIONS", "true"),
        ("GITHUB_JOB", "ignite-evidence"),
        ("GITHUB_REPOSITORY", "dfeen87/AILEE-Runtime-Protocol"),
        ("GITHUB_REPOSITORY_ID", "1112431576"),
        ("GITHUB_REPOSITORY_OWNER_ID", "158860247"),
        (
            "GITHUB_WORKFLOW_REF",
            "dfeen87/AILEE-Runtime-Protocol/.github/workflows/ci.yml@refs/heads/main",
        ),
        ("GITHUB_REF", "refs/heads/main"),
        ("GITHUB_EVENT_NAME", "schedule"),
        ("GITHUB_RUN_NUMBER", "12"),
        ("GITHUB_RUN_ID", "98765"),
        ("GITHUB_RUN_ATTEMPT", "1"),
        ("IGNITE_PREDECESSOR", ""),
        ("IGNITE_BUILD", "success"),
        ("IGNITE_HEARTBEAT", "success"),
        ("IGNITE_PROMOTION", "success"),
    ]);
    c.env("GITHUB_SHA", "b".repeat(40))
        .env("GITHUB_WORKFLOW_SHA", "b".repeat(40))
        .env("IGNITE_SITE", "a".repeat(64));
    c
}
#[test]
fn publisher_job_gate_rejects_pr_fork_wrong_sha_failed_gates_and_stale_settings() {
    let d = tempdir().unwrap();
    let p = d.path();
    prepare(p, 98765, 12, None);
    for (key, bad) in [
        ("GITHUB_REF", "refs/heads/topic"),
        ("GITHUB_REPOSITORY_ID", "3"),
        ("GITHUB_REPOSITORY", "fork/repo"),
        ("GITHUB_EVENT_NAME", "pull_request"),
        ("GITHUB_EVENT_NAME", "pull_request_target"),
        ("GITHUB_WORKFLOW_SHA", "different"),
        ("GITHUB_JOB", "other"),
        ("GITHUB_RUN_ATTEMPT", "2"),
        ("GITHUB_REPOSITORY_OWNER_ID", "3"),
        ("IGNITE_HEARTBEAT", "failure"),
        ("IGNITE_BUILD", "skipped"),
        ("IGNITE_PROMOTION", "cancelled"),
        ("GITHUB_WORKFLOW_REF", "other"),
        ("IGNITE_PREDECESSOR", "11:abc"),
    ] {
        refused(job(p).env(key, bad));
        assert!(!p.join(FILE).exists());
    }
    let mut c = load(&p.join("context"));
    c["event"] = json!("schedule");
    save(&p.join("context"), &c);
    refused(&mut stage(p));
    // A simulated process environment tests the guard only. Trust needs an external job pin.
    let pin = ok(job(p).env("IGNITE_PREDECESSOR", format!("12:{}", "c".repeat(64))));
    assert_eq!(pin["context"]["predecessor_sha256"], "c".repeat(64));
}

#[test]
fn competing_publishers_have_one_winner_and_never_replace_existing_bytes() {
    let d = tempdir().unwrap();
    let p = d.path();
    prepare(p, 98765, 5, None);
    fs::write(p.join(".abandoned.pending"), b"{").unwrap();
    let children: Vec<_> = (0..6)
        .map(|_| {
            stage(p)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap()
        })
        .collect();
    let mut winners = 0;
    for child in children {
        let output = child.wait_with_output().unwrap();
        if output.status.success() {
            winners += 1;
            fs::write(p.join("pin"), output.stdout).unwrap();
        } else {
            assert_eq!(output.status.code(), Some(1));
            assert!(output.stdout.is_empty());
        }
    }
    assert_eq!(winners, 1);
    ok(&mut verify(p));
    let raw = fs::read(p.join(FILE)).unwrap();
    refused(&mut stage(p));
    assert_eq!(raw, fs::read(p.join(FILE)).unwrap());
    fs::write(p.join(FILE), b"{").unwrap();
    refused(&mut stage(p));
    refused(&mut verify(p));
    assert_eq!(fs::read(p.join(FILE)).unwrap(), b"{");
}

#[test]
fn concurrent_distinct_runs_keep_separate_immutable_files() {
    let shared = tempdir().unwrap();
    let a = tempdir().unwrap();
    let b = tempdir().unwrap();
    prepare(a.path(), 98765, 40, None);
    prepare(b.path(), 98766, 41, None);
    let launch = |dir: &Path| {
        cli(dir)
            .args([
                "export-ignite-beacon",
                "--heartbeat",
                "hb",
                "--qualification",
                "q",
                "--fixture-context",
                "context",
                "--directory",
            ])
            .arg(shared.path())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap()
    };
    let jobs = [launch(a.path()), launch(b.path())];
    for (i, job) in jobs.into_iter().enumerate() {
        let r = job.wait_with_output().unwrap();
        assert!(r.status.success());
        fs::write(shared.path().join("pin"), r.stdout).unwrap();
        let file = format!("ignite-{}-1.json", 98765 + i);
        let report = ok(cli(shared.path()).args([
            "verify-ignite-beacon",
            "--beacon",
            &file,
            "--pin",
            "pin",
        ]));
        assert_eq!(report["record"]["context"]["run_number"], 40 + i);
    }
}
