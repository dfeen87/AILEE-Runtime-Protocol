#![cfg(unix)]
use ailee_verify::crypto::{raw_json, sha256_hex};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use std::{
    fs,
    process::{Command, Output},
};

const NOW: u64 = 1798503900;
const E: &[u8] = include_bytes!("fixtures/continuity-v1/evidence.json");
const P: &[u8] = include_bytes!("fixtures/continuity-v1/policy.json");
fn inputs() -> (Value, Value) {
    (
        serde_json::from_slice(E).unwrap(),
        serde_json::from_slice(P).unwrap(),
    )
}
fn invoke(e: &[u8], p: &[u8], at: u64) -> Output {
    let d = tempfile::tempdir().unwrap();
    fs::write(d.path().join("bundle"), e).unwrap();
    fs::write(d.path().join("pins"), p).unwrap();
    Command::new(env!("CARGO_BIN_EXE_ailee-verify"))
        .env_clear()
        .current_dir(d.path())
        .args([
            "service",
            "verify-continuity",
            "--evidence",
            "bundle",
            "--policy",
            "pins",
            "--at",
            &at.to_string(),
        ])
        .output()
        .unwrap()
}
fn call(e: &Value, p: &Value, at: u64) -> Output {
    invoke(&raw_json(e).unwrap(), &raw_json(p).unwrap(), at)
}
fn id(e: &Value) -> Value {
    json!(sha256_hex(
        &[b"ailee-continuity/1\0".as_slice(), &raw_json(e).unwrap()].concat()
    ))
}
fn reject(out: Output, why: &str) {
    let msg = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{msg}");
    assert!(out.stdout.is_empty() && msg.contains(why), "{msg}");
}
fn report(out: Output, code: i32) -> Value {
    assert_eq!(
        out.status.code(),
        Some(code),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["eligible"], code == 0);
    for k in [
        "historical_capture_authenticated",
        "publisher_identity_verified",
        "independent_administration_verified",
        "pin_source_independence_verified",
        "physical_execution_verified",
        "simultaneity_verified",
        "elapsed_time_verified",
        "bitcoin_finality_verified",
        "continuity_anchored",
        "funding_verified",
        "settlement_verified",
        "operational_authority",
        "work_authorized",
    ] {
        assert_eq!(v[k], false, "{k}");
    }
    assert_eq!(v["earned_sat"], 0);
    v
}
fn hold(p: &Value, at: u64, why: &str) -> Value {
    let v = report(call(&inputs().0, p, at), 3);
    assert!(
        v["holds"].as_array().unwrap().contains(&json!(why)),
        "{}",
        v["holds"]
    );
    assert_eq!(v["heartbeat"]["predecessor_verified"], true);
    assert_eq!(v["bitcoin"]["historical_inclusion_verified"], true);
    v
}
// A. Check internal bindings even when a test comparison author re-pins a changed envelope.
#[test]
fn a_separate_observations_and_signed_endpoints() {
    let v = report(invoke(E, P, NOW), 0);
    assert_eq!(
        v["site"]["observation_sha256"],
        "cb9388b872eeac0ca036b8a42a24475e2434ea229f36f707795bf59ab2b280e1"
    );
    assert_eq!(v["site"]["body_rehashed"], false);
    assert_eq!(v["directory"]["expires_at"], 1798563489u64);
    assert_eq!(v["directory"]["signature_verified"], true);
    assert_eq!(
        v["directory"]["feed_sha256"],
        "61882e871dc1dcb677f52f25b6f67c907d1f03361ddb3d89a63e0ddc989493d1"
    );
    assert_eq!(v["heartbeat"]["runs"], json!([40, 41]));
    assert_eq!(v["heartbeat"]["synthetic"], true);
    assert_eq!(v["observation_span_seconds"], 91);
}
#[test]
fn a_site_url_content_and_retained_link() {
    for (k, s) in [
        ("url", "https://calintio.com/privacy"),
        ("body_sha256", &"0".repeat(64)),
    ] {
        let (mut e, mut p) = inputs();
        e["site"][k] = json!(s);
        p["evidence_id"] = id(&e);
        reject(call(&e, &p, NOW), "site");
    }
    let (mut e, p) = inputs();
    e["site"]["observed_at_unix_seconds"] = json!(NOW - 1);
    reject(call(&e, &p, NOW), "evidence pin");
}
#[test]
fn a_pinned_roles_and_source() {
    for (k, n) in [("source_commit", 40), ("provider", 64)] {
        let (e, mut p) = inputs();
        p[k] = json!("1".repeat(n));
        reject(call(&e, &p, NOW), "directory");
    }
    let (e, mut p) = inputs();
    p["ignite"][1]["public_key"] = p["provider"].clone();
    reject(call(&e, &p, NOW), "heartbeat");
}
#[test]
fn a_heartbeat_duplicate_reverse_dropped_or_changed() {
    for i in 0..4 {
        let (mut e, mut p) = inputs();
        match i {
            0 => e["beacons"][1] = e["beacons"][0].clone(),
            1 => {
                e["beacons"].as_array_mut().unwrap().reverse();
                p["ignite"].as_array_mut().unwrap().reverse();
            }
            2 => {
                e["beacons"].as_array_mut().unwrap().pop();
            }
            _ => {
                let mut bytes = STANDARD.decode(e["beacons"][0].as_str().unwrap()).unwrap();
                bytes[100] ^= 1;
                e["beacons"][0] = json!(STANDARD.encode(bytes));
            }
        }
        p["evidence_id"] = id(&e);
        reject(
            call(&e, &p, NOW),
            if i == 2 { "schema" } else { "heartbeat" },
        );
    }
}
// B. Only the retained transaction commitment can qualify.
#[test]
fn b_archived_proof_and_tip() {
    let v = report(invoke(E, P, NOW), 0);
    assert_eq!(
        v["bitcoin"]["proof_sha256"],
        "e4173ec7e434d8e3e684dd149801fcfb3172e07cf37e5a5aa53c8828ccea0c13"
    );
    assert_eq!(v["bitcoin"]["confirmations"], 189);
    assert_eq!(v["bitcoin"]["qualifies_at_selected_tip"], true);
    assert_eq!(v["bitcoin"]["commitment_hex"], inputs().1["commitment_hex"]);
}
#[test]
fn b_substitution_fails_even_with_replaced_policy() {
    let (mut e, mut p) = inputs();
    e["proof"]["commitment_hex"] = p["site_body_sha256"].clone();
    p["commitment_hex"] = p["site_body_sha256"].clone();
    p["evidence_id"] = id(&e);
    reject(call(&e, &p, NOW), "bitcoin");
}
#[test]
fn b_header_and_checkpoint_pins() {
    for k in ["observed", "checkpoint"] {
        let (e, mut p) = inputs();
        p[k]["hash"] = json!("0".repeat(64));
        reject(call(&e, &p, NOW), "bitcoin");
    }
    for i in 0..4 {
        let (mut e, mut p) = inputs();
        match i {
            0 => {
                e["proof"]["headers_hex"].as_array_mut().unwrap().remove(50);
            }
            1 => e["proof"]["headers_hex"][11] = e["proof"]["headers_hex"][10].clone(),
            2 => e["proof"]["enforce_retarget"] = json!(false),
            _ => e["proof"]["tx_index"] = json!(119),
        }
        p["evidence_id"] = id(&e);
        reject(call(&e, &p, NOW), "bitcoin");
    }
}
#[test]
fn b_tip_transitions_preserve_history_and_require_new_proof() {
    let (_, mut p) = inputs();
    for (height, reason) in [
        (982080, "conflicting_tip"),
        (982081, "superseded_tip"),
        (981897, "rollback"),
    ] {
        p["selected"] = json!({"height":height,"hash":"1".repeat(64)});
        if height == 981897 {
            p["selected"] = p["checkpoint"].clone();
        }
        let v = hold(&p, NOW, reason);
        assert_eq!(v["bitcoin"]["qualifies_at_selected_tip"], false);
        assert_eq!(v["evidence_id"], inputs().1["evidence_id"]);
    }
    p["selected"] = p["observed"].clone();
    p["minimum_confirmations"] = json!(190);
    assert_eq!(
        hold(&p, NOW, "insufficient_confirmations")["bitcoin"]["qualifies_at_selected_tip"],
        false
    );
}
// C. Failure and recovery have independent effects on each clock.
#[test]
fn c_status_age_and_expiry_boundary() {
    let (_, mut p) = inputs();
    p["max_status_age"] = json!(NOW - 1798480456);
    report(call(&inputs().0, &p, NOW), 0);
    let v = hold(&p, NOW + 1, "stale_status");
    assert_eq!(v["bitcoin"]["qualifies_at_selected_tip"], true);
    assert_eq!(
        hold(&p, 1798563489, "expired_listing")["directory"]["fresh"],
        false
    );
}
#[test]
fn c_stale_or_future_observations() {
    let (_, p) = inputs();
    assert_eq!(
        hold(&p, NOW + 601, "stale_site")["bitcoin"]["qualifies_at_selected_tip"],
        false
    );
    let v = hold(&p, 1798503841, "future_tip");
    assert_eq!(v["directory"]["fresh"], true);
    assert_eq!(v["bitcoin"]["qualifies_at_selected_tip"], false);
    hold(&p, 1798503750, "future_site");
}
#[test]
fn c_partial_or_interrupted_resume_from_complete_inputs() {
    for k in ["site", "feed", "status", "beacons", "tips", "proof"] {
        let (mut e, mut p) = inputs();
        e.as_object_mut().unwrap().remove(k);
        p["evidence_id"] = id(&e);
        reject(call(&e, &p, NOW), "schema");
    }
    reject(invoke(&E[..E.len() / 2], P, NOW), "schema");
    report(invoke(E, P, NOW), 0);
}
#[test]
fn c_altered_snapshot_or_status_digest() {
    for k in ["feed", "status"] {
        let (mut e, mut p) = inputs();
        e[k]["body_base64"] = json!("e30=");
        p["evidence_id"] = id(&e);
        reject(call(&e, &p, NOW), "directory");
    }
}
// D. The policy and transport are canonical, bounded and separately committed.
#[test]
fn d_canonical_envelope_and_policy() {
    for bytes in [
        E.strip_suffix(b"\n").unwrap().to_vec(),
        [b"{\"site\":{},".as_slice(), &E[1..]].concat(),
        vec![b' '; 524289],
    ] {
        reject(invoke(&bytes, P, NOW), "continuity");
    }
    reject(invoke(E, &[P, b"\n"].concat(), NOW), "continuity");
    let (mut e, mut p) = inputs();
    e["work_authorized"] = json!(true);
    p["evidence_id"] = id(&e);
    reject(call(&e, &p, NOW), "schema");
}
#[test]
fn d_deterministic_offline_replay() {
    let a = invoke(E, P, NOW);
    let b = invoke(E, P, NOW);
    assert_eq!(a.stdout, b.stdout);
    let v = report(a, 0);
    assert_eq!(v["policy_sha256"], sha256_hex(P));
    assert_eq!(v["evidence_id"], id(&inputs().0));
}

// A test record author may legitimately rebuild every unauthenticated hash.
// Exercise refusal beyond the outer pin, snapshot and publication checks.
fn repack(snap: &mut Value, body: &[u8]) {
    snap["body_base64"] = json!(STANDARD.encode(body));
    let o = &mut snap["observation"];
    o["body_sha256"] = json!(sha256_hex(body));
    o["body_bytes"] = json!(body.len());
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
    let named = fields.map(|key| format!("\"{key}\":{}", o[key])).join(",");
    let digest = sha256_hex(format!("ailee-web-observation/1\0{{{named}}}").as_bytes());
    snap["observation_sha256"] = json!(digest);
}
fn inner(snap: &Value) -> Value {
    serde_json::from_slice(
        &STANDARD
            .decode(snap["body_base64"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap()
}
#[test]
fn c_republishing_an_invalid_or_duplicate_listing_cannot_confer_trust() {
    for i in 0..7 {
        let (mut e, mut p) = inputs();
        let mut feed = inner(&e["feed"]);
        let mut status = inner(&e["status"]);
        match i {
            0 => feed[0]["signature"] = json!("0".repeat(128)),
            1 => feed = json!([feed[0], feed[0]]),
            2 => status["work_authorized"] = json!(true),
            3 => status["active_provider_listings"] = json!(2),
            4 => status["generated_at"] = json!(NOW),
            5 => status["public_feed_sha256"] = json!("1".repeat(64)),
            _ => status["funding_verified"] = json!(true),
        }
        let bytes = raw_json(&feed).unwrap();
        repack(&mut e["feed"], &bytes);
        if i != 5 {
            status["public_feed_sha256"] = json!(sha256_hex(&bytes));
        }
        repack(&mut e["status"], &raw_json(&status).unwrap());
        p["evidence_id"] = id(&e);
        reject(call(&e, &p, NOW), "directory");
    }
}
#[test]
fn c_fresh_status_cannot_extend_a_valid_signed_listing() {
    let (mut e, mut p) = inputs();
    let mut status = inner(&e["status"]);
    status["generated_at"] = json!(1798503776);
    repack(&mut e["status"], &raw_json(&status).unwrap());
    p["evidence_id"] = id(&e);
    let v = report(call(&e, &p, NOW), 0);
    assert_eq!(v["directory"]["expires_at"], 1798563489u64);
    let v = report(call(&e, &p, 1798563489), 3);
    assert!(v["holds"]
        .as_array()
        .unwrap()
        .contains(&json!("expired_listing")));
}
#[test]
fn b_conflicting_source_or_height() {
    let (mut e, mut p) = inputs();
    repack(
        &mut e["tips"][1],
        p["checkpoint"]["hash"].as_str().unwrap().as_bytes(),
    );
    p["evidence_id"] = id(&e);
    reject(call(&e, &p, NOW), "bitcoin");
    let (_, mut p) = inputs();
    p["selected"]["height"] = json!(982081);
    hold(&p, NOW, "contradictory_height");
}
#[test]
fn b_new_observation_requires_fresh_authorization_and_preserves_old_bytes() {
    // Synthetic shorter observation constructed from a real archived prefix.
    let (mut e, mut p) = inputs();
    let h = e["proof"]["headers_hex"].as_array_mut().unwrap();
    h.pop();
    let raw = hex::decode(h.last().unwrap().as_str().unwrap()).unwrap();
    let mut tip = ailee_verify::bitcoin::parse_header(&raw).unwrap().hash_le;
    tip.reverse();
    let hash = hex::encode(tip);
    for item in e["tips"].as_array_mut().unwrap() {
        repack(item, hash.as_bytes());
    }
    p["observed"] = json!({"height":982079,"hash":hash});
    p["evidence_id"] = id(&e);
    let before = raw_json(&e).unwrap();
    let v = report(call(&e, &p, NOW), 3);
    assert_eq!(v["holds"], json!(["superseded_tip"]));
    assert_eq!(v["bitcoin"]["confirmations"], 188);
    p["selected"] = p["observed"].clone();
    report(call(&e, &p, NOW), 0);
    reject(invoke(E, &raw_json(&p).unwrap(), NOW), "evidence pin");
    assert_eq!(
        report(invoke(E, P, NOW), 0)["bitcoin"]["confirmations"],
        189
    );
    assert_eq!(before, raw_json(&e).unwrap());
}
#[test]
fn d_strict_policy_bounds_and_no_sender_authority() {
    for (key, value) in [
        ("max_capture_age", 3601),
        ("max_status_age", 86401),
        ("minimum_confirmations", 0),
    ] {
        let (e, mut p) = inputs();
        p[key] = json!(value);
        reject(
            call(&e, &p, NOW),
            if key == "minimum_confirmations" {
                "bitcoin"
            } else {
                "policy"
            },
        );
    }
    reject(invoke(E, E, NOW), "continuity");
    reject(invoke(E, P, 0), "policy");
}
