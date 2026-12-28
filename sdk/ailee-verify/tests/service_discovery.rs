#![cfg(unix)]
use serde_json::{json, Value};
use std::{fs, process::Command};
fn run(requests: Value, providers: Value) -> Value {
    let d = tempfile::tempdir().unwrap();
    let r = d.path().join("r.json");
    let p = d.path().join("p.json");
    fs::write(&r, requests.to_string()).unwrap();
    fs::write(&p, providers.to_string()).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_ailee-verify"))
        .env_clear()
        .env("PATH", "")
        .args([
            "service",
            "discover",
            "--requests",
            r.to_str().unwrap(),
            "--providers",
            p.to_str().unwrap(),
            "--at",
            "10",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{:?}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}
fn req(id: &str, driver: &str, price: u64, expires: u64, opt_in: bool) -> Value {
    json!({"request_id":id.repeat(32),"driver":driver,"evidence_sha256":"ab".repeat(32),
        "max_quote_sat":price,"expires_at":expires,"opt_in":opt_in})
}
fn provider(
    id: &str,
    driver: &str,
    quote: u64,
    capacity: u16,
    expires: u64,
    opt_in: bool,
) -> Value {
    json!({"provider_id":id.repeat(32),"opt_in":opt_in,"expires_at":expires,
        "capacity":capacity,"offers":[{"driver":driver,"quote_sat":quote}]})
}
fn catalogs(r: Vec<Value>, p: Vec<Value>) -> (Value, Value) {
    (
        json!({"version":"ailee-request-catalog/1","requests":r}),
        json!({"version":"ailee-provider-catalog/1","providers":p}),
    )
}
#[test]
fn matches_supported_work_at_lowest_quote() {
    let (r, p) = catalogs(
        vec![req("01", "web", 10, 20, true)],
        vec![
            provider("02", "web", 9, 1, 20, true),
            provider("01", "web", 5, 1, 20, true),
        ],
    );
    let v = run(r, p);
    assert_eq!(v["matches"][0]["provider_id"], "01".repeat(32));
    assert_eq!(v["matches"][0]["proposed_quote_sat"], 5);
    assert_eq!(v["earned_sat"], 0);
    assert_eq!(v["operational_authority"], false);
    assert_eq!(v["matches"][0]["funding_verified"], false);
}
#[test]
fn filters_expiry_consent_price_capability_and_capacity() {
    let (r, p) = catalogs(
        vec![
            req("01", "web", 10, 20, true),
            req("02", "web", 10, 21, true),
            req("03", "web", 10, 10, true),
            req("04", "web", 10, 30, false),
            req("05", "history", 10, 30, true),
            req("06", "custody", 1, 30, true),
        ],
        vec![
            provider("01", "web", 9, 1, 20, true),
            provider("02", "web", 1, 3, 10, true),
            provider("03", "history", 1, 1, 20, false),
            provider("04", "custody", 2, 1, 30, true),
        ],
    );
    let v = run(r, p);
    assert_eq!(v["matches"].as_array().unwrap().len(), 1);
    assert_eq!(v["unmatched"].as_array().unwrap().len(), 5);
}
#[test]
fn catalog_permutation_is_deterministic() {
    let mut r = vec![
        req("01", "web", 10, 20, true),
        req("02", "web", 10, 20, true),
    ];
    let mut p = vec![
        provider("01", "web", 9, 1, 20, true),
        provider("02", "web", 9, 1, 20, true),
    ];
    let first = catalogs(r.clone(), p.clone());
    r.reverse();
    p.reverse();
    let second = catalogs(r, p);
    assert_eq!(run(first.0, first.1), run(second.0, second.1));
}

#[test]
fn separately_signed_listings_match_from_explicit_local_trust() {
    use std::path::Path;
    let d = tempfile::tempdir().unwrap();
    let base = d.path();
    fn cli(home: &Path, args: &[&str]) -> Value {
        let out = Command::new(env!("CARGO_BIN_EXE_ailee-verify"))
            .env_clear()
            .env("PATH", "")
            .env("AILEE_HOME", home)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{:?}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    }
    let buyer = base.join("buyer");
    let worker = base.join("worker");
    let b = cli(
        &buyer,
        &["service", "init", "customer", "--network", "regtest"],
    );
    let w = cli(
        &worker,
        &["service", "init", "operator", "--network", "regtest"],
    );
    let bkey = b["key"].as_str().unwrap();
    let wkey = w["key"].as_str().unwrap();
    let rp = base.join("request.json");
    let pp = base.join("provider.json");
    fs::write(
        &rp,
        json!({"kind":"request","entry":req("01","web",10,20,true)}).to_string(),
    )
    .unwrap();
    let mut offer = provider("02", "web", 5, 1, 20, true);
    offer["provider_id"] = json!(wkey);
    fs::write(&pp, json!({"kind":"provider","entry":offer}).to_string()).unwrap();
    let sr = cli(
        &buyer,
        &[
            "service",
            "sign-listing",
            rp.to_str().unwrap(),
            "--issued-at",
            "1",
        ],
    );
    let sp = cli(
        &worker,
        &[
            "service",
            "sign-listing",
            pp.to_str().unwrap(),
            "--issued-at",
            "1",
        ],
    );
    let f = base.join("feed.json");
    let t = base.join("trust.json");
    fs::write(&f, json!([sr, sp]).to_string()).unwrap();
    fs::write(
        &t,
        json!({"version":"ailee-discovery-trust/1","network":"regtest",
        "requesters":[bkey],"providers":[wkey]})
        .to_string(),
    )
    .unwrap();
    let v = cli(
        &base.join("no-operator-required"),
        &[
            "service",
            "discover-signed",
            "--feed",
            f.to_str().unwrap(),
            "--trust",
            t.to_str().unwrap(),
            "--at",
            "10",
        ],
    );
    assert_eq!(v["catalog_authenticity_verified"], true);
    assert_eq!(v["authenticated_listing_count"], 2);
    assert_eq!(v["matches"][0]["requester_key"], bkey);
    assert_eq!(v["matches"][0]["provider_id"], wkey);
    assert_eq!(v["matches"][0]["proposed_quote_sat"], 5);
    assert_eq!(v["earned_sat"], 0);
    assert_eq!(v["work_authorized"], false);
    // Construct a synthetic archived JSON response to qualify offline replay
    // using the exact same signed portable feed. This is not a live capture.
    use base64::{engine::general_purpose::STANDARD, Engine};
    use sha2::{Digest, Sha256};
    let feed = fs::read(&f).unwrap();
    let body_pin = hex::encode(Sha256::digest(&feed));
    let mut snapshot: Value = serde_json::from_str(include_str!(
        "fixtures/web-observation-v1/synthetic-snapshot.json"
    ))
    .unwrap();
    snapshot["observation"]["media_type"] = json!("application/json");
    snapshot["observation"]["body_bytes"] = json!(feed.len());
    snapshot["observation"]["body_sha256"] = json!(body_pin);
    snapshot["body_base64"] = json!(STANDARD.encode(&feed));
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
    let o = &snapshot["observation"];
    let canonical = format!(
        "{{{}}}",
        fields
            .iter()
            .map(|k| format!("\"{}\":{}", k, o[k]))
            .collect::<Vec<_>>()
            .join(",")
    );
    snapshot["observation_sha256"] = json!(hex::encode(Sha256::digest(
        format!("ailee-web-observation/1\0{canonical}").as_bytes()
    )));
    let snap = base.join("feed-snapshot.json");
    fs::write(&snap, snapshot.to_string()).unwrap();
    let replay = cli(
        &base.join("no-operator-required"),
        &[
            "service",
            "discover-snapshot",
            "--snapshot",
            snap.to_str().unwrap(),
            "--expected-sha256",
            &body_pin,
            "--trust",
            t.to_str().unwrap(),
            "--at",
            "10",
        ],
    );
    assert_eq!(replay["matches"], v["matches"]);
    assert_eq!(replay["feed_body_sha256"], body_pin);
    assert_eq!(
        replay["feed_observation"]["live_https_peer_authenticated"],
        false
    );
    assert_eq!(replay["earned_sat"], 0);
}
