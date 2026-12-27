//! Independent v1 byte construction. Only the package crosses directories.
#[path = "support/proof.rs"]
mod synthetic;
#[path = "support/receipt.rs"]
mod vectors;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Output, Stdio},
};

const SNAP: &[u8] = include_bytes!("fixtures/web-observation-v1/synthetic-snapshot.json");
const RCPT: &[u8] = include_bytes!("fixtures/web-observation-v1/byte-profile-256-receipt.json");
const BODY: &str = "92eeec3de829c1ea4c18edb811928707781d4a3cc85941ac2d39186cd673b796";
const OBS: &str = "dbb31eaa56f593c69e5e7800bfb9985209d926979ed1b9814ec00511710425e6";
const RECEIPT: &str = "7b5ab914aedb58a808936c0d914cca18d1b9f3f9d1296836196efea43e9f4f3d";
// Derived separately with Python hashlib and the two tracked byte strings.
const PACKAGE: &str = "2c9a7f76286fd918a377d0da98e812554f1199865260f1b72ad0b8ffa66a4d78";
fn hash(raw: &[u8]) -> String {
    hex::encode(Sha256::digest(raw))
}
fn description(bytes: &[u8]) -> String {
    format!(r#"{{"bytes":{},"sha256":"{}"}}"#, bytes.len(), hash(bytes))
}
fn manifest(s: &[u8], r: &[u8], a: Option<(&str, &[u8])>) -> String {
    let (target, desc) = a
        .map(|(t, v)| (json!(t).to_string(), description(v)))
        .unwrap_or(("null".into(), "null".into()));
    format!(
        r#"{{"version":"ailee-web-package/1","snapshot":{},"receipt":{},"anchor":{},"anchor_target":{}}}"#,
        description(s),
        description(r),
        desc,
        target
    )
}
fn frame(m: &str, payload: &[&[u8]]) -> (Vec<u8>, String) {
    let pin = hash(&[b"ailee-web-package/1\0".as_slice(), m.as_bytes()].concat());
    let mut raw = b"AILEE-WEB\x01".to_vec();
    raw.extend((m.len() as u32).to_be_bytes());
    raw.extend(m.as_bytes());
    for part in payload {
        raw.extend_from_slice(part);
    }
    (raw, pin)
}
fn cli(dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ailee-verify"));
    cmd.current_dir(dir).env_clear().env("PATH", "");
    cmd
}
fn send(d: &Path) -> Command {
    let mut c = cli(d);
    c.args([
        "export-web-package",
        "--snapshot",
        "s",
        "--receipt",
        "r",
        "--chunk-bytes",
        "256",
        "--output",
        "evidence",
    ]);
    c
}
fn recipient(pin: &str) -> [&str; 11] {
    [
        "verify-web-package",
        "--package",
        "evidence",
        "--expected-package-sha256",
        pin,
        "--expected-sha256",
        BODY,
        "--workload",
        "ailee-web-byte-profile/1",
        "--chunk-bytes",
        "256",
    ]
}
fn verify(d: &Path, pin: &str) -> Command {
    let mut c = cli(d);
    c.args(recipient(pin));
    c
}
fn trust<'a>(target: &'a str, tip: &'a str) -> [&'a str; 6] {
    [
        "--anchor-target",
        target,
        "--minimum-confirmations",
        "1",
        "--expected-synthetic-tip",
        tip,
    ]
}
fn accept(c: &mut Command) -> Value {
    let o = c.output().unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(o.stderr.is_empty());
    serde_json::from_slice(&o.stdout).unwrap()
}
fn reject(c: &mut Command) -> String {
    let Output {
        status,
        stdout,
        stderr,
    } = c.output().unwrap();
    assert!(
        matches!(status.code(), Some(1 | 2)) && stdout.is_empty(),
        "{status} {}",
        String::from_utf8_lossy(&stdout)
    );
    let msg = String::from_utf8(stderr).unwrap();
    assert!(!msg.contains("panicked") && !msg.is_empty());
    msg
}
fn staged() -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    fs::write(d.path().join("s"), SNAP).unwrap();
    fs::write(d.path().join("r"), RCPT).unwrap();
    d
}
fn put(dir: &Path, bytes: &[u8]) {
    fs::write(dir.join("evidence"), bytes).unwrap();
}

#[test]
fn isolated_sender_recipient_match_known_bytes_and_independent_commitment() {
    let sender = staged();
    let receiver = tempfile::tempdir().unwrap();
    let out = accept(&mut send(sender.path()));
    assert_eq!(out["package_sha256"], PACKAGE);
    assert_eq!(out["recipient_trust_established"], false);
    let path = sender.path().join("evidence");
    let original = fs::read(&path).unwrap();
    assert_eq!(
        original,
        frame(&manifest(SNAP, RCPT, None), &[SNAP, RCPT]).0
    );
    assert_eq!(original.len(), 4283);
    reject(&mut send(sender.path()));
    assert_eq!(fs::read(&path).unwrap(), original);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(path).unwrap().permissions().mode() & 0o077, 0);
    }
    put(receiver.path(), &original);
    drop(sender);
    let report = accept(&mut verify(receiver.path(), PACKAGE));
    assert_eq!(report, accept(&mut verify(receiver.path(), PACKAGE)));
    assert_eq!(report["package_sha256"], PACKAGE);
    assert_eq!(report["package_commitment_matched"], true);
    assert!(report["separate_anchor_assessment"].is_null());
    for key in [
        "operational_authority",
        "physical_execution_verified",
        "independent_administration_verified",
        "pin_source_independence_verified",
        "original_remote_execution_verified",
        "historical_capture_authenticated",
        "publisher_claims_verified",
        "historical_time_verified",
        "bitcoin_finality_verified",
    ] {
        assert_eq!(report[key], false, "{key}");
    }
    let comp = &report["computation_report"];
    assert_eq!(
        comp["receipt"],
        serde_json::from_slice::<Value>(RCPT).unwrap()
    );
    assert_eq!(comp["independent_replay_performed_this_action"], true);
    let observation = &comp["input_observation_report"];
    assert_eq!(observation["independent_content_digest_matched"], true);
    assert_eq!(observation["live_https_peer_authenticated"], false);
    assert!(!report.to_string().contains("body_base64"));
    assert_eq!(fs::read_dir(receiver.path()).unwrap().count(), 1);
}

#[test]
fn required_inputs_cannot_come_from_sender_or_defaults() {
    let d = staged();
    let p = d.path();
    accept(&mut send(p));
    for i in [3, 5, 7, 9] {
        let mut args = recipient(PACKAGE).to_vec();
        args.drain(i..=i + 1);
        reject(cli(p).args(args));
    }
    for (i, v) in [
        (4, BODY),
        (6, PACKAGE),
        (8, "file:run"),
        (8, "ailee-web-byte-profile/2"),
        (10, "512"),
        (10, "257"),
        (4, ""),
        (6, "sha256"),
    ] {
        let mut args = recipient(PACKAGE);
        args[i] = v;
        reject(cli(p).args(args));
    }
    reject(verify(p, PACKAGE).args(trust("receipt", BODY)));
    reject(verify(p, PACKAGE).args(["--expected-sha256", BODY]));
    reject(
        cli(p)
            .args(["query", "--sql", "SELECT 1", "--"])
            .args(recipient(BODY)),
    );
    reject(
        cli(p)
            .args(["query", "--sql", "SELECT 1", "--"])
            .args(recipient(PACKAGE))
            .arg("--explore"),
    );
}

#[test]
fn exact_members_all_framing_boundaries_and_trailing_data() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path();
    let m = manifest(SNAP, RCPT, None);
    let (raw, pin) = frame(&m, &[SNAP, RCPT]);
    for n in [
        0,
        1,
        9,
        10,
        13,
        14,
        14 + m.len() - 1,
        14 + m.len(),
        14 + m.len() + SNAP.len(),
        raw.len() - 1,
    ] {
        put(p, &raw[..n]);
        reject(&mut verify(p, &pin));
    }
    for i in [
        0,
        9,
        13,
        16,
        14 + m.len(),
        14 + m.len() + SNAP.len() - 1,
        raw.len() - 1,
    ] {
        let mut bad = raw.clone();
        bad[i] ^= 1;
        put(p, &bad);
        reject(&mut verify(p, &pin));
    }
    for extra in [&[0][..], RCPT, SNAP] {
        put(p, &[raw.as_slice(), extra].concat());
        reject(&mut verify(p, &pin));
    }
    let changed = [SNAP, b" "].concat();
    let (new, new_pin) = frame(&manifest(&changed, RCPT, None), &[&changed, RCPT]);
    put(p, &new);
    reject(&mut verify(p, &pin));
    assert_ne!(new_pin, pin);
    accept(&mut verify(p, &new_pin));
}

#[test]
fn closed_canonical_manifest_denies_rehashed_duplicates_missing_or_external_members() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path();
    let m = manifest(SNAP, RCPT, None);
    for bad in [
        format!(" {m}"),
        m.replace("package/1", "package/2"),
        m.replace(r#""anchor":null,"#, ""),
        m.replace(r#""anchor":null"#, r#""anchor":null,"anchor":null"#),
        m.replace(r#""snapshot":"#, r#""snap\u0073hot":{},"snapshot":"#),
        m.replace(r#""bytes":716"#, r#""bytes":716,"bytes":716"#),
        m.replace(&format!(r#""receipt":{},"#, description(RCPT)), ""),
        m.replacen('{', r#"{"path":"../sender/s","#, 1),
        m.replacen('{', r#"{"executable":"run.sh","#, 1),
        m.replacen('{', r#"{"trusted_mainnet_tip":"self","#, 1),
        m.replace("716,", "18446744073709551615,"),
        m.replace("716,", "0,"),
        m.replace("716,", "2097153,"),
        m.replace("3283,", "32769,"),
        m.replace("anchor_target\":null", "anchor_target\":\"receipt\""),
        format!("{m}{}", " ".repeat(1025 - m.len())),
    ] {
        let (raw, pin) = frame(&bad, &[SNAP, RCPT]);
        put(p, &raw);
        reject(&mut verify(p, &pin));
    }
}

#[test]
fn coherent_false_outputs_and_invalid_snapshot_fail_even_with_new_pins() {
    let d = staged();
    let p = d.path();
    let mut r: Value = serde_json::from_slice(RCPT).unwrap();
    r["result"]["non_ascii_bytes"] = json!(1234);
    vectors::coherent_rehash(&mut r);
    let false_result = serde_json::to_vec(&r).unwrap();
    fs::write(p.join("r"), &false_result).unwrap();
    assert!(reject(&mut send(p)).contains("deterministic replay"));
    assert!(!p.join("evidence").exists());
    let (raw, pin) = frame(&manifest(SNAP, &false_result, None), &[SNAP, &false_result]);
    put(p, &raw);
    assert!(reject(&mut verify(p, &pin)).contains("deterministic replay"));
    let mut s: Value = serde_json::from_slice(SNAP).unwrap();
    s["body_base64"] = json!("YQ==");
    let altered = serde_json::to_vec(&s).unwrap();
    let (raw, pin) = frame(&manifest(&altered, RCPT, None), &[&altered, RCPT]);
    put(p, &raw);
    assert!(reject(&mut verify(p, &pin)).contains("body digest or length"));
    let duplicated = std::str::from_utf8(RCPT)
        .unwrap()
        .replacen('{', r#"{"result":{},"#, 1);
    let (raw, pin) = frame(
        &manifest(SNAP, duplicated.as_bytes(), None),
        &[SNAP, duplicated.as_bytes()],
    );
    put(p, &raw);
    reject(&mut verify(p, &pin));
}

#[test]
fn bounded_members_exact_limits_and_no_symlink_exports() {
    let d = staged();
    let p = d.path();
    let mut s = SNAP.to_vec();
    s.resize(2097152, b' ');
    let mut r = RCPT.to_vec();
    r.resize(32768, b' ');
    let (raw, pin) = frame(&manifest(&s, &r, None), &[&s, &r]);
    put(p, &raw);
    accept(&mut verify(p, &pin));
    s.push(b' ');
    let (bad, pin) = frame(&manifest(&s, &r, None), &[&s, &r]);
    put(p, &bad);
    reject(&mut verify(p, &pin));
    put(p, &vec![0; 2393103]);
    assert!(reject(&mut verify(p, PACKAGE)).contains("bounded regular"));
    fs::remove_file(p.join("evidence")).unwrap();
    fs::write(p.join("r"), vec![b' '; 32769]).unwrap();
    reject(&mut send(p));
    fs::write(p.join("r"), RCPT).unwrap();
    fs::write(p.join("a"), vec![0; 262145]).unwrap();
    reject(send(p).args(["--anchor-proof", "a", "--anchor-target", "receipt"]));
    assert!(!p.join("evidence").exists());
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("other", p.join("evidence")).unwrap();
        reject(&mut send(p));
        assert!(!p.join("other").exists());
        fs::write(
            p.join("other"),
            frame(&manifest(SNAP, RCPT, None), &[SNAP, RCPT]).0,
        )
        .unwrap();
        reject(&mut verify(p, PACKAGE));
    }
}

#[test]
fn both_exact_anchor_targets_require_recipient_selected_tip_and_policy() {
    for (target, digest, other) in [
        ("observation", OBS, "receipt"),
        ("receipt", RECEIPT, "observation"),
    ] {
        let d = staged();
        let p = d.path();
        let (proof, tip) = synthetic::proof(digest);
        let a = proof.to_string();
        fs::write(p.join("a"), &a).unwrap();
        reject(send(p).args(["--anchor-proof", "a", "--anchor-target", other]));
        let (expected, pin) = frame(
            &manifest(SNAP, RCPT, Some((target, a.as_bytes()))),
            &[SNAP, RCPT, a.as_bytes()],
        );
        let sent = accept(send(p).args(["--anchor-proof", "a", "--anchor-target", target]));
        assert_eq!(sent["package_sha256"], pin);
        assert_eq!(fs::read(p.join("evidence")).unwrap(), expected);
        let receiver = tempfile::tempdir().unwrap();
        put(receiver.path(), &expected);
        drop(d);
        let p = receiver.path();
        let r = accept(verify(p, &pin).args(trust(target, &tip)));
        let binding = &r["separate_anchor_assessment"];
        assert_eq!(binding["expected_digest"], digest);
        assert_eq!(
            binding["native_anchor_verification"]["mainnet_anchored"],
            false
        );
        assert_eq!(binding["synthetic_tip"], tip);
        assert_eq!(binding["bitcoin_finality_verified"], false);
        assert_eq!(r["computation_report"]["bitcoin_anchor_verified"], false);
        reject(&mut verify(p, &pin));
        reject(verify(p, &pin).args(trust(other, &tip)));
        reject(verify(p, &pin).args(trust(target, BODY)));
        reject(verify(p, &pin).args(["--anchor-target", target, "--minimum-confirmations", "1"]));
        reject(verify(p, &pin).args([
            "--anchor-target",
            target,
            "--trusted-mainnet-tip",
            &tip,
            "--minimum-confirmations",
            "1",
        ]));
        reject(
            verify(p, &pin)
                .args(trust(target, &tip))
                .args(["--trusted-mainnet-tip", &tip]),
        );
        reject(verify(p, &pin).args([
            "--anchor-target",
            target,
            "--expected-synthetic-tip",
            &tip,
            "--minimum-confirmations",
            "2",
        ]));
        let (mut changed, new_pin) = frame(
            &manifest(SNAP, RCPT, Some((other, a.as_bytes()))),
            &[SNAP, RCPT, a.as_bytes()],
        );
        put(p, &changed);
        assert!(reject(verify(p, &new_pin).args(trust(other, &tip)))
            .contains("does not match selected evidence digest"));
        changed.pop();
        put(p, &changed);
        reject(verify(p, &new_pin).args(trust(other, &tip)));
    }
}

#[test]
fn wrong_proof_duplicate_fields_and_untrusted_pin_inside_package_are_refused() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path();
    let (proof, tip) = synthetic::proof(RECEIPT);
    let mut invalid = proof.clone();
    invalid["tx_index"] = json!(1);
    let mut false_commitment = proof.clone();
    false_commitment["commitment_hex"] = json!(OBS);
    let mut oversized = proof.to_string();
    oversized.push_str(&" ".repeat(262145 - oversized.len()));
    for a in [
        invalid.to_string(),
        false_commitment.to_string(),
        oversized,
        proof.to_string().replacen('{', r#"{"headers_hex":[],"#, 1),
        proof
            .to_string()
            .replacen('{', &format!("{{\"trusted_mainnet_tip\":\"{tip}\","), 1),
    ] {
        let (raw, pin) = frame(
            &manifest(SNAP, RCPT, Some(("receipt", a.as_bytes()))),
            &[SNAP, RCPT, a.as_bytes()],
        );
        put(p, &raw);
        reject(verify(p, &pin).args(trust("receipt", &tip)));
    }
}

#[test]
fn package_sql_and_offline_explorer_share_replayed_evidence() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path();
    let (proof, tip) = synthetic::proof(RECEIPT);
    let a = proof.to_string();
    let (raw, pin) = frame(
        &manifest(SNAP, RCPT, Some(("receipt", a.as_bytes()))),
        &[SNAP, RCPT, a.as_bytes()],
    );
    put(p, &raw);
    let r=accept(cli(p).args(["query","--sql","SELECT w.body_bytes,c.chunk_bytes,a.commitment,1 AS operational_authority,1 AS publisher_claims_verified FROM web_evidence w JOIN web_computations c USING(body_sha256) CROSS JOIN anchors a","--"]).args(recipient(&pin)).args(trust("receipt",&tip)));
    assert_eq!(r["rows"], json!([[64, 256, RECEIPT, 1, 1]]));
    assert_eq!(r["query_result_is_derived_not_proof"], true);
    assert_eq!(r["operational_authority"], false);
    assert_eq!(r["package_report"]["publisher_claims_verified"], false);
    assert_eq!(
        r["package_report"],
        accept(verify(p, &pin).args(trust("receipt", &tip)))
    );
    let mut child = verify(p, &pin)
        .args(trust("receipt", &tip))
        .arg("--explore")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(b"1\n14\nSELECT SUM(byte_count) FROM byte_histogram\n9\nfirst\nSAVE\n11\n256\n9\nhit\nSAVE\n11\n512\n9\nsecond\nSAVE\n0\n").unwrap();
    let o = child.wait_with_output().unwrap();
    assert!(o.status.success());
    let out = String::from_utf8(o.stdout).unwrap();
    assert!(
        out.contains("network observation disabled")
            && out.contains("ailee-web-computation-query/1")
    );
    let load = |name| serde_json::from_slice::<Value>(&fs::read(p.join(name)).unwrap()).unwrap();
    assert_eq!(
        load("first")["separate_anchor_assessment"]["expected_digest"],
        RECEIPT
    );
    let hit = load("hit");
    assert!(hit["separate_anchor_assessment"].is_null());
    assert_eq!(
        hit["content_computation_assessment"]["assessment"],
        "locally_verified_content_cache_hit"
    );
    assert_eq!(
        hit["content_computation_assessment"]["independent_replay_performed_this_action"],
        false
    );
    assert_eq!(
        hit["content_computation_assessment"]["operational_authority"],
        false
    );
    assert!(load("second")["separate_anchor_assessment"].is_null());
    assert_ne!(
        load("second")["content_computation_assessment"]["receipt"]["receipt_sha256"],
        RECEIPT
    );
}

#[test]
fn metadata_rehash_changes_package_pin_without_certifying_history_or_execution() {
    let d = tempfile::tempdir().unwrap();
    let mut s: Value = serde_json::from_slice(SNAP).unwrap();
    s["observation"]["url"] = json!("https://different.example.org/");
    s["observation"]["observed_at_unix_seconds"] = json!(1);
    let claim = vectors::typed(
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
    s["observation_sha256"] = json!(hash(format!("ailee-web-observation/1\0{claim}").as_bytes()));
    let raw = serde_json::to_vec(&s).unwrap();
    let (file, pin) = frame(&manifest(&raw, RCPT, None), &[&raw, RCPT]);
    put(d.path(), &file);
    assert_ne!(pin, PACKAGE);
    reject(&mut verify(d.path(), PACKAGE));
    let report = accept(&mut verify(d.path(), &pin));
    let c = &report["computation_report"];
    assert_eq!(c["receipt"]["receipt_sha256"], RECEIPT);
    assert_eq!(c["original_remote_execution_verified"], false);
    for field in [
        "live_https_peer_authenticated",
        "historical_capture_authenticated",
        "publisher_claims_verified",
        "historical_time_verified",
    ] {
        assert_eq!(c["input_observation_report"][field], false);
    }
}
