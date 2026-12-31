#![cfg(unix)]
use serde_json::Value;
use std::{fs, path::PathBuf, process::Command};

fn fixture(n: u8) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/collective")
        .join(n.to_string())
}

fn command(n: u8) -> (Command, Value) {
    let root = fixture(n);
    let expected: Value =
        serde_json::from_slice(&fs::read(root.join("report.json")).unwrap()).unwrap();
    let mut c = Command::new(env!("CARGO_BIN_EXE_ailee-verify"));
    c.env_clear()
        .env("PATH", "")
        .arg("verify-collective-package")
        .arg("--plan")
        .arg(root.join("plan.json"))
        .arg("--package")
        .arg(root.join("package.bin"));
    for (opt, key) in [
        ("--policy-pin", "policy_pin"),
        ("--commitment-pin", "commitment"),
        ("--review-pin", "review_pin"),
    ] {
        c.arg(opt).arg(expected[key].as_str().unwrap());
    }
    (c, expected)
}

#[test]
fn archived_exact_reports() {
    for n in 1..=4 {
        let (mut c, expected) = command(n);
        let out = c
            .arg("--package-pin")
            .arg(fs::read_to_string(fixture(n).join("package.sha256")).unwrap())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&out.stdout).unwrap(),
            expected
        );
    }
}

#[test]
fn regtest_bound_to_exact_carrier_and_independent_tip() {
    let root = fixture(4);
    let observed: Value =
        serde_json::from_slice(&fs::read(root.join("core.json")).unwrap()).unwrap();
    for (n, wrong_tip) in [(4, false), (3, false), (4, true)] {
        let (mut c, _) = command(n);
        let tip = if wrong_tip {
            "a".repeat(64)
        } else {
            observed["tip"].as_str().unwrap().to_owned()
        };
        let out = c
            .arg("--regtest-proof")
            .arg(root.join("proof.json"))
            .arg("--trusted-regtest-tip")
            .arg(tip)
            .output()
            .unwrap();
        assert_eq!(
            out.status.success(),
            n == 4 && !wrong_tip,
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        if out.status.success() {
            let report: Value = serde_json::from_slice(&out.stdout).unwrap();
            assert_eq!(report["regtest"]["txid"], observed["txid"]);
            assert_eq!(report["regtest"]["confirmations"], 3);
            assert_eq!(report["regtest"]["mainnet_anchored"], false);
            assert_eq!(report["bitcoin_inclusion_verified"], true);
            assert_eq!(report["operational_authority"], false);
        }
    }
}

fn rejected(c: &mut Command) {
    let o = c.output().unwrap();
    assert_eq!(o.status.code(), Some(1));
    assert!(o.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&o.stderr).contains("panicked"));
}

#[test]
fn no_partial_or_different_package() {
    use std::os::unix::fs::symlink;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let path = root.join("package.bin");
    let good = fs::read(fixture(4).join("package.bin")).unwrap();
    let (mut c, expected) = command(4);
    rejected(c.arg("--package-pin").arg("f".repeat(64)));
    let mut c = Command::new(env!("CARGO_BIN_EXE_ailee-verify"));
    c.env_clear()
        .env("PATH", "")
        .arg("verify-collective-package")
        .arg("--plan")
        .arg(fixture(4).join("plan.json"))
        .arg("--package")
        .arg(&path)
        .arg("--commitment-pin")
        .arg(expected["commitment"].as_str().unwrap())
        .arg("--review-pin")
        .arg(expected["review_pin"].as_str().unwrap())
        .arg("--policy-pin")
        .arg(expected["policy_pin"].as_str().unwrap());
    symlink(fixture(4).join("package.bin"), &path).unwrap();
    rejected(&mut c);
    fs::remove_file(&path).unwrap();
    for end in [0, 16, 17, 20, 21, 34, good.len() - 1] {
        fs::write(&path, &good[..end]).unwrap();
        rejected(&mut c);
    }
    for offset in [0, 16, 17, 30, good.len() / 2, good.len() - 9] {
        let mut changed = good.clone();
        changed[offset] ^= 0xff;
        fs::write(&path, changed).unwrap();
        rejected(&mut c);
    }
    for bytes in [[good.as_slice(), b"x"].concat(), vec![0; 1_408_214]] {
        fs::write(&path, bytes).unwrap();
        rejected(&mut c);
    }
    fs::write(&path, good).unwrap();
    assert!(c.output().unwrap().status.success());
}

#[test]
fn regtest_sidecar_must_be_closed_and_exact() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().canonicalize().unwrap().join("proof.json");
    let root = fixture(4);
    let obs: Value = serde_json::from_slice(&fs::read(root.join("core.json")).unwrap()).unwrap();
    let proof: Value = serde_json::from_slice(&fs::read(root.join("proof.json")).unwrap()).unwrap();
    let (mut c, _) = command(4);
    c.arg("--trusted-regtest-tip")
        .arg(obs["tip"].as_str().unwrap());
    assert_eq!(c.output().unwrap().status.code(), Some(2));
    c.arg("--regtest-proof").arg(&path);
    for (key, value) in [
        ("required_confirmations", serde_json::json!(1)),
        ("tx_index", serde_json::json!(true)),
        ("mainnet_anchored", serde_json::json!(true)),
        ("commitment_hex", serde_json::json!("ab".repeat(32))),
        (
            "headers_hex",
            serde_json::json!([
                proof["headers_hex"][0],
                proof["headers_hex"][0],
                proof["headers_hex"][2]
            ]),
        ),
        (
            "anchor_tx_hex",
            serde_json::json!(proof["anchor_tx_hex"]
                .as_str()
                .unwrap()
                .replace(proof["commitment_hex"].as_str().unwrap(), &"aa".repeat(32))),
        ),
    ] {
        let mut bad = proof.clone();
        bad[key] = value;
        fs::write(&path, serde_json::to_vec(&bad).unwrap()).unwrap();
        rejected(&mut c);
    }
}

fn query_command(n: u8, sql: &str) -> (Command, Value) {
    let (source, expected) = command(n);
    let mut query = Command::new(env!("CARGO_BIN_EXE_ailee-verify"));
    query
        .env_clear()
        .env("PATH", "")
        .args(["query", "--sql", sql, "--"])
        .args(source.get_args());
    (query, expected)
}

#[test]
fn query_collective_modeled_fees_and_explicit_boundaries() {
    let (mut q, expected) = query_command(4,
        "SELECT path,value_type,value,value_json FROM verification_fields WHERE path IN ('/modeled_total_sat','/modeled_separate_sat','/modeled_savings_sat','/operational_authority','/independent_administration_verified','/mainnet_anchored','/bitcoin_finality_verified') ORDER BY path");
    let out = q.output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["verification"], expected);
    assert_eq!(
        report["rows"],
        serde_json::json!([
            ["/bitcoin_finality_verified", "boolean", 0, "false"],
            [
                "/independent_administration_verified",
                "boolean",
                0,
                "false"
            ],
            ["/mainnet_anchored", "boolean", 0, "false"],
            ["/modeled_savings_sat", "integer", 1404, "1404"],
            ["/modeled_separate_sat", "integer", 1872, "1872"],
            ["/modeled_total_sat", "integer", 468, "468"],
            ["/operational_authority", "boolean", 0, "false"]
        ])
    );
    assert_eq!(report["operational_authority"], false);
    assert_eq!(report["query_result_is_derived_not_proof"], true);
}

#[test]
fn query_collective_cannot_write_or_skip_replay() {
    for sql in ["DELETE FROM verification_fields","PRAGMA query_only=OFF",
                "SELECT * FROM verification_fields; SELECT 1",
                "ATTACH DATABASE ':memory:' AS other",
                "SELECT load_extension('x')",
                "SELECT count(*) FROM verification_fields a, verification_fields b, verification_fields c, verification_fields d, verification_fields e"] {
        let (mut q,_) = query_command(4,sql);
        rejected(&mut q);
    }
    let (mut q, _) = query_command(4, "SELECT 1");
    q.arg("--package-pin").arg("ab".repeat(32));
    rejected(&mut q);
}

#[test]
fn query_collective_regtest_never_promotes_mainnet_or_authority() {
    let root = fixture(4);
    let observed: Value =
        serde_json::from_slice(&fs::read(root.join("core.json")).unwrap()).unwrap();
    let (mut q,_) = query_command(4,
        "SELECT path,value_json FROM verification_fields WHERE path IN ('/regtest/confirmations','/bitcoin_inclusion_verified','/mainnet_anchored','/bitcoin_finality_verified','/execution_verified','/operational_authority') ORDER BY path");
    let out = q
        .arg("--regtest-proof")
        .arg(root.join("proof.json"))
        .arg("--trusted-regtest-tip")
        .arg(observed["tip"].as_str().unwrap())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        report["rows"],
        serde_json::json!([
            ["/bitcoin_finality_verified", "false"],
            ["/bitcoin_inclusion_verified", "true"],
            ["/execution_verified", "false"],
            ["/mainnet_anchored", "false"],
            ["/operational_authority", "false"],
            ["/regtest/confirmations", "3"]
        ])
    );
}

#[test]
fn collective_command_is_one_additive_cli_entry() {
    let out = Command::new(env!("CARGO_BIN_EXE_ailee-verify"))
        .arg("--help")
        .output()
        .unwrap();
    assert!(out.status.success());
    let help = String::from_utf8(out.stdout).unwrap();
    let section = help
        .split_once("Commands:\n")
        .unwrap()
        .1
        .split_once("\nOptions:")
        .unwrap()
        .0;
    let commands: Vec<_> = section
        .lines()
        .filter_map(|line| {
            let line = line.strip_prefix("  ")?;
            if line.starts_with(' ') || line.is_empty() {
                return None;
            }
            line.split_whitespace().next()
        })
        .filter(|cmd| *cmd != "help")
        .collect();
    // Keep every release command, including ordering, and enumerate the additions.
    assert_eq!(commands.len(), 46);
    assert_eq!(&commands[..4], &["onboard", "operator-status", "dashboard", "window"]);
    assert_eq!(commands[4], "serve");
    let commands = &commands[5..];
    assert_eq!(commands.len(), 41);
    assert_eq!(
        &commands[..4],
        &["service", "wallet", "rewards", "verify-settlement"]
    );
    assert_eq!(
        &commands[4..],
        &[
            "export-ignite-graph",
            "verify-ignite-graph",
            "export-ignite-beacon",
            "verify-ignite-beacon",
            "export-web-graph",
            "verify-web-graph",
            "export-web-package",
            "verify-web-package",
            "benchmark-web-efficiency",
            "assess-web-energy",
            "compute-web",
            "verify-web-computation",
            "benchmark-web-computation",
            "explore",
            "inspect-url",
            "inspect-web-snapshot",
            "compare-web-snapshots",
            "query",
            "conformance",
            "verify-public-bundle",
            "analyze-manifests",
            "verify-opening",
            "verify-wire",
            "verify-bitcoin-anchor",
            "verify-bridge-anchor",
            "verify-bridge-pair-anchors",
            "verify-collective-package",
            "verify-compact-evidence-pair",
            "verify-dual-clock",
            "verify-execution-assertions",
            "verify-execution-replay",
            "verify-operator-history",
            "verify-history-interchange",
            "verify-custody-transitions",
            "verify-custody-chain",
            "verify-federated-round",
            "render-report",
        ]
    );
    assert_eq!(
        commands
            .iter()
            .filter(|cmd| **cmd == "verify-collective-package")
            .count(),
        1
    );
}
