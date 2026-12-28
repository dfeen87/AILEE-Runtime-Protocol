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
