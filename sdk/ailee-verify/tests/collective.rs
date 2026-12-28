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
