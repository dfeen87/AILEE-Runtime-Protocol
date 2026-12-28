//! Frozen public synthetic controls from the native candidate differential audit.
//! Re-signed mutations carry the exact changed recipient pins, so rejection
//! cannot be attributed to an accidental mismatch of the package-byte pin.
#![cfg(unix)]
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{fs, path::PathBuf, process::Command};

fn case(name: &str, expected: bool) {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/collective_cases")
        .join(name);
    let pins: Value = serde_json::from_slice(&fs::read(root.join("pins.json")).unwrap()).unwrap();
    let bytes = fs::read(root.join("package.bin")).unwrap();
    assert_eq!(
        hex::encode(Sha256::digest(&bytes)),
        pins["package"].as_str().unwrap()
    );
    let mut c = Command::new(env!("CARGO_BIN_EXE_ailee-verify"));
    c.env_clear()
        .env("PATH", "")
        .arg("verify-collective-package")
        .arg("--plan")
        .arg(root.join("plan.json"))
        .arg("--package")
        .arg(root.join("package.bin"));
    for (flag, key) in [
        ("--policy-pin", "policy"),
        ("--commitment-pin", "commitment"),
        ("--review-pin", "review"),
        ("--package-pin", "package"),
    ] {
        c.arg(flag).arg(pins[key].as_str().unwrap());
    }
    let out = c.output().unwrap();
    if expected {
        assert!(
            out.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        let expected_report: Value =
            serde_json::from_slice(&fs::read(root.join("report.json")).unwrap()).unwrap();
        assert_eq!(report, expected_report);
    } else {
        assert_eq!(
            out.status.code(),
            Some(1),
            "{name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.stdout.is_empty(), "{name}: unexpected positive output");
        let error = String::from_utf8_lossy(&out.stderr);
        assert!(
            error.contains("ERR_") && !error.contains("panicked"),
            "{name}: {error}"
        );
    }
}
macro_rules! regression {
    ($test:ident, $name:literal, $valid:literal) => {
        #[test]
        fn $test() {
            case($name, $valid);
        }
    };
}
regression!(fresh_1, "fresh-1", true);
regression!(fresh_2001, "fresh-2001", true);
regression!(fresh_20000, "fresh-20000", true);
regression!(signed_authority, "signed-authority", false);
regression!(signed_journal, "signed-journal", false);
regression!(signed_confirmations, "signed-confirmations", false);
regression!(signed_active, "signed-active", false);
regression!(signed_metadata, "signed-metadata", false);
regression!(signed_summary, "signed-summary", false);
regression!(signed_tick, "signed-tick", false);
regression!(signed_chainwork, "signed-chainwork", false);
regression!(signed_inventory, "signed-inventory", false);
regression!(signed_duplicate, "signed-duplicate", false);
regression!(signed_prefix, "signed-prefix", false);
regression!(signed_mode, "signed-mode", false);
regression!(signed_nonascii, "signed-nonascii", false);
regression!(signed_numeric, "signed-numeric", false);
regression!(signed_epoch, "signed-epoch", false);
regression!(signed_provisional, "signed-provisional", false);
regression!(signed_scope, "signed-scope", false);
regression!(signed_selection, "signed-selection", false);
regression!(signed_age, "signed-age", false);
regression!(signed_count, "signed-count", false);
regression!(signed_sequence, "signed-sequence", false);
regression!(signed_generation, "signed-generation", false);
regression!(signed_equivocation, "signed-equivocation", false);
regression!(signed_fee, "signed-fee", false);
regression!(signed_expiry, "signed-expiry", false);
regression!(signed_overflow, "signed-overflow", false);
regression!(signed_wrong_member, "signed-wrong-member", false);
regression!(signed_review_generation, "signed-review-generation", false);
regression!(signed_duplicate_member, "signed-duplicate-member", false);
regression!(signed_ceiling, "signed-ceiling", false);
regression!(signed_negative, "signed-negative", false);
regression!(signed_rate_bool, "signed-rate-bool", false);
regression!(signed_slot, "signed-slot", false);
regression!(signed_unknown, "signed-unknown", false);
regression!(signed_reused_scope, "signed-reused-scope", false);
regression!(invalid_wrong_policy, "invalid-wrong-policy", false);
regression!(invalid_wrong_commitment, "invalid-wrong-commitment", false);
regression!(invalid_wrong_review, "invalid-wrong-review", false);
regression!(invalid_length, "invalid-length", false);
regression!(invalid_missing, "invalid-missing", false);
regression!(invalid_order, "invalid-order", false);
regression!(invalid_double, "invalid-double", false);
regression!(invalid_mixed, "invalid-mixed", false);
regression!(invalid_version, "invalid-version", false);
regression!(
    invalid_unsigned_proof_index,
    "invalid-unsigned-proof-index",
    false
);
regression!(invalid_swapped_proof, "invalid-swapped-proof", false);
regression!(invalid_siblings, "invalid-siblings", false);
regression!(invalid_duplicate_key, "invalid-duplicate-key", false);
regression!(invalid_whitespace, "invalid-whitespace", false);
regression!(invalid_trailing, "invalid-trailing", false);
regression!(invalid_long, "invalid-long", false);
regression!(invalid_zero, "invalid-zero", false);
regression!(invalid_depth, "invalid-depth", false);
regression!(invalid_non_ascii, "invalid-non-ascii", false);
regression!(invalid_escaped, "invalid-escaped", false);
regression!(invalid_high_consent, "invalid-high-consent", false);
regression!(invalid_zero_consent, "invalid-zero-consent", false);
regression!(invalid_short_consent, "invalid-short-consent", false);
regression!(
    invalid_other_key_consent,
    "invalid-other-key-consent",
    false
);
regression!(invalid_high_offer, "invalid-high-offer", false);
regression!(invalid_zero_offer, "invalid-zero-offer", false);
regression!(invalid_short_offer, "invalid-short-offer", false);
regression!(invalid_other_key_offer, "invalid-other-key-offer", false);
regression!(invalid_plan_member, "invalid-plan-member", false);
regression!(invalid_plan_key, "invalid-plan-key", false);
regression!(invalid_plan_sequence, "invalid-plan-sequence", false);
regression!(invalid_plan_previous, "invalid-plan-previous", false);
regression!(invalid_plan_max_rate, "invalid-plan-max_rate", false);
regression!(
    invalid_plan_key_duplicate,
    "invalid-plan-key-duplicate",
    false
);
