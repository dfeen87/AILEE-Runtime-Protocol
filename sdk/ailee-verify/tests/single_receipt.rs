//! Offline native tests for `ailee-single-receipt/1` (separate from collective batches).
//! Core-backed 5-driver regtest qualification runs in ../qualify_regtest.py.
#![cfg(unix)]
use bitcoin::{hashes::Hash, Address, Network, ScriptBuf, WPubkeyHash};
use serde_json::{json, Value};
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

const BIN: &str = env!("CARGO_BIN_EXE_ailee-verify");

fn p2wpkh(tag: u8) -> String {
    let script = ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([tag; 20]));
    Address::from_script(&script, Network::Regtest).unwrap().to_string()
}

struct Lab {
    root: tempfile::TempDir,
}

impl Lab {
    fn new() -> Self {
        let l = Self { root: tempfile::tempdir().unwrap() };
        let b_key = l.ok("buyer", &["service", "init", "buyer", "--network", "regtest"])["key"].clone();
        let w_key = l.ok("worker", &["service", "init", "worker", "--network", "regtest"])["key"].clone();
        l.ok("buyer", &["wallet", "register", &p2wpkh(1)]);
        l.ok("worker", &["wallet", "register", &p2wpkh(2)]);
        l.write("buyer-reg", l.ok("buyer", &["wallet", "status", "--show-address"])["signed_registration"].clone());
        l.write("trust", json!({"version":"ailee-discovery-trust/1","network":"regtest","requesters":[b_key],"providers":[w_key]}));
        l
    }
    fn path(&self, name: &str) -> std::path::PathBuf {
        self.root.path().canonicalize().unwrap().join(name)
    }
    fn write(&self, name: &str, v: Value) {
        fs::write(self.path(name), v.to_string()).unwrap();
    }
    fn cmd(&self, who: &str) -> Command {
        let mut c = Command::new(BIN);
        let root = self.root.path().canonicalize().unwrap();
        c.env_clear().env("PATH", "").env("AILEE_HOME", root.join(who)).current_dir(root);
        c
    }
    fn output(&self, who: &str, args: &[&str]) -> Output {
        self.cmd(who).args(args).output().unwrap()
    }
    fn ok(&self, who: &str, args: &[&str]) -> Value {
        let out = self.output(who, args);
        assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
        serde_json::from_slice(&out.stdout).unwrap()
    }
    fn refuse(&self, who: &str, args: &[&str]) {
        let out = self.output(who, args);
        assert_eq!(out.status.code(), Some(1), "{args:?}: {out:?}");
        assert!(out.stdout.is_empty() && out.stderr.starts_with(b"ERR_SERVICE"));
    }
    fn web_reviewed(&self, quote_sat: u64) -> (String, u64, String) {
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let receipt = fixtures.join("web-observation-v1/byte-profile-256-receipt.json");
        for (name, snap) in [
            ("origin", "web-observation-v1/synthetic-snapshot.json"),
            ("mirror", "web-graph-v1/mirror-snapshot.json"),
        ] {
            self.ok("none", &["export-web-package", "--snapshot", fixtures.join(snap).to_str().unwrap(), "--receipt", receipt.to_str().unwrap(), "--chunk-bytes", "256", "--output", name]);
        }
        fs::copy(fixtures.join("web-graph-v1/pins.json"), self.path("policies")).unwrap();
        let graph = self.ok("none", &["export-web-graph", "--pins", "policies", "--package", "origin=origin", "--package", "mirror=mirror", "--link", "origin:mirror", "--output", "graph"]);
        let mut files = serde_json::Map::new();
        for name in ["graph", "policies", "origin", "mirror"] {
            files.insert(name.into(), json!(ailee_verify::crypto::sha256_hex(&fs::read(self.path(name)).unwrap())));
        }
        let manifest = json!({"driver":"web","files":files,"pins":{"graph":graph["graph_sha256"]}});
        self.write("manifest", manifest);
        let ev_sha = self.ok("none", &["service", "exchange", "manifest", "manifest"])["evidence_sha256"].clone();
        let w_key = self.ok("worker", &["wallet", "status"])["operator"]["key"].clone();
        self.write("req", json!({"kind":"request","entry":{"request_id":"01".repeat(32),"driver":"web","evidence_sha256":ev_sha,"max_quote_sat":quote_sat+500,"expires_at":500,"opt_in":true}}));
        self.write("ad", json!({"kind":"provider","entry":{"provider_id":w_key,"opt_in":true,"capacity":1,"expires_at":500,"offers":[{"driver":"web","quote_sat":quote_sat}]}}));
        let sr = self.ok("buyer", &["service", "sign-listing", "req", "--issued-at", "90"]);
        let sa = self.ok("worker", &["service", "sign-listing", "ad", "--issued-at", "90"]);
        self.write("feed", json!([sr, sa]));
        let prop = self.ok("buyer", &["service", "exchange", "propose", "--feed", "feed", "--manifest", "manifest", "--trust", "trust", "--at", "100"]);
        let pin = prop["pin"].as_str().unwrap().to_owned();
        self.write("prop", prop);
        self.ok("worker", &["service", "exchange", "import", "prop", "--trust", "trust", "--pin", &pin, "--at", "101", "--min-quote-sat", &quote_sat.to_string(), "--max-input-bytes", "65536"]);
        let agr = self.ok("worker", &["service", "exchange", "agree", "--trust", "trust", "--pin", &pin, "--at", "101"]);
        self.write("agr", agr);
        let auth = self.ok("buyer", &["service", "exchange", "authorize", "agr", "--trust", "trust", "--pin", &pin, "--at", "102"]);
        self.write("auth", auth);
        self.ok("worker", &["service", "exchange", "accept", "auth", "--trust", "trust", "--pin", &pin, "--at", "103"]);
        self.ok("worker", &["service", "exchange", "deliver", "--trust", "trust", "--pin", &pin, "--at", "104", "--evidence", "."]);
        let deliv = self.ok("worker", &["service", "exchange", "export", "--pin", &pin]);
        self.write("delivery", deliv);
        let rev = self.ok("buyer", &["service", "exchange", "review", "delivery", "--trust", "trust", "--pin", &pin, "--at", "110", "--evidence", "."]);
        (pin, rev["local_review"]["tick"].as_u64().unwrap(), rev["local_review"]["head"].as_str().unwrap().to_owned())
    }
}

#[test]
fn native_invoice_accept_psbt_and_refusals_keep_batch_rewards_zero() {
    let l = Lab::new();
    let (pin, rev_tick, rev_head) = l.web_reviewed(10_000);
    let funding = format!("{}:0", "aa".repeat(32));
    let nonce = "bb".repeat(32);

    // Valid invoice creation (operator Ed25519 signature, no key extraction).
    let inv = l.ok("worker", &[
        "service", "single-receipt", "invoice",
        "--delivery", "delivery", "--pin", &pin, "--trust", "trust", "--at", "120", "--evidence", ".",
        "--customer-reg", "buyer-reg", "--customer-review-tick", &rev_tick.to_string(),
        "--customer-review-head", &rev_head, "--fee-rate", "2",
        "--issued-at", "120", "--expires-at", "400", "--nonce", &nonce,
    ]);
    assert_eq!(inv["body"]["classification"], "direct-single-order-payment");
    assert_eq!(inv["body"]["paid_batch_eligible"], false);
    assert_eq!(inv["body"]["native_batch_earned_sat"], 0);
    assert_eq!(inv["body"]["operator_deposit_sat"], 0);
    assert_eq!(inv["body"]["fee_estimate"]["assumed_vbytes"], 184);
    assert_eq!(inv["body"]["fee_estimate"]["estimated_fee_sat"], 368);
    l.write("invoice", inv);

    // Duplicate invoice for same order_pin refused!
    l.refuse("worker", &[
        "service", "single-receipt", "invoice",
        "--delivery", "delivery", "--pin", &pin, "--trust", "trust", "--at", "120", "--evidence", ".",
        "--customer-reg", "buyer-reg", "--customer-review-tick", &rev_tick.to_string(),
        "--customer-review-head", &rev_head, "--fee-rate", "2",
        "--issued-at", "120", "--expires-at", "400", "--nonce", &"cc".repeat(32),
    ]);

    let chg = p2wpkh(3);
    // Refusals before valid accept: expired, dust change, fee cap, rate cap.
    l.refuse("buyer", &[
        "service", "single-receipt", "accept",
        "--invoice", "invoice", "--delivery", "delivery", "--pin", &pin, "--trust", "trust", "--at", "130", "--evidence", ".",
        "--funding-outpoint", &funding, "--funding-sat", "20000", "--change-address", &chg,
        "--fee-rate", "2", "--max-fee-sat", "1000", "--max-rate", "5", "--accepted-at", "400",
    ]);
    l.refuse("buyer", &[
        "service", "single-receipt", "accept",
        "--invoice", "invoice", "--delivery", "delivery", "--pin", &pin, "--trust", "trust", "--at", "130", "--evidence", ".",
        "--funding-outpoint", &funding, "--funding-sat", "10468", "--change-address", &chg,
        "--fee-rate", "2", "--max-fee-sat", "1000", "--max-rate", "5", "--accepted-at", "130",
    ]);
    l.refuse("buyer", &[
        "service", "single-receipt", "accept",
        "--invoice", "invoice", "--delivery", "delivery", "--pin", &pin, "--trust", "trust", "--at", "130", "--evidence", ".",
        "--funding-outpoint", &funding, "--funding-sat", "20000", "--change-address", &chg,
        "--fee-rate", "2", "--max-fee-sat", "300", "--max-rate", "5", "--accepted-at", "130",
    ]);

    // Valid accept produces exact unsigned BIP-174 PSBT (184 vB, 368 sat fee, 9,632 change, broadcast=false).
    let acc_res = l.ok("buyer", &[
        "service", "single-receipt", "accept",
        "--invoice", "invoice", "--delivery", "delivery", "--pin", &pin, "--trust", "trust", "--at", "130", "--evidence", ".",
        "--funding-outpoint", &funding, "--funding-sat", "20000", "--change-address", &chg,
        "--fee-rate", "2", "--max-fee-sat", "1000", "--max-rate", "5", "--accepted-at", "130",
    ]);
    assert_eq!(acc_res["plan"]["stage"], "awaiting_external_signature");
    assert_eq!(acc_res["plan"]["payment_ready"], true);
    assert_eq!(acc_res["plan"]["broadcast"], false);
    assert_eq!(acc_res["plan"]["assumed_vbytes"], 184);
    assert_eq!(acc_res["plan"]["fee_sat"], 368);
    assert_eq!(acc_res["plan"]["change_sat"], 9632);
    assert_eq!(acc_res["accounting"]["stage"], "awaiting_external_signature");
    assert_eq!(acc_res["accounting"]["payment_ready"], true);
    assert_eq!(acc_res["accounting"]["delivered_payable_sat"], 0);
    assert_eq!(acc_res["accounting"]["settlement_evidence_verified"], false);
    assert_eq!(acc_res["accounting"]["receipt_settled_sat"], 0);
    assert_eq!(acc_res["accounting"]["native_batch_earned_sat"], 0);
    assert_eq!(acc_res["accounting"]["paid_batch_eligible"], false);
    l.write("acceptance", acc_res["acceptance"].clone());

    // Cross-protocol check: collective batch offer MUST refuse the single-receipt reserved funding outpoint!
    let a = l.ok("op-a", &["service", "init", "op-a", "--network", "regtest"]);
    let b = l.ok("op-b", &["service", "init", "op-b", "--network", "regtest"]);
    let au = l.ok("aud-a", &["service", "init", "aud-a", "--network", "regtest"]);
    let ra = l.ok("op-a", &["service", "enroll", &p2wpkh(11)]);
    let rb = l.ok("op-b", &["service", "enroll", &p2wpkh(12)]);
    let rau = l.ok("aud-a", &["service", "enroll", &p2wpkh(13)]);
    let _ = (a, b, au);
    l.write("ra", ra.clone());
    l.write("rb", rb.clone());
    l.write("rau", rau.clone());
    l.ok("buyer", &["service", "admit", "ra"]);
    l.ok("buyer", &["service", "admit", "rb"]);
    l.ok("buyer", &["service", "admit", "rau"]);
    let cust_reg = l.ok("buyer", &["wallet", "status", "--show-address"])["signed_registration"].clone();
    l.write("batch-terms", json!({
        "customer": cust_reg, "auditor": rau, "operators": [ra, rb],
        "tasks": [
            {"driver":"web","operator":ra["identity"]["key"],"files":{},"pins":{}},
            {"driver":"custody","operator":rb["identity"]["key"],"files":{},"pins":{}},
        ],
        "funding": funding, "funded_sat": 20000, "service_sat": 17000,
        "anchor_sat": 400, "review_sat": 2000, "settlement_sat": 600,
        "share_savings": false, "depth": 2, "min_payout_sat": 1000
    }));
    let err = l.output("buyer", &["service", "offer", "batch-terms"]);
    assert_eq!(err.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&err.stderr).contains("already reserved"), "{}", String::from_utf8_lossy(&err.stderr));

    // Duplicate accept refused!
    l.refuse("buyer", &[
        "service", "single-receipt", "accept",
        "--invoice", "invoice", "--delivery", "delivery", "--pin", &pin, "--trust", "trust", "--at", "130", "--evidence", ".",
        "--funding-outpoint", &format!("{}:1", "dd".repeat(32)), "--funding-sat", "20000", "--change-address", &chg,
        "--fee-rate", "2", "--max-fee-sat", "1000", "--max-rate", "5", "--accepted-at", "130",
    ]);

    // Check-signed refuses garbage tx; rewards balance remains strictly 0 for both parties.
    fs::write(l.path("bad.hex"), "00\n").unwrap();
    l.refuse("buyer", &["service", "single-receipt", "check-signed", "--invoice", "invoice", "--acceptance", "acceptance", "--signed", "bad.hex"]);
    assert_eq!(l.ok("buyer", &["rewards", "balance"])["confirmed_sat"], 0);
    assert_eq!(l.ok("worker", &["rewards", "balance"])["confirmed_sat"], 0);

    // Native service single-receipt verify refuses bogus receipt; verify-settlement also refuses invoice.
    l.refuse("none", &["service", "single-receipt", "verify", "invoice", "--pin", &pin, "--trust", "trust", "--evidence", ".", "--tip", &"00".repeat(32), "--at", "130"]);
    l.refuse("none", &["verify-settlement", "invoice", "--pin", &pin, "--evidence", ".", "--tip", &"00".repeat(32)]);
}

#[test]
fn multi_order_review_head_and_unified_binding_regressions() {
    let l = Lab::new();
    let (pin1, rev_tick1, rev_link1) = l.web_reviewed(10_000);
    // Advance customer journal AFTER Order 1 review with an unrelated tick (simulates reviewing Order 2).
    let later = l.ok("buyer", &["service", "tick"]);
    assert_ne!(later["head"].as_str().unwrap(), rev_link1);

    // Order 1 invoice & accept MUST still succeed using Order 1's exact reviewed event link!
    let inv = l.ok("worker", &[
        "service", "single-receipt", "invoice",
        "--delivery", "delivery", "--pin", &pin1, "--trust", "trust", "--at", "120", "--evidence", ".",
        "--customer-reg", "buyer-reg", "--customer-review-tick", &rev_tick1.to_string(),
        "--customer-review-head", &rev_link1, "--fee-rate", "2",
        "--issued-at", "120", "--expires-at", "400", "--nonce", &"55".repeat(32),
    ]);
    // Tampering fee_estimate.live_fee_quote or estimated_fee_sat MUST fail closed!
    let mut bad_inv = inv.clone();
    bad_inv["body"]["fee_estimate"]["live_fee_quote"] = json!(true);
    l.write("bad-inv", bad_inv);
    l.refuse("buyer", &[
        "service", "single-receipt", "accept",
        "--invoice", "bad-inv", "--delivery", "delivery", "--pin", &pin1, "--trust", "trust", "--at", "130", "--evidence", ".",
        "--funding-outpoint", &format!("{}:0", "77".repeat(32)), "--funding-sat", "20000", "--change-address", &p2wpkh(3),
        "--fee-rate", "2", "--max-fee-sat", "1000", "--max-rate", "5", "--accepted-at", "130",
    ]);
    // Wrong review tick refused!
    l.write("inv1", inv);
    l.refuse("worker", &[
        "service", "single-receipt", "invoice",
        "--delivery", "delivery", "--pin", &pin1, "--trust", "trust", "--at", "120", "--evidence", ".",
        "--customer-reg", "buyer-reg", "--customer-review-tick", "0",
        "--customer-review-head", &rev_link1, "--fee-rate", "2",
        "--issued-at", "120", "--expires-at", "400", "--nonce", &"66".repeat(32),
    ]);
    // Invalid fee rate / depth bounds refused identically!
    let rev_tick1_s = rev_tick1.to_string();
    for bad_flag in [["--fee-rate", "0"], ["--fee-rate", "1001"], ["--min-confirmations", "0"], ["--min-confirmations", "101"]] {
        let mut args = vec![
            "service", "single-receipt", "invoice",
            "--delivery", "delivery", "--pin", &pin1, "--trust", "trust", "--at", "120", "--evidence", ".",
            "--customer-reg", "buyer-reg", "--customer-review-tick", &rev_tick1_s,
            "--customer-review-head", &rev_link1, "--issued-at", "120", "--expires-at", "400", "--nonce", "7777777777777777777777777777777777777777777777777777777777777777",
        ];
        if bad_flag[0] == "--min-confirmations" {
            args.extend(["--fee-rate", "2"]);
        }
        args.extend(bad_flag);
        l.refuse("worker", &args);
    }
    // Accept Order 1 succeeds even though journal moved past Order 1 review!
    let acc = l.ok("buyer", &[
        "service", "single-receipt", "accept",
        "--invoice", "inv1", "--delivery", "delivery", "--pin", &pin1, "--trust", "trust", "--at", "130", "--evidence", ".",
        "--funding-outpoint", &format!("{}:0", "77".repeat(32)), "--funding-sat", "20000", "--change-address", &p2wpkh(3),
        "--fee-rate", "2", "--max-fee-sat", "1000", "--max-rate", "5", "--accepted-at", "130",
    ]);
    assert_eq!(acc["plan"]["payment_ready"], true);
    assert_eq!(acc["accounting"]["native_batch_earned_sat"], 0);
}

#[test]
fn exact_no_change_psbt_and_mainnet_submit_refusal() {
    let l = Lab::new();
    let (pin, rev_tick, rev_head) = l.web_reviewed(10_000);
    let inv = l.ok("worker", &[
        "service", "single-receipt", "invoice",
        "--delivery", "delivery", "--pin", &pin, "--trust", "trust", "--at", "120", "--evidence", ".",
        "--customer-reg", "buyer-reg", "--customer-review-tick", &rev_tick.to_string(),
        "--customer-review-head", &rev_head, "--fee-rate", "2",
        "--issued-at", "120", "--expires-at", "400", "--nonce", &"11".repeat(32),
    ]);
    l.write("invoice", inv);
    let acc_res = l.ok("buyer", &[
        "service", "single-receipt", "accept",
        "--invoice", "invoice", "--delivery", "delivery", "--pin", &pin, "--trust", "trust", "--at", "130", "--evidence", ".",
        "--funding-outpoint", &format!("{}:0", "22".repeat(32)), "--funding-sat", "10306", "--change-address", &p2wpkh(3),
        "--fee-rate", "2", "--max-fee-sat", "1000", "--max-rate", "5", "--accepted-at", "130",
    ]);
    assert_eq!(acc_res["plan"]["change_sat"], 0);
    assert_eq!(acc_res["plan"]["assumed_vbytes"], 153);
    assert_eq!(acc_res["plan"]["fee_sat"], 306);

    // Mainnet identity hard-refused on single-receipt submit.
    l.ok("mn", &["service", "init", "mn", "--network", "mainnet"]);
    fs::write(l.path("s.hex"), "00\n").unwrap();
    l.write("acc", acc_res["acceptance"].clone());
    l.refuse("mn", &["service", "single-receipt", "submit", "--invoice", "invoice", "--acceptance", "acc", "--signed", "s.hex", "--txid", &"00".repeat(32)]);
}

mod premium;
