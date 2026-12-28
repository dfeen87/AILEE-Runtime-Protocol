//! Disposable black-box exchanges. Each transition uses a fresh process.
#![cfg(unix)]
use serde_json::{json, Value};
use std::{
    fs,
    process::{Command, Output},
};
const BIN: &str = env!("CARGO_BIN_EXE_ailee-verify");
struct Lab {
    root: tempfile::TempDir,
}
impl Lab {
    fn new() -> Self {
        let l = Self {
            root: tempfile::tempdir().unwrap(),
        };
        let key = |role: &str| {
            l.ok(role, &["service", "init", role, "--network", "regtest"])["key"].clone()
        };
        let (a, b) = (key("buyer"), key("worker"));
        l.write("trust",json!({"version":"ailee-discovery-trust/1","network":"regtest","requesters":[a],"providers":[b]}));
        l.write("manifest",json!({"driver":"web","files":{"origin":"aa".repeat(32),"mirror":"bb".repeat(32),"policies":"cc".repeat(32),"graph":"dd".repeat(32)},"pins":{"graph":"ee".repeat(32)}}));
        l.feed(12);
        l
    }
    fn feed(&self, quote: u64) {
        let pin = self.x("none", &["manifest", "manifest"])["evidence_sha256"].clone();
        let b = self.read("trust")["providers"][0].clone();
        self.write("ad",json!({"kind":"provider","entry":{"provider_id":b,"opt_in":true,"capacity":1,"expires_at":190,"offers":[{"driver":"web","quote_sat":quote}]}}));
        self.write("request",json!({"kind":"request","entry":{"request_id":"01".repeat(32),"driver":"web","evidence_sha256":pin,"max_quote_sat":15,"expires_at":200,"opt_in":true}}));
        let sign = |role, file| {
            self.ok(
                role,
                &["service", "sign-listing", file, "--issued-at", "90"],
            )
        };
        self.write(
            "feed",
            json!([sign("buyer", "request"), sign("worker", "ad")]),
        );
    }
    fn propose(&self) -> String {
        let p = self.x("buyer", PROPOSE);
        let pin = p["pin"].as_str().unwrap().to_owned();
        self.write("proposal", p);
        pin
    }
    fn write(&self, name: &str, v: Value) {
        fs::write(self.root.path().join(name), v.to_string()).unwrap();
    }
    fn read(&self, name: &str) -> Value {
        serde_json::from_slice(&fs::read(self.root.path().join(name)).unwrap()).unwrap()
    }
    fn cmd(&self, who: &str) -> Command {
        let mut cmd = Command::new(BIN);
        let root = self.root.path().canonicalize().unwrap();
        cmd.env_clear()
            .env("PATH", "")
            .env("AILEE_HOME", root.join(who))
            .current_dir(root);
        cmd
    }
    fn output(&self, who: &str, args: &[&str]) -> Output {
        self.cmd(who).args(args).output().unwrap()
    }
    fn ok(&self, who: &str, args: &[&str]) -> Value {
        let out = self.output(who, args);
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    }
    fn x(&self, who: &str, args: &[&str]) -> Value {
        self.ok(who, &[&["service", "exchange"][..], args].concat())
    }
    fn no(&self, who: &str, args: &[&str]) {
        let out = self.output(who, &[&["service", "exchange"][..], args].concat());
        assert_eq!(out.status.code(), Some(1), "{args:?} {out:?}");
        assert!(out.stdout.is_empty() && out.stderr.starts_with(b"ERR_SERVICE"));
    }
}
const PROPOSE: &[&str] = &[
    "propose",
    "--feed",
    "feed",
    "--manifest",
    "manifest",
    "--trust",
    "trust",
    "--at",
    "100",
];
const INSPECT: &[&str] = &["inspect", "proposal", "--trust", "trust", "--at", "100"];
#[test]
fn listing_pair_binds_proposal_without_execution() {
    let l = Lab::new();
    l.no("worker", PROPOSE);
    let pin = l.propose();
    let view = l.x("none", INSPECT);
    assert_eq!(view["pin"], pin);
    assert_eq!(view["order"]["quote_sat"], 12);
    assert_eq!(view["order"]["max_quote_sat"], 15);
    assert_eq!(view["order"]["expires_at"], 190);
    assert_eq!(view["order"]["required_true"], "graph_verified");
    for flag in ["funding_verified", "work_authorized", "evidence_verified"] {
        assert_eq!(view[flag], false);
    }
    let later = l.x(
        "none",
        &["inspect", "proposal", "--trust", "trust", "--at", "190"],
    );
    assert_eq!(later["within_window"], false);
}
#[test]
fn proposal_requires_match_and_exact_evidence() {
    let l = Lab::new();
    l.feed(16);
    l.no("buyer", PROPOSE);
    l.feed(12);
    let mut manifest = l.read("manifest");
    manifest["pins"]["graph"] = json!("11".repeat(32));
    l.write("manifest", manifest);
    l.no("buyer", PROPOSE);
    let mut feed = l.read("feed");
    feed[0]["body"]["listing"]["entry"]["max_quote_sat"] = json!(16);
    l.write("feed", feed);
    l.no("buyer", PROPOSE);
}
#[test]
fn independent_roles_and_signed_scope_are_required() {
    let l = Lab::new();
    l.propose();
    let p = l.read("proposal");
    for (key, v) in [
        ("required_true", json!("anything")),
        ("max_quote_sat", json!(16)),
        ("expires_at", json!(191)),
        ("scope", json!("paid")),
        ("network", json!("mainnet")),
        ("provider_id", json!("12".repeat(32))),
    ] {
        let mut altered = p.clone();
        altered["order"][key] = v;
        l.write("proposal", altered);
        l.no("none", INSPECT);
    }
    l.write("proposal", p);
    let mut trust = l.read("trust");
    trust["providers"] = trust["requesters"].clone();
    l.write("trust", trust);
    l.no("none", INSPECT);
}
#[test]
fn closed_manifest_and_byte_bounds() {
    let l = Lab::new();
    let m = l.read("manifest");
    for bad in [
        m.to_string()
            .replace("\"origin\":", "\"origin\":\"x\",\"origin\":"),
        m.to_string().replace("\"mirror\"", "\"../mirror\""),
        m.to_string().replace("\"web\"", "\"funding\""),
        format!("{m}{}", " ".repeat(16384)),
    ] {
        fs::write(l.root.path().join("manifest"), bad).unwrap();
        l.no("none", &["manifest", "manifest"]);
    }
}
