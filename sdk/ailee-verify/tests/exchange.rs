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

impl Lab {
    fn admit(&self, pin: &str) {
        let result = self.x(
            "worker",
            &[
                "import",
                "proposal",
                "--trust",
                "trust",
                "--pin",
                pin,
                "--at",
                "101",
                "--max-input-bytes",
                "1048576",
                "--min-quote-sat",
                "10",
            ],
        );
        assert_eq!(result["state"], "admitted");
    }
    fn agree(&self, pin: &str) {
        self.admit(pin);
        let a = self.x(
            "worker",
            &["agree", "--pin", pin, "--trust", "trust", "--at", "102"],
        );
        self.write("agreement", a)
    }
    fn accept(&self, pin: &str) {
        self.agree(pin);
        self.write(
            "auth",
            self.x(
                "buyer",
                &[
                    "authorize",
                    "agreement",
                    "--pin",
                    pin,
                    "--trust",
                    "trust",
                    "--at",
                    "103",
                ],
            ),
        );
        let a = self.x(
            "worker",
            &[
                "accept", "auth", "--pin", pin, "--trust", "trust", "--at", "104",
            ],
        );
        assert_eq!(a["state"], "accepted");
    }
}

#[test]
fn recover_signed_stages_and_verify_continuity_offline() {
    let l = Lab::new();
    let pin = l.propose();
    l.accept(&pin);
    let worker = l.x("worker", &["inbox"]);
    assert_eq!(worker["orders"][0]["state"], "accepted");
    assert_eq!(worker["tick"], 4);
    assert_eq!(l.x("buyer", &["export", "--pin", &pin]), l.read("auth"));
    let graph = l.ok("worker", &["service", "tick"]);
    assert_eq!(graph["clock"], Value::Null);
    assert_eq!(graph["earned_sat"], 0);
    let journal = l.ok("worker", &["service", "journal"]);
    l.write("log", journal);
    let key = worker["operator"].as_str().unwrap();
    assert_eq!(
        l.ok(
            "none",
            &[
                "service",
                "verify-journal",
                "log",
                "--key",
                key,
                "--head",
                graph["head"].as_str().unwrap()
            ]
        )["events"],
        5
    );
    assert!(!l
        .output(
            "none",
            &[
                "service",
                "verify-journal",
                "log",
                "--key",
                key,
                "--head",
                worker["head"].as_str().unwrap()
            ]
        )
        .status
        .success());
}

#[test]
fn duplicate_conflict_and_wrong_policy_do_not_advance() {
    let l = Lab::new();
    let pin = l.propose();
    l.no("buyer", PROPOSE);
    l.feed(11);
    l.no("buyer", PROPOSE);
    for (expected, at, floor, cap) in [
        ("bad", "101", "10", "10"),
        (&pin, "99", "10", "10"),
        (&pin, "190", "10", "10"),
        (&pin, "101", "13", "10"),
        (&pin, "101", "10", "0"),
    ] {
        l.no(
            "worker",
            &[
                "import",
                "proposal",
                "--trust",
                "trust",
                "--pin",
                expected,
                "--at",
                at,
                "--min-quote-sat",
                floor,
                "--max-input-bytes",
                cap,
            ],
        );
    }
    assert_eq!(l.x("worker", &["inbox"])["tick"], 1);
    l.admit(&pin);
    l.no(
        "worker",
        &[
            "import",
            "proposal",
            "--trust",
            "trust",
            "--pin",
            &pin,
            "--at",
            "101",
            "--min-quote-sat",
            "0",
            "--max-input-bytes",
            "2",
        ],
    );
    assert_eq!(l.x("worker", &["inbox"])["tick"], 2);
}

#[test]
fn expiry_and_cancellation_are_explicit_and_terminal() {
    for state in ["cancelled", "expired"] {
        let l = Lab::new();
        let pin = l.propose();
        l.admit(&pin);
        l.no("worker", &["expire", "--pin", &pin, "--at", "189"]);
        for t in ["100", "190"] {
            l.no(
                "worker",
                &["agree", "--pin", &pin, "--trust", "trust", "--at", t],
            );
        }
        let (op, at) = if state == "cancelled" {
            ("cancel", "103")
        } else {
            ("expire", "190")
        };
        l.x("worker", &[op, "--pin", &pin, "--at", at]);
        l.no(
            "worker",
            &["agree", "--pin", &pin, "--trust", "trust", "--at", "104"],
        );
        assert_eq!(l.x("worker", &["inbox"])["orders"][0]["state"], state);
    }
}

#[test]
fn agreement_alone_never_dispatches() {
    let l = Lab::new();
    let pin = l.propose();
    l.agree(&pin);
    l.no(
        "worker",
        &[
            "accept",
            "agreement",
            "--pin",
            &pin,
            "--trust",
            "trust",
            "--at",
            "106",
        ],
    );
    l.no(
        "worker",
        &[
            "deliver",
            "--evidence",
            ".",
            "--pin",
            &pin,
            "--trust",
            "trust",
            "--at",
            "106",
        ],
    );
    let mut a = l.read("agreement");
    a["agreement"]["at"] = json!(101);
    l.write("agreement", a);
    l.no(
        "buyer",
        &[
            "authorize",
            "agreement",
            "--pin",
            &pin,
            "--trust",
            "trust",
            "--at",
            "103",
        ],
    );
    assert_eq!(l.x("worker", &["inbox"])["orders"][0]["state"], "agreed");
}

#[test]
fn one_writer_wins_and_interrupted_dispatch_stays_indeterminate() {
    let l = Lab::new();
    let pin = l.propose();
    l.accept(&pin);
    let args = [
        "deliver",
        "--pin",
        &pin,
        "--trust",
        "trust",
        "--at",
        "105",
        "--evidence",
        "missing",
    ];
    let start = || {
        l.cmd("worker")
            .args(["service", "exchange"])
            .args(args)
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap()
    };
    let a = start();
    let b = start();
    let messages = [a, b].map(|c| {
        let out = c.wait_with_output().unwrap();
        assert_eq!(out.status.code(), Some(1));
        String::from_utf8(out.stderr).unwrap()
    });
    assert_eq!(
        messages
            .iter()
            .filter(|s| s.contains("indeterminate"))
            .count(),
        1
    );
    l.no("worker", &args);
    l.no("worker", &["cancel", "--pin", &pin, "--at", "106"]);
    l.no("worker", &["expire", "--pin", &pin, "--at", "200"]);
    let state = l.x("worker", &["inbox"]);
    assert_eq!(state["tick"], 5);
    assert_eq!(state["orders"][0]["state"], "indeterminate");
    assert!(state["orders"][0]["report"].is_null());
}

impl Lab {
    fn web_inputs(&self) {
        let dir = self.root.path();
        let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let receipt = fixtures.join("web-observation-v1/byte-profile-256-receipt.json");
        for (name, snapshot) in [
            ("origin", "web-observation-v1/synthetic-snapshot.json"),
            ("mirror", "web-graph-v1/mirror-snapshot.json"),
        ] {
            self.ok(
                "none",
                &[
                    "export-web-package",
                    "--snapshot",
                    fixtures.join(snapshot).to_str().unwrap(),
                    "--receipt",
                    receipt.to_str().unwrap(),
                    "--chunk-bytes",
                    "256",
                    "--output",
                    name,
                ],
            );
        }
        fs::copy(
            fixtures.join("web-graph-v1/pins.json"),
            dir.join("policies"),
        )
        .unwrap();
        let graph = self.ok(
            "none",
            &[
                "export-web-graph",
                "--pins",
                "policies",
                "--package",
                "origin=origin",
                "--package",
                "mirror=mirror",
                "--link",
                "origin:mirror",
                "--output",
                "graph",
            ],
        );
        let mut manifest = self.read("manifest");
        for name in ["graph", "policies", "origin", "mirror"] {
            manifest["files"][name] = json!(ailee_verify::crypto::sha256_hex(
                &fs::read(dir.join(name)).unwrap()
            ));
        }
        let approved = "bf53c3869aa59bf5f12f3dc823c36245f96efd6d3cf8aab3030f10d2ba114ece";
        assert_eq!(graph["graph_sha256"], approved);
        manifest["pins"]["graph"] = json!(approved);
        self.write("manifest", manifest);
        self.feed(12);
    }
    fn web(&self) -> String {
        self.web_inputs();
        self.propose()
    }
    fn completed(&self) -> String {
        let pin = self.web();
        self.accept(&pin);
        self.x(
            "worker",
            &[
                "deliver",
                "--evidence",
                ".",
                "--pin",
                &pin,
                "--trust",
                "trust",
                "--at",
                "105",
            ],
        );
        let receipt = self.x("worker", &["export", "--pin", &pin]);
        self.write("delivery", receipt);
        pin
    }
}

#[test]
fn complete_web_replay_without_home_and_review_after_expiry() {
    let l = Lab::new();
    let pin = l.completed();
    let args = [
        "verify",
        "delivery",
        "--pin",
        &pin,
        "--evidence",
        ".",
        "--trust",
        "trust",
        "--at",
        "201",
    ];
    let verified = l.x("none", &args);
    assert!(!l.root.path().join("none").exists());
    assert_eq!(verified["recipient_replay_verified"], true);
    assert_eq!(
        verified["report"],
        "45d0ea80b228ceb7a7d85b65fd5d141c672e233fff978546b8a1f123d96a07ec"
    );
    assert_eq!(verified["settlement_verified"], false);
    let mut review = args;
    review[0] = "review";
    l.no("worker", &review);
    assert_eq!(l.x("buyer", &review)["local_review"]["state"], "reviewed");
    l.no("buyer", &review);
    assert_eq!(l.x("buyer", &["export", "--pin", &pin]), l.read("delivery"));
    l.no(
        "worker",
        &[
            "deliver",
            "--evidence",
            ".",
            "--pin",
            &pin,
            "--trust",
            "trust",
            "--at",
            "106",
        ],
    );
    assert_eq!(l.ok("worker", &["rewards", "balance"])["net_sat"], 0);
}

#[test]
fn delivery_requires_exact_bytes_claim_and_independent_approval() {
    let l = Lab::new();
    let pin = l.completed();
    let verify = [
        "verify",
        "delivery",
        "--pin",
        &pin,
        "--evidence",
        ".",
        "--trust",
        "trust",
        "--at",
        "201",
    ];
    let mut wrong = verify;
    wrong[3] = "incorrect";
    l.no("none", &wrong);
    let receipt = l.read("delivery");
    for pointer in [
        "/delivery/claim/report",
        "/delivery/claim/attempt_head",
        "/delivery/signature",
        "/authorization/signature",
        "/order/manifest/files/graph",
    ] {
        let mut changed = receipt.clone();
        *changed.pointer_mut(pointer).unwrap() = json!("ab".repeat(32));
        l.write("delivery", changed);
        l.no("none", &verify);
    }
    l.write("delivery", receipt);
    fs::write(l.root.path().join("mirror"), b"replacement").unwrap();
    l.no("none", &verify);
    let mut review = verify;
    review[0] = "review";
    l.no("buyer", &review);
    assert_eq!(l.x("buyer", &["inbox"])["orders"][0]["state"], "authorized");
}

#[test]
fn provider_budget_limits_actual_pinned_bytes() {
    let l = Lab::new();
    let pin = l.web();
    l.x(
        "worker",
        &[
            "import",
            "proposal",
            "--trust",
            "trust",
            "--pin",
            &pin,
            "--at",
            "101",
            "--max-input-bytes",
            "9666",
            "--min-quote-sat",
            "10",
        ],
    );
    l.write(
        "agreement",
        l.x(
            "worker",
            &["agree", "--pin", &pin, "--trust", "trust", "--at", "102"],
        ),
    );
    l.write(
        "auth",
        l.x(
            "buyer",
            &[
                "authorize",
                "agreement",
                "--pin",
                &pin,
                "--trust",
                "trust",
                "--at",
                "103",
            ],
        ),
    );
    l.x(
        "worker",
        &[
            "accept", "auth", "--pin", &pin, "--trust", "trust", "--at", "104",
        ],
    );
    l.no(
        "worker",
        &[
            "deliver",
            "--evidence",
            ".",
            "--pin",
            &pin,
            "--trust",
            "trust",
            "--at",
            "105",
        ],
    );
    assert_eq!(
        l.x("worker", &["inbox"])["orders"][0]["state"],
        "indeterminate"
    );
}

impl Lab {
    fn dashboard(&self, role: &str, input: &str) -> String {
        use std::{io::Write, process::Stdio};
        let mut child = self
            .cmd(role)
            .args(["dashboard", "--trust", "trust"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        let result = child.wait_with_output().unwrap();
        assert!(result.status.success(), "{result:?}");
        String::from_utf8(result.stdout).unwrap()
    }
}
#[test]
fn inbox_distinguishes_absent_empty_unverified_and_proposed() {
    let l = Lab::new();
    l.propose();
    let absent = l.dashboard("none", "i\n1\nmissing\n105\n0\n");
    assert!(absent.contains("records unavailable") && absent.contains("Unverified message"));
    assert!(!absent.contains("No local orders"));
    let text = l.dashboard("worker", "5\nfeed\n100\ni\n1\nproposal\n105\n0\n");
    assert!(
        text.contains("No local orders")
            && text.contains("No settlement records")
            && text.contains("Proposed web at 12 sat")
    );
    assert!(text.contains("Authenticated \"proposed\"") && text.contains("graph_verified"));
    assert_eq!(l.x("worker", &["inbox"])["tick"], 1);
}
#[test]
fn inbox_import_requires_approval_and_explicit_confirmation() {
    let l = Lab::new();
    let pin = l.propose();
    let prefix = format!("I\n2\nproposal\n101\n{pin}\n10\n1024\n");
    l.dashboard("worker", &format!("{prefix}import"));
    assert_eq!(l.x("worker", &["inbox"])["tick"], 1);
    let text = l.dashboard("worker", &format!("{prefix}import\ni\n0\n0\n"));
    assert!(text.contains("Admitted locally") && text.contains("web  admitted"));
    assert_eq!(l.x("worker", &["inbox"])["tick"], 2);
}

#[test]
fn inbox_review_and_export_do_not_overwrite_or_accept_new_work() {
    let l = Lab::new();
    let pin = l.completed();
    let review = format!("i\n3\ndelivery\n210\n{pin}\n.\n");
    l.dashboard("buyer", &format!("{review}no\n0\n"));
    assert_eq!(l.x("buyer", &["inbox"])["orders"][0]["state"], "authorized");
    let text = l.dashboard(
        "buyer",
        &format!("{review}review\ni\n4\n{pin}\ncopy.json\nexport\n0\n"),
    );
    assert!(
        text.contains("local review recorded = true") && text.contains("Message exported locally")
    );
    assert_eq!(l.read("copy.json"), l.read("delivery"));
    l.write("existing", json!("unchanged"));
    for name in ["existing", "buyer/unsafe"] {
        let text = l.dashboard("buyer", &format!("i\n4\n{pin}\n{name}\nexport\n0\n"));
        assert!(text.contains("Export failed"));
    }
    assert_eq!(l.read("existing"), "unchanged");
    assert!(!l.root.path().join("buyer/unsafe").exists());
}

#[test]
fn graph_records_distinct_attempt_and_completion_links() {
    let l = Lab::new();
    let pin = l.completed();
    let graph = l.ok("worker", &["service", "graph"]);
    let receipt = l.read("delivery");
    let claim = &receipt["delivery"]["claim"];
    let edges = graph["edges"].as_array().unwrap();
    let attempt = &edges[claim["attempt_tick"].as_u64().unwrap() as usize - 1];
    assert_eq!(attempt["node"], claim["attempt_head"]);
    assert_eq!(attempt["state"], "indeterminate");
    assert_eq!(attempt["request"], pin);
    assert!(attempt["report"].is_null());
    let end = edges.last().unwrap();
    assert_eq!(end["state"], "completed");
    assert_eq!(end["report"], claim["report"]);
    assert!(graph["clock"].is_null());
}

#[test]
fn changed_role_policy_blocks_dispatch_before_attempt() {
    let l = Lab::new();
    let pin = l.web();
    l.accept(&pin);
    let mut t = l.read("trust");
    t["providers"] = json!([]);
    l.write("trust", t);
    l.no(
        "worker",
        &[
            "deliver",
            "--pin",
            &pin,
            "--trust",
            "trust",
            "--at",
            "105",
            "--evidence",
            ".",
        ],
    );
    assert_eq!(l.x("worker", &["inbox"])["orders"][0]["state"], "accepted");
}

impl Lab {
    fn customer() -> Self {
        let l = Self::new();
        l.web_inputs();
        let now = seconds();
        let mut ad = l.read("ad");
        ad["entry"]["expires_at"] = json!(now + 7200);
        l.write("ad", ad);
        l.write(
            "signed",
            l.ok(
                "worker",
                &[
                    "service",
                    "sign-listing",
                    "ad",
                    "--issued-at",
                    &now.to_string(),
                ],
            ),
        );
        l
    }
    fn request(&self) -> String {
        let text = self.dashboard("buyer", PREPARE);
        assert!(text.contains("Prepared proposal.json"), "{text}");
        self.read("request-folder/proposal.json")["pin"]
            .as_str()
            .unwrap()
            .to_owned()
    }
}
const PREPARE: &str =
    "C\n1\nsigned\n15\n30\n2\napproved\norigin\nmirror\npolicies\nrequest-folder\nprepare\n0\n";
fn seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[test]
fn customer_cancellation_never_creates_an_order() {
    let l = Lab::customer();
    for line in [
        PREPARE.replace("approved\n", "no\n"),
        PREPARE.replace("prepare\n0\n", "cancel\n0\n"),
        PREPARE.replace("prepare\n0\n", "prepare"),
    ] {
        l.dashboard("buyer", &line);
        assert_eq!(l.x("buyer", &["inbox"])["tick"], 1);
        assert!(!l.root.path().join("request-folder").exists());
    }
    let pin = l.request();
    l.x(
        "buyer",
        &["cancel", "--pin", &pin, "--at", &seconds().to_string()],
    );
    assert_eq!(l.x("buyer", &["inbox"])["orders"][0]["state"], "cancelled");
}

#[test]
fn customer_invalid_terms_and_incomplete_inputs_fail_closed() {
    let l = Lab::customer();
    for (old, new) in [
        ("15\n", "11\n"),
        ("15\n", "-1\n"),
        ("30\n", "0\n"),
        ("30\n", "121\n"),
        ("2\napproved", "3\napproved"),
        ("mirror\n", "missing\n"),
        ("mirror\n", "origin\n"),
        ("policies\n", "trust\n"),
        ("request-folder", "buyer/blocked"),
        ("request-folder", "worker"),
    ] {
        let input = PREPARE.replace(old, new);
        let text = l.dashboard("buyer", &input);
        assert!(!text.contains("Prepared proposal.json"), "{text}");
        assert_eq!(l.x("buyer", &["inbox"])["tick"], 1);
        assert!(!l.root.path().join("request-folder").exists());
    }
    assert!(!l.root.path().join("buyer/blocked").exists());
}

#[test]
fn publication_rule_is_part_of_the_approved_order() {
    let l = Lab::customer();
    let text = l.dashboard("buyer", &PREPARE.replace("2\napproved", "1\napproved"));
    assert!(text.contains("Either outcome qualifies"));
    let mut proposal = l.read("request-folder/proposal.json");
    assert_eq!(proposal["order"]["publication"], "compare_bodies");
    assert_eq!(proposal["order"]["quote_sat"], 12);
    assert_eq!(proposal["order"]["max_quote_sat"], 15);
    assert!(proposal["authorization"].is_null() && proposal["agreement"].is_null());
    proposal["order"]["publication"] = json!("require_equal_bodies");
    l.write("proposal", proposal);
    l.no("none", INSPECT);
    assert_eq!(l.x("worker", &["inbox"])["orders"], json!([]));
}

#[test]
fn customer_offline_handoff_recovers_and_summarizes_only_verified_delivery() {
    let l = Lab::customer();
    let pin = l.request();
    let p = l.read("request-folder/proposal.json");
    assert_eq!(p["order"]["publication"], "require_equal_bodies");
    assert_eq!(l.x("buyer", &["export", "--pin", &pin]), p);
    let at = seconds().to_string();
    let args = ["--pin", &pin, "--at", &at, "--trust", "trust"];
    let step = |role: &str, cmd: &[&str]| l.x(role, &[cmd, &args[..]].concat());
    step(
        "worker",
        &[
            "import",
            "request-folder/proposal.json",
            "--max-input-bytes",
            "10000",
            "--min-quote-sat",
            "10",
        ],
    );
    l.write("agreement", step("worker", &["agree"]));
    l.write("auth", step("buyer", &["authorize", "agreement"]));
    step("worker", &["accept", "auth"]);
    step(
        "worker",
        &["deliver", "--evidence", "request-folder/evidence"],
    );
    l.write("delivery", l.x("worker", &["export", "--pin", &pin]));
    let read = "C\n2\ndelivery\nrequest-folder/order.pin\n.\nreplay\n0\n";
    let text = l.dashboard("none", read);
    assert!(
        text.contains("match byte for byte")
            && text.contains("Recorded URLs are different")
            && text.contains("live page"),
        "{text}"
    );
    let replay = step("none", &["verify", "delivery", "--evidence", "."]);
    assert_eq!(replay["native_report"]["graph_verified"], true);
    assert_eq!(
        replay["report"],
        l.read("delivery")["delivery"]["claim"]["report"]
    );
    assert_eq!(replay["earned_sat"], 0);
    assert_eq!(
        step("buyer", &["review", "delivery", "--evidence", "."])["local_review"]["state"],
        "reviewed"
    );
    fs::write(l.root.path().join("origin"), b"incomplete").unwrap();
    let bad = l.dashboard("none", read);
    assert!(bad.contains("Unverified delivery") && !bad.contains("Criterion met"));
}

#[test]
fn valid_different_content_qualifies_only_for_report_only_rule() {
    use ailee_verify::crypto::sha256_hex;
    let l = Lab::customer();
    let mut snapshot: Value =
        serde_json::from_str(include_str!("fixtures/web-graph-v1/mirror-snapshot.json")).unwrap();
    let obs = &mut snapshot["observation"];
    let digest = sha256_hex(b"different");
    obs["body_sha256"] = json!(digest);
    obs["body_bytes"] = json!(9);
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
    let typed = fields
        .iter()
        .map(|k| format!("\"{k}\":{}", obs[k]))
        .collect::<Vec<_>>()
        .join(",");
    snapshot["observation_sha256"] = json!(sha256_hex(
        format!("ailee-web-observation/1\0{{{typed}}}").as_bytes()
    ));
    snapshot["body_base64"] = json!("ZGlmZmVyZW50");
    l.write("changed", snapshot);
    l.write(
        "computation",
        l.ok(
            "none",
            &[
                "compute-web",
                "--snapshot",
                "changed",
                "--chunk-bytes",
                "256",
            ],
        ),
    );
    let package = l.ok(
        "none",
        &[
            "export-web-package",
            "--snapshot",
            "changed",
            "--receipt",
            "computation",
            "--chunk-bytes",
            "256",
            "--output",
            "different",
        ],
    );
    let mut policies = l.read("policies");
    assert_eq!(policies["nodes"][0]["id"], "mirror");
    policies["nodes"][0]["policy"]["expected_sha256"] = json!(digest);
    policies["nodes"][0]["policy"]["expected_package_sha256"] = package["package_sha256"].clone();
    l.write("policies", policies);
    let ask = PREPARE.replace("mirror\n", "different\n");
    assert!(l.dashboard("buyer", &ask).contains("No request signed"));
    assert_eq!(l.x("buyer", &["inbox"])["tick"], 1);
    assert!(l
        .dashboard("buyer", &ask.replace("2\napproved", "1\napproved"))
        .contains("Prepared proposal.json"));
    let p = l.read("request-folder/proposal.json");
    let at = seconds().to_string();
    let args = [
        "--pin",
        p["pin"].as_str().unwrap(),
        "--at",
        &at,
        "--trust",
        "trust",
    ];
    let step = |role: &str, cmd: &[&str]| l.x(role, &[cmd, &args[..]].concat());
    step(
        "worker",
        &[
            "import",
            "request-folder/proposal.json",
            "--max-input-bytes",
            "12000",
            "--min-quote-sat",
            "10",
        ],
    );
    l.write("agreement", step("worker", &["agree"]));
    l.write("auth", step("buyer", &["authorize", "agreement"]));
    step("worker", &["accept", "auth"]);
    l.write(
        "delivery",
        step(
            "worker",
            &["deliver", "--evidence", "request-folder/evidence"],
        ),
    );
    let report = step(
        "none",
        &[
            "verify",
            "delivery",
            "--evidence",
            "request-folder/evidence",
        ],
    );
    assert_eq!(report["native_report"]["links"][0]["same_body"], false);
    assert!(report["publication_summary"]
        .as_str()
        .unwrap()
        .contains("response bodies differ."));
}

#[test]
fn inbox_cancellation_after_file_and_bad_policy_stop_before_later_questions() {
    let l = Lab::new();
    let pin = l.propose();
    for (input, later) in [
        ("0\n".to_owned(), "Independently retained order pin"),
        ("101\nCancel\n".to_owned(), "Local minimum quote"),
        (format!("101\n{pin}\ninvalid\n"), "Total evidence byte limit"),
        (format!("101\n{pin}\n10\n0\n"), "Type import"),
        (format!("101\n{pin}\n10\n1024\n0\n"), "Admitted locally"),
    ] {
        let text=l.dashboard("worker",&format!("i\n2\nproposal\n{input}0\n"));
        assert!(!text.contains(later));
        assert_eq!(l.x("worker", &["inbox"])["tick"],1);
    }
}
