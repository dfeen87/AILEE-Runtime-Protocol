use serde_json::{json, Value};
use std::{
    path::PathBuf,
    process::{Command, Output},
};

fn fixture(path: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(path)
}
fn cli() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_ailee-verify"));
    c.env_clear().env("PATH", "");
    c
}
fn custody_args() -> Vec<String> {
    let mut args = vec![
        "verify-custody-transitions".into(),
        "--evidence".into(),
        fixture("transitions-v1/evidence.json")
            .to_string_lossy()
            .into_owned(),
    ];
    let pins: Value =
        serde_json::from_str(include_str!("fixtures/transitions-v1/pins.json")).unwrap();
    for (k, v) in pins.as_object().unwrap() {
        args.push(format!("--{}", k.replace('_', "-")));
        args.push(
            v.as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| v.to_string()),
        );
    }
    args
}
fn query(sql: &str, args: &[String]) -> Output {
    cli()
        .args(["query", "--sql", sql, "--"])
        .args(args)
        .output()
        .unwrap()
}
fn accepted(o: Output) -> Value {
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    serde_json::from_slice(&o.stdout).unwrap()
}
fn rejected(o: Output) {
    assert!(
        !o.status.success(),
        "unexpected query success: {}",
        String::from_utf8_lossy(&o.stdout)
    );
    assert!(o.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("ERR_"),
        "{:?}",
        o
    );
}

#[test]
fn query_replays_then_projects_exact_generations() {
    let args = custody_args();
    let old = accepted(cli().args(&args).output().unwrap());
    let out = accepted(query("SELECT seq, peer_generation, generation_changed, attempts_consumed FROM custody_transitions ORDER BY seq", &args));
    assert_eq!(out["verification"], old);
    assert_eq!(
        out["rows"],
        json!([
            [1, 2, null, 0],
            [2, 2, 0, 0],
            [3, 3, 1, 0],
            [4, 4, 1, 0],
            [5, 4, 0, 0],
            [6, 4, 0, 1],
            [7, 4, 0, 2],
            [8, 4, 0, 2],
            [9, 4, 0, 2],
            [10, 4, 0, 2],
            [11, 4, 0, 2]
        ])
    );
    assert_eq!(out["operational_authority"], false);
    assert_eq!(out["query_result_is_derived_not_proof"], true);
}

#[test]
fn predicates_aggregates_and_join_preserve_null_and_false() {
    let args = custody_args();
    let out = accepted(query("SELECT count(*), max(attempts_consumed), max(accepted_version) FROM custody_transitions WHERE generation_changed = 1", &args));
    assert_eq!(out["rows"], json!([[2, 0, 0]]));
    let out = accepted(query("SELECT value_type,value,value_json FROM verification_fields WHERE path='/operational_authority'", &args));
    assert_eq!(out["rows"], json!([["boolean", 0, "false"]]));
    let out = accepted(query("SELECT count(*) FROM anchors", &args));
    assert_eq!(out["rows"], json!([[0]]));
    let out = accepted(query("SELECT t.seq, f.value FROM custody_transitions t JOIN verification_fields f ON f.path='/transition_semantics_verified' WHERE t.seq=11", &args));
    assert_eq!(out["rows"], json!([[11, 1]]));
}

#[test]
fn invalid_target_or_modified_evidence_never_returns_rows() {
    let mut args = custody_args();
    let index = args.iter().position(|s| s == "--target-sha256").unwrap();
    args[index + 1] = "a".repeat(64);
    rejected(query("SELECT 1", &args));
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("altered.json");
    let mut evidence: Value =
        serde_json::from_str(include_str!("fixtures/transitions-v1/evidence.json")).unwrap();
    evidence["receipts"][5]["record"]["attempts_consumed"] = json!(8);
    std::fs::write(&f, evidence.to_string()).unwrap();
    let mut args = custody_args();
    args[2] = f.to_string_lossy().into_owned();
    rejected(query("SELECT * FROM custody_transitions", &args));
}

#[test]
fn sql_writes_attachment_and_unsafe_functions_are_denied() {
    let args = custody_args();
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("forbidden.db");
    for sql in [
        "DELETE FROM custody_transitions",
        "DROP TABLE custody_transitions",
        "UPDATE custody_transitions SET peer_generation=99",
        "INSERT INTO custody_transitions(seq) VALUES(99)",
        "PRAGMA query_only=OFF",
        "SELECT * FROM sqlite_master",
        "SELECT * FROM pragma_database_list",
        "SELECT load_extension('x')",
        "SELECT readfile('/etc/passwd')",
        "SELECT random()",
        "SELECT datetime('now')",
        "SELECT 1; SELECT 2",
        "SELECT 1; DELETE FROM custody_transitions",
        "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c) SELECT * FROM c",
        "SELECT ?1",
        "CREATE VIRTUAL TABLE x USING fts5(value)",
        "BEGIN",
        "EXPLAIN SELECT * FROM custody_transitions",
        "SELECT x'41'",
    ] {
        rejected(query(sql, &args));
    }
    rejected(query(
        &format!("ATTACH DATABASE '{}' AS bad", path.display()),
        &args,
    ));
    rejected(query(&format!("VACUUM INTO '{}'", path.display()), &args));
    assert!(!path.exists());
}

#[test]
fn sql_limits_abort_without_partial_rows() {
    let args = custody_args();
    rejected(query(&" ".repeat(8193), &args));
    rejected(query(
        "SELECT a.seq FROM custody_transitions a, custody_transitions b, custody_transitions c",
        &args,
    ));
    rejected(query("SELECT count(*) FROM custody_transitions a, custody_transitions b, custody_transitions c, custody_transitions d, custody_transitions e, custody_transitions f, custody_transitions g", &args));
    rejected(query(&format!("SELECT {}", vec!["1"; 65].join(",")), &args));
    rejected(query(&"SELECT 1;".repeat(500), &args));
}

#[test]
fn unsupported_source_cannot_write_or_recurse() {
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("output");
    rejected(query(
        "SELECT 1",
        &[
            "conformance".into(),
            "--output".into(),
            path.to_string_lossy().into(),
        ],
    ));
    rejected(query("SELECT 1", &["query".into()]));
    assert!(!path.exists());
}

#[test]
fn anchor_pair_projection_retains_conditional_order_and_non_finality() {
    let args = vec![
        "verify-bridge-pair-anchors".into(),
        "--a-attachment".into(),
        fixture("bridge-regtest-v1/requalified-a.json")
            .to_string_lossy()
            .into(),
        "--a-commitment".into(),
        "0e4a987cf84fc686040405134c65768dac73c5624ea5a7919e63f23ae2f1a536".into(),
        "--b-attachment".into(),
        fixture("bridge-regtest-v1/requalified-b.json")
            .to_string_lossy()
            .into(),
        "--b-commitment".into(),
        "7d7ea8a0a6c28c05de04735a934ef3d7d196472622b0745c8a729038ea17700e".into(),
        "--tip".into(),
        fixture("bridge-regtest-v1/requalified-tip.json")
            .to_string_lossy()
            .into(),
        "--tip-sha256".into(),
        "6fefbd35d7fc440ce86fedb1ba8926bb6c81fc0ccac1d3ae1b52b1827905f2cd".into(),
        "--minimum-confirmations".into(),
        "3".into(),
    ];
    let out = accepted(query("SELECT label,network,confirmations,confirmation_qualified,mainnet_anchored,bitcoin_finality_verified FROM anchors ORDER BY label", &args));
    assert_eq!(
        out["rows"],
        json!([["a", "regtest", 6, 1, 0, 0], ["b", "regtest", 3, 1, 0, 0]])
    );
    assert_eq!(out["verification"]["execution_order_verified"], false);
}

#[test]
fn sql_aliases_do_not_become_verification_claims() {
    let out = accepted(query(
        "SELECT 1 AS bitcoin_finality_verified, 1 AS operational_authority",
        &custody_args(),
    ));
    assert_eq!(out["rows"], json!([[1, 1]]));
    assert_eq!(out["verification"]["bitcoin_finality_verified"], false);
    assert_eq!(out["operational_authority"], false);
    assert_eq!(out["query_result_is_derived_not_proof"], true);
}

#[test]
fn interchange_query_replays_but_does_not_claim_historical_execution() {
    let args = vec![
        "verify-history-interchange".into(),
        "--package".into(),
        fixture("interchange-v1/catalog-two.cbor")
            .to_string_lossy()
            .into(),
        "--history-id".into(),
        "a1b2c3d4e5f60718293a4b5c6d7e8f90".into(),
        "--trust".into(),
        fixture("interchange-v1/catalog-trust.cbor")
            .to_string_lossy()
            .into(),
        "--trust-sha256".into(),
        "52a5a3744d69f4837263884622e62e52e0400db5fea9ecea7d54d44385909f94".into(),
    ];
    let out = accepted(query("SELECT history_id,record_count,replay_verified,historical_execution_verified,operational_authority FROM execution_histories", &args));
    assert_eq!(
        out["rows"],
        json!([["a1b2c3d4e5f60718293a4b5c6d7e8f90", 2, 1, 0, 0]])
    );
    let mut args = args;
    args[2] = fixture("interchange-v1/signed-false-output.cbor")
        .to_string_lossy()
        .into();
    rejected(query("SELECT 1", &args));
}

#[test]
fn review_parser_and_cte_budgets_apply_before_stepping() {
    let args = custody_args();
    rejected(query(
        &format!("SELECT {}1{}", "(".repeat(350), ")".repeat(350)),
        &args,
    ));
    // The SQLite budget counts expanded CTEs. Unused declarations do not consume it.
    let names = (1..20)
        .map(|i| format!("q{i} AS (SELECT x FROM q{})", i - 1))
        .collect::<Vec<_>>();
    rejected(query(
        &format!(
            "WITH q0 AS (SELECT 0 x), {} SELECT * FROM q19",
            names.join(",")
        ),
        &args,
    ));
    for sql in [
        "SELECT count(*) FROM main.sqlite_schema",
        "SELECT count(*) FROM temp.sqlite_master",
        "SELECT * FROM pragma_table_info('anchors')",
        "SELECT sql FROM sqlite_temp_schema",
        "SELECT writefile('forbidden','x')",
        "SELECT 1; /* tail */ PRAGMA database_list",
        "WITH q AS (SELECT * FROM sqlite_master) SELECT * FROM q",
    ] {
        rejected(query(sql, &args));
    }
}
#[test]
fn review_query_errors_cannot_emit_raw_terminal_sequences() {
    let output = query(
        "SELECT \"\u{1b}[31m\u{202e}\" FROM custody_transitions",
        &custody_args(),
    );
    assert!(!output.status.success());
    let message = String::from_utf8(output.stderr).unwrap();
    assert!(!message.contains(['\u{1b}', '\u{202e}']));
}

#[test]
fn review_one_line_diagnostics_and_safe_usage_errors() {
    let output = query("SELECT \"\nFAKE\"", &custody_args());
    assert!(!output.status.success());
    assert_eq!(String::from_utf8(output.stderr).unwrap().lines().count(), 1);
    let o = cli()
        .args(["explore", "--bad\u{1b}[31m\u{202e}"])
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(!String::from_utf8(o.stderr)
        .unwrap()
        .contains(['\u{1b}', '\u{202e}']));
}
