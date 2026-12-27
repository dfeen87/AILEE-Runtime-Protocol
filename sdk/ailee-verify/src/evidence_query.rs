//! Research-only query projection. No user-selected database, file or extension
//! is opened by SQLite; only in-memory rows from native verification or explicit observation.
use ailee_verify::error::{need, Result, VerifyError};
use rusqlite::{
    config::DbConfig,
    fallible_iterator::FallibleIterator,
    hooks::{AuthAction, AuthContext, Authorization},
    limits::Limit,
    params,
    types::{Value as SqlValue, ValueRef},
    Batch, Connection,
};
use serde_json::{json, Value};
use std::time::{Duration, Instant};

const MAX_SQL: usize = 8192;
const MAX_ROWS: usize = 1000;
const MAX_FIELDS: usize = 4096;
const MAX_VALUE: usize = 65536;
const MAX_OUTPUT: usize = 1048576;
const ERR: &str = "ERR_EVIDENCE_QUERY";
fn db_err(e: rusqlite::Error) -> VerifyError {
    VerifyError::new(ERR, e.to_string())
}

pub fn validate_sql(sql: &str) -> Result<()> {
    need(
        !sql.trim().is_empty() && sql.len() <= MAX_SQL && !sql.contains('\0'),
        ERR,
        "SQL must be nonempty, NUL-free and at most 8192 bytes",
    )
}

fn sql_value(v: &Value) -> SqlValue {
    match v {
        Value::Null => SqlValue::Null,
        Value::Bool(b) => SqlValue::Integer(i64::from(*b)),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                SqlValue::Integer(i)
            } else if n.is_u64() {
                // SQLite cannot represent unsigned integers above i64::MAX exactly.
                SqlValue::Text(n.to_string())
            } else {
                SqlValue::Real(n.as_f64().expect("JSON finite number"))
            }
        }
        Value::String(s) => SqlValue::Text(s.clone()),
        _ => SqlValue::Text(v.to_string()),
    }
}

#[derive(Clone, Copy)]
enum Projection {
    Native,
    Observation,
    Computation,
}
fn flatten(
    db: &Connection,
    v: &Value,
    path: &str,
    count: &mut usize,
    projection: Projection,
) -> Result<()> {
    match v {
        Value::Object(m) if !m.is_empty() => {
            for (key, child) in m {
                let p = format!("{}/{}", path, key.replace('~', "~0").replace('/', "~1"));
                flatten(db, child, &p, count, projection)?;
            }
        }
        Value::Array(a) if !a.is_empty() => {
            for (i, child) in a.iter().enumerate() {
                flatten(db, child, &format!("{path}/{i}"), count, projection)?;
            }
        }
        _ => {
            *count += 1;
            let raw = v.to_string();
            need(
                *count <= MAX_FIELDS && path.len() <= 1024 && raw.len() <= MAX_VALUE,
                ERR,
                "verified report exceeds projection budget",
            )?;
            let kind = match v {
                Value::Null => "null",
                Value::Bool(_) => "boolean",
                Value::Number(n) if n.as_i64().is_some() => "integer",
                Value::Number(n) if n.is_u64() => "unsigned_integer_text",
                Value::Number(_) => "real",
                Value::String(_) => "text",
                Value::Array(_) => "empty_array",
                Value::Object(_) => "empty_object",
            };
            db.execute(
                match projection {
                    Projection::Observation => "INSERT INTO observation_fields VALUES (?,?,?,?)",
                    Projection::Computation => "INSERT INTO computation_fields VALUES (?,?,?,?)",
                    Projection::Native => "INSERT INTO verification_fields VALUES (?,?,?,?)",
                },
                params![path, kind, sql_value(v), raw],
            )
            .map_err(db_err)?;
        }
    }
    Ok(())
}

fn auth(ctx: AuthContext<'_>) -> Authorization {
    use AuthAction::*;
    let allow = match ctx.action {
        Select => true,
        Read {
            table_name,
            column_name,
        } => {
            (ctx.database_name == Some("main") ||
            // SQLite's synthetic table reference for COUNT(*) has no database name.
            (ctx.database_name.is_none() && column_name.is_empty()))
                && matches!(
                    table_name,
                    "verification_fields"
                        | "custody_transitions"
                        | "anchors"
                        | "execution_histories"
                        | "observation_fields"
                        | "web_evidence"
                        | "computation_fields"
                        | "web_computations"
                        | "byte_histogram"
                        | "web_graph_nodes"
                        | "web_graph_links"
                        | "ignite_beacons"
                        | "ignite_links"
                )
        }
        Function { function_name } => matches!(
            function_name,
            "count"
                | "sum"
                | "avg"
                | "total"
                | "min"
                | "max"
                | "abs"
                | "round"
                | "coalesce"
                | "ifnull"
                | "nullif"
                | "length"
                | "lower"
                | "upper"
                | "substr"
                | "substring"
                | "trim"
                | "ltrim"
                | "rtrim"
                | "typeof"
                | "like"
                | "glob"
        ),
        // No attachment, pragma, transactions, recursive CTEs, extension or
        // virtual-table access, side effects, arbitrary functions, or schema reads.
        _ => false,
    };
    if allow {
        Authorization::Allow
    } else {
        Authorization::Deny
    }
}

fn project_anchor(db: &Connection, report: &Value, label: &str) -> Result<()> {
    let field = |name: &str| sql_value(&report[name]);
    let commitment = report
        .get("commitment")
        .unwrap_or(&report["commitment_hex"]);
    let tip = report
        .get("tip_hash")
        .unwrap_or(&report["trusted_tip_hash"]);
    db.execute(
        "INSERT INTO anchors VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
        params![
            label,
            field("network"),
            sql_value(commitment),
            field("txid"),
            field("anchor_block_hash"),
            sql_value(tip),
            field("anchor_height"),
            field("confirmations"),
            field("confirmation_qualified"),
            field("mainnet_anchored"),
            field("status"),
            field("bitcoin_finality_verified"),
            0_i64
        ],
    )
    .map_err(db_err)?;
    Ok(())
}

fn project_web(db: &Connection, report: &Value, role: &str) -> Result<()> {
    let o = |name: &str| sql_value(&report["observation"][name]);
    let v = |name: &str| sql_value(&report[name]);
    db.execute(
        "INSERT INTO web_evidence VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        params![
            role,
            o("url"),
            o("observed_at_unix_seconds"),
            o("remote_ip"),
            o("status_code"),
            o("media_type"),
            o("body_bytes"),
            o("body_sha256"),
            o("tls_leaf_certificate_sha256"),
            o("redirect_not_followed"),
            v("observation_sha256"),
            v("assessment"),
            v("live_https_peer_authenticated"),
            v("independent_content_digest_matched"),
            v("historical_capture_authenticated"),
            v("publisher_claims_verified"),
            v("bitcoin_anchor_verified"),
            v("operational_authority"),
        ],
    )
    .map_err(db_err)?;
    Ok(())
}

// Graph reports are constructed in-process. Invalid members have only
// expected identity and a refusal. Absent facts remain SQL NULL.
fn project_graph(db: &Connection, report: &Value) -> Result<()> {
    for node in report["nodes"]
        .as_array()
        .ok_or_else(|| VerifyError::new(ERR, "invalid graph nodes"))?
    {
        let v = |name: &str| sql_value(&node[name]);
        db.execute(
            "INSERT INTO web_graph_nodes VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            params![
                v("id"),
                v("expected_package_sha256"),
                v("package_sha256"),
                v("package_verified"),
                v("status"),
                v("error_code"),
                v("url"),
                v("observation_assessment"),
                v("observation_sha256"),
                v("body_sha256"),
                v("body_bytes"),
                v("independent_content_digest_matched"),
                v("live_https_peer_authenticated"),
                v("receipt_sha256"),
                v("workload"),
                v("chunk_bytes"),
                v("receipt_replay_verified"),
                v("anchor_target"),
                v("anchor_digest"),
                v("anchor_assessment"),
                v("digest_binding_verified"),
                v("mainnet_anchored"),
                v("operational_authority")
            ],
        )
        .map_err(db_err)?;
    }
    for edge in report["links"]
        .as_array()
        .ok_or_else(|| VerifyError::new(ERR, "invalid graph links"))?
    {
        let v = |name: &str| sql_value(&edge[name]);
        db.execute(
            "INSERT INTO web_graph_links VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            params![
                v("link_sha256"),
                v("left_id"),
                v("right_id"),
                v("left_package_sha256"),
                v("right_package_sha256"),
                v("link_verified"),
                v("status"),
                v("same_url"),
                v("same_body"),
                v("same_observation"),
                v("same_receipt"),
                v("bitcoin_anchor_verified"),
                v("operational_authority")
            ],
        )
        .map_err(db_err)?;
    }
    Ok(())
}

fn project_ignite(db: &Connection, report: &Value) -> Result<()> {
    project_graph(db, &report["web_graph_report"])?;
    for node in report["ordered_beacons"]
        .as_array()
        .ok_or_else(|| VerifyError::new(ERR, "missing beacons"))?
    {
        let r = &node["record"];
        let c = &r["context"];
        db.execute(
            "INSERT INTO ignite_beacons VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            params![
                sql_value(&node["record_sha256"]),
                sql_value(&c["repository"]),
                sql_value(&c["commit"]),
                sql_value(&c["run_number"]),
                sql_value(&c["run_id"]),
                sql_value(&c["attempt"]),
                sql_value(&c["predecessor_sha256"]),
                sql_value(&node["synthetic"]),
                sql_value(&node["pinned_publisher_signature_verified"]),
                sql_value(&r["ticks"]),
                sql_value(&r["epochs"]),
                sql_value(&r["mutations_rejected"]),
                sql_value(&r["regtest_passed"]),
                sql_value(&r["heartbeat_sha256"]),
                sql_value(&r["qualification_sha256"]),
                sql_value(&node["test_truth_verified"])
            ],
        )
        .map_err(db_err)?;
    }
    for e in report["links"]
        .as_array()
        .ok_or_else(|| VerifyError::new(ERR, "missing links"))?
    {
        db.execute(
            "INSERT INTO ignite_links VALUES (?,?,?,?,?)",
            params![
                sql_value(&e["link_sha256"]),
                sql_value(&e["relation"]),
                sql_value(&e["source_record_sha256"]),
                sql_value(&e["target_sha256"]),
                sql_value(&e["web_node"])
            ],
        )
        .map_err(db_err)?;
    }
    Ok(())
}

pub fn query(source: &str, report: Value, custody: Vec<Value>, sql: &str) -> Result<Value> {
    validate_sql(sql)?;
    need(
        report.is_object() && report.to_string().len() <= MAX_OUTPUT,
        ERR,
        "verified report too large or not an object",
    )?;
    let mut db = Connection::open_in_memory().map_err(db_err)?;
    for (setting, value) in [
        (DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true),
        (DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false),
        (DbConfig::SQLITE_DBCONFIG_DQS_DML, false),
        (DbConfig::SQLITE_DBCONFIG_DQS_DDL, false),
        (DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER, false),
        (DbConfig::SQLITE_DBCONFIG_ENABLE_VIEW, false),
    ] {
        need(
            db.set_db_config(setting, value).map_err(db_err)? == value,
            ERR,
            "SQLite configuration not enforced",
        )?;
    }
    // The CLI owns this SQLite process. Limit SQLite heap globally (including
    // intermediate sorts); this is not an OS process-memory guarantee.
    let heap: i64 = db
        .query_row("PRAGMA hard_heap_limit=33554432", [], |r| r.get(0))
        .map_err(db_err)?;
    need(
        heap > 0 && heap <= 33554432,
        ERR,
        "SQLite heap limit not enforced",
    )?;
    db.execute_batch("PRAGMA temp_store=MEMORY;
        CREATE TABLE verification_fields(path TEXT PRIMARY KEY, value_type TEXT NOT NULL, value, value_json TEXT NOT NULL);
        CREATE TABLE observation_fields(path TEXT PRIMARY KEY, value_type TEXT NOT NULL, value, value_json TEXT NOT NULL);
        CREATE TABLE computation_fields(path TEXT PRIMARY KEY, value_type TEXT NOT NULL, value, value_json TEXT NOT NULL);
        CREATE TABLE web_computations(receipt_sha256 TEXT PRIMARY KEY, request_sha256 TEXT, workload TEXT,
            policy_sha256 TEXT, body_sha256 TEXT, body_bytes INTEGER, chunk_bytes INTEGER, chunk_count INTEGER,
            chunk_root_sha256 TEXT, ascii_printable_bytes INTEGER, non_ascii_bytes INTEGER, line_feed_count INTEGER,
            utf8_valid INTEGER, result_sha256 TEXT, local_deterministic_output_matched INTEGER,
            original_remote_execution_verified INTEGER, bitcoin_anchor_verified INTEGER, operational_authority INTEGER);
        CREATE TABLE ignite_beacons(record_sha256 TEXT PRIMARY KEY, repository TEXT, commit_sha TEXT,
            run_number, run_id, attempt, predecessor_sha256 TEXT, synthetic INTEGER,
            pinned_publisher_signature_verified INTEGER, ticks INTEGER, epochs INTEGER, mutations_rejected INTEGER,
            regtest_passed INTEGER, heartbeat_sha256 TEXT, qualification_sha256 TEXT, test_truth_verified INTEGER);
        CREATE TABLE ignite_links(link_sha256 TEXT PRIMARY KEY, relation TEXT, source_record_sha256 TEXT,
            target_sha256 TEXT, web_node TEXT);
        CREATE TABLE web_graph_nodes(node_id TEXT PRIMARY KEY, expected_package_sha256 TEXT,
            package_sha256 TEXT, package_verified INTEGER, status TEXT, error_code TEXT, url TEXT,
            observation_assessment TEXT, observation_sha256 TEXT, body_sha256 TEXT, body_bytes INTEGER,
            independent_content_digest_matched INTEGER, live_https_peer_authenticated INTEGER,
            receipt_sha256 TEXT, workload TEXT, chunk_bytes INTEGER,
            receipt_replay_verified INTEGER, anchor_target TEXT, anchor_digest TEXT, anchor_assessment TEXT,
            digest_binding_verified INTEGER, mainnet_anchored INTEGER, operational_authority INTEGER);
        CREATE TABLE web_graph_links(link_sha256 TEXT PRIMARY KEY, left_id TEXT, right_id TEXT,
            left_package_sha256 TEXT, right_package_sha256 TEXT, link_verified INTEGER, status TEXT,
            same_url INTEGER, same_body INTEGER, same_observation INTEGER, same_receipt INTEGER,
            bitcoin_anchor_verified INTEGER, operational_authority INTEGER);
        CREATE TABLE byte_histogram(byte_value INTEGER PRIMARY KEY, byte_count INTEGER NOT NULL);
        CREATE TABLE web_evidence(observation_role TEXT PRIMARY KEY, url TEXT, observed_at_unix_seconds, remote_ip TEXT,
            status_code INTEGER, media_type TEXT, body_bytes INTEGER, body_sha256 TEXT,
            tls_leaf_certificate_sha256 TEXT, redirect_not_followed INTEGER, observation_sha256 TEXT,
            assessment TEXT, live_https_peer_authenticated INTEGER, independent_content_digest_matched INTEGER,
            historical_capture_authenticated INTEGER, publisher_claims_verified INTEGER,
            bitcoin_anchor_verified INTEGER, operational_authority INTEGER);
        CREATE TABLE custody_transitions(seq INTEGER PRIMARY KEY, transition TEXT, peer_generation INTEGER,
            generation_changed INTEGER, round INTEGER, attempts_consumed INTEGER, accepted_version INTEGER,
            record_digest TEXT, predecessor_digest TEXT, prior_state_sha256 TEXT, new_state_sha256 TEXT,
            transition_semantics_verified INTEGER, operational_authority INTEGER);
        CREATE TABLE anchors(label TEXT PRIMARY KEY, network TEXT, commitment TEXT, txid TEXT,
            anchor_block_hash TEXT, tip_hash TEXT, anchor_height INTEGER, confirmations INTEGER,
            confirmation_qualified INTEGER, mainnet_anchored INTEGER, status TEXT, bitcoin_finality_verified INTEGER,
            operational_authority INTEGER);
        CREATE TABLE execution_histories(history_id TEXT, profile TEXT, assessment TEXT, record_count INTEGER,
            head TEXT, executor_kid TEXT, replay_verified INTEGER, historical_execution_verified INTEGER,
            operational_authority INTEGER);").map_err(db_err)?;
    let web = matches!(
        source,
        "inspect-url" | "inspect-web-snapshot" | "compare-web-snapshots"
    );
    let ignite = source == "verify-ignite-graph";
    let graph = source == "verify-web-graph";
    let package = source == "verify-web-package";
    let computation = matches!(source, "verify-web-computation" | "local-web-computation");
    let projection = if web {
        Projection::Observation
    } else if computation {
        Projection::Computation
    } else {
        Projection::Native
    };
    flatten(&db, &report, "", &mut 0, projection)?;
    if ignite {
        project_ignite(&db, &report)?;
    } else if graph {
        project_graph(&db, &report)?;
    }
    if package {
        let observation = &report["computation_report"]["input_observation_report"];
        flatten(&db, observation, "", &mut 0, Projection::Observation)?;
        project_web(&db, observation, "single")?;
        flatten(
            &db,
            &report["computation_report"],
            "",
            &mut 0,
            Projection::Computation,
        )?;
        if let Some(binding) = report["separate_anchor_assessment"].as_object() {
            project_anchor(
                &db,
                &binding["native_anchor_verification"],
                binding["binding_target"].as_str().unwrap_or("anchor"),
            )?;
        }
    }
    if computation || package {
        let report = if package {
            &report["computation_report"]
        } else {
            &report
        };
        let receipt = &report["receipt"];
        let req = |name: &str| sql_value(&receipt["request"][name]);
        let res = |name: &str| sql_value(&receipt["result"][name]);
        let rc = |name: &str| sql_value(&receipt[name]);
        let v = |name: &str| sql_value(&report[name]);
        db.execute(
            "INSERT INTO web_computations VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            params![
                rc("receipt_sha256"),
                rc("request_sha256"),
                req("workload"),
                req("policy_sha256"),
                req("body_sha256"),
                req("body_bytes"),
                req("chunk_bytes"),
                res("chunk_count"),
                res("chunk_root_sha256"),
                res("ascii_printable_bytes"),
                res("non_ascii_bytes"),
                res("line_feed_count"),
                res("utf8_valid"),
                rc("result_sha256"),
                v("local_deterministic_output_matched"),
                v("original_remote_execution_verified"),
                v("bitcoin_anchor_verified"),
                v("operational_authority")
            ],
        )
        .map_err(db_err)?;
        let histogram = receipt["result"]["byte_histogram"]
            .as_array()
            .ok_or_else(|| VerifyError::new(ERR, "missing evaluated histogram"))?;
        need(histogram.len() == 256, ERR, "invalid evaluated histogram")?;
        for (i, n) in histogram.iter().enumerate() {
            db.execute(
                "INSERT INTO byte_histogram VALUES (?,?)",
                params![i as i64, sql_value(n)],
            )
            .map_err(db_err)?;
        }
    }
    if source == "compare-web-snapshots" {
        project_web(&db, &report["first"], "first")?;
        project_web(&db, &report["second"], "second")?;
    } else if web {
        project_web(&db, &report, "single")?;
    }
    for row in &custody {
        let v = |name: &str| sql_value(&row[name]);
        db.execute(
            "INSERT INTO custody_transitions VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            params![
                v("seq"),
                v("transition"),
                v("peer_generation"),
                v("generation_changed"),
                v("round"),
                v("attempts_consumed"),
                v("accepted_version"),
                v("record_digest"),
                v("predecessor_digest"),
                v("prior_state_sha256"),
                v("new_state_sha256"),
                v("transition_semantics_verified"),
                v("operational_authority")
            ],
        )
        .map_err(db_err)?;
    }
    match source {
        "verify-bitcoin-anchor" | "verify-bridge-anchor" => project_anchor(&db, &report, "anchor")?,
        "verify-bridge-pair-anchors" => {
            project_anchor(&db, &report["a"], "a")?;
            project_anchor(&db, &report["b"], "b")?;
        }
        "verify-execution-replay"
        | "verify-execution-assertions"
        | "verify-operator-history"
        | "verify-history-interchange" => {
            let v = |name: &str| sql_value(&report[name]);
            // Only project a row when the report actually supplies its history ID.
            if report["history_id"].is_string() {
                db.execute(
                    "INSERT INTO execution_histories VALUES (?,?,?,?,?,?,?,?,?)",
                    params![
                        v("history_id"),
                        v("profile"),
                        v("assessment"),
                        v("count"),
                        v("head"),
                        v("executor_kid"),
                        v("replay_verified"),
                        v("historical_execution_verified"),
                        0_i64
                    ],
                )
                .map_err(db_err)?;
            }
        }
        _ => {}
    }
    db.execute_batch("PRAGMA query_only=ON;").map_err(db_err)?;
    for (limit, n) in [
        (Limit::SQLITE_LIMIT_LENGTH, 262144),
        (Limit::SQLITE_LIMIT_SQL_LENGTH, MAX_SQL as i32),
        (Limit::SQLITE_LIMIT_COLUMN, 64),
        (Limit::SQLITE_LIMIT_EXPR_DEPTH, 32),
        (Limit::SQLITE_LIMIT_PARSER_DEPTH, 128),
        (Limit::SQLITE_LIMIT_CTES, 8),
        (Limit::SQLITE_LIMIT_COMPOUND_SELECT, 8),
        (Limit::SQLITE_LIMIT_VDBE_OP, 20000),
        (Limit::SQLITE_LIMIT_FUNCTION_ARG, 16),
        (Limit::SQLITE_LIMIT_ATTACHED, 0),
        (Limit::SQLITE_LIMIT_LIKE_PATTERN_LENGTH, 1024),
        (Limit::SQLITE_LIMIT_VARIABLE_NUMBER, 0),
        (Limit::SQLITE_LIMIT_TRIGGER_DEPTH, 0),
        (Limit::SQLITE_LIMIT_WORKER_THREADS, 0),
    ] {
        db.set_limit(limit, n).map_err(db_err)?;
        need(
            db.limit(limit).map_err(db_err)? <= n,
            ERR,
            "SQL limit not enforced",
        )?;
    }
    db.authorizer(Some(auth)).map_err(db_err)?;
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut calls = 0_u32;
    db.progress_handler(
        1000,
        Some(move || {
            calls += 1;
            calls >= 1000 || Instant::now() >= deadline
        }),
    )
    .map_err(db_err)?;
    // Batch iteration parses at most two statements without recursively parsing
    // attacker-controlled tails. No statement is stepped before checking the tail.
    let mut batch = Batch::new(&db, sql);
    let mut stmt = batch
        .next()
        .map_err(db_err)?
        .ok_or_else(|| VerifyError::new(ERR, "no SQL statement"))?;
    need(
        batch.next().map_err(db_err)?.is_none(),
        ERR,
        "multiple statements denied",
    )?;
    need(
        stmt.readonly() && stmt.column_count() > 0 && stmt.is_explain() == 0,
        ERR,
        "one read-only result query required",
    )?;
    let columns: Vec<String> = stmt.column_names().map(|s| s.to_string()).collect();
    let width = columns.len();
    let mut rows = stmt.query([]).map_err(db_err)?;
    let mut output: Vec<Vec<Value>> = Vec::new();
    let mut bytes = 2 + serde_json::to_vec(&columns)
        .map_err(|_| VerifyError::new(ERR, "column encoding"))?
        .len();
    while let Some(row) = rows.next().map_err(db_err)? {
        need(
            output.len() < MAX_ROWS && Instant::now() < deadline,
            ERR,
            "query result budget exceeded",
        )?;
        bytes += 3;
        let mut out = Vec::with_capacity(width);
        for i in 0..width {
            let value = match row.get_ref(i).map_err(db_err)? {
                ValueRef::Null => Value::Null,
                ValueRef::Integer(i) => json!(i),
                ValueRef::Real(f) => {
                    need(f.is_finite(), ERR, "non-finite SQL result")?;
                    json!(f)
                }
                ValueRef::Text(s) => {
                    need(s.len() <= MAX_VALUE, ERR, "SQL cell too large")?;
                    json!(std::str::from_utf8(s)
                        .map_err(|_| VerifyError::new(ERR, "non-UTF8 SQL result"))?)
                }
                ValueRef::Blob(_) => return Err(VerifyError::new(ERR, "BLOB result unsupported")),
            };
            bytes += value.to_string().len() + 1;
            need(
                bytes <= MAX_OUTPUT,
                ERR,
                "query output byte budget exceeded",
            )?;
            out.push(value);
        }
        output.push(out);
    }
    need(Instant::now() < deadline, ERR, "query time budget exceeded")?;
    if graph || ignite {
        Ok(json!({
            "version":if ignite {"ailee-ignite-graph-query/1"} else {"ailee-web-graph-query/1"}, "source_verifier":source,
            "graph_verified":report["graph_verified"],"graph_report":report,
            "query_result_is_derived_not_proof":true,"operational_authority":false,
            "columns":columns,"rows":output,"row_count":output.len(),
        }))
    } else if package {
        Ok(json!({
            "version":"ailee-web-package-query/1","source_verifier":source,
            "package_report":report,"query_result_is_derived_not_proof":true,"operational_authority":false,
            "columns":columns,"rows":output,"row_count":output.len(),
        }))
    } else if computation {
        Ok(json!({
            "version":"ailee-web-computation-query/1","source_computation":source,
            "computation_report":report,"query_result_is_derived_not_proof":true,"operational_authority":false,
            "columns":columns,"rows":output,"row_count":output.len(),
        }))
    } else if web {
        Ok(json!({
            "version": "ailee-web-evidence-query/1", "source_observer": source,
            "observation_report": report,
            "query_result_is_derived_not_proof": true, "operational_authority": false,
            "columns": columns, "rows": output, "row_count": output.len(),
        }))
    } else {
        Ok(json!({
            "version": "ailee-evidence-query/1", "source_verifier": source,
            "verification": report,
            "query_result_is_derived_not_proof": true, "operational_authority": false,
            "columns": columns, "rows": output, "row_count": output.len(),
        }))
    }
}
