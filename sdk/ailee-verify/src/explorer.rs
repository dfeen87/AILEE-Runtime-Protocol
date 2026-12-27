//! Operator-facing terminal session over the same immutable web captures,
//! query engine and offline Bitcoin verifier. No shell, browser or scheduler.
use crate::{
    evidence_query,
    web_compute::{self, Cache, VerifiedReceipt},
    web_observation::{self, WebCapture},
};
use ailee_verify::{
    bitcoin::verify_bitcoin_anchor_with_trusted_tip,
    error::{need, Result, VerifyError},
    files::read_bounded,
};
use serde_json::{json, Value};
use std::{
    fs::OpenOptions,
    io::{BufRead, Read, Write},
    path::Path,
};

const ERR: &str = "ERR_EVIDENCE_EXPLORER";
const FATAL: &str = "ERR_EVIDENCE_EXPLORER_INPUT";
const MAX_LINE: usize = 8192;
const MAX_ACTIONS: usize = 128;
const MAX_EXPORT: usize = 2 * 1024 * 1024;
const MAX_PROOF: u64 = 16 * 1024 * 1024;

const MENU: &str = "\nAILEE WEB EVIDENCE EXPLORER\n\
1. Observe a public HTTPS URL (one explicit GET)\n\
2. Open a saved snapshot (offline)\n\
3. Observation & integrity summary\n\
4. TLS provenance & publisher limits\n\
5. Compare against another saved snapshot\n\
6. Check an independently supplied Bitcoin anchor proof\n\
7. Evidence gaps & limitations\n\
8. Advanced read-only SQL (current capture only)\n\
9. Export assessment report (JSON; no response body)\n\
10. Export response-byte snapshot (explicit; potentially sensitive)\n\
11. Compute deterministic byte profile (reuse verified local result)\n\
12. Independently replay a computation receipt\n\
13. Export current computation receipt\n\
14. Query current evaluated computation with SQL\n\
0. Exit\n";

fn err(message: &'static str) -> VerifyError {
    VerifyError::new(ERR, message)
}

fn fatal(message: &'static str) -> VerifyError {
    VerifyError::new(FATAL, message)
}
fn write_line(out: &mut impl Write, s: &str) -> Result<()> {
    writeln!(out, "{s}").map_err(|_| fatal("cannot write explorer output"))
}

/// Terminal-safe text. In particular, never emit raw escapes, C1 controls,
/// Unicode direction controls, or other untrusted terminal sequences.
/// Exported JSON retains its proper original encoding.
fn terminal_text(s: &str) -> String {
    let mut safe = String::with_capacity(s.len());
    for c in s.chars() {
        if c == '\n' || (c.is_ascii() && !c.is_ascii_control()) {
            safe.push(c);
        } else {
            safe.extend(c.escape_unicode());
        }
    }
    safe
}

fn emit(out: &mut impl Write, value: &Value) -> Result<()> {
    let text = serde_json::to_string_pretty(value).map_err(|_| err("cannot encode assessment"))?;
    write_line(out, &terminal_text(&text))
}

fn prompt(
    input: &mut impl BufRead,
    out: &mut impl Write,
    label: &str,
    limit: usize,
) -> Result<Option<String>> {
    write!(out, "{label}")
        .and_then(|_| out.flush())
        .map_err(|_| fatal("cannot write explorer prompt"))?;
    let mut bytes = Vec::new();
    let n = input
        .take((limit + 2) as u64)
        .read_until(b'\n', &mut bytes)
        .map_err(|_| fatal("cannot read explorer input"))?;
    if n == 0 {
        return Ok(None);
    }
    // A partial, unterminated line at EOF is not an action (especially SAVE).
    if bytes.last() != Some(&b'\n') {
        need(
            n < limit + 2,
            FATAL,
            "input line exceeds limit; session ended",
        )?;
        return Ok(None);
    }
    bytes.pop();
    if bytes.last() == Some(&b'\r') {
        bytes.pop();
    }
    need(
        bytes.len() <= limit,
        FATAL,
        "input line exceeds limit; session ended",
    )?;
    let line =
        String::from_utf8(bytes).map_err(|_| fatal("input must be valid UTF-8; session ended"))?;
    // Do not pass control bytes through paths, URLs, pin values or SQL.
    need(
        !line.chars().any(char::is_control),
        FATAL,
        "control characters in input; session ended",
    )?;
    Ok(Some(line))
}

fn path_check(s: &str) -> Result<()> {
    need(
        !s.is_empty() && s.len() <= 4096 && !s.chars().any(char::is_control),
        ERR,
        "expected a bounded explicit path",
    )
}

fn export_new(path: &Path, value: &Value) -> Result<()> {
    let mut bytes = serde_json::to_vec_pretty(value).map_err(|_| err("cannot encode export"))?;
    bytes.push(b'\n');
    need(bytes.len() <= MAX_EXPORT, ERR, "export exceeds bound")?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .map_err(|_| err("cannot create new export (existing files are never overwritten)"))?;
    file.write_all(&bytes)
        .and_then(|_| file.sync_all())
        .map_err(|_| err("export incomplete; check the explicitly chosen output path"))?;
    Ok(())
}

#[derive(Default)]
struct Session {
    current: Option<WebCapture>,
    comparison: Option<Value>,
    anchor: Option<Value>,
    cache: Cache,
    computation: Option<(VerifiedReceipt, &'static str)>,
}

impl Session {
    fn replace(&mut self, capture: WebCapture) {
        self.current = Some(capture);
        // Associations are exact to the active capture and never inherited.
        self.comparison = None;
        self.anchor = None;
        self.computation = None;
        // Content-only cache intentionally survives source changes. A new
        // active assessment is created only for the matching current bytes.
    }
    fn clear_computation(&mut self) {
        self.computation = None;
        if self
            .anchor
            .as_ref()
            .is_some_and(|a| a["binding_target"] == "computation")
        {
            self.anchor = None;
        }
    }
    fn computation_report(&self) -> Result<Value> {
        let (receipt, mode) = self
            .computation
            .as_ref()
            .ok_or_else(|| err("compute or independently replay a receipt first"))?;
        receipt.assessment(self.capture()?, mode)
    }
    fn capture(&self) -> Result<&WebCapture> {
        self.current
            .as_ref()
            .ok_or_else(|| err("open a URL or saved snapshot first"))
    }
    fn export_report(&self) -> Result<Value> {
        let computation = if self.computation.is_some() {
            Some(self.computation_report()?)
        } else {
            None
        };
        Ok(json!({
            "version": "ailee-web-explorer-report/1",
            "observation_report": self.capture()?.report(),
            "snapshot_comparison": self.comparison,
            "separate_anchor_assessment": self.anchor,
            "content_computation_assessment": computation,
            "operational_authority": false,
            "website_truth_verified": false,
            "dual_clock_execution_history_verified": false,
        }))
    }
}

fn field(v: &Value) -> String {
    if let Some(s) = v.as_str() {
        terminal_text(s)
    } else if v.is_null() {
        "not available".into()
    } else {
        terminal_text(&v.to_string())
    }
}
fn line(out: &mut impl Write, label: &str, v: &Value) -> Result<()> {
    write_line(out, &format!("{label}: {}", field(v)))
}
fn live_status(r: &Value) -> &'static str {
    if r["live_https_peer_authenticated"] == true {
        "VERIFIED for this live connection only"
    } else {
        "NOT AVAILABLE (offline snapshot)"
    }
}
fn show_summary(out: &mut impl Write, capture: &WebCapture) -> Result<()> {
    let r = capture.report();
    let o = &r["observation"];
    write_line(out, "\nOBSERVATION & INTEGRITY")?;
    line(out, "Assessment", &r["assessment"])?;
    line(out, "URL", &o["url"])?;
    line(out, "HTTP status", &o["status_code"])?;
    line(out, "Media type", &o["media_type"])?;
    line(out, "Response body bytes", &o["body_bytes"])?;
    line(out, "Response body SHA-256", &o["body_sha256"])?;
    line(out, "Observation SHA-256", &r["observation_sha256"])?;
    line(
        out,
        "Local claimed observation seconds (not independently verified)",
        &o["observed_at_unix_seconds"],
    )?;
    write_line(out, "Body digest: MATCHED to the retained bytes")?;
    write_line(
        out,
        if r["independent_content_digest_matched"] == true {
            "Independent body digest: MATCHED"
        } else {
            "Independent body digest: NOT PROVIDED"
        },
    )?;
    line(out, "Redirect not followed", &o["redirect_not_followed"])?;
    write_line(out, "Publisher claims: NOT VERIFIED")
}
fn show_provenance(out: &mut impl Write, capture: &WebCapture) -> Result<()> {
    let r = capture.report();
    let o = &r["observation"];
    write_line(out, "\nTLS PROVENANCE & PUBLISHER LIMITS")?;
    line(out, "URL", &o["url"])?;
    line(out, "Recorded remote IP", &o["remote_ip"])?;
    line(
        out,
        "Recorded TLS leaf certificate SHA-256",
        &o["tls_leaf_certificate_sha256"],
    )?;
    write_line(
        out,
        &format!("Live HTTPS peer authentication: {}", live_status(r)),
    )?;
    write_line(out,"Historical capture: NOT VERIFIED\nPublisher identity and claims: NOT VERIFIED\nCertificate revocation status: NOT INDEPENDENTLY VERIFIED")?;
    write_line(out,"Live TLS authenticates the host under configured Web PKI assumptions. Offline fingerprints are historical claims, not authenticated TLS transcripts.")
}
fn show_gaps(out: &mut impl Write, session: &Session) -> Result<()> {
    let r = session.capture()?.report();
    write_line(out, "\nEVIDENCE GAPS & LIMITATIONS")?;
    write_line(
        out,
        &format!("Live HTTPS peer authentication: {}", live_status(r)),
    )?;
    write_line(
        out,
        if r["independent_content_digest_matched"] == true {
            "Independent body digest: MATCHED"
        } else {
            "Independent body digest: NOT PROVIDED"
        },
    )?;
    write_line(out,"Historical capture: NOT VERIFIED\nHistorical time: NOT VERIFIED\nPublisher identity and claims: NOT VERIFIED\nWebsite continuity: NOT VERIFIED\nDual-clock execution history: NOT VERIFIED")?;
    if let Some(a) = &session.anchor {
        line(out, "Separate Bitcoin anchor assessment", &a["assessment"])?;
    } else {
        write_line(out, "Separate Bitcoin anchor evidence: NOT PROVIDED")?;
    }
    write_line(
        out,
        "Bitcoin consensus and freshness: NOT INDEPENDENTLY VERIFIED\nOperational authority: NONE",
    )?;
    write_line(out,"Absent evidence is not proof of absence. A digest or inclusion proof does not establish historical origin, execution, or truth.")
}
fn show_comparison(out: &mut impl Write, r: &Value) -> Result<()> {
    write_line(out, "\nSAME-URL SNAPSHOT COMPARISON")?;
    line(
        out,
        "First response body digest",
        &r["first"]["observation"]["body_sha256"],
    )?;
    line(
        out,
        "Second response body digest",
        &r["second"]["observation"]["body_sha256"],
    )?;
    line(out, "Same body digest", &r["same_body_digest"])?;
    line(out, "Same HTTP status", &r["same_status_code"])?;
    line(out, "Same TLS leaf digest", &r["same_tls_leaf_digest"])?;
    line(
        out,
        "Claimed wall-clock order",
        &r["claimed_timestamp_order"],
    )?;
    write_line(out, "Historical time and website continuity: NOT VERIFIED")
}
fn show_anchor(out: &mut impl Write, r: &Value) -> Result<()> {
    let proof = &r["native_anchor_verification"];
    write_line(out, "\nSEPARATE BITCOIN DIGEST BINDING")?;
    line(out, "Assessment", &r["assessment"])?;
    line(out, "Digest target", &r["binding_target"])?;
    line(out, "Bound digest", &r["expected_digest"])?;
    write_line(
        out,
        "Exact digest inclusion binding: VERIFIED against supplied proof",
    )?;
    line(out, "Transaction ID", &proof["txid"])?;
    line(out, "Anchor block hash", &proof["anchor_block_hash"])?;
    line(out, "Supplied chain confirmations", &proof["confirmations"])?;
    write_line(
        out,
        if proof["mainnet_anchored"] == true {
            "Mainnet qualification: conditional on caller's independently trusted tip"
        } else {
            "Mainnet qualification: NOT ESTABLISHED"
        },
    )?;
    write_line(out,"Historical capture, historical time, website truth and dual-clock execution: NOT VERIFIED. Operational authority: NONE.")
}

fn bind_anchor(
    c: &WebCapture,
    computation: Option<&VerifiedReceipt>,
    target: &str,
    path: &Path,
    tip: Option<&str>,
    minimum: u64,
) -> Result<Value> {
    let report = c.report();
    let expected = match target {
        "body" => report["observation"]["body_sha256"]
            .as_str()
            .ok_or_else(|| err("missing body digest"))?,
        "observation" => report["observation_sha256"]
            .as_str()
            .ok_or_else(|| err("missing observation digest"))?,
        "computation" => {
            let receipt = computation.ok_or_else(|| err("no current evaluated computation"))?;
            need(
                receipt.matches_capture(c),
                ERR,
                "computation does not match current capture",
            )?;
            receipt.digest()
        }
        _ => return Err(err("unknown anchor binding target")),
    };
    let bytes = read_bounded(path, MAX_PROOF, false)
        .map_err(|_| err("cannot read bounded anchor proof"))?;
    let doc: Value =
        serde_json::from_slice(&bytes).map_err(|_| err("invalid Bitcoin proof JSON"))?;
    let proof = verify_bitcoin_anchor_with_trusted_tip(&doc, tip, minimum)?;
    need(
        proof["verified"] == true && proof["commitment_hex"] == expected,
        ERR,
        "proof commitment does not match selected evidence digest",
    )?;
    // The verifier checked the same commitment bytes. This does not bind the
    // body to a publisher or establish any order on the local execution clock.
    Ok(json!({
        "version": "ailee-web-anchor-binding/1",
        "assessment": if proof["mainnet_anchored"] == true { "digest_inclusion_at_caller_pinned_mainnet_tip" }
            else { "digest_inclusion_in_supplied_unqualified_chain" },
        "binding_target": target,
        "expected_digest": expected,
        "current_observation_sha256": report["observation_sha256"],
        "digest_binding_verified": true,
        "native_anchor_verification": proof,
        "historical_capture_authenticated": false,
        "website_truth_verified": false,
        "historical_time_verified": false,
        "dual_clock_execution_history_verified": false,
        "operational_authority": false,
    }))
}

fn chunk_choice(s: &str) -> Result<u32> {
    let chunk = if s.is_empty() {
        web_compute::DEFAULT_CHUNK
    } else {
        s.parse::<u32>().map_err(|_| err("invalid chunk size"))?
    };
    web_compute::validate_chunk(chunk)?;
    Ok(chunk)
}
fn show_computation(out: &mut impl Write, report: &Value) -> Result<()> {
    let r = &report["receipt"];
    let profile = &r["result"];
    write_line(out, "\nDETERMINISTIC CONTENT PROFILE")?;
    line(out, "Assessment", &report["assessment"])?;
    line(out, "Body bytes", &profile["byte_count"])?;
    line(
        out,
        "ASCII printable bytes",
        &profile["ascii_printable_bytes"],
    )?;
    line(out, "Non-ASCII bytes", &profile["non_ascii_bytes"])?;
    line(out, "Line feeds", &profile["line_feed_count"])?;
    line(out, "Valid UTF-8", &profile["utf8_valid"])?;
    line(
        out,
        "Distinct byte values",
        &profile["distinct_byte_values"],
    )?;
    line(out, "Chunks", &profile["chunk_count"])?;
    line(out, "Chunk root SHA-256", &profile["chunk_root_sha256"])?;
    line(out, "Computation receipt SHA-256", &r["receipt_sha256"])?;
    write_line(out,"Locally evaluated or replayed output; remote execution, publisher truth and energy effects: NOT VERIFIED. Operational authority: NONE.")
}
fn optional_pin(s: &str) -> Option<&str> {
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn action(
    choice: &str,
    state: &mut Session,
    input: &mut impl BufRead,
    out: &mut impl Write,
) -> Result<bool> {
    // EOF inside any submenu cancels without using partial input or modifying
    // session state. Every successful acquisition replaces state atomically.
    macro_rules! ask {
        ($label:expr, $limit:expr) => {
            match prompt(input, out, $label, $limit)? {
                Some(s) => s,
                None => return Ok(false),
            }
        };
    }
    match choice {
        "1" => {
            let url = ask!("Public HTTPS URL (blank cancels): ", 2048);
            if url.is_empty() {
                return Ok(true);
            }
            let cap = web_observation::capture_url(&url)?;
            state.replace(cap);
            show_summary(out, state.capture()?)?;
        }
        "2" => {
            let path = ask!("Saved snapshot path (blank cancels): ", 4096);
            if path.is_empty() {
                return Ok(true);
            }
            path_check(&path)?;
            let pin = ask!(
                "Independent body SHA-256 (blank = no independent pin): ",
                64
            );
            let cap = web_observation::load_snapshot(Path::new(&path), optional_pin(&pin))?;
            state.replace(cap);
            show_summary(out, state.capture()?)?;
        }
        "3" => show_summary(out, state.capture()?)?,
        "4" => show_provenance(out, state.capture()?)?,
        "5" => {
            state.capture()?;
            let path = ask!("Second snapshot path (same URL; blank cancels): ", 4096);
            if path.is_empty() {
                return Ok(true);
            }
            path_check(&path)?;
            let pin = ask!("Independent second body SHA-256 (optional): ", 64);
            state.comparison = None;
            let other = web_observation::load_snapshot(Path::new(&path), optional_pin(&pin))?;
            let comparison = web_observation::compare_captures(state.capture()?, &other)?;
            show_comparison(out, &comparison)?;
            state.comparison = Some(comparison);
        }
        "6" => {
            state.capture()?;
            write_line(out,"No automatic Bitcoin lookup, transaction or signing. Supply your own proof and independently obtained tip.")?;
            let target = ask!("Bind proof to [1] response body digest, [2] observation digest, [3] evaluated computation receipt digest (blank cancels): ", 16);
            let target = match target.as_str() {
                "1" => "body",
                "2" => "observation",
                "3" if state.computation.is_some() => "computation",
                "3" => return Err(err("no current evaluated computation")),
                "" => return Ok(true),
                _ => return Err(err("choose 1, 2 or 3")),
            };
            let path = ask!("Offline Bitcoin proof bundle path (blank cancels): ", 4096);
            if path.is_empty() {
                return Ok(true);
            }
            path_check(&path)?;
            let tip = ask!(
                "Independent validating-mainnet tip hash (blank = unqualified chain only): ",
                64
            );
            let min = ask!("Minimum confirmations (blank = 1): ", 12);
            let minimum = if min.is_empty() {
                1
            } else {
                min.parse::<u64>()
                    .map_err(|_| err("invalid confirmation count"))?
            };
            need(
                (1..=10_000).contains(&minimum),
                ERR,
                "confirmations must be 1–10000",
            )?;
            state.anchor = None;
            let anchor = bind_anchor(
                state.capture()?,
                state.computation.as_ref().map(|(r, _)| r),
                target,
                Path::new(&path),
                optional_pin(&tip),
                minimum,
            )?;
            show_anchor(out, &anchor)?;
            state.anchor = Some(anchor);
        }
        "7" => show_gaps(out, state)?,
        "8" => {
            let cap = state.capture()?;
            write_line(out,"Query tables: web_evidence, observation_fields. The current capture is reused without any network or file read; separate anchor assessments are not promoted into the web row.")?;
            let sql = ask!("One read-only SQL statement (blank cancels): ", MAX_LINE);
            if sql.is_empty() {
                return Ok(true);
            }
            let result =
                evidence_query::query(cap.source(), cap.report().clone(), Vec::new(), &sql)?;
            emit(out, &result)?;
        }
        "9" | "10" => {
            state.capture()?;
            let label = if choice == "9" {
                "New assessment JSON path (blank cancels): "
            } else {
                "New response-byte snapshot JSON path (blank cancels; may contain sensitive bytes): "
            };
            let path = ask!(label, 4096);
            if path.is_empty() {
                return Ok(true);
            }
            path_check(&path)?;
            let confirmation = ask!(
                "Type SAVE to create this new file, or anything else to cancel: ",
                16
            );
            if confirmation != "SAVE" {
                write_line(out, "Export cancelled.")?;
                return Ok(true);
            }
            let value = if choice == "9" {
                state.export_report()?
            } else {
                state.capture()?.snapshot_json()?
            };
            export_new(Path::new(&path), &value)?;
            write_line(out, "New file saved. Existing files were not overwritten.")?;
        }
        "11" => {
            state.capture()?;
            let chunk = chunk_choice(&ask!(
                "Chunk bytes (power of two 256–65536, blank = 4096): ",
                8
            ))?;
            state.clear_computation();
            let capture = state
                .current
                .as_ref()
                .ok_or_else(|| err("open a URL or saved snapshot first"))?;
            let (receipt, hit) = state.cache.get_or_compute(capture, chunk)?;
            let mode = if hit {
                "locally_verified_content_cache_hit"
            } else {
                "computed_here"
            };
            show_computation(out, &receipt.assessment(capture, mode)?)?;
            state.computation = Some((receipt, mode));
        }
        "12" => {
            state.capture()?;
            let path = ask!("Computation receipt path (blank cancels): ", 4096);
            if path.is_empty() {
                return Ok(true);
            }
            path_check(&path)?;
            let chunk = chunk_choice(&ask!(
                "Independently selected chunk bytes (blank = 4096): ",
                8
            ))?;
            state.clear_computation();
            let capture = state
                .current
                .as_ref()
                .ok_or_else(|| err("open a URL or saved snapshot first"))?;
            let receipt = state
                .cache
                .replay_and_admit(capture, Path::new(&path), chunk)?;
            let mode = "independently_replayed_here";
            show_computation(out, &receipt.assessment(capture, mode)?)?;
            state.computation = Some((receipt, mode));
        }
        "13" => {
            state.computation_report()?;
            let path = ask!("New computation receipt path (blank cancels): ", 4096);
            if path.is_empty() {
                return Ok(true);
            }
            path_check(&path)?;
            let confirm = ask!(
                "Type SAVE to create this new file, or anything else to cancel: ",
                16
            );
            if confirm != "SAVE" {
                write_line(out, "Export cancelled.")?;
                return Ok(true);
            }
            let (receipt, _) = state
                .computation
                .as_ref()
                .ok_or_else(|| err("no current computation"))?;
            export_new(Path::new(&path), &receipt.to_json()?)?;
            write_line(
                out,
                "New computation receipt saved. Imported receivers must independently replay it.",
            )?;
        }
        "14" => {
            let report = state.computation_report()?;
            write_line(out,"Query tables: web_computations, byte_histogram, computation_fields. Only the current locally evaluated result is projected.")?;
            let sql = ask!("One read-only SQL statement (blank cancels): ", MAX_LINE);
            if sql.is_empty() {
                return Ok(true);
            }
            emit(
                out,
                &evidence_query::query("local-web-computation", report, Vec::new(), &sql)?,
            )?;
        }
        "0" | "q" | "quit" => return Ok(false),
        _ => write_line(out, "Choose one of the numbered actions.")?,
    }
    Ok(true)
}

pub fn run(
    url: Option<&str>,
    snapshot: Option<&Path>,
    pin: Option<&str>,
    input: &mut impl BufRead,
    out: &mut impl Write,
) -> Result<()> {
    need(
        !(url.is_some() && snapshot.is_some()) && (pin.is_none() || snapshot.is_some()),
        ERR,
        "choose one starting source",
    )?;
    let mut state = Session::default();
    if let Some(url) = url {
        state.replace(web_observation::capture_url(url)?);
    } else if let Some(path) = snapshot {
        path_check(
            path.to_str()
                .ok_or_else(|| err("snapshot path must be valid UTF-8"))?,
        )?;
        state.replace(web_observation::load_snapshot(path, pin)?);
    }
    write_line(
        out,
        "AILEE evidence explorer | Observed content is not verified truth.",
    )?;
    if let Some(c) = &state.current {
        show_summary(out, c)?;
    }
    for _ in 0..MAX_ACTIONS {
        write_line(out, MENU)?;
        if let Some(c) = &state.current {
            let status = terminal_text(
                c.report()["observation"]["url"]
                    .as_str()
                    .unwrap_or("unknown"),
            );
            write_line(out, &format!("Current capture: {status}"))?;
        } else {
            write_line(out, "Current capture: none")?;
        }
        let Some(choice) = prompt(input, out, "Select action: ", 16)? else {
            return Ok(());
        };
        match action(choice.trim(), &mut state, input, out) {
            Ok(true) => {}
            Ok(false) => return Ok(()),
            Err(e) => {
                // Input I/O and overlong/illegal input end the session instead of
                // interpreting an unread suffix as another command.
                if e.code == FATAL {
                    return Err(e);
                }
                write_line(out, &format!("Refused: {}", terminal_text(&e.to_string())))?;
            }
        }
    }
    Err(err("session action limit reached"))
}
