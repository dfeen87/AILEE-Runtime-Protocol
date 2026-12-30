//! Deterministic, read-only human-readable evidence report layer (`ailee-evidence-report/1`).
//!
//! Native verification receipts and JSON reports remain authoritative and unchanged.
//! Reports emitted here are derived interpretations only: zero network access, zero
//! peer-supplied prose, zero LLM output, zero active content in exported HTML.

use ailee_verify::{
    crypto::{raw_json, sha256_hex},
    error::{need, Result, VerifyError},
    files::read_bounded,
};
use clap::{Args, ValueEnum};
use serde::{
    de::{self, MapAccess, SeqAccess, Visitor},
    Deserialize, Deserializer, Serialize,
};
use serde_json::{json, Map, Value};
use std::{
    collections::BTreeMap,
    fmt,
    path::{Path, PathBuf},
};

mod drivers;
mod render;

pub const REPORT_VERSION: &str = "ailee-evidence-report/1";
pub const TEMPLATE_ID: &str = "ailee-report-templates/1";
pub const LOCALE_TAG: &str = "en-US-fixed";
pub const MAX_REPORT_INPUT_BYTES: u64 = 1024 * 1024;
pub const MAX_REPORT_OUTPUT_BYTES: usize = 512 * 1024;

pub const ERR_INPUT: &str = "ERR_REPORT_INPUT";
pub const ERR_SCHEMA: &str = "ERR_REPORT_SCHEMA";
pub const ERR_EPISTEMIC: &str = "ERR_REPORT_EPISTEMIC";
pub const ERR_OUTPUT: &str = "ERR_REPORT_OUTPUT";

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Driver {
    Web,
    History,
    Custody,
    Reuse,
    Collective,
}

impl Driver {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Web => "web",
            Self::History => "history",
            Self::Custody => "custody",
            Self::Reuse => "reuse",
            Self::Collective => "collective",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::Web => "Web comparison",
            Self::History => "History replay",
            Self::Custody => "Custody chain",
            Self::Reuse => "Computation replay",
            Self::Collective => "Collective inclusion",
        }
    }

    pub fn predicate(self) -> &'static str {
        match self {
            Self::Web => "graph_verified",
            Self::History => "replay_verified",
            Self::Custody => "custody_chain_verified",
            Self::Reuse => "local_deterministic_output_matched",
            Self::Collective => "bitcoin_inclusion_verified",
        }
    }

    pub fn command_name(self) -> &'static str {
        match self {
            Self::Web => "verify-web-graph",
            Self::History => "verify-history-interchange",
            Self::Custody => "verify-custody-chain",
            Self::Reuse => "verify-web-computation",
            Self::Collective => "verify-collective-package",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OutputFormat {
    Json,
    Text,
    Markdown,
    Html,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RedactionProfile {
    ShareableRedacted,
    FullLocal,
}

impl RedactionProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ShareableRedacted => "shareable-redacted",
            Self::FullLocal => "full-local",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EvaluationPolicy {
    /// Default policy matching the full five-driver required pin set.
    /// Omitted optional pins yield `indeterminate`, never `pass`.
    Standard,
    /// Explicitly reduced scope allowing prefix-only or unpinned sub-checks.
    /// Always prominently labeled as a reduced policy.
    PrefixOnly,
    /// For `web`, requires both archived response bodies to match byte for byte.
    RequireEqualBodies,
}

impl EvaluationPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::PrefixOnly => "prefix-only",
            Self::RequireEqualBodies => "require-equal-bodies",
        }
    }

    pub fn is_reduced(self) -> bool {
        matches!(self, Self::PrefixOnly)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionMode {
    LocallyReplayed,
    DerivedFromSavedReport,
    ArchivedSpecimen,
}

impl ExecutionMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LocallyReplayed => "locally_replayed",
            Self::DerivedFromSavedReport => "derived_from_saved_report",
            Self::ArchivedSpecimen => "archived_specimen",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LifecycleStage {
    Declined,
    Refused,
    Cancelled,
    Expired,
    Interrupted,
    Indeterminate,
    Failed,
}

impl LifecycleStage {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Declined => "declined",
            Self::Refused => "refused",
            Self::Cancelled => "cancelled",
            Self::Expired => "expired",
            Self::Interrupted => "interrupted",
            Self::Indeterminate => "indeterminate",
            Self::Failed => "failed",
        }
    }
}

#[derive(Args)]
pub struct RenderArgs {
    /// Driver whose native report, refusal, or lifecycle record is being rendered.
    #[arg(long, value_enum)]
    pub driver: Driver,
    /// Path to a saved native JSON report emitted by ailee-verify (use `-` for stdin).
    #[arg(long, conflicts_with_all = ["error_code", "lifecycle"])]
    pub native_report: Option<PathBuf>,
    /// Native exit code accompanying --native-report or --error-code.
    #[arg(long)]
    pub native_exit_code: Option<i32>,
    /// Exact closed native error code for a refusal report (e.g. ERR_WEB_GRAPH).
    #[arg(long, conflicts_with_all = ["native_report", "lifecycle"])]
    pub error_code: Option<String>,
    /// Closed lifecycle stage when no native report was emitted.
    #[arg(long, value_enum, conflicts_with_all = ["native_report", "error_code"])]
    pub lifecycle: Option<LifecycleStage>,
    /// Output format: canonical JSON, plain text, Markdown, or zero-JS self-contained HTML.
    #[arg(long, value_enum, default_value = "json")]
    pub format: OutputFormat,
    /// Redaction profile (default: shareable-redacted).
    #[arg(long, value_enum, default_value = "shareable-redacted")]
    pub redaction: RedactionProfile,
    /// Evaluation policy applied independently to each claim (default: standard).
    #[arg(long, value_enum, default_value = "standard")]
    pub evaluation_policy: EvaluationPolicy,
    /// Describe how the underlying report was obtained.
    #[arg(long, value_enum, default_value = "derived-from-saved-report")]
    pub execution_mode: ExecutionMode,
    /// Explicit local opt-in to reveal URL paths/query strings (omitted by default).
    #[arg(long)]
    pub include_url_paths: bool,
    /// Explicit local opt-in to reveal raw history input/output hex values (omitted by default).
    #[arg(long)]
    pub include_io_values: bool,
    /// Optional separate manifest SHA-256 (64 lowercase hex).
    #[arg(long)]
    pub manifest_sha256: Option<String>,
    /// Optional separate request or order pin (64 lowercase hex).
    #[arg(long)]
    pub request_pin: Option<String>,
    /// Optional receipt envelope format identifier (closed allowlist).
    #[arg(long)]
    pub receipt_format: Option<String>,
    /// Optional expected native report commitment (64 lowercase hex) to verify against --native-report.
    #[arg(long)]
    pub expected_report_commitment: Option<String>,
    /// Optional declared input byte size (for refusal/lifecycle context only).
    #[arg(long)]
    pub declared_input_bytes: Option<u64>,
    /// Check an existing derived ailee-evidence-report/1 JSON file for exact byte-for-byte match.
    #[arg(long)]
    pub check: Option<PathBuf>,
    /// Write rendered output to a brand-new file (never overwrites existing files).
    #[arg(long)]
    pub output: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Pass,
    Failure,
    Indeterminate,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Failure => "failure",
            Self::Indeterminate => "indeterminate",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Pass,
    Failure,
    Indeterminate,
    NotChecked,
}

impl CheckStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Failure => "FAILURE",
            Self::Indeterminate => "INDETERMINATE",
            Self::NotChecked => "NOT CHECKED",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceReport {
    pub version: String,
    pub derived_only: bool,
    pub authoritative: bool,
    pub generator: Generator,
    pub redaction: Redaction,
    pub provenance: Provenance,
    pub verdict: Verdict,
    pub sections: Sections,
    pub report_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Generator {
    pub tool: String,
    pub tool_version: String,
    pub template_id: String,
    pub template_sha256: String,
    pub locale: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Redaction {
    pub profile: String,
    pub include_url_paths: bool,
    pub include_io_values: bool,
    pub omitted_fields: Vec<String>,
    pub contains_unverified_external_notes: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provenance {
    pub driver: String,
    pub source_profile: String,
    pub execution_mode: String,
    pub replayed_this_action: bool,
    pub native_exit_code: Option<i32>,
    pub native_predicate: String,
    pub native_predicate_value: Option<bool>,
    pub native_error_code: Option<String>,
    pub lifecycle_stage: Option<String>,
    pub native_report_commitment: Option<String>,
    pub receipt_envelope_version: Option<String>,
    pub request_pin: Option<String>,
    pub manifest_sha256: Option<String>,
    pub evaluation_policy: String,
    pub reduced_policy: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Verdict {
    pub outcome: String,
    pub evidence_basis: String,
    pub boundary: String,
    pub status: Status,
    pub headline_id: String,
    pub headline: String,
    pub policy_notice: Option<String>,
    pub result_issued: bool,
    pub retry_permitted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sections {
    pub what_was_checked: ScopeSection,
    pub verified_finding: FindingSection,
    pub what_this_means: MeaningSection,
    pub what_this_cannot_establish: LimitsSection,
    pub how_to_replay: ReplaySection,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeSection {
    pub summary_id: String,
    pub summary: String,
    pub items: Vec<LabelValue>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FindingSection {
    pub status: Status,
    pub summary: String,
    pub checks: Vec<ClaimCheck>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimCheck {
    pub id: String,
    pub label: String,
    pub status: CheckStatus,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeaningSection {
    pub summary_id: String,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitsSection {
    pub epistemic_flags: BTreeMap<String, bool>,
    pub limits: Vec<LimitItem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitItem {
    pub id: String,
    pub topic: String,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplaySection {
    pub commitments: Vec<CommitmentItem>,
    pub reference_values: Vec<ReferenceItem>,
    pub replay_command: String,
    pub required_offline_artifacts: Vec<String>,
    pub replay_note: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LabelValue {
    pub label: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommitmentItem {
    pub label: String,
    pub value: String,
    pub kind: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReferenceItem {
    pub label: String,
    pub value: String,
    pub literal_text: bool,
}

#[derive(Debug, Clone)]
pub struct RenderContext {
    pub driver: Driver,
    pub redaction: RedactionProfile,
    pub policy: EvaluationPolicy,
    pub mode: ExecutionMode,
    pub include_url_paths: bool,
    pub include_io_values: bool,
    pub native_exit_code: Option<i32>,
    pub manifest_sha256: Option<String>,
    pub request_pin: Option<String>,
    pub receipt_format: Option<String>,
    pub declared_input_bytes: Option<u64>,
}

impl RenderContext {
    pub fn show_url_paths(&self) -> bool {
        self.redaction == RedactionProfile::FullLocal
            && self.include_url_paths
            && matches!(self.driver, Driver::Web | Driver::Reuse)
    }

    pub fn show_io_values(&self) -> bool {
        self.redaction == RedactionProfile::FullLocal
            && self.include_io_values
            && self.driver == Driver::History
    }
}

/// Strict JSON value wrapper that rejects duplicate object keys at every depth.
struct StrictJson(Value);

impl<'de> Deserialize<'de> for StrictJson {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct StrictVisitor;
        impl<'de> Visitor<'de> for StrictVisitor {
            type Value = Value;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a strict JSON value without duplicate object keys")
            }

            fn visit_bool<E>(self, v: bool) -> std::result::Result<Value, E> {
                Ok(Value::Bool(v))
            }

            fn visit_i64<E>(self, v: i64) -> std::result::Result<Value, E> {
                Ok(Value::Number(v.into()))
            }

            fn visit_u64<E>(self, v: u64) -> std::result::Result<Value, E> {
                Ok(Value::Number(v.into()))
            }

            fn visit_f64<E: de::Error>(self, _v: f64) -> std::result::Result<Value, E> {
                Err(E::custom("floating-point numbers are not permitted"))
            }

            fn visit_str<E>(self, v: &str) -> std::result::Result<Value, E> {
                Ok(Value::String(v.to_owned()))
            }

            fn visit_string<E>(self, v: String) -> std::result::Result<Value, E> {
                Ok(Value::String(v))
            }

            fn visit_unit<E>(self) -> std::result::Result<Value, E> {
                Ok(Value::Null)
            }

            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Value, A::Error> {
                let mut out = Vec::new();
                while let Some(elem) = seq.next_element::<StrictJson>()? {
                    out.push(elem.0);
                }
                Ok(Value::Array(out))
            }

            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Value, A::Error> {
                let mut out = Map::new();
                while let Some((k, v)) = map.next_entry::<String, StrictJson>()? {
                    if out.contains_key(&k) {
                        return Err(de::Error::custom(format!("duplicate JSON key: {k}")));
                    }
                    out.insert(k, v.0);
                }
                Ok(Value::Object(out))
            }
        }
        deserializer.deserialize_any(StrictVisitor).map(StrictJson)
    }
}

pub fn parse_strict_json(raw: &[u8]) -> Result<Value> {
    need(
        raw.len() as u64 <= MAX_REPORT_INPUT_BYTES,
        ERR_INPUT,
        "input exceeds 1 MiB bound",
    )?;
    let mut de = serde_json::Deserializer::from_slice(raw);
    let parsed = StrictJson::deserialize(&mut de)
        .map_err(|e| VerifyError::new(ERR_SCHEMA, format!("invalid strict JSON: {e}")))?;
    de.end()
        .map_err(|_| VerifyError::new(ERR_SCHEMA, "trailing bytes after JSON root"))?;
    Ok(parsed.0)
}

pub fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn is_valid_error_code(s: &str) -> bool {
    (3..=64).contains(&s.len())
        && s.as_bytes()[0].is_ascii_uppercase()
        && s.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

pub fn is_safe_ascii_id(s: &str, max_len: usize) -> bool {
    !s.is_empty()
        && s.len() <= max_len
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

pub fn sanitize_literal(s: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max_chars));
    for (i, c) in s.chars().enumerate() {
        if i >= max_chars {
            out.push_str("...[truncated]");
            break;
        }
        if c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') {
            out.push_str(&format!("\\u{:04x}", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

/// Formats an integer with ASCII thousands separators, independent of OS locale.
pub fn fmt_u64(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, ch) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

/// Deterministic ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`) from Unix seconds.
/// Pure integer math (Howard Hinnant's civil-from-days algorithm); zero OS timezone/clock use.
pub fn format_unix_utc(secs: u64) -> String {
    const MAX_SECS: u64 = 253_402_300_799; // 9999-12-31T23:59:59Z
    let clamped = secs.min(MAX_SECS);
    let days = (clamped / 86_400) as i64;
    let rem = clamped % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = y + i64::from(m <= 2);

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

/// Extracts hostname ONLY (strips scheme, userinfo, port, path, query, fragment) for default redaction.
/// When `include_paths` is true, returns the sanitized literal URL without userinfo.
pub fn redact_url(raw: &str, include_paths: bool) -> (String, bool) {
    let Ok(parsed) = url::Url::parse(raw) else {
        return ("[unparseable-url-redacted]".into(), true);
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return ("[non-http-url-redacted]".into(), true);
    }
    let Some(host) = parsed.host_str() else {
        return ("[missing-host-redacted]".into(), true);
    };
    if !host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
    {
        return ("[unsafe-host-redacted]".into(), true);
    }
    if include_paths {
        let mut clean = parsed.clone();
        let _ = clean.set_username("");
        let _ = clean.set_password(None);
        clean.set_fragment(None);
        let redacted_userinfo = !parsed.username().is_empty() || parsed.password().is_some();
        (sanitize_literal(clean.as_str(), 512), redacted_userinfo)
    } else {
        (host.to_ascii_lowercase(), true)
    }
}

pub fn native_report_commitment(native: &Value) -> Result<String> {
    let envelope = json!(["ailee-service/2", "native-report", native]);
    let bytes = raw_json(&envelope)?;
    Ok(sha256_hex(&bytes))
}

pub fn template_sha256() -> Result<String> {
    let catalog = drivers::template_catalog();
    let mut bytes = raw_json(&catalog)?;
    bytes.extend_from_slice(include_bytes!("report/drivers.rs"));
    bytes.extend_from_slice(include_bytes!("report.rs"));
    bytes.extend_from_slice(include_bytes!("report/render.rs"));
    Ok(sha256_hex(&bytes))
}

fn validate_optional_hex(opt: &Option<String>, label: &str) -> Result<Option<String>> {
    match opt {
        None => Ok(None),
        Some(s) => {
            need(
                is_lower_hex(s, 64),
                ERR_INPUT,
                format!("{label} must be 64 lowercase hexadecimal characters"),
            )?;
            Ok(Some(s.clone()))
        }
    }
}

fn validate_optional_receipt_format(opt: &Option<String>) -> Result<Option<String>> {
    match opt {
        None => Ok(None),
        Some(s) => {
            need(
                matches!(
                    s.as_str(),
                    "calintio/free-check/1"
                        | "ailee-work-order/1"
                        | "ailee-service/2"
                        | "standalone-cli"
                ),
                ERR_INPUT,
                "unsupported receipt format identifier",
            )?;
            Ok(Some(s.clone()))
        }
    }
}

fn finalize_report(
    mut report: EvidenceReport,
    source_native: Option<&Value>,
) -> Result<EvidenceReport> {
    // A report policy can be narrower than the native check. Preserve both outcomes.
    let p = &report.provenance;
    let v = &mut report.verdict;
    v.outcome = match (
        p.native_error_code.as_deref(),
        p.lifecycle_stage.as_deref(),
        v.status,
    ) {
        (Some(_), _, _) | (_, Some("refused" | "declined"), _) => "Refused",
        (_, Some(_), _) | (_, _, Status::Indeterminate) => "Incomplete",
        (_, _, Status::Failure) => "Mismatch",
        _ if p.reduced_policy => "Verified prefix only",
        _ if v.headline_id == "web.pass.bodies_differ" => {
            "Verified comparison with different bodies"
        }
        _ => "Verified",
    }
    .into();
    v.evidence_basis = if p.lifecycle_stage.is_some() {
        "Service status only. No native verification result is available."
    } else if p.native_error_code.is_some() {
        "The supplied error code records a refusal. No native predicate was returned."
    } else if p.execution_mode == "locally_replayed" {
        "The companion reports that it authenticated the signed delivery and matched its commitment by local replay. Verify the original receipt separately."
    } else if p.execution_mode == "archived_specimen" {
        "Example from saved native output. The example carries no independent proof of origin."
    } else {
        "This describes supplied JSON. Rendering does not authenticate the source or replay the evidence."
    }.into();
    v.boundary = if p.lifecycle_stage.is_some() {
        "This status says nothing about the validity of the evidence."
    } else {
        match p.driver.as_str() {
            "web" => "Archived bytes cannot establish who published them, whether they are current or whether the content is true.",
            "history" => "The record alone cannot establish whether events are missing or when the work ran.",
            "custody" => "Signed links cannot establish ownership, the latest global state or the accuracy of the records.",
            "reuse" => "A matching computation cannot establish the source of the bytes, the truth of the page or who ran it first.",
            _ => "Bitcoin regtest is an isolated test network. This check establishes no mainnet finality, payment or independent operation.",
        }
    }.into();
    if report.redaction.profile == "full-local" {
        let note = v.policy_notice.take().unwrap_or_default();
        v.policy_notice = Some(
            format!(
                "Private export. Review any exposed URLs or event values before sharing. {note}"
            )
            .trim_end()
            .to_owned(),
        );
    }
    let replay = &mut report.sections.how_to_replay;
    if p.receipt_envelope_version.as_deref() == Some("calintio/free-check/1")
        && p.native_report_commitment.is_some()
    {
        replay.replay_note.push_str(" For the signed chain, run python3 -B free_protocol.py RECEIPT EVIDENCE_DIRECTORY --request REQUEST_PIN --operator OPERATOR_KEY --customer CUSTOMER_KEY --session SESSION_PIN from the companion directory. Substitute separately retained values.");
    }
    if p.receipt_envelope_version.as_deref() == Some("ailee-work-order/1")
        && p.native_report_commitment.is_some()
    {
        replay.replay_note.push_str(" To authenticate the signed delivery, use ailee-verify service exchange verify delivery.json --pin ORDER_PIN --trust trust.json --at ORIGINAL_REVIEW_TIME --evidence evidence with your retained order and trust context.");
    }
    if let Some(c) = &p.native_report_commitment {
        replay.replay_note.push_str(" Run offline from the evidence directory with the original pins. Compare the complete native JSON with the original result. The native commitment is SHA-256 of compact, recursively key-sorted UTF-8 JSON [\"ailee-service/2\",\"native-report\",RESULT] followed by one LF.");
        replay.replay_note.push_str(&format!(" To check the saved result with this candidate, run ailee-verify render-report --driver {} --native-report result.json --evaluation-policy {} --expected-report-commitment {}. This checks the result digest only.",p.driver,p.evaluation_policy,c));
    }
    report.report_sha256 = String::new();
    let mut val = serde_json::to_value(&report)
        .map_err(|e| VerifyError::new(ERR_SCHEMA, format!("report encode: {e}")))?;
    if let Some(obj) = val.as_object_mut() {
        obj.remove("report_sha256");
    }
    let canonical = raw_json(&val)?;
    report.report_sha256 = sha256_hex(&canonical);
    assert_epistemic_consistency(&report, source_native)?;
    Ok(report)
}

/// Fail-closed invariant check: derived reports can NEVER upgrade a false epistemic flag,
/// claim authority/payment/ownership/earnings, or issue a result on non-pass status.
pub fn assert_epistemic_consistency(
    report: &EvidenceReport,
    source_native: Option<&Value>,
) -> Result<()> {
    need(
        report.version == REPORT_VERSION,
        ERR_SCHEMA,
        "wrong report version",
    )?;
    need(
        report.derived_only && !report.authoritative,
        ERR_EPISTEMIC,
        "derived report must never claim authority",
    )?;
    need(
        !report.redaction.contains_unverified_external_notes,
        ERR_EPISTEMIC,
        "unverified external notes must never enter report body",
    )?;
    need(
        report.verdict.status == report.sections.verified_finding.status,
        ERR_EPISTEMIC,
        "verdict and finding statuses disagree",
    )?;
    if report.verdict.status != Status::Pass {
        need(
            !report.verdict.result_issued,
            ERR_EPISTEMIC,
            "non-pass report must not mark result_issued=true",
        )?;
    }
    if report.verdict.status == Status::Pass {
        need(
            report.provenance.native_predicate_value == Some(true),
            ERR_EPISTEMIC,
            "pass report requires native predicate == true",
        )?;
        need(
            report.provenance.native_error_code.is_none()
                && report.provenance.lifecycle_stage.is_none(),
            ERR_EPISTEMIC,
            "pass report must not carry error or lifecycle termination",
        )?;
        need(
            report.sections.verified_finding.checks.iter().all(|c| {
                c.status != CheckStatus::Failure
                    && (report.provenance.reduced_policy || c.status != CheckStatus::Indeterminate)
            }),
            ERR_EPISTEMIC,
            "pass report contains failed or unwaived indeterminate sub-check",
        )?;
    }
    for key in [
        "live_freshness_verified",
        "historical_capture_authenticated",
        "historical_time_verified",
        "publisher_identity_verified",
        "publisher_claims_verified",
        "pin_source_independence_verified",
        "independent_administration_verified",
        "ownership_verified",
        "payment_verified",
        "earnings_verified",
        "settlement_verified",
        "funding_verified",
        "operational_authority",
        "bitcoin_finality_verified",
    ] {
        need(
            report
                .sections
                .what_this_cannot_establish
                .epistemic_flags
                .get(key)
                == Some(&false),
            ERR_EPISTEMIC,
            format!("forbidden epistemic upgrade or missing boundary flag: {key}"),
        )?;
    }
    if let Some(native) = source_native {
        if let Some(obj) = native.as_object() {
            for (k, v) in obj {
                if v == &Value::Bool(false) {
                    if let Some(mapped) = report
                        .sections
                        .what_this_cannot_establish
                        .epistemic_flags
                        .get(k)
                    {
                        need(
                            !*mapped,
                            ERR_EPISTEMIC,
                            format!("report flipped native false flag {k} to true"),
                        )?;
                    }
                }
            }
            for forbidden_true in [
                "ownership_verified",
                "historical_time_verified",
                "execution_verified",
                "historical_execution_verified",
                "history_complete",
                "global_non_equivocation",
                "latest_head_proven",
                "local_execution_authorized",
                "original_remote_execution_verified",
                "physical_execution_verified",
                "freshness_verified",
                "independence_proven",
                "payment_verified",
                "earnings_verified",
                "funding_verified",
                "settlement_verified",
                "publisher_claims_verified",
                "publisher_identity_verified",
                "historical_capture_authenticated",
                "live_freshness_verified",
                "operational_authority",
                "independent_administration_verified",
                "pin_source_independence_verified",
                "mainnet_anchored",
                "bitcoin_finality_verified",
            ] {
                if let Some(v) = obj.get(forbidden_true) {
                    need(
                        v == &Value::Bool(false),
                        ERR_EPISTEMIC,
                        format!("native input asserts unsupported claim {forbidden_true}=true"),
                    )?;
                }
            }
            if let Some(earned) = obj.get("earned_sat") {
                need(
                    earned.as_u64() == Some(0),
                    ERR_EPISTEMIC,
                    "native input asserts nonzero earned_sat",
                )?;
            }
            if let Some(nested) = obj
                .get("input_observation_report")
                .and_then(Value::as_object)
            {
                for key in [
                    "historical_capture_authenticated",
                    "historical_time_verified",
                    "live_https_peer_authenticated",
                    "publisher_claims_verified",
                    "publisher_identity_verified",
                    "operational_authority",
                    "bitcoin_anchor_verified",
                ] {
                    if let Some(v) = nested.get(key) {
                        need(
                            v == &Value::Bool(false),
                            ERR_EPISTEMIC,
                            format!("nested observation asserts unsupported claim {key}=true"),
                        )?;
                    }
                }
            }
            if let Some(rt) = obj.get("regtest").and_then(Value::as_object) {
                for key in [
                    "mainnet_anchored",
                    "consensus_or_freshness_independently_verified",
                ] {
                    if let Some(v) = rt.get(key) {
                        need(
                            v == &Value::Bool(false),
                            ERR_EPISTEMIC,
                            format!("nested regtest asserts unsupported claim {key}=true"),
                        )?;
                    }
                }
            }
        }
    }
    Ok(())
}

pub fn base_epistemic_flags() -> BTreeMap<String, bool> {
    let mut m = BTreeMap::new();
    for k in [
        "bitcoin_anchor_verified",
        "bitcoin_finality_verified",
        "earnings_verified",
        "funding_verified",
        "historical_capture_authenticated",
        "historical_time_verified",
        "independent_administration_verified",
        "live_freshness_verified",
        "operational_authority",
        "ownership_verified",
        "payment_verified",
        "pin_source_independence_verified",
        "publisher_claims_verified",
        "publisher_identity_verified",
        "settlement_verified",
    ] {
        m.insert(k.to_owned(), false);
    }
    m
}

pub fn build_from_native(native: &Value, ctx: &RenderContext) -> Result<EvidenceReport> {
    let report = drivers::from_native(native, ctx)?;
    finalize_report(report, Some(native))
}

pub fn build_from_refusal(error_code: &str, ctx: &RenderContext) -> Result<EvidenceReport> {
    need(
        is_valid_error_code(error_code)
            && error_code.starts_with("ERR_")
            && match error_code {
                c if c.starts_with("ERR_CUSTODY") => ctx.driver == Driver::Custody,
                c if c.starts_with("ERR_INTERCHANGE") || c.starts_with("ERR_REPLAY") => {
                    ctx.driver == Driver::History
                }
                "ERR_COLLECTIVE" => ctx.driver == Driver::Collective,
                "ERR_WEB_GRAPH" | "ERR_WEB_PACKAGE" => ctx.driver == Driver::Web,
                "ERR_WEB_COMPUTATION" => matches!(ctx.driver, Driver::Web | Driver::Reuse),
                _ => true,
            },
        ERR_INPUT,
        "expected a native ERR_ code applicable to this driver",
    )?;
    let report = drivers::from_refusal(error_code, ctx)?;
    finalize_report(report, None)
}

pub fn build_from_lifecycle(stage: LifecycleStage, ctx: &RenderContext) -> Result<EvidenceReport> {
    let report = drivers::from_lifecycle(stage, ctx)?;
    finalize_report(report, None)
}

pub fn verify_report_json(raw: &[u8]) -> Result<EvidenceReport> {
    let val = parse_strict_json(raw)?;
    let report: EvidenceReport = serde_json::from_value(val.clone())
        .map_err(|e| VerifyError::new(ERR_SCHEMA, format!("report schema mismatch: {e}")))?;
    let mut copy = val;
    let obj = copy
        .as_object_mut()
        .ok_or_else(|| VerifyError::new(ERR_SCHEMA, "report must be JSON object"))?;
    obj.remove("report_sha256");
    let expected = sha256_hex(&raw_json(&copy)?);
    need(
        is_lower_hex(&report.report_sha256, 64) && report.report_sha256 == expected,
        ERR_SCHEMA,
        "report_sha256 mismatch",
    )?;
    assert_epistemic_consistency(&report, None)?;
    Ok(report)
}

pub fn render_format(report: &EvidenceReport, fmt: OutputFormat) -> Result<String> {
    let text = match fmt {
        OutputFormat::Json => {
            let val = serde_json::to_value(report)
                .map_err(|e| VerifyError::new(ERR_OUTPUT, format!("json encode: {e}")))?;
            String::from_utf8(raw_json(&val)?)
                .map_err(|_| VerifyError::new(ERR_OUTPUT, "non-utf8 json"))?
        }
        OutputFormat::Text => render::to_plain_text(report),
        OutputFormat::Markdown => render::to_markdown(report),
        OutputFormat::Html => render::to_html(report),
    };
    need(
        text.len() <= MAX_REPORT_OUTPUT_BYTES,
        ERR_OUTPUT,
        "rendered report exceeds 512 KiB bound",
    )?;
    Ok(text)
}

fn read_input(path: &Path) -> Result<Vec<u8>> {
    if path == Path::new("-") {
        use std::io::Read;
        let mut buf = Vec::new();
        std::io::stdin()
            .take(MAX_REPORT_INPUT_BYTES + 1)
            .read_to_end(&mut buf)
            .map_err(|_| VerifyError::new(ERR_INPUT, "cannot read stdin"))?;
        need(
            buf.len() as u64 <= MAX_REPORT_INPUT_BYTES,
            ERR_INPUT,
            "stdin exceeds 1 MiB bound",
        )?;
        Ok(buf)
    } else {
        read_bounded(path, MAX_REPORT_INPUT_BYTES, false)
            .map_err(|_| VerifyError::new(ERR_INPUT, "cannot read bounded input file"))
    }
}

pub fn run(args: RenderArgs) -> Result<String> {
    let manifest_sha256 = validate_optional_hex(&args.manifest_sha256, "manifest-sha256")?;
    let request_pin = validate_optional_hex(&args.request_pin, "request-pin")?;
    let expected_commitment = validate_optional_hex(
        &args.expected_report_commitment,
        "expected-report-commitment",
    )?;
    let receipt_format = validate_optional_receipt_format(&args.receipt_format)?;
    need(
        matches!(
            (args.driver, args.evaluation_policy),
            (_, EvaluationPolicy::Standard)
                | (Driver::Web, EvaluationPolicy::RequireEqualBodies)
                | (Driver::History, EvaluationPolicy::PrefixOnly)
        ),
        ERR_INPUT,
        "policy is not applicable to this driver",
    )?;
    need(
        args.evaluation_policy == EvaluationPolicy::Standard || args.native_report.is_some(),
        ERR_INPUT,
        "policy requires a native result",
    )?;
    need(
        args.execution_mode != ExecutionMode::LocallyReplayed
            || (args.native_report.is_some()
                && expected_commitment.is_some()
                && request_pin.is_some()
                && receipt_format.is_some()
                && manifest_sha256.is_some()
                && args.native_exit_code == Some(0)),
        ERR_INPUT,
        "local replay context requires signed-delivery metadata and expected commitment",
    )?;
    let ctx = RenderContext {
        driver: args.driver,
        redaction: if args.include_io_values || args.include_url_paths {
            RedactionProfile::FullLocal
        } else {
            args.redaction
        },
        policy: args.evaluation_policy,
        mode: args.execution_mode,
        include_url_paths: args.include_url_paths,
        include_io_values: args.include_io_values,
        native_exit_code: args.native_exit_code,
        manifest_sha256,
        request_pin,
        receipt_format,
        declared_input_bytes: args.declared_input_bytes,
    };

    let report = if let Some(path) = &args.native_report {
        let raw = read_input(path)?;
        let native = parse_strict_json(&raw)?;
        let expected_exit = if args.driver == Driver::Web
            && native["assessment"] == "incomplete_graph_diagnostic"
        {
            3
        } else {
            0
        };
        need(
            args.native_exit_code.is_none_or(|c| c == expected_exit),
            ERR_INPUT,
            "exit code contradicts native report",
        )?;
        if let Some(exp) = &expected_commitment {
            let got = native_report_commitment(&native)?;
            need(
                got == *exp,
                ERR_INPUT,
                "native report commitment does not match expected-report-commitment",
            )?;
        }
        build_from_native(&native, &ctx)?
    } else if let Some(code) = &args.error_code {
        need(
            expected_commitment.is_none(),
            ERR_INPUT,
            "expected-report-commitment requires --native-report",
        )?;
        need(
            args.native_exit_code.is_none_or(|c| c == 1),
            ERR_INPUT,
            "refusal requires exit code 1",
        )?;
        build_from_refusal(code, &ctx)?
    } else if let Some(stage) = args.lifecycle {
        need(
            expected_commitment.is_none(),
            ERR_INPUT,
            "expected-report-commitment requires --native-report",
        )?;
        need(
            args.native_exit_code.is_none(),
            ERR_INPUT,
            "lifecycle has no native exit code",
        )?;
        build_from_lifecycle(stage, &ctx)?
    } else {
        return Err(VerifyError::new(
            ERR_INPUT,
            "supply exactly one of --native-report, --error-code, or --lifecycle",
        ));
    };

    if let Some(check_path) = &args.check {
        let existing_raw = read_bounded(check_path, MAX_REPORT_INPUT_BYTES, false)
            .map_err(|_| VerifyError::new(ERR_INPUT, "cannot read --check file"))?;
        let existing = verify_report_json(&existing_raw)?;
        let regenerated_json = render_format(&report, OutputFormat::Json)?;
        let existing_canonical = String::from_utf8(raw_json(
            &serde_json::to_value(&existing).map_err(|_| VerifyError::new(ERR_SCHEMA, "encode"))?,
        )?)
        .map_err(|_| VerifyError::new(ERR_SCHEMA, "utf8"))?;
        need(
            existing_canonical == regenerated_json && existing_raw == regenerated_json.as_bytes(),
            ERR_SCHEMA,
            "derived report does not match fresh deterministic regeneration",
        )?;
    }

    let out = render_format(&report, args.format)?;
    if let Some(dest) = &args.output {
        crate::web_io::create_new(dest, out.as_bytes(), ERR_OUTPUT)?;
    }
    Ok(out)
}
