//! Deterministic plain-text and zero-JavaScript, strict-CSP HTML renderers.
//! Zero external assets, zero scripts, zero network requests, print-friendly styling.

use super::*;
use crate::explorer::terminal_text;
use ailee_verify::crypto::sha256_bytes;
use base64::{engine::general_purpose::STANDARD, Engine};
use std::fmt::Write as _;

const REPORT_CSS: &str = "\
:root{color-scheme:light dark;--bg:#edeef3;--card:#fcfcff;--ink:#060a1c;--muted:#3b435e;--line:#c0c2d3;--code:#edeef3;--pass-bg:#e7f6ef;--pass-fg:#0d563c;--pass-bd:#2a7f5f;--fail-bg:#fdeceb;--fail-fg:#7f1d1d;--fail-bd:#b42318;--ind-bg:#fff6e5;--ind-fg:#6b4400;--ind-bd:#a16207;--warn-bg:#fff3dc;--warn-bd:#b7791f;--accent:#483170;--glow:#c5c1d4}
@media(prefers-color-scheme:dark){:root:not(:has(#light:target)){--bg:#0a0b13;--card:#131522;--ink:#f4f6ff;--muted:#abb2ca;--line:#2a2c43;--code:#0a0b13;--pass-bg:#102b22;--pass-fg:#86efc5;--pass-bd:#3c9e78;--fail-bg:#331819;--fail-fg:#ffb4ae;--fail-bd:#e06c64;--ind-bg:#2e2412;--ind-fg:#ffd98a;--ind-bd:#d69e2e;--warn-bg:#2b2214;--warn-bd:#d69e2e;--accent:#d7c5ff;--glow:#241d43}}
:root:has(#dark:target){--bg:#0a0b13;--card:#131522;--ink:#f4f6ff;--muted:#abb2ca;--line:#2a2c43;--code:#0a0b13;--pass-bg:#102b22;--pass-fg:#86efc5;--pass-bd:#3c9e78;--fail-bg:#331819;--fail-fg:#ffb4ae;--fail-bd:#e06c64;--ind-bg:#2e2412;--ind-fg:#ffd98a;--ind-bd:#d69e2e;--warn-bg:#2b2214;--warn-bd:#d69e2e;--accent:#d7c5ff;--glow:#241d43}
*{box-sizing:border-box}
body{margin:0;padding:24px 16px 40px;background:radial-gradient(ellipse at 75% -10%,var(--glow),transparent 38rem),var(--bg);color:var(--ink);font:16px/1.55 system-ui,-apple-system,BlinkMacSystemFont,\"Segoe UI\",sans-serif}
.wrap{max-width:860px;margin:0 auto}
.banner{border:1px solid var(--warn-bd);background:var(--warn-bg);color:var(--ink);padding:12px 14px;border-radius:10px;margin:0 0 16px;font-size:.92rem}
.report{background:var(--card);border:1px solid var(--line);border-radius:20px;overflow-wrap:anywhere}
.head{padding:26px 28px;border-bottom:1px solid var(--line)}
.kicker{margin:0 0 6px;font-size:.76rem;font-weight:700;letter-spacing:.08em;text-transform:uppercase;color:var(--muted)}
h1{letter-spacing:-.035em;margin:0 0 14px;font-size:clamp(1.35rem,3vw,1.8rem);line-height:1.2}
.meta{margin:0;font-size:.88rem;color:var(--muted)}
.badge{display:inline-flex;align-items:center;gap:6px;padding:5px 11px;border-radius:999px;font-size:.82rem;font-weight:800;letter-spacing:.04em;margin-bottom:10px;border:2px solid}
.badge.pass{background:var(--pass-bg);color:var(--pass-fg);border-color:var(--pass-bd)}
.badge.failure{background:var(--fail-bg);color:var(--fail-fg);border-color:var(--fail-bd);border-width:3px}
.badge.indeterminate{background:var(--ind-bg);color:var(--ind-fg);border-color:var(--ind-bd);border-style:dashed}
.notice{margin:12px 0 0;padding:10px 12px;border-left:4px solid var(--warn-bd);background:var(--warn-bg);font-size:.9rem;border-radius:4px}
section{padding:14px 28px;border-bottom:1px solid var(--line)}
section:last-child{border-bottom:0}
h2{margin:20px 0 5px;font-size:1.08rem;line-height:1.3}
p{margin:0 0 10px}
p:last-child{margin-bottom:0}
dl{display:grid;grid-template-columns:minmax(150px,220px) minmax(0,1fr);gap:8px 16px;margin:12px 0 0}
dt{font-size:.86rem;font-weight:700;color:var(--muted)}
dd{margin:0;font-size:.93rem;overflow-wrap:anywhere}
.checks{width:100%;border-collapse:collapse;margin-top:12px;font-size:.9rem}
.checks th,.checks td{text-align:left;padding:8px 10px;border-top:1px solid var(--line);vertical-align:top}
.checks th{font-size:.78rem;text-transform:uppercase;letter-spacing:.05em;color:var(--muted)}
.pill{display:inline-block;padding:2px 8px;border-radius:6px;font-size:.75rem;font-weight:800;white-space:nowrap;border:1px solid}
.pill.pass{background:var(--pass-bg);color:var(--pass-fg);border-color:var(--pass-bd)}
.pill.failure{background:var(--fail-bg);color:var(--fail-fg);border-color:var(--fail-bd)}
.pill.indeterminate{background:var(--ind-bg);color:var(--ind-fg);border-color:var(--ind-bd);border-style:dashed}
.pill.not_checked{background:var(--code);color:var(--muted);border-color:var(--line)}
.limits{margin:0;padding-left:20px}
.limits li{margin:0 0 8px}
.limits li:last-child{margin-bottom:0}
details>summary{cursor:pointer;font-weight:700;color:var(--accent);padding:4px 0}
summary:focus-visible{outline:3px solid var(--accent);outline-offset:3px;border-radius:4px}
code,pre{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.85rem}
code{background:var(--code);padding:2px 5px;border-radius:4px;overflow-wrap:anywhere}
pre{background:var(--code);border:1px solid var(--line);border-radius:8px;padding:12px;white-space:pre-wrap;overflow-wrap:anywhere;margin:10px 0}
.foot{margin-top:14px;font-size:.8rem;color:var(--muted);overflow-wrap:anywhere}
@media(max-width:600px){body{padding:12px 10px 28px}.head,section{padding:16px}dl{grid-template-columns:1fr;gap:2px 0}dd{margin-bottom:8px}.checks thead{display:none}.checks tr{display:block;border-top:1px solid var(--line);padding:8px 0}.checks td{display:block;border:0;padding:2px 0}}
@media print{:root:has(#light),:root:has(#dark),:root{--bg:#fff;--card:#fff;--ink:#000;--muted:#333;--line:#aaa;--code:#f3f3f3;--pass-bg:#fff;--pass-fg:#000;--pass-bd:#000;--fail-bg:#fff;--fail-fg:#000;--fail-bd:#000;--ind-bg:#fff;--ind-fg:#000;--ind-bd:#000;--warn-bg:#fff;--warn-bd:#555;--accent:#000}body{padding:0;font-size:11pt;background:white;color:black}.wrap{max-width:none}.report{border:1px solid #000;border-radius:0}section,.head,.banner{padding:8pt 10pt}tr,li,dt,dd,pre,h2{break-inside:avoid}h2,summary,dt{break-after:avoid}details{break-inside:auto}details::details-content{display:block;content-visibility:visible}details>summary{color:#000}.checks{font-size:9.5pt}pre{font-size:8.5pt;border-color:#999}}
";

pub fn style_csp_hash() -> String {
    let digest = sha256_bytes(REPORT_CSS.as_bytes());
    format!("sha256-{}", STANDARD.encode(digest))
}

fn esc_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') {
            let _ = write!(out, "&#x{:x};", c as u32);
            continue;
        }
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

fn status_symbol(s: Status) -> &'static str {
    match s {
        Status::Pass => "PASS",
        Status::Failure => "FAILURE",
        Status::Indeterminate => "INDETERMINATE",
    }
}

fn check_css_class(s: CheckStatus) -> &'static str {
    match s {
        CheckStatus::Pass => "pass",
        CheckStatus::Failure => "failure",
        CheckStatus::Indeterminate => "indeterminate",
        CheckStatus::NotChecked => "not_checked",
    }
}

fn mode_banner(mode: &str) -> Option<&'static str> {
    match mode {
        "locally_replayed" => None,
        "archived_specimen" => Some("Archived example · No live observation"),
        _ => Some("Saved result · Verify the original evidence separately"),
    }
}

pub fn to_plain_text(r: &EvidenceReport) -> String {
    let mut s = String::new();
    let t = |x: &str| terminal_text(x);
    let _ = writeln!(
        s,
        "{}\n{} · {}",
        t(&r.verdict.headline),
        t(&r.provenance.driver),
        r.verdict.outcome
    );
    if let Some(banner) = mode_banner(&r.provenance.execution_mode) {
        let _ = writeln!(s, "{banner}");
    }
    if r.redaction.profile == "full-local" {
        let _ = writeln!(
            s,
            "Private export. Check for sensitive values before sharing."
        );
    }
    let _ = writeln!(
        s,
        "\nWHAT WAS CHECKED\n{}\n\nWHY IT MATTERS\n{}\n{}\n{}",
        t(&r.sections.what_was_checked.summary),
        t(&r.sections.what_this_means.summary),
        r.verdict.boundary,
        r.verdict.evidence_basis
    );
    let _ = writeln!(
        s,
        "\nTECHNICAL EVIDENCE\nFormat: {} | Keep the original evidence and any signed receipt",
        t(&r.version)
    );
    let _ = writeln!(
        s,
        "Driver: {} | Redaction: {} | Policy: {}\n{}",
        t(&r.provenance.driver),
        t(&r.redaction.profile),
        t(&r.provenance.evaluation_policy),
        native_line(r)
    );
    if let Some(n) = &r.verdict.policy_notice {
        let _ = writeln!(s, "Policy note: {}", t(n));
    }
    for item in &r.sections.what_was_checked.items {
        let _ = writeln!(s, "  - {}: {}", t(&item.label), t(&item.value));
    }

    let _ = writeln!(s, "\nINDIVIDUAL CHECKS");
    let _ = writeln!(
        s,
        "Status: {} | Report policy met: {} | Report authorizes retry: {}",
        status_symbol(r.sections.verified_finding.status),
        r.verdict.result_issued,
        r.verdict.retry_permitted
    );
    let _ = writeln!(s, "{}", t(&r.sections.verified_finding.summary));
    for c in &r.sections.verified_finding.checks {
        let _ = writeln!(
            s,
            "  [{}] {}: {}",
            c.status.label(),
            t(&c.label),
            t(&c.detail)
        );
    }

    let _ = writeln!(s, "\nLIMITS AND ASSUMPTIONS");
    for lim in &r.sections.what_this_cannot_establish.limits {
        let _ = writeln!(s, "  - {}: {}", t(&lim.topic), t(&lim.text));
    }

    let _ = writeln!(s, "\nOFFLINE REPLAY");
    for c in &r.sections.how_to_replay.commitments {
        let _ = writeln!(s, "  - {}: {}", t(&c.label), t(&c.value));
    }
    if !r.sections.how_to_replay.reference_values.is_empty() {
        let _ = writeln!(s, "  Reference values:");
        for rv in &r.sections.how_to_replay.reference_values {
            let _ = writeln!(s, "    - {}: {}", t(&rv.label), t(&rv.value));
        }
    }
    let _ = writeln!(
        s,
        "  Redacted/omitted fields: {}",
        t(&r.redaction.omitted_fields.join(", "))
    );
    let _ = writeln!(
        s,
        "  Offline replay command:\n    {}",
        t(&r.sections.how_to_replay.replay_command)
    );
    let _ = writeln!(
        s,
        "  Required offline artifacts: {}",
        t(&r.sections
            .how_to_replay
            .required_offline_artifacts
            .join(", "))
    );
    let _ = writeln!(s, "  {}", t(&r.sections.how_to_replay.replay_note));
    let _ = writeln!(
        s,
        "\nCanonical report digest (excluding report_sha256): {}\nGenerator: {} {} / {} ({})",
        t(&r.report_sha256),
        t(&r.generator.tool),
        t(&r.generator.tool_version),
        t(&r.generator.template_id),
        t(&r.generator.locale)
    );
    s
}

pub fn to_html(r: &EvidenceReport) -> String {
    let e = esc_html;
    let csp = format!(
        "default-src 'none'; style-src '{}'; img-src 'none'; script-src 'none'; connect-src 'none'; base-uri 'none'; form-action 'none'; object-src 'none'",
        style_csp_hash()
    );
    let status_cls = r.verdict.status.as_str();
    let title = format!(
        "AILEE Evidence Report - {} ({})",
        r.provenance.driver, r.verdict.outcome
    );

    let mut out = String::with_capacity(8192);
    let _ = write!(
        out,
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n<meta name=\"referrer\" content=\"no-referrer\">\n<meta http-equiv=\"Content-Security-Policy\" content=\"{}\">\n<title>{}</title>\n<style>{}</style>\n</head>\n<body><span id=\"light\"></span><span id=\"dark\"></span>\n<main class=\"wrap\">\n",
        e(&csp),
        e(&title),
        REPORT_CSS
    );

    let _ = write!(
        out,
        r#"<article class="report" aria-labelledby="report-title">
<header class="head"><p class="kicker">AILEE Verify · {} · {}</p>
<h1 id="report-title">{}</h1><div class="badge {status_cls}" role="status">{}</div>"#,
        e(&r.provenance.driver),
        mode_banner(&r.provenance.execution_mode).unwrap_or("Local replay"),
        e(&r.verdict.headline),
        e(&r.verdict.outcome)
    );
    if r.redaction.profile == "full-local" {
        out.push_str(
            r#"<p class="notice">Private export. Check for sensitive values before sharing.</p>"#,
        );
    }
    let _ = write!(
        out,
        r#"<h2>What was checked</h2><p>{}</p>
<h2>Why it matters</h2><p>{}</p><p class="meta">{}</p></header>
<section><details><summary>Scope, inputs and policy</summary><p>{}</p>
<p class="meta">Driver: {} · Policy: {} · Redaction: {} · Format: {}</p>"#,
        e(&r.sections.what_was_checked.summary),
        e(&r.sections.what_this_means.summary),
        e(&r.verdict.boundary),
        e(&r.verdict.evidence_basis),
        e(&r.provenance.driver),
        e(&r.provenance.evaluation_policy),
        e(&r.redaction.profile),
        e(&r.version)
    );
    if let Some(n) = &r.verdict.policy_notice {
        let _ = writeln!(out, "<p class=\"notice\">{}</p>", e(n));
    }
    out.push_str("<dl>");
    for item in &r.sections.what_was_checked.items {
        let _ = writeln!(
            out,
            "<dt>{}</dt><dd>{}</dd>",
            e(&item.label),
            e(&item.value)
        );
    }
    let _ = writeln!(out, "</dl></details>\n</section>");

    // Section 2
    let _ = write!(
        out,
        "<section><details><summary>Technical evidence and individual checks</summary><p>{}</p><p>{}</p><p class=\"meta\">Report policy met: <strong>{}</strong> &middot; Report authorizes retry: <strong>{}</strong></p>\n<table class=\"checks\">\n<thead><tr><th>Claim</th><th>Status</th><th>Detail</th></tr></thead>\n<tbody>\n",
        e(&native_line(r)),
        e(&r.sections.verified_finding.summary),
        r.verdict.result_issued,
        r.verdict.retry_permitted
    );
    for c in &r.sections.verified_finding.checks {
        let _ = writeln!(
            out,
            "<tr><td>{}</td><td><span class=\"pill {}\">{}</span></td><td>{}</td></tr>",
            e(&c.label),
            check_css_class(c.status),
            e(c.status.label()),
            e(&c.detail)
        );
    }
    let _ = writeln!(out, "</tbody>\n</table></details>\n</section>");

    out.push_str(
        r#"<section><details><summary>Limits and assumptions</summary><ul class="limits">"#,
    );
    for lim in &r.sections.what_this_cannot_establish.limits {
        let _ = writeln!(
            out,
            "<li><strong>{}:</strong> {}</li>",
            e(&lim.topic),
            e(&lim.text)
        );
    }
    let _ = writeln!(out, "</ul></details>\n</section>");

    out.push_str(
        "<section><details><summary>Offline instructions and reference values</summary><dl>",
    );
    for c in &r.sections.how_to_replay.commitments {
        let _ = writeln!(
            out,
            "<dt>{}</dt><dd><code>{}</code></dd>",
            e(&c.label),
            e(&c.value)
        );
    }
    for rv in &r.sections.how_to_replay.reference_values {
        let _ = writeln!(
            out,
            "<dt>{}</dt><dd><code>{}</code></dd>",
            e(&rv.label),
            e(&rv.value)
        );
    }
    let _ = writeln!(
        out,
        "<dt>Omitted / redacted</dt><dd><code>{}</code></dd>\n<dt>Required offline artifacts</dt><dd>{}</dd>\n</dl>\n<pre>{}</pre>\n<p class=\"meta\">{}</p>\n",
        e(&r.redaction.omitted_fields.join(", ")),
        e(&r.sections.how_to_replay.required_offline_artifacts.join(", ")),
        e(&r.sections.how_to_replay.replay_command),
        e(&r.sections.how_to_replay.replay_note)
    );

    let _ = writeln!(
        out,
        "<p class=\"foot\">Canonical report digest (excluding report_sha256): <code>{}</code><br>Generated by {} {} · Template {} ({})</p></details></section></article>\n<footer class=\"foot\">Derived report · Keep the original evidence and any signed receipt.</footer></main></body></html>",
        e(&r.report_sha256),
        e(&r.generator.tool),
        e(&r.generator.tool_version),
        e(&r.generator.template_id),
        e(&r.generator.locale)
    );
    out
}

fn native_line(r: &EvidenceReport) -> String {
    let p = &r.provenance;
    let flag = p
        .native_predicate_value
        .map(|b| b.to_string())
        .unwrap_or_else(|| "no value".into());
    let exit = p
        .native_exit_code
        .map(|n| format!(" / Exit {n}"))
        .unwrap_or_default();
    format!("Native result / {} = {flag}{exit}", p.native_predicate)
}

// CommonMark. Keep all supplied literals inside indented code blocks. Only
// closed, single-line summary templates are used as prose outside the blocks.
pub fn to_markdown(r: &EvidenceReport) -> String {
    let text = to_plain_text(r);
    let (summary, technical) = text
        .split_once("\nTECHNICAL EVIDENCE\n")
        .expect("fixed report layout");
    let mut md = String::from("# ");
    for line in summary.lines() {
        if matches!(line, "WHAT WAS CHECKED" | "WHY IT MATTERS") {
            md.push_str("## ");
        }
        let _ = writeln!(md, "{line}\n");
    }
    for line in technical.lines() {
        if matches!(
            line,
            "INDIVIDUAL CHECKS" | "LIMITS AND ASSUMPTIONS" | "OFFLINE REPLAY"
        ) {
            let _ = writeln!(md, "\n</details>\n\n<details><summary>{line}</summary>\n");
        } else {
            if line.starts_with("Format: ") {
                md.push_str("<details><summary>Scope, inputs and policy</summary>\n\n");
            }
            let _ = writeln!(md, "    {line}");
        }
    }
    md.push_str("\n</details>\n");
    md
}
