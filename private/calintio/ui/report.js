"use strict";
/* Shared zero-innerHTML renderer for derived `ailee-evidence-report/1` JSON.
 * Authoritative prose and verdicts originate strictly from Rust `ailee-verify render-report`. */
(function (root) {
  function mk(tag, text, cls) {
    const n = document.createElement(tag);
    if (text !== undefined && text !== null) n.textContent = String(text);
    if (cls) n.className = cls;
    return n;
  }

  function checkLabel(s) {
    if (s === "pass") return "PASS";
    if (s === "failure") return "FAILURE";
    if (s === "indeterminate") return "INDETERMINATE";
    return "NOT CHECKED";
  }

  function copyBtn(text, label, liveEl) {
    const b = mk("button", label || "Copy", "ev-copy");
    b.type = "button";
    b.onclick = async () => {
      try {
        await navigator.clipboard.writeText(String(text));
        if (liveEl) liveEl.textContent = "Copied to clipboard.";
      } catch {
        if (liveEl) liveEl.textContent = "Copy unavailable in this browser; select the text manually.";
      }
    };
    return b;
  }

  function renderEvidenceReport(report, options) {
    const opts = options || {};
    const wrap = mk("article", undefined, opts.dark ? "ev-report ev-dark" : "ev-report");
    if (!report || report.version !== "ailee-evidence-report/1" || report.derived_only !== true || report.authoritative !== false) {
      wrap.append(mk("p", "Derived report unavailable or unrecognized format. Rely on the signed native receipt.", "ev-notice"));
      return wrap;
    }

    const v = report.verdict || {};
    const sec = report.sections || {};
    const prov = report.provenance || {};
    const red = report.redaction || {};
    const live = mk("span", "", "ev-sr");
    live.setAttribute("role", "status");
    live.setAttribute("aria-live", "polite");

    const head = mk("header", undefined, "ev-head");
    head.append(mk("p", "AILEE Verify · " + prov.driver, "ev-kicker"));
    head.append(mk("h3", v.headline || "Verification report", "ev-title"));
    const badge = mk("div", v.outcome, "ev-badge ev-" + (v.status === "pass" ? "pass" : v.status === "failure" ? "failure" : "indeterminate"));
    badge.setAttribute("role", "status");
    head.append(badge);
    if (red.profile === "full-local") head.append(mk("p", "Private export. Review before sharing.", "ev-notice"));
    head.append(mk("h4", "What was checked"), mk("p", sec.what_was_checked.summary));
    head.append(mk("h4", "Why it matters"), mk("p", sec.what_this_means.summary));
    head.append(mk("p", v.boundary, "ev-meta"), mk("p", v.evidence_basis, "ev-meta"));
    wrap.append(head);

    const s1 = mk("section", undefined, "ev-sec");
    const dl1 = mk("dl", undefined, "ev-dl");
    for (const item of sec.what_was_checked.items || []) {
      dl1.append(mk("dt", item.label), mk("dd", item.value));
    }
    function fold(label, ...items) {
      const d = mk("details", undefined, "ev-details");
      d.append(mk("summary",label), ...items);
      return d;
    }
    const scope = fold("Scope, inputs and policy",
      mk("p", "Policy: " + prov.evaluation_policy + " · Redaction: " + red.profile + " · " + report.version, "ev-meta"));
    if (v.policy_notice) scope.append(mk("p", v.policy_notice, "ev-notice"));
    scope.append(dl1);
    s1.append(scope);
    wrap.append(s1);

    // 2. Findings
    const s2 = mk("section", undefined, "ev-sec");
    const native = mk("p", "Native result · " + prov.native_predicate + " = " + (prov.native_predicate_value ?? "no value") +
      (prov.native_exit_code == null ? "" : " · Exit " + prov.native_exit_code), "ev-meta");
    const tbl = mk("table", undefined, "ev-checks");
    const thead = mk("thead");
    const hr = mk("tr");
    hr.append(mk("th", "Claim"), mk("th", "Status"), mk("th", "Detail"));
    thead.append(hr);
    const tbody = mk("tbody");
    for (const c of sec.verified_finding.checks || []) {
      const tr = mk("tr");
      const tdLabel = mk("td", c.label);
      const tdSt = mk("td");
      const cls = ["pass", "failure", "indeterminate", "not_checked"].includes(c.status) ? c.status : "not_checked";
      tdSt.append(mk("span", checkLabel(c.status), "ev-pill ev-" + cls));
      const tdDet = mk("td", c.detail);
      tr.append(tdLabel, tdSt, tdDet);
      tbody.append(tr);
    }
    tbl.append(thead, tbody);
    s2.append(fold("Technical evidence and individual checks",native,mk("p",sec.verified_finding.summary),tbl));
    wrap.append(s2);

    const s4 = mk("section", undefined, "ev-sec");
    const ul = mk("ul", undefined, "ev-limits");
    for (const lim of sec.what_this_cannot_establish.limits || []) {
      const li = mk("li");
      li.append(mk("strong", lim.topic + ": "), document.createTextNode(lim.text));
      ul.append(li);
    }
    s4.append(fold("Limits and assumptions",ul));
    wrap.append(s4);

    // 5. How to replay it (expandable <details>)
    const s5 = mk("section", undefined, "ev-sec");
    const det = mk("details", undefined, "ev-details");
    if (opts.openDetails) det.open = true;
    det.append(mk("summary", "Offline instructions and reference values"));
    const dl5 = mk("dl", undefined, "ev-dl");
    for (const c of sec.how_to_replay.commitments || []) {
      const dd = mk("dd", undefined, "ev-code-row");
      dd.append(mk("code", c.value));
      if (/^[0-9a-f]{32,64}$/.test(c.value)) dd.append(copyBtn(c.value, "Copy", live));
      dl5.append(mk("dt", c.label), dd);
    }
    for (const rv of sec.how_to_replay.reference_values || []) {
      const dd = mk("dd");
      dd.append(mk("code", rv.value));
      dl5.append(mk("dt", rv.label), dd);
    }
    dl5.append(
      mk("dt", "Omitted / redacted"),
      mk("dd", undefined),
    );
    dl5.lastChild.append(mk("code", (red.omitted_fields || []).join(", ")));
    dl5.append(
      mk("dt", "Required offline artifacts"),
      mk("dd", (sec.how_to_replay.required_offline_artifacts || []).join(", ")),
    );
    det.append(dl5);
    const pre = mk("pre", sec.how_to_replay.replay_command, "ev-pre");
    pre.tabIndex = 0;
    det.append(pre);
    det.append(copyBtn(sec.how_to_replay.replay_command, "Copy replay command", live));
    det.append(mk("p", sec.how_to_replay.replay_note, "ev-meta"));
    det.append(mk("p", "Canonical report digest (excluding report_sha256): " + report.report_sha256, "ev-meta ev-mono"));
    s5.append(det);
    wrap.append(s5);
    wrap.append(live);

    return wrap;
  }

  root.renderEvidenceReport = renderEvidenceReport;
})(window);
