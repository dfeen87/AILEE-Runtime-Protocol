"use strict";
const $ = (id) => document.getElementById(id);
const token = location.hash.slice(1);
const profiles = {
  web: [
    "Web comparison",
    "The origin and mirror satisfy the supplied comparison rules. This does not establish who published them or whether they’re current.",
  ],
  history: [
    "History replay",
    "The supplied history replayed under the selected witness and trust policy. Later events are outside this check.",
  ],
  custody: [
    "Custody chain",
    "The signed chain connects the retained record to the expected head. This does not establish physical custody.",
  ],
  reuse: [
    "Computation replay",
    "Recomputing the snapshot produced the recorded output. No claim is made about the original executor.",
  ],
  collective: [
    "Collective inclusion",
    "The package passed its policy and Bitcoin inclusion checks at the supplied regtest tip. This is historical test evidence.",
  ],
};
const node = (tag, text, cls) => {
  const n = document.createElement(tag);
  if (text !== undefined) n.textContent = text;
  if (cls) n.className = cls;
  return n;
};
const p = (t) => node("p", t),
  btn = (t, id, secondary = false) => {
    const n = node("button", t, secondary ? "secondary" : "");
    n.type = "button";
    n.id = id;
    return n;
  };
const fmt = (n) => n.toLocaleString("en-US");
function rows(items) {
  let dl = node("dl");
  for (const [k, v] of items) dl.append(node("dt", k), node("dd", v));
  return dl;
}
function more(t, ...els) {
  let d = node("details");
  d.append(node("summary", t), ...els);
  return d;
}
function checkbox(text, id) {
  let l = node("label", undefined, "line"),
    i = node("input");
  i.type = "checkbox";
  i.id = id;
  l.append(i, node("span", text));
  return l;
}
function field(text, id, value = "", type = "text") {
  let l = node("label", text),
    i = node("input");
  i.id = id;
  i.value = value;
  i.type = type;
  i.autocomplete = "off";
  if (type === "number") {
    i.min = "1";
    i.step = "1";
    i.required = true;
  }
  l.append(i);
  return l;
}
const panel = $("panel");
let state = null,
  mode = "",
  busy = false,
  polling = false,
  stamp = 0;
function error(msg) {
  $("error").hidden = false;
  $("error").textContent = msg;
  $("error").focus();
}
async function api(url, body) {
  const headers = { "X-Case": token };
  let init = { headers };
  if (body) {
    headers["Content-Type"] = "application/json";
    Object.assign(init, { method: "POST", body: JSON.stringify(body) });
  }
  const r = await fetch(url, init),
    data = await r.json();
  if (!r.ok) throw Error(data.error || "Open your private session link again.");
  return data;
}
async function act(action, params = {}) {
  if (busy) return;
  busy = true;
  stamp++;
  $("error").hidden = true;
  try {
    let s = await api("/decision", {
      action,
      consent: true,
      params,
      revision: state.revision,
    });
    mode = action === "tip" ? "details" : "";
    display(s, true);
  } catch (e) {
    error(e.message);
    for (const c of document.querySelectorAll(
      'form input[type="checkbox"].approval',
    )) {
      c.checked = false;
      c.dispatchEvent(new Event("change"));
    }
  } finally {
    busy = false;
  }
}
function plain(text, id, fn) {
  const n = btn(text, id, true);
  n.onclick = fn;
  return n;
}
function form(action, text, consent, params, inputs = [], alt = null) {
  const f = node("form"),
    c = checkbox(consent, "consent"),
    box = c.firstChild,
    go = btn(text, action),
    row = node("div", undefined, "actions");
  box.className = "approval";
  box.required = true;
  go.type = "submit";
  go.disabled = true;
  box.onchange = () => (go.disabled = !box.checked);
  f.oninput = (e) => {
    if (e.target !== box) {
      box.checked = false;
      go.disabled = true;
    }
  };
  f.onsubmit = (e) => {
    e.preventDefault();
    if (!box.checked) return;
    go.disabled = true;
    act(action, params());
  };
  row.append(go);
  if (alt) row.append(alt);
  f.append(...inputs, c, row);
  return f;
}
function heading(t, label) {
  if (label) panel.append(node("span", label, "tag"));
  let h = node("h1", t);
  h.id = "title";
  h.tabIndex = -1;
  panel.append(h);
}
function note(job) {
  return rows([
    ["Check", profiles[job.manifest.driver][0]],
    ["Files", Object.keys(job.manifest.files).join(", ")],
    ["Size", fmt(job.bytes) + " bytes"],
  ]);
}
function pins(s) {
  let r = [
    ["Operator", s.pins.operator],
    ["Customer", s.pins.customer],
    ["Session", s.pins.session],
  ];
  if (s.request && s.job) r.push(["Request pin", s.request]);
  if (s.result)
    r.push(
      ["Criterion", s.result.predicate],
      ["Native report", s.result.report],
    );
  if (s.job) r.push(...Object.entries(s.job.manifest.files));
  return more(
    "Identity and evidence details",
    rows(r),
    p(
      "Pairing is local to this preview. Retain these pins separately for offline replay.",
    ),
  );
}
function limits(s) {
  const o = s.offer;
  return rows([
    ["Services", o.drivers.map((k) => profiles[k][0]).join(", ")],
    ["Capacity", "One active check"],
    ["Per check", fmt(o.limit) + " bytes"],
    ["Reserved", s.reserved + " of " + o.jobs + " checks"],
    ["Total reserved", fmt(s.volume) + " of " + fmt(o.budget) + " bytes"],
    ["Attempts", s.attempts],
  ]);
}
function operator(s) {
  const st = s.stage,
    decline = plain("Decline", "decline", () => act("decline"));
  if (st === "off") {
    heading("Offer free checks", "Off by default");
    panel.append(
      p(
        "Choose what you can verify. Each acceptance reserves one check and its bytes, even if it is later cancelled. Only one check runs at a time.",
      ),
    );
    let services = node("fieldset");
    services.append(node("legend", "Supported checks"));
    for (const [k, [name]] of Object.entries(profiles))
      services.append(checkbox(name, k));
    let inputs = [
      services,
      field("Maximum checks · 1–5", "jobs", "1", "number"),
      field("Bytes per check · up to 262,144", "limit", "131072", "number"),
      field("Total bytes · up to 1,048,576", "budget", "262144", "number"),
      field("Optional Bitcoin regtest address", "address"),
      node(
        "small",
        "Leave blank to disable tips. Only enter a disposable public bcrt1q receiving address. Never enter a key.",
      ),
    ];
    panel.append(
      form(
        "enable",
        "Offer free checks",
        "I opt in to these limits for this private session. Each job still needs my approval.",
        () => ({
          drivers: Object.keys(profiles).filter((k) => $(k).checked),
          jobs: Number($("jobs").value),
          limit: Number($("limit").value),
          budget: Number($("budget").value),
          destination: $("address").value.trim() || null,
        }),
        inputs,
      ),
    );
    return;
  }
  if (st === "review" || st === "ready" || st === "accepted") {
    heading(
      {
        review: "Review free request",
        ready: "Evidence received",
        accepted: "Waiting for permission",
      }[st],
      profiles[s.job.manifest.driver][0],
    );
    panel.append(
      note(s.job),
      p("Expires " + new Date(s.job.until * 1000).toLocaleTimeString() + "."),
    );
    if (st === "review")
      panel.append(
        form(
          "accept",
          "Accept request",
          "Reserve this work within my limits. The customer still controls file sharing.",
          () => ({}),
          [],
          decline,
        ),
      );
    else if (st === "ready")
      panel.append(
        form(
          "run",
          "Run verification",
          "Run this authorized check once and return the signed result.",
          () => ({}),
          [],
          decline,
        ),
      );
    else
      panel.append(
        p(
          "No verification runs until the customer releases the files and you choose to proceed.",
        ),
        decline,
      );
  } else {
    heading(
      {
        available: "Ready for requests",
        delivered: "Signed result prepared",
        paused: "Free checks paused",
        refused: "Request outside limits",
        running: "Checking evidence",
      }[st] || "Check " + st,
      "Operator",
    );
    panel.append(
      p(
        st === "delivered"
          ? "The customer independently checks this result. Delivery alone establishes no earnings."
          : "Limits apply to this workspace and survive a restart.",
      ),
    );
    if (st !== "running")
      panel.append(
        st === "paused"
          ? plain("Resume", "resume", () => act("resume"))
          : plain("Pause new checks", "pause", () => act("pause")),
      );
  }
  panel.append(limits(s));
}
function select(s) {
  heading("Request a free check", "Free verification");
  const choices = Object.keys(profiles).filter(
    (k) =>
      s.choices[k] &&
      s.offer.drivers.includes(k) &&
      s.slots_left > 0 &&
      s.choices[k].bytes <= Math.min(s.offer.limit, s.bytes_left),
  );
  if (!choices.length) {
    panel.append(p("No supported input fits this operator’s limits."));
    return;
  }
  const service = node("select");
  service.id = "driver";
  for (const k of choices) {
    let opt = node("option", profiles[k][0]);
    opt.value = k;
    service.append(opt);
  }
  const l = node("label", "What would you like to check?");
  l.append(service);
  const detail = node("div");
  const update = () => {
    let c = s.choices[service.value];
    detail.replaceChildren(
      note(c),
      node(
        "small",
        c.example
          ? "Included example · No live data"
          : "Your staged files · Kept here until you agree to share",
      ),
    );
  };
  update();
  service.onchange = update;
  panel.append(
    p(
      "Your paired operator reviews the request first. You decide whether to share the files after acceptance.",
    ),
    form(
      "request",
      "Request free check",
      "Send the check type, file names, size, digests and policy pins to this operator. Keep my files here.",
      () => ({ driver: service.value }),
      [l, detail],
    ),
  );
}
async function download(id) {
  try {
    const data = await api("/receipt/" + id);
    const url = URL.createObjectURL(
      new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }),
    );
    let a = node("a");
    a.href = url;
    a.download = "verification-" + id.slice(0, 12) + ".json";
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 3000);
  } catch (e) {
    error(e.message);
  }
}
async function downloadReport(id, fmt, reveal) {
  try {
    const params = new URLSearchParams({
      format: fmt,
      download: "1",
      redaction: reveal ? "full-local" : "shareable-redacted",
      include_url_paths: reveal ? "1" : "0",
      include_io_values: reveal ? "1" : "0",
    });
    const r = await fetch("/report/" + id + "?" + params.toString(), {
      cache: "no-store",
      redirect: "error",
      credentials: "omit",
      headers: { "X-Case": token },
    });
    if (!r.ok) throw Error("Report export failed.");
    const url = URL.createObjectURL(await r.blob());
    let a = node("a");
    a.href = url;
    const opt = $("reveal-local");
    if(opt) opt.checked=false;
    a.download = "ailee-" + id.slice(0, 12) + ".report." + (fmt === "text" ? "txt" : fmt === "markdown" ? "md" : fmt);
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 30000);
  } catch (e) {
    error(e.message);
  }
}
function statusExports(pin) {
  const group = node("div",undefined,"ev-actions");
  group.append(node("span","Save status only · No verified receipt","ev-group-label"));
  for (const [fmt,label] of [["html","HTML"],["text","Text"],["markdown","Markdown"],["json","JSON"]])
    group.append(plain(label,"status-"+fmt,()=>downloadReport(pin,fmt,false)));
  return group;
}
function result(s) {
  const k = s.result.driver,
    tip = s.tip;
  if (mode === "tip" && !tip) {
    heading("Optional tip", "Bitcoin · Regtest only");
    panel.append(
      p(
        "Your free result is complete. This private preview can show details for a separate test wallet. No funds move here.",
      ),
      rows([
        ["To", s.destination],
        ["Operator key", s.pins.operator],
      ]),
    );
    const input = field(
      "Amount in test sats · 546–100,000",
      "amount",
      "",
      "number",
    );
    input.lastChild.min = "546";
    input.lastChild.max = "100000";
    const f = node("form"),
      b = btn("Review tip details", "tip"),
      r = node("div", undefined, "actions");
    b.type = "submit";
    r.append(
      b,
      plain("No thanks", "skip", () => act("skip")),
    );
    f.append(
      input,
      node(
        "small",
        "Your separate wallet sets the network fee. Review the full cost there.",
      ),
      r,
    );
    f.onsubmit = (e) => {
      e.preventDefault();
      act("tip", { amount: Number($("amount").value) });
    };
    panel.append(
      f,
      plain("Back to result", "back", () => {
        mode = "";
        display(s, true);
      }),
    );
    return;
  }
  if (tip?.choice === "prepared" && mode === "details") {
    heading("Review in your own wallet", "Optional tip · Regtest");
    panel.append(
      rows([
        ["Amount", fmt(tip.amount_sat) + " test sats"],
        ["Destination", tip.destination],
        ["Network", "Bitcoin regtest"],
      ]),
      node("p", "Nothing has been sent or confirmed here.", "box"),
      p(
        "If you choose to continue, enter these details in a separate disposable test wallet. Check the address, amount and fee there before approving. Check its history before any retry.",
      ),
      plain("Return to verified result", "back", () => {
        mode = "result";
        display(s, true);
      }),
    );
    return;
  }
  heading("Verified result", "Result · Free check");
  panel.append(node("h2", profiles[k][0]));
  if (s.derived_report && typeof renderEvidenceReport === "function") {
    panel.append(renderEvidenceReport(s.derived_report));
  } else {
    panel.append(p("Readable view unavailable. Keep your signed receipt and original inputs."));
  }
  const revealWrap = checkbox(
    "Include private URL paths, queries or event values in this local download. Review before sharing.",
    "reveal-local",
  );
  const revealBox = revealWrap.firstChild;
  const exportRow = node("div", undefined, "ev-actions");
  exportRow.append(
    node("span", "Derived readable exports (shareable-redacted by default)", "ev-group-label"),
    plain("Save HTML report", "report-html", () => downloadReport(s.request, "html", revealBox.checked)),
    plain("Save text report", "report-text", () => downloadReport(s.request, "text", revealBox.checked)),
    plain("Save Markdown report", "report-markdown", () => downloadReport(s.request, "markdown", revealBox.checked)),
    plain("Save JSON report", "report-json", () => downloadReport(s.request, "json", revealBox.checked)),
    node("span", "Authoritative signed receipt (separate)", "ev-group-label"),
    plain("Save signed receipt", "receipt", () => download(s.request)),
  );
  if (["web","history","reuse"].includes(k)) panel.append(revealWrap);
  panel.append(exportRow);
  if (s.destination && !tip) {
    const r = node("div", undefined, "actions");
    r.append(
      plain("No thanks", "skip", () => act("skip")),
      plain("Optional tip", "optional", () => {
        mode = "tip";
        display(s, true);
      }),
    );
    panel.append(
      node("p", "Separate from this verification result: a thank-you tip is entirely optional (regtest only).", "box"),
      r,
    );
  } else if (tip?.choice === "prepared")
    panel.append(
      plain("View saved tip details", "details", () => {
        mode = "details";
        display(s, true);
      }),
    );
  else if (tip) panel.append(p("Tip skipped. Your result stays available."));
  if (s.offer && s.slots_left > 0 && s.bytes_left > 0)
    panel.append(plain("New request", "again", () => act("again")));
}
function customer(s) {
  const st = s.stage,
    cancel = plain("Cancel request", "cancel", () => act("cancel"));
  if (st === "verified") result(s);
  else if (st === "available") select(s);
  else if (st === "waiting") {
    heading("Request a free check");
    panel.append(
      p(
        "Waiting for your paired operator to offer free checks. No files have been shared.",
      ),
    );
  } else if (st === "requested") {
    heading("Request sent");
    panel.append(
      p("Waiting for the operator to accept. Your files are still here."),
      note(s.job),
      cancel,
    );
  } else if (st === "accepted") {
    heading("Share these files?", "Request accepted");
    panel.append(
      p(
        "These files will be encrypted for your paired operator. Files cannot be recalled once sent.",
      ),
      note(s.job),
      node(
        "small",
        "Operator key " +
          s.pins.operator +
          " · Accepted until " +
          new Date(s.job.until * 1000).toLocaleTimeString() +
          ".",
      ),
      form(
        "release",
        "Share files for this check",
        "I have permission to share exactly these files for one free check.",
        () => ({}),
        [],
        cancel,
      ),
    );
  } else if (st === "released") {
    heading("Checking your files");
    panel.append(
      p(
        "Your operator will run the check. Your device will verify the signed result against your original files.",
      ),
      note(s.job),
    );
  } else {
    heading(
      {
        failed: "Verification did not pass",
        interrupted: "Check interrupted",
        refused: "Operator limit reached",
      }[st] || "Request " + st,
    );
    if (s.derived_report && typeof renderEvidenceReport === "function") {
      panel.append(renderEvidenceReport(s.derived_report), statusExports(s.request));
    } else {
      panel.append(
        p(
          "No verified result was issued for this request. No automatic retry will run.",
        ),
      );
    }
    if (s.offer && s.slots_left > 0 && s.bytes_left > 0)
      panel.append(plain("New request", "again", () => act("again")));
  }
}
function display(s, focus = false) {
  $("status").textContent =
    s.problem ||
    s.warning ||
    (s.queued ? "Encrypted message queued for delivery." : "");
  if (state && s.revision === state.revision && !focus) return;
  state = s;
  $("role").textContent = s.role === "customer" ? "Customer" : "Operator";
  panel.hidden = false;
  panel.replaceChildren();
  $("steps").replaceChildren();
  $("records").replaceChildren();
  if (s.role === "operator") operator(s);
  else {
    let index =
      s.stage === "verified"
        ? mode === "tip" || (s.tip?.choice === "prepared" && mode === "details")
          ? 2
          : 1
        : 0;
    let steps = [
      "Request",
      "Verified result",
      s.destination ? "Optional tip" : null,
    ];
    steps.forEach((t, i) => {
      if (t) {
        const el = node("span", i + 1 + "  " + t);
        if (i === index) el.setAttribute("aria-current", "step");
        $("steps").append(el);
      }
    });
    customer(s);
    if (s.saved.length)
      $("records").append(
        more(
          "Saved receipts (" + s.saved.length + ")",
          ...s.saved.map((id) => {
            const row = node("div",undefined,"ev-actions");
            row.append(plain("Save receipt " + id.slice(0, 12) + "…","save-"+id,()=>download(id)));
            for (const [fmt,label] of [["html","HTML"],["text","Text"],["markdown","Markdown"],["json","JSON"]])
              row.append(plain(label+" report","saved-"+fmt+"-"+id,()=>downloadReport(id,fmt,false)));
            return row;
          }),
        ),
      );
  }
  panel.append(pins(s));
  if (focus) $("title").focus();
}
async function refresh() {
  if (busy || polling) return;
  polling = true;
  let mark = stamp;
  try {
    const s = await api("/state");
    if (mark === stamp && !busy)
      display(s, state !== null && state.revision !== s.revision);
  } catch (e) {
    $("status").textContent =
      "Session unavailable. Reopen the private link to resume. Do not repeat a pending decision.";
  } finally {
    polling = false;
  }
}
refresh();
setInterval(refresh, 500);
