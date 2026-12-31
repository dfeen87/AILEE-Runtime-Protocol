"use strict";
const $ = (id) => document.getElementById(id),
  token = location.hash.slice(1);
const esc = (v) =>
  String(v ?? "").replace(
    /[&<>"']/g,
    (k) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
        k
      ],
  );
const icons = {
  grid: "M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z",
  inbox: "M3 13l3-9h12l3 9v7H3z M3 13h5l2 3h4l2-3h5",
  pulse: "M2 12h5l3-9 4 18 3-9h5",
  settings:
    "M3 7h5m4 0h9M3 17h10m4 0h4 M12 7a2 2 0 1 1-4 0 2 2 0 1 1 4 0 M17 17a2 2 0 1 1-4 0 2 2 0 1 1 4 0",
  arrow: "M4 12h16m-6-6 6 6-6 6",
  right: "m9 6 6 6-6 6",
  refresh: "M20 10A8 8 0 1 0 19 16 M20 4v6h-6",
  lock: "M5 10h14v11H5z M8 10V7a4 4 0 0 1 8 0v3 M12 14v3",
  power: "M12 2v9m-5-6a9 9 0 1 0 10 0",
  check: "m4 12 5 5L20 6",
  shield: "M12 2 3 6v5q0 7 9 11 9-4 9-11V6z m-4 10 3 3 5-6",
  web: "M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0 M3 12h18 M12 3Q5 12 12 21 19 12 12 3",
  history: "M3 11a9 9 0 1 1 2 7 M3 5v6h6 M12 7v6l4 2",
  custody:
    "M10 14a5 5 0 0 1 0-7l3-3a5 5 0 1 1 7 7l-2 2 M14 10a5 5 0 0 1 0 7l-3 3a5 5 0 1 1-7-7l2-2",
  reuse: "m8 7-5 5 5 5m8-10 5 5-5 5M14 4l-4 16",
  collective: "m12 3 10 5-10 5L2 8z M2 12l10 5 10-5M2 16l10 5 10-5",
  server: "M3 4h18v6H3z M3 14h18v6H3z M7 7h1m-1 10h1",
  pause: "M7 5h3v14H7z M14 5h3v14h-3z",
  play: "M6 4v16l14-8z",
  file: "M5 3h9l5 5v13H5z M14 3v6h5 M9 13h6m-6 4h4",
  download: "M12 3v12m-5-5 5 5 5-5 M4 15v6h16v-6",
  person: "M16 7a4 4 0 1 1-8 0 4 4 0 1 1 8 0 M4 21v-2a8 6 0 0 1 16 0v2",
};
const icon = (k, n = 18) =>
  `<svg width="${n}" height="${n}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${icons[k]}"/></svg>`;
const pages = {
  overview: ["Overview", "grid"],
  inbox: ["Service Inbox", "inbox"],
  activity: ["Activity & Evidence", "pulse"],
  settings: ["Rewards & Settings", "settings"],
};
const drivers = {
  web: [
    "Web comparison",
    "Compare origin and mirror using the supplied graph and rules. Freshness is outside scope.",
  ],
  history: [
    "History replay",
    "Replay the pinned history using its witness and trust policy.",
  ],
  custody: [
    "Custody chain",
    "Trace the signed chain to the expected head. Physical custody is outside scope.",
  ],
  reuse: [
    "Computation replay",
    "Recompute the snapshot and match the recorded output.",
  ],
  collective: [
    "Collective inclusion",
    "Check the package and historical Bitcoin inclusion at a supplied regtest tip.",
  ],
};
const name = (k) => drivers[k]?.[0] || "Unknown service";
const fmt = (n) => Number(n).toLocaleString("en-US"),
  bytes = (n) => fmt(n) + " B";
const stamp = (t) =>
  t
    ? new Date(t * 1000).toLocaleTimeString("en-US", {
        hour: "numeric",
        minute: "2-digit",
        second: "2-digit",
      })
    : "None this run";
const short = (p) => (p ? esc(p.slice(0, 7) + "…" + p.slice(-5)) : "—");
const chip = (t, c = "") =>
  `<span class="chip ${c}"><i class="dot"></i>${esc(t)}</span>`;
const tile = (d) => `<span class="tile ${d}">${icon(d, 20)}</span>`;
const btn = (id, text, cl = "", glyph = "") =>
  `<button type="button" data-do="${id}" class="${cl}">${glyph ? icon(glyph, 16) : ""}${esc(text)}</button>`;
const more = (t, o) =>
  `<details><summary>${esc(t)}</summary><pre tabindex="0">${esc(JSON.stringify(o, null, 2))}</pre></details>`;
const rows = (items) =>
  `<dl>${items.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join("")}</dl>`;
const card = (heading, body, extra = "", cl = "") =>
  `<section class="card ${cl}"><div class="between"><h2>${esc(heading)}</h2>${extra}</div>${body}</section>`;
const empty = (glyph, t, p) =>
  `<div class="empty">${tile(glyph)}<h3>${esc(t)}</h3><p>${esc(p)}</p></div>`;
let s,
  page = "overview",
  busy = false,
  polling = false,
  generation = 0,
  task = null,
  lastShape,
  stopped = false,
  stale = false,
  noticeTimer;
const active = () =>
  ["review", "accepted", "ready", "running"].includes(s.stage);
const expired = () => s.now >= s.until,
  full = () =>
    s.offer && (s.reserved >= s.offer.jobs || s.volume >= s.offer.budget);
const fresh = () =>
  !s.problem &&
  s.relay_poll &&
  s.now >= s.relay_poll &&
  s.now - s.relay_poll <= 5;
const native = () => s.native.status;
// A successful authenticated local relay response is required before consent.
// Do not automatically submit work when readiness changes.
const needsRelay = (action) =>
  ["enable", "accept", "run", "resume"].includes(action);
function updateReadiness() {
  const ready = !!s && !stale && !expired() && !!fresh();
  const enable = $("enable"), setup = $("relaySetupStatus");
  if (enable) enable.disabled = !ready || busy;
  if (setup) {
    const message = expired() ? "Session ended." : s?.connection === "offline" ? "Relay offline or unavailable. Retrying automatically." : ready ? "Local relay ready." : "Connecting to the local relay. You can choose services while waiting.";
    if (setup.textContent !== message) setup.textContent = message;
  }
  if ($("modal").open && task && needsRelay(task.action)) {
    $("commit").disabled = busy || !ready;
    const note = $("relayDecisionStatus");
    note.hidden = ready;
    if (!ready) note.textContent = expired() ? "Session ended. Close this decision." : "Waiting for a fresh local relay response. Review and confirm when ready.";
  }
}
const stateLabel = {
  review: "Needs review",
  accepted: "Awaiting files",
  ready: "Ready to run",
  running: "In progress",
  delivered: "Sent for replay",
  failed: "Failed",
  declined: "Declined",
  refused: "Refused",
  expired: "Expired",
  interrupted: "Interrupted",
  cancelled: "Cancelled",
};
function availability() {
  if (expired()) return "Session ended";
  if (s.connection === "offline") return "Relay unavailable";
  if (active()) return "Slot occupied";
  if (s.stage === "off") return "Off duty";
  if (s.stage === "paused") return "Paused";
  if (full()) return "Limit reached";
  if (!fresh()) return "Relay pending";
  return "Available";
}
function toggle() {
  if (expired() || active() || !s.offer) return "";
  return s.stage === "paused"
    ? !full()
      ? btn("resume", "Resume offers", "", "play")
      : ""
    : btn("pause", "Pause offers", "", "pause");
}
function art() {
  let lines = "";
  for (let i = 0; i < 28; i++) {
    lines += `<path d="M-15 ${212 + i * 3} C115 ${275 - i * 5},148 ${304 - i * 6},231 ${145 + i * 3} S358 ${-4 + i * 5},448 ${14 + i * 7}"/>`;
  }
  return `<svg class="art" viewBox="0 0 400 260" preserveAspectRatio="xMaxYMid slice" aria-hidden="true"><defs><linearGradient id="wave"><stop stop-color="#89e7bd" stop-opacity="0"/><stop offset=".65" stop-color="#89e7bd" stop-opacity=".55"/><stop offset="1" stop-color="#beffab" stop-opacity=".85"/></linearGradient></defs><g stroke="url(#wave)" stroke-width=".9" fill="none">${lines}</g><g fill="#c5ffa9" stroke="#b9ffac" stroke-opacity=".22" stroke-width="10"><circle cx="239" cy="154" r="4"/><circle cx="327" cy="94" r="3"/><circle cx="368" cy="181" r="4"/></g></svg>`;
}
function hero() {
  let [t, p, d, b] = expired()
    ? [
        "Session ended",
        s.pilot ? "Keep this case for your records. New requests need a new case." : "Keep your case for historical replay. Start a new case for new requests.",
        "activity",
        "Review evidence",
      ]
    : active()
      ? [
          s.stage === "review" ? "New request to review" : stateLabel[s.stage],
          name(s.job.manifest.driver) +
            " · " +
            bytes(s.job.bytes) +
            " · Free check",
          "inbox",
          s.stage === "ready" ? "Review & run" : "View request",
        ]
      : !s.offer
        ? [
            "Set up free checks",
            "Choose the services and limits you’re comfortable offering. You approve every request.",
            "settings",
            "Set up availability",
          ]
        : s.stage === "paused"
          ? [
              "Offers are paused",
              "New requests are on hold. Your saved work and limits stay in place.",
              "settings",
              "View settings",
            ]
          : full()
            ? [
                "Free limit reached",
                s.pilot ? "This case has no capacity left. You can still review signed deliveries." : "This case has no capacity left. You can still review receipts and replay results.",
                "activity",
                "View evidence",
              ]
            : !fresh()
              ? [
                  "Waiting for the relay",
                  "Check local status before accepting new work.",
                  "activity",
                  "View diagnostics",
                ]
              : [
                  "Ready for requests",
                  "One private slot is open. You choose which requests to accept and when to run them.",
                  "inbox",
                  "Open inbox",
                ];
  return `<section class="hero">${art()}<span class="over"><i class="dot"></i>${availability()}</span><h2>${esc(t)}</h2><p>${esc(p)}</p><button type="button" data-do="${d}">${b}${icon("arrow")}</button></section>`;
}
function usage() {
  let o = s.offer;
  const meter = (label, val, max, unit) =>
    `<div class="metric"><span>${label}</span><strong>${fmt(val)} / ${fmt(max)}${unit}</strong></div><progress aria-label="${label}" value="${val}" max="${max}"></progress>`;
  return card(
    "Free allowance",
    o
      ? meter("Checks reserved", s.reserved, o.jobs, "") +
          meter("Input bytes", s.volume, o.budget, "") +
          `<p class="caption">Up to ${bytes(o.limit)} per check · ${o.drivers.length} service${o.drivers.length === 1 ? "" : "s"}</p>`
      : `<p>No work is enabled. Set a budget for this private session.</p>${rows(
          [
            ["Concurrent checks", "1 maximum"],
            ["Checks per case", "Up to 5"],
            ["Total input", "Up to 1 MiB"],
          ],
        )}`,
    btn("settings", "Limits", "link", "settings"),
    "allowance",
  );
}
function health() {
  const row = (glyph, t, v, cl = "") =>
    `<div class="row"><span class="ident">${icon(glyph, 17)}${t}</span><strong class="${cl}">${v}</strong></div>`;
  return card(
    "System status",
    row("shield", "Rust verifier", "Pin matched", "goodtext") +
      row(
        "server",
        "Local relay",
        expired() ? "Ended" : fresh() ? "Responded" : s.connection === "offline" ? "Offline" : "Unconfirmed",
        fresh() ? "goodtext" : "",
      ) +
      row(
        "pulse",
        s.pilot ? "Last relay check" : "Last heartbeat",
        '<span id="heartbeat">' + stamp(s.relay_poll) + "</span>",
      ) +
      row("web", "Public directory", "Not queried") +
      (s.pilot ? row("custody", "Customer replay", "Unobserved") +
        '<p class="caption">The local relay cannot confirm that the customer is online.</p>' :
        row("custody", "Remote connection", "Unconfirmed") +
        '<p class="caption">A heartbeat records a local relay poll only.</p>'),
  );
}
function entries() {
  const all = { ...s.activity };
  if (s.request && s.job && s.stage in stateLabel)
    all[s.request] ??= {
      stage: s.stage,
      driver: s.job.manifest.driver,
      size: s.job.bytes,
      at: s.job.at,
    };
  for (let [pin, r] of Object.entries(s.receipts))
    all[pin] = { ...r, stage: s.pilot ? "delivered" : "replayed" };
  return Object.entries(all).sort((a, b) => b[1].at - a[1].at);
}
function entry([pin, r], detail = false) {
  const receipt = s.receipts[pin],
    derived = s.derived_reports?.[pin],
    label = receipt ? (s.pilot ? "Delivery signed" : "Replayed") : stateLabel[r.stage] || "Saved";
  const cl = receipt
    ? "good"
    : r.stage === "review" || r.stage === "ready"
      ? "warm"
      : ["failed", "interrupted"].includes(r.stage)
        ? "bad"
        : "";
  const row = `<div class="row"><div class="ident">${tile(r.driver)}<div><strong>${name(r.driver)}</strong><div class="caption">${stamp(r.at)} · ${bytes(r.size)}</div></div></div>${chip(label, cl)}</div>`;
  if (!detail) return row;
  const reportSlot = derived ? `<div class="ev-slot" data-report-pin="${esc(pin)}"></div>` : "";
  const files = derived ? '<div class="ev-actions"><span class="ev-group-label">' +
    (receipt ? "Redacted report downloads" : "Status only · No verified receipt") + '</span>' +
    ["html","text","markdown","json"].map((fmt,i) => btn("report-"+fmt+"-"+pin,
      "Save "+["HTML","text","Markdown","JSON"][i]+" report","","file")).join("") + '</div>' : "";
  return '<article class="card">'+row+reportSlot+files+(
    receipt ? '<div class="ev-actions"><span class="ev-group-label">Original signed receipt</span>' +
      (s.pilot ? "" : btn("replay-"+pin,"Replay again","","refresh"))+btn("save-"+pin,"Save signed receipt","","shield")+'</div>' :
        (active() && s.request === pin
          ? btn("inbox", "Open request", "link", "arrow")
          : `<p>${r.stage === "delivered" ? "Delivery signed. No matching replay is recorded here yet." : "No verified receipt. This request will not run automatically."}</p>`)
  ) + more("Raw request & metadata", {request:pin,...r}) + '</article>';
}
function overview() {
  let items = entries();
  return `<div class="grid">${hero()}${usage()}${card(
    "Recent activity",
    items.length
      ? items
          .slice(0, 4)
          .map((r) => entry(r))
          .join("")
      : empty(
          "inbox",
          "No checks yet",
          "Requests and completed checks will appear here as this session progresses.",
        ),
    btn("activity", "View all", "link", "arrow"),
  )}${health()}</div>` + (s.pilot ? card("Operator readiness",
      rows(s.readiness) + '<p class="caption">Only the paired customer can request work. Every acceptance and run needs your approval. No wallet or payment check.</p>',
      btn("settings", "Services & limits", "link", "settings"), "spaced") : "");
}
function steps() {
  const complete = !!s.receipts[s.request],
    i = complete
      ? (s.pilot ? 4 : 5)
      : { review: 1, accepted: 2, ready: 3, running: 3, delivered: 4 }[
          s.stage
        ] || 0;
  return card(
    "Check progress",
    [
      "Signed request",
      "Operator acceptance",
      "Customer file release",
      "Run & sign delivery",
      s.pilot ? "Customer replay · unobserved" : "Customer replay",
    ]
      .map(
        (v, j) =>
          `<div class="step ${j < i ? "done" : j === i ? "current" : ""}"><span>${j < i ? icon("check", 16) : j + 1}</span><span>${v}<span class="sr">${j < i ? " complete" : j === i ? " next" : " pending"}</span></span></div>`,
      )
      .join("") +
      `<p class="caption">File release and execution require separate decisions.</p>`,
  );
}
function inbox() {
  const nativeOrders = s.native.inbox?.orders;
  const offline = nativeOrders?.length
    ? card(
        "Native offline orders",
        "<p>Separate journal. Manage these orders in the terminal dashboard.</p>" +
          more("Inspect orders", nativeOrders),
      )
    : "";
  if (!active())
    return `<div class="grid"><div class="stack">${card("Private requests", empty("inbox", "No request to review", expired() ? "This session ended. Reopen saved results in Activity & Evidence." : !s.offer ? "Set up your availability to offer a free check." : s.stage === "paused" ? "Your offers are paused." : full() ? "Your allowance has been reserved." : s.pilot ? "Waiting for the paired customer." : "Use the separate Calintio customer link from the terminal to request a check.") + btn(s.offer || expired() ? "activity" : "settings", s.offer || expired() ? "View activity" : "Set up availability", "link", "arrow"))}${offline}</div>${health()}</div>`;
  const j = s.job,
    m = j.manifest,
    d = m.driver,
    review = s.stage === "review",
    ready = s.stage === "ready";
  const a = review
    ? btn("accept", "Accept request", "primary", "check") +
      btn("decline", "Decline", "danger")
    : (ready ? btn("run", "Run check", "primary", "play") : "") +
      btn("cancel", "Cancel check", "danger");
  return `<div class="grid"><div class="stack">${card(
    name(d),
    `<p>${drivers[d][1]}</p><div class="hint">${icon("shield")} Customer signature verified against the paired key.</div>${rows(
      [
        ["Customer", s.pins.customer],
        ["File scope", Object.keys(m.files).join(", ")],
        ["Workload", bytes(j.bytes) + (s.pilot ? " · 1 free check" : " · 1 check · 0 sat")],
        ["Complete before", stamp(j.until)],
        ["Request", s.request],
      ],
    )}<p class="sub">${review ? "Only metadata has arrived. Acceptance reserves the full workload, even if the check is cancelled." : ready ? "The customer released the files. Running consumes one attempt and signs a successful delivery." : "Waiting for the customer to approve file transfer. No work has run."}</p><div class="line buttons spaced">${expired() ? "Session ended" : a}</div>${more("File digests & policy pins", m)}`,
    chip(stateLabel[s.stage], "warm"),
  )}${offline}</div><div class="stack">${steps()}${usage()}</div></div>`;
}
function activity() {
  const items = entries();
  return `<div class="grid"><div class="stack">${items.length ? items.map((r) => entry(r, true)).join("") : card("Session records", empty("file", "No verification records", "Completed results stay available for offline review."))}</div><div class="stack">${s.request && (active() || s.stage === "delivered") ? steps() : ""}${card(
    "Recovery",
    `<p>${s.restored ? "Reopened saved state. " : ""}${expired() && s.queued ? "Session ended. Preserve any unsent messages for review." : s.queued ? "Keep the session open. The relay will retry saved messages." : "No messages waiting to send."}</p><p class="sub">Reopen with <code>${s.pilot ? "pilot operator --case" : "window --case"}</code> and the original folder. Keep the entire folder private. An interrupted attempt stays consumed.</p>${rows(
      [
        ["Native attempts", s.attempts],
        [s.pilot ? "Signed deliveries" : "Replay matches", Object.keys(s.receipts).length],
        ["Queued", s.queued],
      ],
    )}${more("Technical diagnostics", { engine: s.engine, engine_pin_checked: stamp(s.checked_at), state: s.stage, revision: s.revision, local_poll_at_snapshot: stamp(s.relay_poll), polls_at_snapshot: s.relay_samples, last_peer_message: stamp(s.peer_message), messages: s.received, session_until: stamp(s.until), problem: s.problem, warning: s.warning || null, pins: s.pins })}${s.native.inbox ? more("Native journal snapshot", s.native.inbox) : ""}`,
  )}${health()}</div></div>`;
}
function identity() {
  if (s.pilot) return "<p>These session keys identify the paired endpoints. Keep your case private.</p>" +
    more("Identity & session pins", s.pins);
  const n = native(),
    ext = s.native.external;
  return `<p>${!n ? "Native journal unavailable. Check the original folder and permissions." : n.identity_initialized ? "Native identity verified locally." : "The paired session works without a native identity."}</p>${
    n?.identity_initialized
      ? rows([
          ["Operator", n.operator],
          ["Network", n.network],
          [
            "Registered",
            n.registration_authenticated ? "Yes · address hidden" : "No",
          ],
        ])
      : ""
  }
 ${ext ? '<p class="sub">External journal · read only</p>' : n && !n.identity_initialized ? btn("initialize", "Create identity", "link", "person") : n?.network === "regtest" && !n.registration_authenticated ? btn("register", "Register receiving address", "link", "file") : ""}
 <p class="sub">The free session signs with a separate local key.</p>${more("Identity & session pins", { native_key: n?.operator_public_key, ...s.pins })}`;
}
function settings() {
  const o = s.offer;
  let setup = o
    ? `<p>These terms are signed for this session. Use a new case to change them.</p>${rows(
        [
          ["Services", o.drivers.map(name).join(", ")],
          ["Reserved", s.reserved + " of " + o.jobs],
          ["Per check", bytes(o.limit)],
          ["Total used", bytes(s.volume) + " of " + bytes(o.budget)],
          ...(s.pilot && !s.tip_enabled ? [] : [["Tip address", s.tip_enabled ? "Committed · regtest" : "Disabled"]]),
          ["Ends", stamp(s.until)],
        ],
      )}${toggle()}`
    : `<form id="offer"><fieldset><legend>Choose your services</legend><div class="services">${Object.entries(
        drivers,
      )
        .filter(([k]) => !s.directory || s.directory.drivers.includes(k))
        .map(
          ([k, [t, p]]) =>
            `<label><input type="checkbox" name="driver" value="${k}" id="${k}"><span>${t}<small>${p}</small></span></label>`,
        )
        .join("")}</div>
 ${s.pilot ? '<button type="button" id="allChecks" class="link">Select all eligible services and set 5 checks</button>' : ""}</fieldset>
 <div class="fields"><label>Checks<input type="number" required min="1" max="5" value="1" id="jobs"></label><label>Bytes per check<input type="number" required min="1" max="262144" value="262144" id="limit"></label><label>Total bytes<input type="number" required min="1" max="1048576" value="262144" id="budget"></label></div>
 <p class="sub">One at a time. Up to five checks, 256 KiB each and 1 MiB total. Reservations survive cancellation and restart.</p>
 ${s.pilot && !s.regtest_tips ? "" : `<details id="tipOption"><summary>Optional tip address for this offer</summary><label>Public regtest P2WPKH address<input type="text" maxlength="44" id="destination" autocomplete="off" spellcheck="false" placeholder="bcrt1q…"></label><p class="caption">Use only a disposable address you control. The offer commits its fingerprint. Signed deliveries include the address. No wallet connection. Leave blank to disable tips. Never enter a key or recovery phrase.</p></details>`}
 <p id="relaySetupStatus" class="caption" role="status"></p><p id="formError" role="alert" hidden></p><button type="submit" class="primary spaced" id="enable" disabled>Review offer ${icon("arrow", 16)}</button></form>`;
  if (expired() && !o)
    setup = "<p>Session ended. Start a new case to offer work.</p>";
  if (s.pilot) return `<div class="grid"><div class="stack">${card("Free work", setup, chip(availability()))}</div>
    <div class="stack">${card("Private pairing", (expired() ? "<p>Pairing expired. Keep these pins with the case.</p>" :
    "<p>This signed offer goes only to your paired customer. Pause at any time between checks.</p>") +
    more("Identity & session pins", s.pins))}</div></div>`;
  const obs = s.observation;
  const rewards = `<p>${obs ? "External record · payment unverified" : s.tip_enabled ? "No tip observation imported." : "Tips are off for this offer."}</p>${
    obs
      ? rows([
          ["Reported", fmt(obs.amount_sat) + " test sats"],
          ["Depth at observation", obs.depth],
          ["Observed", new Date(obs.observed_at * 1000).toLocaleString()],
        ]) + more("Observation details", obs)
      : ""
  }
 <p class="sub">Regtest only. No wallet connection, payment verification or earnings claim. Customer tip previews stay private.</p>
 ${s.tip_enabled && Object.keys(s.receipts).length ? btn("observe", "Import observation", "link", "file") : ""}
 ${native()?.reward_observations_recorded ? more("Native rewards · historical observations only", native().rewards) : ""}`;
  return `<div class="grid"><div class="stack">${card("Free work", setup, chip(availability(), availability() === "Available" ? "good" : ""))}</div><div class="stack">${card("Operator identity", identity())}${card("Voluntary tips", rewards)}</div></div>`;
}
function nav() {
  $("nav").innerHTML = Object.entries(pages)
    .map(
      ([k, [title, g]]) =>
        `<button type="button" data-do="${k}" ${page === k ? 'aria-current="page"' : ""}>${icon(g, 19)}${esc(title)}${k === "inbox" && active() ? "<b>1</b>" : ""}</button>`,
    )
    .join("");
  $("crumb").innerHTML =
    "Control Center " +
    icon("right", 14) +
    " <strong>" +
    esc(pages[page][0]) +
    "</strong>";
  let operator = native()?.operator || "Local operator";
  $("profile").innerHTML =
    `<span class="avatar">${esc(operator.slice(0, 2).toUpperCase())}</span><span>${esc(operator)}<small>Session ${short(s.pins.session)}</small></span>`;
}
function paint(focus = false) {
  if (s.pilot) {
    if (location.hash) history.replaceState(null, "", location.pathname);
    pages.settings[0] = "Services & limits";
    document.querySelector(".foot p").textContent = "Paired operator · Private relay";
    decisions.run[1] = "Run the Rust verifier once. A successful result goes to the paired customer for replay. An interrupted attempt stays consumed.";
    decisions.stop[1] = "Stop this operator and the private relay. Reopen the same case to resume queued deliveries.";
  }
  const prev = document.activeElement;
  const offer = $("offer"),
    keep = offer && !s.offer && page === "settings";
  // Keep expanded evidence and keyboard focus with its own receipt across polls.
  const savedReports = new Map();
  if (!focus) for (const slot of document.querySelectorAll("#screen [data-report-pin]"))
    savedReports.set(slot.dataset.reportPin, slot.firstElementChild);
  const opened = Array.from(
    Array.from(document.querySelectorAll("#screen details[open]")).filter(d => !d.closest(".ev-report")),
    (d) => d.querySelector("summary").textContent,
  );
  nav();
  let title = pages[page][0],
    sub = {
      overview:
        "Private session · " +
        (expired() ? "Ended at " : "Ends at ") +
        stamp(s.until),
      inbox: "Review each request before reserving time or running a check.",
      activity:
        s.pilot ? "Signed deliveries are recorded here. Only the customer can confirm replay." : "Follow delivery and replay signed results against the original files.",
      settings:
        s.pilot ? "Choose which checks to offer and how much work to reserve." : "Manage your local identity, free work limits and optional tips.",
    }[page];
  document.title = title + " · AILEE Control Center";
  $("screen").innerHTML =
    `<div class="title"><div><h1 tabindex="-1" id="title">${esc(title)}</h1><p>${esc(sub)}</p></div>${page === "overview" || page === "inbox" ? toggle() : ""}</div>` +
    (s.directory ? more("Signed provider listing · 0 sat required · publication unchecked", {
      provider: s.directory.provider, services: s.directory.drivers,
      expires: stamp(s.directory.expires_at), connection: "Relay replies do not confirm customer presence.",
      tips: s.tip_enabled ? "Optional regtest only" : "Disabled"
    }) : "") +
    (s.problem || s.warning || s.queued
      ? `<p class="hint">${esc(s.problem || s.warning || "Encrypted message queued. Keep this session open.")}</p>`
      : "") +
    (!native()
      ? "<p class='hint'>Native status unavailable. Check journal access before using your identity.</p>"
      : "") +
    { overview, inbox, activity, settings }[page]();
  if (keep && $("offer")) $("offer").replaceWith(offer);
  if ($("offer")) $("offer").onsubmit = offerReview;
  if ($("allChecks")) $("allChecks").onclick = () => {
    for (const box of $("offer").querySelectorAll('[name="driver"]')) box.checked = true;
    $("jobs").value = "5";
    $("live").textContent = "All eligible services selected. Five checks. Review your byte limits before confirming.";
  };
  if (typeof renderEvidenceReport === "function") {
    for (const slot of document.querySelectorAll("[data-report-pin]")) {
      const rep = s.derived_reports?.[slot.dataset.reportPin];
      if (rep) {
        const saved = savedReports.get(slot.dataset.reportPin);
        const card = saved && saved.dataset.digest === rep.report_sha256 ? saved : renderEvidenceReport(rep);
        card.dataset.digest = rep.report_sha256;
        slot.replaceChildren(card);
      }
    }
  }
  updateReadiness();
  if (focus) {
    window.scrollTo(0, 0);
    $("title").focus({ preventScroll: true });
  } else {
    for (const d of document.querySelectorAll("#screen details"))
      if (!d.closest(".ev-report") && opened.includes(d.querySelector("summary").textContent))
        d.open = true;
    if (
      prev &&
      prev.isConnected &&
      prev !== document.body &&
      document.activeElement !== prev
    )
      prev.focus({ preventScroll: true });
    else if (!prev?.isConnected && prev?.dataset.do)
      document
        .querySelector('[data-do="' + CSS.escape(prev.dataset.do) + '"]')
        ?.focus({ preventScroll: true });
  }
}
function apply(next, force = false) {
  const was = s;
  s = next;
  const { relay_poll, relay_samples, peer_message, now, ...rest } = s;
  const shape = JSON.stringify([rest, !!fresh(), expired()]);
  if (force || shape !== lastShape) {
    lastShape = shape;
    paint(force);
    if (was?.stage !== s.stage)
      $("live").textContent = (s.pilot && s.stage === "delivered" ? "Delivery signed" : stateLabel[s.stage]) || availability();
    else if (s.pilot && was?.connection !== s.connection)
      $("live").textContent = expired() ? "Session expired" : fresh() ? "Relay responded" : "Waiting for the relay";
  } else if ($("heartbeat")) $("heartbeat").textContent = stamp(s.relay_poll);
  updateReadiness();
}
function error(msg = "") {
  $("error").hidden = !msg;
  $("error").textContent = msg;
}
function notify(msg) {
  clearTimeout(noticeTimer);
  $("notice").textContent = msg;
  $("notice").hidden = false;
  noticeTimer = setTimeout(() => ($("notice").hidden = true), 4700);
}
async function api(path, data) {
  const r = await fetch(path, {
    method: data ? "POST" : "GET",
    cache: "no-store",
    redirect: "error",
    credentials: "omit",
    headers: { "X-Case": token, "Content-Type": "application/json" },
    body: data ? JSON.stringify(data) : undefined,
    signal: AbortSignal.timeout(data ? 150000 : 15000),
  });
  const body = await r.json();
  if (!r.ok)
    throw new Error(
      body.error ||
        "Local access unavailable.",
    );
  return body;
}
function offline(msg) {
  stale = true;
  $("screen").inert = true;
  $("screen").hidden = true;
  $("nav").inert = true;
  $("profile").disabled = true;
  if ($("modal").open && !busy) $("modal").close();
  error(
    msg +
      (s?.pilot || !token ? " State may be stale. Stop and resume the same operator case from the terminal. Check saved state before repeating any decision." :
        " State may be stale. Reopen the private link or refresh. Check saved state before repeating any decision."),
  );
}
async function poll(force = false) {
  if (stopped || busy || polling) return;
  polling = true;
  const mark = generation;
  try {
    const next = await api(force ? "/refresh" : "/state");
    if (mark !== generation || busy) return;
    if (stale) {
      $("screen").inert = false;
      $("screen").hidden = false;
      $("nav").inert = false;
      $("profile").disabled = false;
      stale = false;
    }
    error();
    apply(next);
    if (force) notify("Status refreshed.");
  } catch (e) {
    if (mark === generation && !busy)
      offline(e instanceof TypeError ? "Session unavailable." : e.message);
  } finally {
    polling = false;
  }
}
function modal(title, body, action, label, params = () => ({})) {
  task = action
    ? { action, params, revision: s.revision, request: s.request ?? null }
    : null;
  $("content").innerHTML = `<h2 id="modalTitle">${esc(title)}</h2>${body}`;
  $("back").textContent = action ? "Go back" : "Close";
  $("commit").hidden = !action;
  $("commit").textContent = label || "Confirm";
  $("commit").disabled = false;
  $("actionError").hidden = true;
  $("relayDecisionStatus").hidden = true;
  if (!$("modal").open) $("modal").showModal();
  updateReadiness();
  $("back").focus();
}
function offerReview(e) {
  e.preventDefault();
  if (!s || busy || stale || expired() || !fresh()) { updateReadiness(); return; }
  let driversSelected = new FormData(e.target).getAll("driver"),
    addr = $("destination")?.value.trim() || null;
  $("formError").hidden = true;
  if (!driversSelected.length) {
    $("formError").hidden = false;
    $("formError").textContent = "Select at least one service.";
    document.querySelector('[name="driver"]')?.focus();
    return;
  }
  const params = {
    drivers: driversSelected,
    jobs: +$("jobs").value,
    limit: +$("limit").value,
    budget: +$("budget").value,
    destination: addr,
  };
  modal(
    "Offer free checks?",
    rows([
      ["Services", driversSelected.map(name).join(", ")],
      ["Checks", params.jobs],
      ["Per check", bytes(params.limit)],
      ["Total budget", bytes(params.budget)],
      ...(s.pilot && !s.regtest_tips ? [] : [["Optional tip · regtest", addr || "Disabled"]]),
      ["Expires", stamp(s.until)],
    ]) +
      "<p>These terms are fixed for this session. Only the paired customer can request a check. Each acceptance and run still needs your approval.</p>",
    "enable",
    "Offer free checks",
    () => params,
  );
}
const decisions = {
  accept: [
    "Reserve this check?",
    "Acceptance uses one reservation and the full input allowance shown below. The customer must still release the files. You decide when to run.",
    "Accept request",
  ],
  decline: [
    "Decline this request?",
    "Closes this request without reserving capacity or running a check.",
    "Decline request",
  ],
  cancel: [
    "Cancel this check?",
    "The customer receives a decline notice. The reservation stays used and the files will not run.",
    "Cancel check",
  ],
  run: [
    "Run once and deliver?",
    "Run the Rust verifier once on the released files. A successful report is signed and sent with any committed tip address. Interrupted attempts cannot be repeated.",
    "Run & deliver",
  ],
  pause: [
    "Pause free offers?",
    "Stop taking new requests. Current limits and completed receipts stay in this case.",
    "Pause offers",
  ],
  resume: [
    "Resume free offers?",
    "Offer the same signed terms to your paired customer. Every acceptance remains manual.",
    "Resume offers",
  ],
  stop: [
    "Stop this session?",
    "Shut down both private links and the relay. Saved state and any queued messages stay in the case folder. Reopen the same case to resume.",
    "Stop session",
  ],
};
async function click(action) {
  if (!s || !action || stopped || busy || stale) return;
  if (action in pages) {
    page = action;
    $("notice").hidden = true;
    paint(true);
    return;
  }
  if (action === "profile") {
    modal("Operator identity", identity());
    return;
  }
  if (action === "initialize") {
    modal(
      "Create local identity",
      '<p>This creates a native regtest identity in this case’s native folder. It never publishes a listing or authorizes work.</p><label>Operator name<input id="name" autocomplete="off" pattern="[a-z0-9\\-]{1,64}" maxlength="64" required></label><p class="caption">Use 1–64 lowercase letters, numbers or hyphens.</p>',
      action,
      "Create identity",
      () => ({ name: $("name").value }),
    );
    return;
  }
  if (action === "register") {
    const key = native().operator_public_key;
    modal(
      "Register a public address",
      `<p>Save a public regtest P2WPKH receiving address to ${esc(native().operator)}’s native journal. This does not set the tip address, prove ownership or grant spending rights.</p><label>Public address<input id="address" required maxlength="44" autocomplete="off" spellcheck="false" placeholder="bcrt1q…"></label><p class="caption">Never enter private keys or recovery phrases.</p>`,
      action,
      "Register address",
      () => ({ address: $("address").value.trim(), key }),
    );
    return;
  }
  if (action === "observe") {
    modal(
      "Import regtest observation",
      '<p>Paste only the public observation JSON from a separate observer. This replaces the last local note. Its source and payment remain unverified.</p><label>Observation JSON<textarea id="obs" autocomplete="off" spellcheck="false" required maxlength="1400"></textarea></label>',
      action,
      "Save observation",
      () => {
        try {
          return JSON.parse($("obs").value);
        } catch {
          throw new Error("Enter a valid observation JSON object.");
        }
      },
    );
    return;
  }
  if (action.startsWith("report-")) {
    const m = action.match(/^report-(html|text|markdown|json)-([a-f0-9]{64})$/);
    if (!m) return;
    const fmt = m[1], pin = m[2];
    const params = new URLSearchParams({format:fmt, download:"1"});
    try {
      const r = await fetch("/report/" + pin + "?" + params.toString(), {
        cache: "no-store",
        redirect: "error",
        credentials: "omit",
        headers: { "X-Case": token },
      });
      if (!r.ok) throw new Error("Report export failed.");
      const blob = await r.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "ailee-" + pin.slice(0, 12) + ".report." + (fmt === "text" ? "txt" : fmt === "markdown" ? "md" : fmt);
      a.click();
      setTimeout(() => URL.revokeObjectURL(url), 30000);
      notify("Redacted report saved. Keep the original signed receipt separately.");
    } catch {
      error("Readable report export failed. Preserve the original case and inputs.");
    }
    return;
  }
  if (action.startsWith("save-")) {
    const pin = action.slice(5);
    try {
      const data = await api("/receipt/" + pin),
        a = document.createElement("a");
      const url = URL.createObjectURL(
        new Blob([JSON.stringify(data)], { type: "application/json" }),
      );
      a.href = url;
      a.download = "ailee-" + pin + ".json";
      a.click();
      setTimeout(() => URL.revokeObjectURL(url), 30000);
      notify(
        "Signed receipt exported. Keep original inputs and identity pins separately.",
      );
    } catch (e) {
      error("Export failed. Keep the original case and inputs.");
    }
    return;
  }
  if (action.startsWith("replay-")) {
    const pin = action.slice(7);
    modal(
      "Replay the receipt?",
      `<p>Repeat the offline check with the paired customer’s original files on this computer. This does not dispatch more work.</p>${rows([["Request", pin]])}`,
      "replay",
      "Replay now",
      () => ({ pin }),
    );
    return;
  }
  if (action in decisions) {
    let [t, p, b] = decisions[action],
      job = s.job;
    let extra =
      active() && action !== "stop"
        ? rows([
            ["Service", name(job.manifest.driver)],
            ["Input", bytes(job.bytes)],
            ["Request", s.request],
          ])
        : "";
    modal(t, `<p>${p}</p>` + extra, action, b);
  }
}
$("confirm").onsubmit = async (e) => {
  e.preventDefault();
  if (!task || busy || stale) return;
  const { action, revision, request, params } = task;
  if (needsRelay(action) && (expired() || !fresh())) { updateReadiness(); return; }
  busy = true;
  generation++;
  $("commit").disabled = true;
  $("back").disabled = true;
  const label = $("commit").textContent;
  $("commit").textContent =
    action === "run"
      ? "Verifying…"
      : action === "replay"
        ? "Replaying…"
        : "Saving…";
  $("actionError").hidden = true;
  try {
    const next = await api("/decision", {
      action,
      revision,
      request,
      params: params(),
      consent: true,
    });
    $("modal").close();
    if (next.stop) {
      stopped = true;
      $("screen").innerHTML =
        "<h1>Session stopped</h1><p class='spaced'>Keep your private folder to resume. You can close this tab.</p>";
      $("notice").hidden = true;
      $("nav").inert = true;
      $("profile").disabled = $("refresh").disabled = $("end").disabled = true;
      $("sideEnd").hidden = true;
      return;
    }
    if (action === "enable") page = "overview";
    if (action === "run") page = "activity";
    apply(next, true);
    notify(
      {
        initialize: "Local identity created.",
        register: "Public address registered locally.",
        observe: "Observation saved. Payment unverified.",
        run:
          next.stage === "delivered"
            ? (s.pilot ? "Delivery signed. Customer replay is separate." : "Delivery signed. Check replay status below.")
            : "Verification failed. No successful receipt issued.",
        accept: "Reserved. Waiting for the customer to release files.",
        replay: "Replay matched the signed report.",
        cancel: "Cancelled. The reservation remains used.",
      }[action] || "Decision saved.",
    );
  } catch (e) {
    $("actionError").textContent =
      e instanceof TypeError
        ? "Connection lost. Check saved state before taking further action."
        : e.message;
    $("actionError").hidden = false;
    if (e instanceof TypeError || e.name === "TimeoutError") {
      $("modal").close();
      offline("Decision status unknown.");
    }
  } finally {
    busy = false;
    $("commit").textContent = label;
    $("commit").disabled = false;
    $("back").disabled = false;
    updateReadiness();
  }
};
$("back").onclick = () => $("modal").close();
$("modal").oncancel = (e) => {
  if (busy) e.preventDefault();
};
$("private").innerHTML = icon("lock", 17) + "Private session";
$("sideEnd").innerHTML = btn("stop", "Stop session", "", "power");
$("end").innerHTML = icon("power");
$("end").dataset.do = "stop";
$("refresh").innerHTML = icon("refresh");
$("refresh").onclick = () => poll(true);
$("profile").dataset.do = "profile";
document.addEventListener("click", (e) =>
  click(e.target.closest("[data-do]")?.dataset.do),
);
if (token) {
  poll();
  setInterval(() => poll(), 850);
} else {
  offline("This tab has no private access.");
  $("refresh").disabled = $("end").disabled = true;
}
document.querySelector(".skip").onclick = (event) => {
  event.preventDefault();
  $("main").focus();
};
