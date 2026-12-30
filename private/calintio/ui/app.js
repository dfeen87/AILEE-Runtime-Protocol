"use strict";
const token = location.hash.slice(1);
let generation = 0;
let lastSig = "";
let currentState = null;
let pollTimer = null;
let discoveredOps = [];
let selectedOpSid = "";
let opsLoadedForDriver = "";
let opsLoading = false;

const pages = {
  pair: [
    0,
    "Confirm your counterpart",
    "Pair with one invitation and verify the matching short code over a separate trusted channel.",
  ],
  draft: [
    0,
    "Choose your service & limits",
    "Pick a supported verification driver, set your maximum price and deadline, then sign and send the quote request. Raw evidence stays local.",
  ],
  request: [
    0,
    "Review the request",
    "Check the ceiling, expiry and manifest. The operator will receive your signed inquiry, policy pins, file hashes and byte count. No raw evidence leaves yet.",
  ],
  inquiry: [
    0,
    "Waiting for an inquiry",
    "When the customer sends their signed request, review the driver, declared size and ceiling before deciding whether to quote.",
  ],
  quote: [
    1,
    "Set your quote",
    "Review the contract and declared byte count. Your private cost floor stays here. You can decline without starting work.",
  ],
  requested: [
    1,
    "Wait for a quote",
    "Your signed request is queued for private relay delivery. Review the operator’s signed quote when it arrives. No payment is due.",
  ],
  quoted: [
    1,
    "Check the proposal",
    "Your signed quote was sent. Review the customer’s pinned proposal when it arrives.",
  ],
  review_quote: [
    1,
    "Review your quote",
    "Check the price and expiry. Signing the proposal shares no raw evidence and approves no spending.",
  ],
  admit: [
    1,
    "Countersign this order",
    "Check the agreed price, required result, expiry and byte limit. The buyer must still authorize the evidence.",
  ],
  proposed: [
    1,
    "Receive the agreement",
    "Your proposal was sent. Review the operator’s countersigned agreement when it arrives.",
  ],
  agreement: [
    1,
    "Approve the agreement",
    "Check the authenticated order, operator, price and result criterion. Approval is recorded locally. Evidence release is a separate decision.",
  ],
  approved: [
    2,
    "Authorize these exact files",
    "Review every digest. Continuing encrypts and sends these files solely to your paired operator. The blind relay cannot read them.",
  ],
  agreed: [
    2,
    "Receive authorized evidence",
    "Your countersigned agreement was sent. Review the customer’s authorization and exact file hashes before deciding to execute.",
  ],
  ready: [
    2,
    "Run one verification",
    "The signed authorization and byte count match. Execution is limited to this driver. Preserve the journal if interrupted.",
  ],
  authorized: [
    3,
    "Verify the delivery",
    "Authorized evidence was sent privately. When the delivery arrives, replay it locally against your own evidence, retained pin and trust keys.",
  ],
  delivered: [
    3,
    "Return the signed result",
    "The signed delivery was sent. Wait for the customer’s signed review before issuing an invoice. Delivery alone establishes no payment.",
  ],
  verified: [
    3,
    "Your result matched",
    "Your computer reproduced the operator’s result from the original files. Check what it proves before signing a review.",
  ],
  invoice: [
    4,
    "Issue the invoice",
    "The signed customer review matches this delivery. Use the agreed price, your registered address, a one-hour window and two confirmations. Set the proposed fee rate.",
  ],
  reviewed: [
    4,
    "Check the invoice",
    "Your signed review was sent. Independently confirm the operator’s receiving address when the invoice arrives.",
  ],
  invoiced: [
    5,
    "Wait for the customer’s receipt",
    "Your signed invoice was sent. Only the customer can approve payment. When they return a receipt, verify it against your own evidence and your node’s active tip.",
  ],
  inspected: [
    4,
    "Choose customer funding",
    "The invoice matches your local review. Enter a confirmed regtest output at your registered address, an internal change address and your limits. No signing occurs.",
  ],
  estimate: [
    4,
    "Review the payment plan",
    "Check the exact amounts before accepting. Acceptance reserves this output in the local journal. Only your external wallet can sign.",
  ],
  accepted: [
    5,
    "Prepare wallet handoff",
    "The unsigned PSBT matches the accepted order. Stage it only for your separate External Signer — never for the operator or relay.",
  ],
  wallet: [
    5,
    "Approve in External Signer",
    "Inspect the unsigned plan in your separate External Signer window. Only sign if you approve.",
  ],
  signed: [
    5,
    "Decide whether to submit",
    "The wallet signature and exact transaction passed native verification. Enter the full transaction ID to submit once.",
  ],
  pending: [
    6,
    "Wait for confirmation",
    "Check your local observer. One confirmation is insufficient. Never resubmit while waiting.",
  ],
  proof: [
    6,
    "Verify the inclusion proof",
    "Read the active tip from your own local observer node. The local proof alone cannot confirm payment.",
  ],
  confirmed: [
    6,
    "Receipt verified at a tip",
    "Your verified receipt is retained locally and shared privately with the operator. Historical evidence at the displayed tip.",
  ],
  reversed: [
    6,
    "Confirmation reversed",
    "The recorded block left this chain. Wait for fresh evidence. Never repeat payment automatically.",
  ],
  hold: [
    6,
    "Reconcile the chain view",
    "The earlier receipt cannot establish current status. Check your node and refresh the proof. Do not pay again.",
  ],
  stopped: [
    0,
    "Case stopped locally",
    "Notify your counterpart. Sent files and reservations cannot be revoked here.",
  ],
};

const acts = {
  pair: ["Trust this public key", "peer"],
  draft: ["Check unsigned draft", "file"],
  reuse: ["Check retained unsigned draft"],
  request: ["Sign private request"],
  inquiry: ["Check request", "file"],
  quote: ["Sign & send quote", "amount"],
  read_quote: ["Verify quote", "file"],
  proposal: ["Inspect proposal", "file", "pin"],
  propose: ["Accept quote & send proposal"],
  agree: ["Countersign & send agreement"],
  agreement: ["Check agreement", "file"],
  approve: ["Approve agreement"],
  authorize: ["Authorize & send evidence"],
  authorization: ["Check authorization", "file"],
  deliver: ["Run & send signed result"],
  verify: ["Replay delivery", "file"],
  review: ["Sign & send my review"],
  receive_review: ["Verify review", "file"],
  invoice: ["Issue & send signed invoice", "rate"],
  inspect: ["Verify invoice", "file", "payee"],
  estimate: ["Calculate fees and change", "outpoint", "change", "max_fee", "max_rate"],
  accept: ["Accept invoice and reserve output"],
  export: ["Prepare unsigned wallet plan"],
  signed: ["Check signed transaction", "file"],
  submit: ["Submit once on regtest", "txid"],
  recover: ["Recover submission status"],
  observe: ["Refresh evidence"],
  confirm: ["Verify receipt & share", "tip"],
  reconcile: ["Verify customer receipt", "file", "tip"],
  recheck: ["Recheck active chain"],
  stop: ["Stop this case"],
};

const labels = {
  peer: "Counterpart’s public service key",
  amount: "Quote in test sats",
  pin: "Separately confirmed order pin",
  rate: "Proposed fee rate in sat/vB",
  payee: "Confirmed operator address",
  outpoint: "Customer funding output (txid:index)",
  change: "Customer wallet change address",
  max_fee: "Maximum fee in sats",
  max_rate: "Maximum rate in sat/vB",
  txid: "Exact transaction ID",
  tip: "Active tip from your own node",
};

const files = {
  draft: "unsigned-request.json",
  inquiry: "01-request.zip",
  read_quote: "02-quote.zip",
  proposal: "03-proposal.zip",
  agreement: "04-agreement.zip",
  authorization: "05-authorized.zip",
  verify: "06-delivery.zip",
  receive_review: "07-review.zip",
  inspect: "08-invoice.zip",
  signed: "signed.hex",
  reconcile: "10-receipt.zip",
};

const results = {
  web: "Pinned origin and mirror graph verified",
  history: "Execution history replay verified",
  custody: "Custody chain verified",
  reuse: "Deterministic computation matched",
  collective: "Collective Bitcoin inclusion verified",
};

const driverDesc = {
  web: "Compare a web origin, mirror, and policy graph.",
  history: "Replay a signed execution history against its witness key.",
  custody: "Verify an enrolled custodian hash chain.",
  reuse: "Confirm a deterministic chunked computation receipt.",
  collective: "Verify a Bitcoin inclusion proof package.",
};

const guides = {
  "unsigned-request.json": ["Unsigned draft", "From the private builder or Downloads.", "Keep on customer device."],
  "01-request.zip": ["Signed request", "Customer → operator.", "Check driver, price limit and expiry."],
  "02-quote.zip": ["Signed quote", "Operator → customer.", "Compare price and operator."],
  "03-proposal.zip": ["Signed proposal", "Customer → operator.", "Confirm order pin."],
  "04-agreement.zip": ["Signed agreement", "Operator → customer.", "Review terms before releasing evidence."],
  "05-authorized.zip": ["Signed authorization + private files", "Customer → operator only.", "Contains authorized evidence."],
  "06-delivery.zip": ["Signed delivery", "Operator → customer.", "Replay against original files."],
  "verified-result.zip": ["Verified result", "Keep on customer device.", "Contains delivery and reproduced report."],
  "07-review.zip": ["Signed review", "Customer → operator.", "Public registration and single-order history."],
  "08-invoice.zip": ["Signed invoice", "Operator → customer.", "Verify price and retained address."],
  "09-wallet.zip": ["Unsigned wallet plan", "Customer → External Signer only.", "Never sent to operator or relay."],
  "signed.hex": ["Signed transaction", "External Signer → customer case only.", "Check before submission."],
  "10-receipt.zip": ["Settlement receipt", "Customer → operator.", "Verify against operator’s active tip."],
};

const following = {
  pair: "Pair using one invite code and verify the short code.",
  draft: "Choose a service and send a quote request.",
  request: "Sign the inquiry and send it to the operator.",
  inquiry: "Wait for the customer’s signed request.",
  requested: "Review the operator’s signed quote when it arrives.",
  quote: "Send your quote or decline.",
  quoted: "Review the customer’s proposal when it arrives.",
  review_quote: "Sign a proposal only if you accept the price.",
  admit: "Return a countersigned agreement.",
  proposed: "Review the operator’s agreement when it arrives.",
  agreement: "Approve the terms before releasing evidence.",
  approved: "Authorize the listed files for one check.",
  agreed: "Review the authorized evidence when it arrives.",
  ready: "Run the authorized check once.",
  authorized: "Replay the operator’s delivery locally.",
  delivered: "Wait for the customer’s signed review.",
  verified: "Save the result and decide whether to sign your review.",
  reviewed: "Confirm the destination and verify the invoice.",
  invoice: "Choose a fee rate and issue the invoice.",
  invoiced: "Wait for the wallet decision and receipt.",
  inspected: "Choose funding and calculate the exact fee and change.",
  estimate: "Check every amount before reserving this output.",
  accepted: "Stage the unsigned plan for your External Signer.",
  wallet: "Inspect & sign in External Signer, then verify signed.hex.",
  signed: "Decide separately whether to submit once.",
  pending: "Check confirmation depth. Do not resubmit.",
  proof: "Read your node’s active tip and verify the receipt.",
  confirmed: "Keep the receipt and recheck after chain changes.",
  hold: "Check the chain independently before continuing.",
  reversed: "Wait for a fresh proof. Do not pay again.",
  stopped: "Keep your records and notify your counterpart.",
};

const helpByStep = [
  "Pair using a single invite or eligible operator discovery and matching short code (SAS). No private keys or wallet secrets leave your device.",
  "A quote is an offer. Both parties bind the order pin. The customer approves the agreement before releasing files.",
  "Only 05-authorized.zip includes the customer’s original evidence. Over the relay it is E2E encrypted with ephemeral X25519 + AES-256-GCM.",
  "Delivery means the operator returned a result. The customer replays it locally against the original files.",
  "The invoice asks for the agreed price. The customer checks the receiving address against the out-of-band invite/discovery record.",
  "The wallet plan stays strictly local (never relayed). Only your separate External Signer can sign.",
  "Pending means confirmation depth is incomplete. A receipt records a check at a specific chain tip from your own node.",
];

const walkthrough = {
  pair: "Use the pairing invite from the Operator tab. Compare the 16-character verification code before confirming.",
  draft: "Choose a service and budget. The native manifest digest is prepared automatically.",
  quote: "Offer no more than the customer ceiling. Your private cost floor is shown only to you.",
  approved: "Confirm the operator’s service key and every file digest before releasing authorized evidence.",
  invoice: "The local example uses 2 test sats per virtual byte. Only the customer chooses fee limits.",
  reviewed: "The receiving address retained from pairing will be checked against the incoming invoice.",
  inspected: "Use External Signer to share a confirmed output summary or enter funding details directly.",
  estimate: "Compare the service price, fee and change before reserving this output locally.",
  accepted: "The commitment links this order to the proposed transaction. Never sent to operator or relay.",
  wallet: "Open External Signer, inspect 09-wallet.zip independently, approve & sign with the exact txid, then return here.",
  signed: "Compare the full transaction ID with your External Signer review. Never resubmit blindly.",
  pending: "Once pending, mine 2 disposable regtest blocks from External Signer’s lab drawer and refresh.",
  proof: "Click Read active tip from my node to query your own wallet-disabled observer.",
  invoiced: "When the receipt arrives, click Read active tip from my node to reconcile against your own observer.",
  hold: "Keep the original receipt and reconcile the existing transaction. Never pay again.",
  reversed: "This confirmation no longer establishes payment. Do not pay again.",
  stopped: "Notify the other party. Preserve the case and reconcile prior activity.",
};

const explanations = {
  outpoint: "Transaction ID and output number of confirmed test funds, joined by a colon.",
  change: "Fresh internal address from the customer’s external regtest wallet.",
  max_fee: "Maximum total network fee in test sats.",
  max_rate: "Maximum fee per virtual byte of the signed transaction.",
  tip: "Read from your own local node — never taken from the incoming file.",
  pin: "Compare the full 64 characters before checking this proposal.",
  peer: "Paste only the other person’s 64-character public service key.",
};

const ACTION_TO_INCOMING_HINT = {
  inquiry: 1,
  read_quote: 1,
  proposal: 1,
  agreement: 1,
  authorization: 1,
  verify: 1,
  receive_review: 1,
  inspect: 1,
  reconcile: 1,
};

function isCoordinated(s) {
  return Boolean((s.relay && s.relay.enabled) || s.relay_configured_url);
}

function isCustomerThreeScreen(s) {
  return s.role === "buyer" && isCoordinated(s) && !s.read_only;
}

function customerScreenIndex(s) {
  const st = s.stage;
  if (st === "pair" || st === "draft" || st === "request") return 0;
  if (st === "requested") return s.incoming && s.incoming.read_quote ? 1 : 0;
  if (["review_quote", "proposed", "agreement", "approved", "authorized"].includes(st)) return 1;
  if (st === "stopped") {
    const prev = s.history.at(-2)?.[0];
    if (["verified", "reviewed", "inspected", "estimate", "accepted", "wallet", "signed", "pending", "proof", "confirmed"].includes(prev)) return 2;
    if (["review_quote", "proposed", "agreement", "approved", "authorized"].includes(prev)) return 1;
    return 0;
  }
  return 2;
}

function fmt(n) {
  return Number(n).toLocaleString("en-US");
}

function fieldsInto(node, rows) {
  const dl = el("dl");
  for (const [name, val, copy] of rows) {
    if (val == null) continue;
    const term = el("dt", name),
      entry = el("dd", String(val));
    if (copy) term.append(copyButton(name, val, entry));
    dl.append(term, entry);
  }
  node.replaceChildren(...(dl.children.length ? [dl] : []));
}

function stateSignature(s) {
  return JSON.stringify([
    s.generation,
    s.revision,
    s.stage,
    s.read_only,
    s.current,
    s.actions,
    s.driver,
    s.relay?.enabled,
    s.relay?.status,
    s.relay?.pending_hello?.msg_id || null,
    s.incoming ? Object.entries(s.incoming).map(([k, v]) => [k, v.msg_id]) : [],
    s.notice?.msg_id || null,
    s.invoice_error || null,
    s.delivery_error || null,
    s.derived_report?.report_sha256 || null,
    s.estimate_error || null,
    s.signed_error || null,
    s.depth ?? null,
    s.own_observer?.tip || null,
    s.wallet_prefs?.saved || false,
    s.wallet_prefs?.public_address || "",
    s.wallet_prefs?.default_max_fee_sat || null,
    s.wallet_prefs?.default_max_rate_sat_vb || null,
    s.stage === "inspected" || s.stage === "estimate" ? s.wallet_handoff?.has_funding || false : false,
    s.stage === "wallet" ? s.wallet_handoff?.signed_sha256 || null : null,
    s.exports || [],
  ]);
}

async function api(path, body) {
  const req = { headers: { "X-Case": token, "X-Generation": String(generation) } };
  if (body) {
    req.method = "POST";
    req.headers["Content-Type"] = "application/json";
    req.body = JSON.stringify(body);
  }
  const res = await fetch("/" + path, req);
  if (!res.ok) {
    let msg = "Open the private link from your terminal.";
    try {
      msg = (await res.json()).error || msg;
    } catch {}
    throw Error(msg);
  }
  return path.endsWith(".zip") ? res.blob() : res.json();
}

function failure(e) {
  $("notice").textContent = "";
  $("error").textContent = e.message;
  if (/counterpart key/.test(e.message)) {
    $("advanced-drawer").open = true;
    $("rescue").open = true;
  }
  if (/Failed to fetch|NetworkError|Load failed/.test(e.message)) {
    $("error").textContent =
      "Connection lost. Reopen the same case from the original terminal and check History. Never repeat work or payment to recover a reply.";
  }
  $("error").focus();
}

async function postDecision(payload) {
  try {
    const next = await api("decision", payload);
    lastSig = "";
    render(next);
  } catch (e) {
    failure(e);
  }
}

const badge = (kind) =>
  "badge " +
  (kind.startsWith("Unsigned")
    ? "unsigned"
    : kind.startsWith("Settlement")
      ? "settled"
      : kind.startsWith("Verified")
        ? "verified"
        : "signed");

function progressThree(screenIdx, nextText, paused = false) {
  const names = ["Request", "Approve", "Result"];
  $("stepLabel").textContent =
    "Stage " + (screenIdx + 1) + " of 3 · " + names[screenIdx] + (paused ? " · Paused" : "");
  $("next").textContent = nextText;
  $("progress").classList.add("three-steps");
  $("progress").classList.remove("expanded");
  $("all-steps").setAttribute("aria-expanded", "false");
  $("all-steps").textContent = "Show all steps";
  $("all-steps").onclick = () => {
    const expanded = $("progress").classList.toggle("expanded");
    $("all-steps").setAttribute("aria-expanded", String(expanded));
    $("all-steps").textContent = expanded ? "Hide step names" : "Show all steps";
  };
  $("progress").replaceChildren(
    ...names.map((name, i) => {
      const item = el("li", "", i === screenIdx ? "now" : i < screenIdx ? "past" : "");
      if (i === screenIdx) item.setAttribute("aria-current", "step");
      item.append(el("span", String(i + 1), "num"), el("span", name, "label"));
      return item;
    }),
  );
}

function updateRelayBar(s) {
  const pill = $("relay-pill");
  const bar = $("relay-bar");
  const syncBtn = $("sync-now");
  const details = $("relay-details");
  if (!isCoordinated(s)) {
    pill.hidden = true;
    bar.hidden = true;
    syncBtn.hidden = true;
    details.hidden = true;
    return;
  }
  details.hidden = false;
  const r = s.relay || {};
  pill.hidden = false;
  syncBtn.hidden = !r.enabled;
  if (!r.enabled) {
    pill.className = "sync-pill off";
    pill.textContent = s.role === "buyer" ? "Private relay ready" : "Relay ready · Opt-in";
    bar.hidden = true;
    return;
  }
  if (r.last_error) {
    pill.className = "sync-pill warn";
    pill.textContent = "Relay retrying";
    bar.className = "warn";
    bar.hidden = false;
    bar.textContent =
      "Relay temporarily unavailable (" + r.last_error + "). Pending sends stay safely queued locally (" + (r.queued_outbox || 0) + " queued) and retry automatically.";
  } else if (r.status === "expired" || r.status === "closed") {
    pill.className = "sync-pill warn";
    pill.textContent = "Session " + r.status;
    bar.className = "warn";
    bar.hidden = false;
    bar.textContent = "Session is " + r.status + ". Existing signed records remain saved locally.";
  } else if (r.status === "paired") {
    pill.className = "sync-pill ok";
    pill.textContent = r.queued_outbox > 0 ? "Sending " + r.queued_outbox : "Encrypted relay";
    bar.hidden = r.queued_outbox === 0;
    bar.className = "";
    bar.textContent = "Delivering " + r.queued_outbox + " encrypted update(s)…";
  } else {
    pill.className = "sync-pill";
    pill.textContent = r.status === "waiting_hello" ? "Awaiting customer" : "Awaiting operator";
    bar.hidden = true;
  }
}

async function fetchOperatorsFor(driver, force = false) {
  if (!currentState || !currentState.relay_configured_url || currentState.role !== "buyer") return;
  if (!force && opsLoadedForDriver === driver) return;
  opsLoading = true;
  try {
    const res = await api("operators?driver=" + encodeURIComponent(driver));
    if (driver !== currentState?.driver) return;
    const prior = JSON.stringify(discoveredOps);
    discoveredOps = res.operators || [];
    if (prior !== JSON.stringify(discoveredOps)) {
      const cb = document.getElementById("req-consent");
      if (cb) cb.checked = false;
      const sb = document.getElementById("req-submit");
      if (sb) sb.disabled = true;
    }
    opsLoadedForDriver = driver;
    if (discoveredOps.length === 1) selectedOpSid = discoveredOps[0].session_id;
    else if (!discoveredOps.some((o) => o.session_id === selectedOpSid)) selectedOpSid = "";
  } catch {
    discoveredOps = [];
  } finally {
    opsLoading = false;
  }
  if (currentState && currentState.stage === "pair" && !currentState.relay?.enabled) {
    renderOperatorList();
  }
}

function renderOperatorList() {
  const host = document.getElementById("eligible-ops-list");
  if (!host) return;
  host.replaceChildren();
  if (opsLoading) {
    host.append(el("p", "Looking for eligible operators…", "hint"));
    return;
  }
  if (!discoveredOps.length) {
    host.append(
      el("p", "No eligible operator is currently listed on this relay. Ask your operator to opt in and list availability, or paste a pairing invite under Advanced audit & offline tools.", "hint"),
    );
    return;
  }
  for (const op of discoveredOps) {
    const btn = el("button", "", "op-card");
    btn.type = "button";
    btn.setAttribute("aria-pressed", String(op.session_id === selectedOpSid));
    btn.append(
      el("strong", op.display_name),
      el("small", "Listed service key " + op.op_service_key.slice(0, 12) + "… · up to " + Math.round(op.max_input_bytes / 1024) + " KiB"),
      el("small", "Available until " + dt(op.expires_at)),
    );
    btn.onclick = () => {
      selectedOpSid = op.session_id;
      renderOperatorList();
      const cb = document.getElementById("req-consent");
      const sb = document.getElementById("req-submit");
      if (cb) cb.checked = false;
      if (sb) sb.disabled = true;
    };
    host.append(btn);
  }
}

function makeObserverTipButton(targetInput) {
  const btn = el("button", "Read active tip from my node", "alt");
  btn.type = "button";
  btn.onclick = async () => {
    try {
      $("error").textContent = "";
      const res = await api("observer-tip");
      targetInput.value = res.tip;
      targetInput.dispatchEvent(new Event("input", { bubbles: true }));
      $("notice").textContent = "Loaded tip at height " + res.height + " from your local observer.";
      setTimeout(() => ($("notice").textContent = ""), 3500);
    } catch (e) {
      failure(e);
    }
  };
  return btn;
}

function renderWalletCompatPanel(s, target, idPrefix = "adv") {
  target.replaceChildren();
  if (s.role !== "buyer") return;
  const prefs = s.wallet_prefs || {};
  target.append(
    el("h2", "Optional local wallet preferences"),
    el("p", "Preferences are saved strictly on this device in wallet-prefs.json (never sent to the relay or operator). Remembering a public address NEVER authorizes payment.", "hint"),
  );
  const pf = el("form");
  pf.id = idPrefix + "-wallet-prefs-form";
  pf.autocomplete = "off";
  const al = el("label", "Remembered public Bitcoin regtest address (optional)");
  const ai = el("input");
  ai.name = "public_address";
  ai.id = idPrefix + "-pref-address";
  al.htmlFor = ai.id;
  ai.value = prefs.public_address || "";
  ai.placeholder = "bcrt1q…";
  ai.spellcheck = false;
  al.append(ai);
  const fl = el("label", "Default max fee limit (sats, optional)");
  const fi = el("input");
  fi.name = "default_max_fee_sat";
  fi.id = idPrefix + "-pref-max-fee";
  fl.htmlFor = fi.id;
  fi.inputMode = "numeric";
  fi.value = prefs.default_max_fee_sat ?? "";
  fi.placeholder = "500";
  fl.append(fi);
  const rl = el("label", "Default max fee rate (sat/vB, optional)");
  const ri = el("input");
  ri.name = "default_max_rate_sat_vb";
  ri.id = idPrefix + "-pref-max-rate";
  rl.htmlFor = ri.id;
  ri.inputMode = "numeric";
  ri.value = prefs.default_max_rate_sat_vb ?? "";
  ri.placeholder = "5";
  rl.append(ri);
  const consent = el("label", "", "consent"),
    cb = el("input");
  cb.type = "checkbox";
  cb.id = idPrefix + "-pref-opt-in";
  cb.checked = Boolean(prefs.opt_in);
  consent.append(
    cb,
    el("span", "Opt in to remember these public preferences locally on this device only (never authorizes payment)."),
  );
  const saveBtn = el("button", "Save preferences");
  saveBtn.disabled = !cb.checked;
  const resetBtn = el("button", "Reset defaults", "alt");
  resetBtn.type = "button";
  resetBtn.onclick = () => postDecision({ action: "wallet_prefs_reset", revision: s.revision, consent: true });
  const removeBtn = el("button", "Remove saved preferences", "stop");
  removeBtn.type = "button";
  removeBtn.onclick = () => postDecision({ action: "wallet_prefs_remove", revision: s.revision, consent: true });
  pf.oninput = () => (saveBtn.disabled = !cb.checked);
  pf.onsubmit = (e) => {
    e.preventDefault();
    if (!cb.checked) return;
    postDecision({
      action: "wallet_prefs_save",
      revision: s.revision, consent: true,
      opt_in: true,
      wallet_type: "core_regtest",
      public_address: ai.value.trim(),
      default_max_fee_sat: fi.value.trim(),
      default_max_rate_sat_vb: ri.value.trim(),
    });
  };
  const row = el("div", "", "btn-row");
  row.append(saveBtn, resetBtn, removeBtn);
  pf.append(al, fl, rl, consent, row);
  target.append(pf);

  target.append(el("h2", "Documented wallet signing compatibility"));
  for (const w of s.wallet_compatibility || []) {
    const c = el("div", "", "compat-row");
    const cls = w.status === "qualified" ? "badge settled" : w.status === "unsupported" ? "badge unsigned" : "badge signed";
    c.append(el("span", w.status_label, cls), el("div", "", ""), el("strong", w.name), el("p", w.notes));
    target.append(c);
  }
}

function renderResultHero(s, host) {
  const resCard = el("section", "", "hero-result");
  resCard.id = "result-hero";
  if (s.derived_report && typeof renderEvidenceReport === "function") {
    resCard.append(renderEvidenceReport(s.derived_report, { dark: true }));
  } else {
    resCard.append(el("p","Readable report unavailable. Keep the original signed delivery and local evidence."));
  }
  const revealWrap = el("label", "", "ev-opt");
  const revealBox = el("input");
  revealBox.type = "checkbox";
  revealBox.id = "reveal-local-report";
  revealWrap.append(revealBox, el("span", "Include URL paths & raw I/O in downloaded report (local opt-in only)"));
  if (s.derived_report && ["web","history","reuse"].includes(s.driver)) resCard.append(revealWrap);

  const exportBar = el("div", "", "ev-actions");
  exportBar.append(el("span", "Derived readable exports (shareable-redacted by default; not authoritative)", "ev-group-label"));
  for (const [fmt, label] of [["html", "Save HTML report"], ["text", "Save text report"], ["markdown", "Save Markdown report"], ["json", "Save JSON report"]]) {
    const rb = el("button", label, "alt");
    rb.type = "button";
    rb.id = "save-report-" + fmt;
    rb.onclick = async () => {
      try {
        const reveal = revealBox.checked;
        revealBox.checked = false;
        const qs = new URLSearchParams({
          format: fmt,
          download: "1",
          redaction: reveal ? "full-local" : "shareable-redacted",
          include_url_paths: reveal ? "1" : "0",
          include_io_values: reveal ? "1" : "0",
        });
        const r = await fetch("/report?" + qs.toString(), {
          headers: { "X-Case": token, "X-Generation": String(generation) },
          cache: "no-store",
        });
        if (!r.ok) throw Error("Report export failed.");
        const blob = await r.blob();
        save("ailee-" + String(s.pin || "case").slice(0, 12) + ".report." + (fmt === "text" ? "txt" : fmt === "markdown" ? "md" : fmt), blob);
      } catch (e) {
        failure(e);
      }
    };
    exportBar.append(rb);
  }
  if (s.derived_report) resCard.append(exportBar);

  const det = el("details");
  det.id = "result-details";
  det.append(el("summary", "Original signed delivery and order details"));
  const dlHost = el("div");
  const rows = [
    ["Service", drivers[s.driver] || s.driver],
    ["Required predicate", s.required_true],
    ["Report commitment", s.report, true],
    ["Order pin", s.pin, true],
    ["Manifest SHA-256", s.evidence_sha256, true],
    ["Local review tick", s.tick],
    ["Bitcoin tip at verification", s.confirmed_tip || s.observed_tip, true],
    ["Confirmation depth", s.depth != null ? String(s.depth) : undefined],
  ];
  fieldsInto(dlHost, rows);
  det.append(dlHost);
  for (const name of s.exports || []) {
    if (["verified-result.zip", "10-receipt.zip"].includes(name)) {
      const b = el("button", "Save " + name, "alt");
      b.type = "button";
      b.onclick = async () => {
        try {
          save(name, await api(name));
        } catch (e) {
          failure(e);
        }
      };
      det.append(b);
    }
  }
  resCard.append(det);
  host.append(resCard);
}

function renderCustomerThreeScreen(s) {
  const host = $("customer-flow");
  host.replaceChildren();
  const r = s.relay || {};
  const stage = s.stage;
  const screen = customerScreenIndex(s);
  const prefs = s.wallet_prefs || {};
  const opName = s.operator_name || "Paired operator";
  const manifestFiles = Object.keys(s.manifest?.files || {});
  const estLow = 153 * 2;
  const estHigh = 184 * 2;

  const titles = [
    ["Request a verification", "Pick a service and eligible operator. Technical metadata is prepared automatically — no hashes or ZIPs."],
    ["Approve scope & disclosure", "Check the authenticated operator, price, estimated fees, and exact files. Disclosure and spending stay separate."],
    ["Result", "Your independently verified answer appears first. Payment always requires explicit external wallet approval."],
  ];
  const nextMsgs = [
    stage === "pair" && r.status === "hello_sent"
      ? "Compare the short verification code with your operator."
      : stage === "requested"
        ? "Waiting for your operator’s quote."
        : "Choose a service, operator, and budget limit.",
    stage === "proposed" && !(s.incoming && s.incoming.agreement)
      ? "Waiting for operator agreement."
      : stage === "authorized"
        ? "Operator is running your check — result will replay automatically."
        : "Approve or decline clearly.",
    stage === "confirmed"
      ? (s.current ? "Verified at depth " + s.depth + "." : "Historical receipt only. Recheck your node.")
      : stage === "pending"
        ? "Waiting for 2 confirmations — do not resubmit."
        : "Review result and decide separately on payment.",
  ];
  $("title").textContent = titles[screen][0];
  document.title = "Customer · " + titles[screen][0] + " · Calintio";
  progressThree(screen, "Next · " + nextMsgs[screen], stage === "stopped" || stage === "reversed");

  // SCREEN 1: REQUEST
  if (screen === 0) {
    if (stage === "pair" && r.status === "hello_sent") {
      const card = el("section", "", "pay-card");
      card.append(
        el("span", "Pairing confirmation", "badge signed"),
        el("h2", "Confirm this code with " + opName),
        el("p", "Ask " + opName + " to confirm the exact code below over a separate trusted channel. Once confirmed, your quote request sends automatically — no raw evidence or payment leaves yet."),
      );
      const sas = el("div", "", "sas-box");
      sas.append(el("span", "Verification code (SAS)"), el("code", r.sas || "…"));
      card.append(sas);
      if (s.question) card.append(el("p", "Your private note (kept locally): " + s.question, "hint"));
      const rb = el("button", "Check status now", "alt");
      rb.type = "button";
      rb.onclick = () => postDecision({ action: "relay_sync", revision: s.revision, consent: true });
      card.append(rb);
      host.append(card);
      return;
    }
    if (stage === "requested") {
      const card = el("section", "", "pay-card");
      card.append(
        el("span", "Quote requested", "badge signed"),
        el("h2", "Waiting for " + opName + "’s quote…"),
        el("p", "Your signed inquiry was sent for " + (drivers[s.driver] || s.driver) + " (budget ceiling " + fmt(s.ceiling) + " test sats). Raw evidence has NOT left your device."),
      );
      if (s.question) card.append(el("p", "Your private note (kept locally): " + s.question, "hint"));
      const row = el("div", "", "btn-row");
      const rb = el("button", "Check for quote", "alt");
      rb.type = "button";
      rb.onclick = () => postDecision({ action: "relay_sync", revision: s.revision, consent: true });
      const cb = el("button", "Cancel request", "stop");
      cb.type = "button";
      cb.onclick = () => {
        if (confirm("Cancel this quote request?")) postDecision({ action: "stop", revision: s.revision, consent: true });
      };
      row.append(rb, cb);
      card.append(row);
      host.append(card);
      return;
    }
    const card = el("section", "", "pay-card");
    card.append(el("h2", "1. What would you like to verify?"), el("p", titles[0][1], "hint"));

    const f = el("form");
    f.id = "screen1-request-form";
    f.autocomplete = "off";

    const ql = el("label", "Question or check label (optional — stays private on this device)");
    const qt = el("textarea", "", "customer-question");
    qt.id = "req-question";
    ql.htmlFor = qt.id;
    qt.placeholder = "e.g., Verify that the archived Calintio mirror matches the pinned origin snapshot.";
    qt.value = s.question || "";
    ql.append(qt);
    f.append(ql);

    if (s.service_selectable) {
      f.append(el("h2", "2. Choose a verification service"));
      const grid = el("div", "", "service-grid");
      for (const svc of s.available_services || []) {
        const b = el("button", "", "service-card");
        b.type = "button";
        b.setAttribute("aria-pressed", String(svc.driver === s.driver));
        b.append(
          el("strong", drivers[svc.driver] || svc.driver),
          el("small", driverDesc[svc.driver] || svc.predicate),
          el("small", fmt(svc.input_bytes) + " bytes authorized sample"),
        );
        b.onclick = () => {
          if (svc.driver === s.driver) return;
          opsLoadedForDriver = "";
          postDecision({ action: "select_service", revision: s.revision, consent: true, driver: svc.driver });
        };
        grid.append(b);
      }
      f.append(grid);
    }

    if (stage === "pair") {
      const opHead = el("div", "", "btn-row");
      opHead.append(el("h2", "3. Choose an eligible operator"));
      const refOps = el("button", "Refresh list", "alt");
      refOps.type = "button";
      refOps.onclick = () => fetchOperatorsFor(s.driver, true);
      opHead.append(refOps);
      f.append(opHead);
      const list = el("div", "", "op-list");
      list.id = "eligible-ops-list";
      f.append(list);
    } else {
      f.append(el("p", "Paired operator: " + opName + " (key " + (s.peer || "").slice(0, 12) + "…)", "good"));
    }

    f.append(el("h2", stage === "pair" ? "4. Budget & validity" : "3. Budget & validity"));
    const grid2 = el("div", "", "plain-grid");
    const cl = el("label", "Maximum quote (test sats)");
    const ci = el("input");
    ci.id = "req-ceiling";
    cl.htmlFor = ci.id;
    ci.inputMode = "numeric";
    ci.pattern = "[0-9]+";
    ci.value = "10500";
    ci.required = true;
    cl.append(ci);
    const hl = el("label", "Valid for (hours)");
    const hi = el("input");
    hi.id = "req-hours";
    hl.htmlFor = hi.id;
    hi.inputMode = "numeric";
    hi.pattern = "[0-9]+";
    hi.value = "1";
    hi.required = true;
    hl.append(hi);
    grid2.append(cl, hl);
    f.append(grid2);

    const disc = el("div", "", "disclosure-box");
    disc.textContent =
      "Prepared automatically: native manifest commitment for " +
      (drivers[s.driver] || s.driver) +
      " (" +
      fmt(s.bytes) +
      " bytes across " +
      manifestFiles.join(", ") +
      "). Raw evidence stays on this device until you approve disclosure on Screen 2.";
    f.append(disc);

    const consent = el("label", "", "consent"),
      cb = el("input");
    cb.type = "checkbox";
    cb.id = "req-consent";
    cb.required = true;
    consent.append(
      cb,
      el("span", "I confirm this service, selected operator, maximum price and deadline. Send my quote request — no raw evidence or payment leaves yet."),
    );
    const sb = el("button", "Request quote");
    sb.id = "req-submit";
    sb.disabled = true;
    f.oninput = (e) => {
      if (e.target !== cb) cb.checked = false;
      sb.disabled = !cb.checked || (stage === "pair" && !selectedOpSid);
    };
    f.onsubmit = (e) => {
      e.preventDefault();
      if (!cb.checked) return;
      sb.disabled = true;
      if (stage === "pair") {
        if (!selectedOpSid) {
          failure(Error("Select an eligible operator first."));
          return;
        }
        postDecision({
          action: "request_with_operator",
          revision: s.revision,
          consent: true,
          session_id: selectedOpSid,
          selected_operator: discoveredOps.find(o=>o.session_id===selectedOpSid),
          driver: s.driver,
          ceiling: ci.value.trim(),
          hours: hi.value.trim(),
          question: qt.value.trim(),
        });
      } else {
        postDecision({
          action: "request_draft_and_sign",
          revision: s.revision,
          consent: true,
          ceiling: ci.value.trim(),
          hours: hi.value.trim(),
          question: qt.value.trim(),
        });
      }
    };
    f.append(consent, sb);
    card.append(f);
    host.append(card);
    if (stage === "pair") {
      renderOperatorList();
      fetchOperatorsFor(s.driver, false);
    }
    return;
  }

  // SCREEN 2: REVIEW
  if (screen === 1) {
    const qInc = s.incoming?.read_quote;
    const aInc = s.incoming?.agreement;

    // 2A: Approve quote & scope
    if (qInc && !Number.isSafeInteger(qInc.summary?.quote_sat)) {
      host.append(el("h2", "Quote cannot be reviewed"), el("p", "A single matching offer is required."));
      return;
    }
    if ((stage === "requested" && qInc) || stage === "review_quote") {
      const price = qInc ? qInc.summary.quote_sat : s.quote_sat;
      const exp = qInc ? qInc.summary.expires_at : s.quote_expires || s.expires;
      const card = el("section", "", "pay-card");
      card.append(
        el("span", "Quote ready for review", "badge signed"),
        el("h2", "Approve quote from " + opName + "?"),
        el("p", "The signature and exact terms will be checked before a proposal is signed. No files or funds are sent at this step."),
      );
      const grid = el("div", "", "plain-grid");
      for (const [k, v] of [
        ["Authenticated operator", opName + " · key " + (s.peer || "").slice(0, 10) + "…"],
        ["Verification scope", drivers[s.driver] || s.driver],
        ["Quoted service price", fmt(price) + " test sats"],
        ["Estimated network fee", "~" + estLow + "–" + estHigh + " test sats (at 2 sat/vB, paid later)"],
        ["Expires", dt(exp)],
      ]) {
        const tile = el("div", "", "plain-tile");
        tile.append(el("span", k), el("strong", v));
        grid.append(tile);
      }
      card.append(grid);
      if (s.question) card.append(el("p", "Your private note: " + s.question, "hint"));
      const disc = el("div", "", "disclosure-box");
      disc.textContent = "Evidence disclosure preview: No files leave now. After the operator countersigns the agreement, you will be asked separately before releasing: " + manifestFiles.join(", ") + " (" + fmt(s.bytes) + " bytes).";
      card.append(disc);
      const f = el("form");
      f.id = "screen2-quote-form";
      const consent = el("label", "", "consent"),
        cb = el("input");
      cb.type = "checkbox";
      cb.required = true;
      consent.append(cb, el("span", "I approve this operator, scope and quoted price of " + fmt(price) + " test sats (no evidence or payment yet)."));
      const row = el("div", "", "btn-row");
      const ok = el("button", "Approve quote");
      ok.disabled = true;
      const dec = el("button", "Decline", "stop");
      dec.type = "button";
      dec.onclick = () => {
        if (confirm("Decline this quote and stop?")) postDecision({ action: "stop", revision: s.revision, consent: true });
      };
      f.oninput = () => (ok.disabled = !cb.checked);
      f.onsubmit = (e) => {
        e.preventDefault();
        if (!cb.checked) return;
        ok.disabled = true;
        postDecision({ action: "approve_quote", revision: s.revision, consent: true, msg_id: qInc ? qInc.msg_id : null });
      };
      row.append(ok, dec);
      f.append(consent, row);
      card.append(f);
      host.append(card);
      return;
    }

    // 2B: Waiting for countersigned agreement
    if (stage === "proposed" && !aInc) {
      const card = el("section", "", "pay-card");
      card.append(
        el("span", "Agreement pending", "badge signed"),
        el("h2", "Waiting for " + opName + " to countersign…"),
        el("p", "Your quote approval was sent securely. Raw evidence stays on this device."),
      );
      const rb = el("button", "Check for agreement", "alt");
      rb.type = "button";
      rb.onclick = () => postDecision({ action: "relay_sync", revision: s.revision, consent: true });
      card.append(rb);
      host.append(card);
      return;
    }

    // 2C: Separate explicit evidence disclosure consent!
    if ((stage === "proposed" && aInc) || stage === "agreement" || stage === "approved") {
      const card = el("section", "", "pay-card");
      card.append(
        el("span", "Separate consent required", "badge unsigned"),
        el("h2", "Authorize evidence disclosure to " + opName),
        el("p", "The operator’s countersignature must pass verification before release. Sharing your files is a separate decision from approving the price. Files are encrypted end-to-end so the relay cannot read them."),
      );
      const grid = el("div", "", "plain-grid");
      for (const [k, v] of [
        ["Authenticated operator", opName + " · verified"],
        ["Agreed price", fmt(s.quote_sat) + " test sats"],
        ["Files to disclose", manifestFiles.join(", ")],
        ["Total size", fmt(s.bytes) + " bytes (this check only)"],
      ]) {
        const tile = el("div", "", "plain-tile");
        tile.append(el("span", k), el("strong", v));
        grid.append(tile);
      }
      card.append(grid);
      const f = el("form");
      f.id = "screen2-evidence-form";
      const consent = el("label", "", "consent"),
        cb = el("input");
      cb.type = "checkbox";
      cb.required = true;
      consent.append(cb, el("span", "I have permission to disclose exactly these files (" + manifestFiles.join(", ") + ") to " + opName + " for this single check."));
      const row = el("div", "", "btn-row");
      const ok = el("button", "Authorize & send evidence");
      ok.disabled = true;
      const dec = el("button", "Decline & stop", "stop");
      dec.type = "button";
      dec.onclick = () => {
        if (confirm("Decline evidence release and stop this order?")) postDecision({ action: "stop", revision: s.revision, consent: true });
      };
      f.oninput = () => (ok.disabled = !cb.checked);
      f.onsubmit = (e) => {
        e.preventDefault();
        if (!cb.checked) return;
        ok.disabled = true;
        postDecision({ action: "authorize_evidence", revision: s.revision, consent: true, msg_id: aInc ? aInc.msg_id : null });
      };
      row.append(ok, dec);
      f.append(consent, row);
      card.append(f);
      host.append(card);
      return;
    }

    // 2D: Operator running verification
    if (stage === "authorized") {
      const card = el("section", "", "pay-card");
      card.append(
        el("span", "Verification running", "badge signed"),
        el("h2", "Waiting for " + opName + "’s signed result…"),
        el("p", "Your authorized evidence was sent securely. As soon as the result arrives, your device will replay it locally and display Screen 3."),
      );
      if (s.delivery_error) card.append(el("p", "Delivery replay failed: " + s.delivery_error, "warn"));
      const rb = el("button", "Check for result", "alt");
      rb.type = "button";
      rb.onclick = () => postDecision({ action: "relay_sync", revision: s.revision, consent: true });
      card.append(rb);
      host.append(card);
      return;
    }
  }

  // SCREEN 3: RESULT & PAYMENT
  if (s.report) renderResultHero(s, host);

  if (stage === "stopped") {
    const card = el("section", "", "pay-card danger-box");
    card.append(el("h2", "Order declined or stopped locally"), el("p", "No payment was authorized automatically. Existing records remain available under Advanced audit & offline tools."));
    host.append(card);
    return;
  }

  if (stage === "verified") {
    const card = el("section", "", "pay-card");
    card.append(
      el("span", "Optional payment step", "badge unsigned"),
      el("h2", "Request invoice from " + opName),
      el("p", "Sharing your signed review tells the operator you reproduced the result and asks for an invoice of " + fmt(s.quote_sat) + " test sats. It does NOT approve or send payment."),
    );
    const f = el("form");
    f.id = "screen3-review-form";
    const consent = el("label", "", "consent"),
      cb = el("input");
    cb.type = "checkbox";
    cb.required = true;
    consent.append(cb, el("span", "Share my signed review for this single order to request an invoice (no payment yet)."));
    const row = el("div", "", "btn-row");
    const ok = el("button", "Share review & request invoice");
    ok.disabled = true;
    const stop = el("button", "Finish without paying", "stop");
    stop.type = "button";
    stop.onclick = () => {
      if (confirm("Finish locally without requesting an invoice?")) postDecision({ action: "stop", revision: s.revision, consent: true });
    };
    f.oninput = () => (ok.disabled = !cb.checked);
    f.onsubmit = (e) => {
      e.preventDefault();
      if (!cb.checked) return;
      ok.disabled = true;
      postDecision({ action: "review", revision: s.revision, consent: true });
    };
    row.append(ok, stop);
    f.append(consent, row);
    card.append(f);
    host.append(card);
  } else if (stage === "reviewed") {
    const card = el("section", "", s.invoice_error ? "pay-card danger-box" : "pay-card");
    card.append(
      el("span", s.invoice_error ? "Invoice refused" : "Invoice pending", s.invoice_error ? "badge unsigned" : "badge signed"),
      el("h2", s.invoice_error ? "Invoice refused — do NOT pay" : "Waiting for " + opName + "’s invoice…"),
      el("p", s.invoice_error || "When the invoice arrives, it will be checked automatically against the operator address retained from pairing."),
    );
    const rb = el("button", "Check for invoice", "alt");
    rb.type = "button";
    rb.onclick = () => postDecision({ action: "relay_sync", revision: s.revision, consent: true });
    card.append(rb);
    host.append(card);
  } else if (stage === "inspected") {
    const card = el("section", "", s.estimate_error ? "pay-card danger-box" : "pay-card");
    card.append(
      el("span", s.estimate_error ? "Unpaid · Fee or funding check refused" : "Unpaid · Checking exact fees", "badge unsigned"),
      el("h2", s.estimate_error ? "Payment paused — fee or funding issue" : "Calculating exact network fees…"),
      el("p", s.estimate_error || "Reading your local funding summary and checking exact fees automatically (no reservation or signing yet)."),
    );
    const grid = el("div", "", "plain-grid");
    for (const [k, v] of [
      ["Service price", fmt(s.quote_sat) + " test sats"],
      ["Verified recipient", s.payee],
      ["Proposed fee rate", s.rate + " sat/vB"],
      ["Invoice expires", dt(s.invoice_expires)],
    ]) {
      const tile = el("div", "", "plain-tile");
      tile.append(el("span", k), el("strong", v));
      grid.append(tile);
    }
    card.append(grid);
    if (prefs.saved && (prefs.public_address || prefs.default_max_fee_sat || prefs.default_max_rate_sat_vb)) {
      const bar = el("div", "", "prefs-bar");
      bar.textContent = "Saved local preference active (NOT payment authorization)" + (prefs.public_address ? " · " + prefs.public_address.slice(0, 14) + "…" : "") + (prefs.default_max_fee_sat ? " · max fee " + prefs.default_max_fee_sat + " sat" : "") + (prefs.default_max_rate_sat_vb ? " · max rate " + prefs.default_max_rate_sat_vb + " sat/vB" : "");
      card.append(bar);
    }
    const adj = el("details");
    adj.id = "adjust-funding";
    adj.open = Boolean(s.estimate_error || !(s.wallet_handoff && s.wallet_handoff.has_funding));
    adj.append(el("summary", "Adjust funding output or fee limits"));
    const f = el("form");
    f.id = "screen3-estimate-form";
    for (const key of ["outpoint", "change", "max_fee", "max_rate"]) {
      const l = el("label", labels[key]);
      const inp = el("input");
      inp.name = key;
      inp.id = "s3-" + key;
      l.htmlFor = inp.id;
      inp.required = true;
      inp.spellcheck = false;
      if (key === "outpoint" && s.wallet_handoff?.funding?.outpoint) inp.value = s.wallet_handoff.funding.outpoint;
      if (key === "change" && s.wallet_handoff?.funding?.change_address) inp.value = s.wallet_handoff.funding.change_address;
      if (key === "max_fee") {
        inp.inputMode = "numeric";
        inp.value = String(prefs.default_max_fee_sat ?? 500);
      }
      if (key === "max_rate") {
        inp.inputMode = "numeric";
        inp.value = String(prefs.default_max_rate_sat_vb ?? 5);
      }
      l.append(inp);
      f.append(l);
    }
    const consent = el("label", "", "consent"),
      cb = el("input");
    cb.type = "checkbox";
    cb.required = true;
    consent.append(cb, el("span", "Check this funding output and calculate exact network fees (no reservation or signing yet)."));
    const row = el("div", "", "btn-row");
    const ok = el("button", "Calculate exact fees");
    ok.disabled = true;
    const dec = el("button", "Decline payment", "stop");
    dec.type = "button";
    dec.onclick = () => {
      if (confirm("Decline payment and stop?")) postDecision({ action: "stop", revision: s.revision, consent: true });
    };
    f.oninput = (e) => {
      if (e.target !== cb) cb.checked = false;
      ok.disabled = !cb.checked;
    };
    f.onsubmit = (e) => {
      e.preventDefault();
      if (!cb.checked) return;
      ok.disabled = true;
      postDecision({
        action: "estimate",
        revision: s.revision,
        consent: true,
        outpoint: f.elements.namedItem("outpoint").value.trim(),
        change: f.elements.namedItem("change").value.trim(),
        max_fee: f.elements.namedItem("max_fee").value.trim(),
        max_rate: f.elements.namedItem("max_rate").value.trim(),
      });
    };
    row.append(ok, dec);
    f.append(consent, row);
    adj.append(f);
    card.append(adj);
    host.append(card);
  } else if (stage === "estimate") {
    const card = el("section", "", "pay-card");
    card.append(
      el("span", "Unpaid · Ready to reserve", "badge unsigned"),
      el("h2", "Approve payment plan & open External Signer"),
      el("p", "Continuing reserves this output locally and prepares the unsigned plan solely for your separate External Signer (never sent to the relay or operator)."),
    );
    const grid = el("div", "", "plain-grid");
    for (const [k, v] of [
      ["Service price", fmt(s.quote_sat) + " test sats"],
      ["Network fee", fmt(s.fee_sat) + " test sats (cap " + fmt(s.max_fee) + ")"],
      ["Total leaving output", fmt(s.quote_sat + s.fee_sat) + " test sats"],
      ["Returned as change", fmt(s.change_sat) + " test sats"],
      ["Recipient", s.payee],
    ]) {
      const tile = el("div", "", "plain-tile");
      tile.append(el("span", k), el("strong", v));
      grid.append(tile);
    }
    card.append(grid);
    const f = el("form");
    f.id = "screen3-accept-form";
    const consent = el("label", "", "consent"),
      cb = el("input");
    cb.type = "checkbox";
    cb.required = true;
    consent.append(cb, el("span", "I approve these exact amounts and fee limits. Reserve this output and prepare the plan for External Signer."));
    const row = el("div", "", "btn-row");
    const ok = el("button", "Reserve & prepare wallet");
    ok.disabled = true;
    const dec = el("button", "Decline payment", "stop");
    dec.type = "button";
    dec.onclick = () => {
      if (confirm("Decline payment and stop?")) postDecision({ action: "stop", revision: s.revision, consent: true });
    };
    f.oninput = () => (ok.disabled = !cb.checked);
    f.onsubmit = (e) => {
      e.preventDefault();
      if (!cb.checked) return;
      ok.disabled = true;
      postDecision({ action: "reserve_and_prepare_wallet", revision: s.revision, consent: true });
    };
    row.append(ok, dec);
    f.append(consent, row);
    card.append(f);
    // Optional expandable override to revise funding or tighten fee caps before reserving!
    const revDet = el("details");
    revDet.id = "revise-estimate";
    revDet.append(el("summary", "Adjust funding or fee caps"));
    const rf = el("form");
    rf.id = "screen3-revise-form";
    for (const [key, val] of [
      ["outpoint", s.outpoint],
      ["change", s.change],
      ["max_fee", s.max_fee],
      ["max_rate", s.max_rate],
    ]) {
      const l = el("label", labels[key]);
      const inp = el("input");
      inp.name = key;
      inp.id = "s3-rev-" + key;
      l.htmlFor = inp.id;
      inp.value = String(val ?? "");
      inp.required = true;
      inp.spellcheck = false;
      l.append(inp);
      rf.append(l);
    }
    const rcb = el("input");
    rcb.type = "checkbox";
    rcb.required = true;
    const rcl = el("label", "", "consent");
    rcl.append(rcb, el("span", "Recalculate fees with these updated limits."));
    const rb = el("button", "Recalculate fees", "alt");
    rb.disabled = true;
    rf.oninput = (e) => {
      if (e.target !== rcb) rcb.checked = false;
      rb.disabled = !rcb.checked;
    };
    rf.onsubmit = (e) => {
      e.preventDefault();
      if (!rcb.checked) return;
      postDecision({
        action: "estimate",
        revision: s.revision,
        consent: true,
        outpoint: rf.elements.namedItem("outpoint").value.trim(),
        change: rf.elements.namedItem("change").value.trim(),
        max_fee: rf.elements.namedItem("max_fee").value.trim(),
        max_rate: rf.elements.namedItem("max_rate").value.trim(),
      });
    };
    rf.append(rcl, rb);
    revDet.append(rf);
    card.append(revDet);
    host.append(card);
  } else if (stage === "accepted") {
    const card = el("section", "", "pay-card");
    card.append(el("h2", "Prepare signer plan"));
    const b = el("button", "Prepare unsigned wallet plan");
    b.onclick = () => postDecision({ action: "export", revision: s.revision, consent: true });
    card.append(b);
    host.append(card);
  } else if (stage === "wallet") {
    const card = el("section", "", s.signed_error ? "pay-card danger-box" : "pay-card");
    card.append(
      el("span", "Unpaid · Awaiting compatible wallet (Bitcoin Core 30.2.0)", "badge unsigned"),
      el("h2", "Approve & sign in External Signer"),
      el("p", "Open your separate-origin External Signer to review the transaction and sign without broadcasting. Calintio checks the signed file automatically once ready — nothing broadcasts until you approve below."),
    );
    if (s.signed_error) card.append(el("p", "Signed file refused: " + s.signed_error, "warn"));
    const wh = s.wallet_handoff || {};
    if (wh.signer_url) {
      const link = el("a", "Open External Signer (separate origin) ↗", "wallet-link-btn");
      link.href = wh.signer_url;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      card.append(link);
    }
    card.append(el("p", "Waiting for signature in External Signer…", "hint"));
    host.append(card);
  } else if (stage === "signed" && !s.actions.includes("submit")) {
    const recover = el("button", "Recover submission status");
    recover.onclick = () => postDecision({action:"recover", revision:s.revision, consent:true});
    host.append(el("h2", "Broadcast already attempted"), el("p", "Observe only. Do not send again."), recover);
  } else if (stage === "signed") {
    const card = el("section", "", "pay-card");
    card.append(
      el("span", "Unpaid · Signed, not broadcast yet", "badge signed"),
      el("h2", "Send payment once (regtest)"),
      el("p", "Your external wallet signature passed native verification. Broadcasting sends this exact transaction once to your local regtest observer."),
    );
    const grid = el("div", "", "plain-grid");
    for (const [k, v] of [
      ["Recipient", s.payee],
      ["Service amount", fmt(s.quote_sat) + " test sats"],
      ["Network fee", fmt(s.fee_sat) + " test sats"],
      ["Change returned", fmt(s.change_sat) + " test sats"],
    ]) {
      const tile = el("div", "", "plain-tile");
      tile.append(el("span", k), el("strong", v));
      grid.append(tile);
    }
    card.append(grid);
    const det = el("details");
    det.append(el("summary", "Transaction ID & commitment details"));
    const txDiv = el("div");
    fieldsInto(txDiv, [
      ["Transaction ID", s.txid, true],
      ["OP_RETURN commitment", s.commitment, true],
    ]);
    det.append(txDiv);
    card.append(det);
    const f = el("form");
    f.id = "screen3-submit-form";
    const consent = el("label", "", "consent"),
      cb = el("input");
    cb.type = "checkbox";
    cb.required = true;
    consent.append(cb, el("span", "I approve broadcasting this exact signed transaction once on regtest."));
    const ok = el("button", "Send payment once (regtest)");
    ok.disabled = true;
    f.oninput = () => (ok.disabled = !cb.checked);
    f.onsubmit = (e) => {
      e.preventDefault();
      if (!cb.checked) return;
      ok.disabled = true;
      postDecision({ action: "submit", revision: s.revision, consent: true, txid: s.txid });
    };
    f.append(consent, ok);
    card.append(f);
    host.append(card);
  } else if (stage === "pending") {
    const card = el("section", "", "pay-card pending-box");
    card.append(
      el("span", "Pending · " + (s.depth ?? 0) + " of 2 confirmations", "badge unsigned"),
      el("h2", "Waiting for 2 regtest confirmations"),
      el("p", "One confirmation is insufficient. Never resubmit while waiting. Checking your local observer automatically — mine 2 blocks in External Signer’s disposable lab drawer."),
    );
    const b = el("button", "Refresh now", "alt");
    b.onclick = () => postDecision({ action: "observe", revision: s.revision, consent: true });
    card.append(b);
    host.append(card);
  } else if (stage === "proof") {
    const card = el("section", "", "pay-card pending-box");
    const own = s.own_observer;
    card.append(
      el("span", "Depth met · Ready to verify", "badge signed"),
      el("h2", "Verify receipt & share with " + opName),
      el(
        "p",
        own
          ? "Checked against your own local observer node at height " + own.height + " (tip " + own.tip.slice(0, 14) + "… — never taken from the peer or receipt)."
          : "Waiting for your local observer node’s active tip…",
      ),
    );
    if (own) {
      const ok = el("button", "Verify & share receipt");
      ok.id = "screen3-confirm-btn";
      ok.onclick = () => {
        ok.disabled = true;
        postDecision({ action: "confirm", revision: s.revision, consent: true, tip: own.tip });
      };
      card.append(ok);
    } else {
      const rb = el("button", "Retry node check", "alt");
      rb.onclick = () => loadCase();
      card.append(rb);
    }
    host.append(card);
  } else if (stage === "confirmed") {
    if (!s.current || s.settled_sat !== s.quote_sat || s.depth < 2) {
      const recheck = el("button", "Recheck active chain");
      recheck.onclick = () => postDecision({action:"recheck", revision:s.revision, consent:true});
      host.append(el("h2", "Historical receipt only"), el("p", "Current settlement is unverified. Do not pay again."), recheck);
      return;
    }
    const card = el("section", "", "pay-card confirmed-box");
    card.append(
      el("span", "Confirmed · Regtest only", "badge settled"),
      el("h2", fmt(s.settled_sat) + " test sats confirmed at depth " + (s.depth ?? 2)),
      el("p", "Your node verified this receipt for " + opName + ". This is historical evidence at the displayed tip — recheck after chain changes."),
    );
    const b = el("button", "Recheck active chain", "alt");
    b.onclick = () => postDecision({ action: "recheck", revision: s.revision, consent: true });
    card.append(b);
    host.append(card);
  } else if (stage === "hold" || stage === "reversed") {
    const card = el("section", "", "pay-card danger-box");
    card.append(
      el("span", stage === "reversed" ? "Reversed" : "Needs reconciliation", "badge unsigned"),
      el("h2", stage === "reversed" ? "Confirmation reversed — do NOT pay again" : "Check your chain view"),
      el("p", s.payment),
    );
    const b = el("button", "Refresh evidence", "alt");
    b.onclick = () => postDecision({ action: "observe", revision: s.revision, consent: true });
    card.append(b);
    host.append(card);
  }

  // Inline collapsible wallet prefs & compatibility on Screen 3!
  const wpDet = el("details");
  wpDet.id = "screen3-wallet-prefs";
  wpDet.append(el("summary", "Wallet compatibility & saved local preferences"));
  const wpBody = el("div");
  renderWalletCompatPanel(s, wpBody, "s3");
  wpDet.append(wpBody);
  host.append(wpDet);
}

// --- Operator / Offline rendering (preserves 2.5 & 2.6 Operator functionality 100%) ---

function buildActionForm(s, id, coordinated = false) {
  const [title, ...keys] = acts[id];
  const f = el("form", "");
  f.id = coordinated ? "coord-" + id : id;
  f.autocomplete = "off";
  const submit = el("button", id === "stop" && s.stage === "quote" ? "Decline inquiry" : title, id === "stop" ? "stop" : "");
  submit.disabled = true;
  if (id === "stop") {
    submit.disabled = false;
    submit.type = "button";
    submit.onclick = () => {
      if (confirm("Stop locally? Notify your counterpart separately.")) {
        postDecision({ action: id, revision: s.revision, consent: true });
      }
    };
    f.append(submit);
    return f;
  }
  if (id === "reuse") {
    f.append(el("h2", "Use the same unsigned request"), el("p", "Review it again before signing."));
    const meta = el("div");
    meta.append(el("p", "Expires " + dt(s.retained_until)), el("code", s.retained_sha));
    f.append(meta);
  }
  if (keys.includes("file") && !coordinated) {
    const name = files[id];
    const [kind, route, purpose] = guides[name];
    const note = el("div", "", "input-guide");
    note.append(el("span", kind, badge(kind)), el("h2", "Choose " + name), el("p", route + " " + purpose));
    note.id = f.id + "-guide";
    f.append(note);
  }
  for (const key of keys) {
    const l = el("label", key === "file" ? files[id] : labels[key]);
    const i = el("input", "");
    i.name = key;
    i.id = f.id + "-" + key;
    l.htmlFor = i.id;
    i.required = true;
    i.spellcheck = false;
    if (key === "file") {
      i.type = "file";
      if (!coordinated) i.setAttribute("aria-describedby", f.id + "-guide");
      l.className = "picker";
      i.accept = id === "draft" ? ".json" : id === "signed" ? ".hex" : ".zip";
    }
    if (["amount", "max_fee", "max_rate", "rate"].includes(key)) {
      i.inputMode = "numeric";
      i.pattern = "[0-9]+";
    }
    if (key === "amount" && s.ceiling >= 10000) i.placeholder = "10000";
    if (key === "rate") i.placeholder = "2";
    if (key === "peer" || key === "pin" || key === "tip" || key === "txid") {
      i.pattern = "[0-9a-f]{64}";
      i.title = "64 lowercase hexadecimal characters";
    }
    if (key === "tip" && coordinated) f.append(makeObserverTipButton(i));
    l.append(i);
    if (explanations[key]) {
      const hint = el("span", explanations[key], "field-hint");
      hint.id = i.id + "-hint";
      i.setAttribute("aria-describedby", hint.id);
      l.append(hint);
    }
    f.append(l);
  }
  const consent = el("label", "", "consent"),
    box = el("input", "");
  box.type = "checkbox";
  box.required = true;
  consent.append(
    box,
    el(
      "span",
      id === "pair"
        ? "I confirmed this public key with the other person through a separate trusted channel."
        : id === "submit"
          ? "I approve one broadcast of this exact signed test transaction."
          : id === "authorize"
            ? "I have permission to disclose exactly these files to this operator."
            : id === "accept"
              ? "I approve the listed invoice, fees, funding and change. Wallet approval remains separate."
              : "I have reviewed this step and choose to continue.",
    ),
  );
  f.append(consent, submit);
  f.oninput = (e) => {
    if (e.target !== box) box.checked = false;
    submit.disabled = !box.checked;
  };
  f.onsubmit = async (e) => {
    e.preventDefault();
    if (!box.checked || submit.disabled) return;
    submit.disabled = true;
    box.checked = false;
    try {
      const data = { action: id, revision: s.revision, consent: true };
      for (const k of keys) {
        const i = f.elements.namedItem(k);
        if (k === "file") {
          const file = i.files[0];
          if (file.size > (["draft", "signed"].includes(id) ? 16384 : 4194304)) throw Error("File too large");
          const bytes = new Uint8Array(await file.arrayBuffer());
          let str = "";
          for (let j = 0; j < bytes.length; j += 8192) str += String.fromCharCode(...bytes.subarray(j, j + 8192));
          data[k] = btoa(str);
        } else {
          data[k] = i.value.trim();
        }
      }
      const next = await api("decision", data);
      lastSig = "";
      render(next);
    } catch (err) {
      failure(err);
    }
  };
  return f;
}

function renderIncomingSummary(box, inc) {
  const sum = inc.summary || {};
  if (sum.error) {
    box.append(el("p", "Could not preview packet: " + sum.error, "warn"));
    return;
  }
  const rows = [];
  if (sum.driver) rows.push(["Driver", drivers[sum.driver] || sum.driver]);
  if (sum.ceiling != null) rows.push(["Customer ceiling (test sats)", sum.ceiling]);
  if (sum.quote_sat != null) rows.push(["Quoted price (test sats)", sum.quote_sat]);
  if (sum.amount_sat != null) rows.push(["Invoice amount (test sats)", sum.amount_sat]);
  if (sum.bytes != null) rows.push(["Declared input bytes", sum.bytes]);
  if (sum.rate != null) rows.push(["Proposed fee rate (sat/vB)", sum.rate]);
  if (sum.payee_address) rows.push(["Invoice payee address", sum.payee_address]);
  if (sum.customer_address) rows.push(["Customer address", sum.customer_address]);
  if (sum.pin) rows.push(["Order pin", sum.pin]);
  if (sum.report) rows.push(["Report commitment", sum.report]);
  if (sum.files) rows.push(["Files included", sum.files.join(", ")]);
  if (sum.expires_at) rows.push(["Deadline", dt(sum.expires_at)]);
  if (rows.length) {
    const d = el("div");
    fieldsInto(d, rows);
    box.append(d);
  }
}

function renderOperatorCoordinated(s) {
  const host = $("coordinated-card");
  host.replaceChildren();
  if (!isCoordinated(s) || s.role !== "operator" || s.read_only) return;
  const r = s.relay || {};
  const stage = s.stage;

  if (stage === "pair") {
    const box = el("section", "", "coord-panel");
    if (!r.enabled) {
      box.append(
        el("h2", "Opt in & accept incoming requests"),
        el("p", "Open a bounded, E2E-encrypted session on the relay. Optionally list your availability so customers can discover you without manual invites. Your private cost floor stays strictly local."),
      );
      const f = el("form");
      f.id = "relay-open-form";
      const nl = el("label", "Operator display name");
      const ni = el("input");
      ni.name = "display_name";
      ni.id = "op-display-name";
      ni.value = "Pilot Operator";
      ni.required = true;
      nl.append(ni);
      const ul = el("label", "Blind relay origin URL");
      const ui = el("input");
      ui.name = "relay_url";
      ui.id = "op-relay-url";
      ul.htmlFor = ui.id;
      ui.value = s.relay_configured_url || "";
      ui.required = true;
      ui.spellcheck = false;
      ul.append(ui);
      const discLabel = el("label", "", "consent"),
        discCb = el("input");
      discCb.type = "checkbox";
      discCb.id = "op-discoverable";
      discCb.checked = true;
      discLabel.append(discCb, el("span", "List me as an eligible operator on this private relay (public keys & address only; never costs or private keys)."));
      const consent = el("label", "", "consent"),
        cb = el("input");
      cb.type = "checkbox";
      cb.required = true;
      consent.append(cb, el("span", "I opt in to accept one bounded regtest request under my local cost and trust policy."));
      const btn = el("button", "Enable coordination & go online");
      btn.disabled = true;
      f.oninput = (e) => {
        if (e.target !== cb && e.target !== discCb) cb.checked = false;
        btn.disabled = !cb.checked;
      };
      f.onsubmit = (e) => {
        e.preventDefault();
        if (!cb.checked) return;
        btn.disabled = true;
        postDecision({
          action: "relay_open",
          revision: s.revision,
          consent: true,
          relay_url: ui.value.trim(),
          display_name: ni.value.trim(),
          discoverable: discCb.checked,
        });
      };
      f.append(nl, ul, discLabel, consent, btn);
      box.append(f);
      host.append(box);
      return;
    }
    if (r.pending_hello) {
      const h = r.pending_hello;
      box.classList.add("incoming-box");
      box.append(
        el("span", "Incoming pair request", "badge signed"),
        el("h2", "Verify the matching code"),
        el("p", "Compare this verification code with your customer over a separate channel before pairing."),
      );
      const sas = el("div", "", "sas-box");
      sas.append(el("span", "Verification code (SAS)"), el("code", h.sas));
      box.append(sas);
      const kdiv = el("div");
      fieldsInto(kdiv, [
        ["Customer service key", h.service_key, true],
        ["Customer transport key", h.transport_key, true],
      ]);
      box.append(kdiv);
      const f = el("form");
      f.id = "relay-confirm-form";
      const consent = el("label", "", "consent"),
        cb = el("input");
      cb.type = "checkbox";
      cb.required = true;
      consent.append(cb, el("span", "I confirmed this verification code matches the customer’s screen."));
      const btn = el("button", "Confirm & pair customer");
      btn.disabled = true;
      const rej = el("button", "Decline pairing", "stop");
      rej.type = "button";
      rej.onclick = () => {
        if (confirm("Decline this pairing request and close session?")) {
          postDecision({ action: "relay_reject_peer", msg_id: h.msg_id, revision: s.revision, consent: true });
        }
      };
      f.oninput = () => (btn.disabled = !cb.checked);
      f.onsubmit = (e) => {
        e.preventDefault();
        if (!cb.checked) return;
        btn.disabled = true;
        postDecision({ action: "relay_confirm_peer", msg_id: h.msg_id, revision: s.revision, consent: true });
      };
      const row = el("div", "", "inline-row");
      row.append(btn, rej);
      f.append(consent, row);
      box.append(f);
      host.append(box);
      return;
    }
    box.append(
      el("span", "Online · Eligible operator", "badge settled"),
      el("h2", "Waiting for a customer request"),
      el("p", "You are listed for customer discovery on this relay. You can also share this one-time pairing invite directly."),
    );
    if (r.invite) {
      const ta = el("textarea");
      ta.readOnly = true;
      ta.value = r.invite;
      ta.id = "pair-invite-text";
      ta.setAttribute("aria-label", "Pairing invite");
      const cbtn = el("button", "Copy pairing invite", "alt");
      cbtn.type = "button";
      cbtn.onclick = async () => {
        try {
          await navigator.clipboard.writeText(r.invite);
          cbtn.textContent = "Copied invite";
        } catch {
          ta.select();
        }
      };
      box.append(ta, cbtn);
    }
    host.append(box);
    return;
  }

  const incomingActions = Object.keys(s.incoming || {});
  if (incomingActions.length > 0) {
    const act = incomingActions[0];
    const inc = s.incoming[act];
    const box = el("section", "", "coord-panel incoming-box");
    const kindLabel = (guides[inc.kind] && guides[inc.kind][0]) || inc.kind;
    box.append(el("span", "Received via encrypted relay · " + kindLabel, badge(kindLabel)), el("h2", "Review incoming " + inc.kind));
    renderIncomingSummary(box, inc);
    const f = el("form");
    f.id = "relay-apply-" + act;
    const extras = {};
    if (act === "proposal") {
      const pl = el("label", "Order pin (computed from authenticated proposal)");
      const pi = el("input");
      pi.name = "pin";
      pi.id = "relay-pin-input";
      pi.required = true;
      pi.spellcheck = false;
      pi.pattern = "[0-9a-f]{64}";
      pi.value = (inc.summary && inc.summary.pin) || "";
      pl.append(pi);
      f.append(pl);
      extras.pin = () => pi.value.trim();
    }
    if (act === "reconcile") {
      const tl = el("label", "Active tip from your own observer node");
      const ti = el("input");
      ti.name = "tip";
      ti.id = "relay-tip-input";
      ti.required = true;
      ti.spellcheck = false;
      ti.pattern = "[0-9a-f]{64}";
      tl.append(ti);
      f.append(makeObserverTipButton(ti), tl);
      extras.tip = () => ti.value.trim();
    }
    const consent = el("label", "", "consent"),
      cb = el("input");
    cb.type = "checkbox";
    cb.required = true;
    consent.append(cb, el("span", "I reviewed these details and explicitly approve checking this incoming packet."));
    const btn = el("button", acts[act][0]);
    btn.disabled = true;
    f.oninput = (e) => {
      if (e.target !== cb) cb.checked = false;
      btn.disabled = !cb.checked;
    };
    f.onsubmit = (e) => {
      e.preventDefault();
      if (!cb.checked) return;
      btn.disabled = true;
      const body = { action: "relay_apply", target_action: act, msg_id: inc.msg_id, revision: s.revision, consent: true };
      for (const [k, fn] of Object.entries(extras)) body[k] = fn();
      postDecision(body);
    };
    f.append(consent, btn);
    box.append(f);
    host.append(box);
    return;
  }

  const waitMap = {
    inquiry: "Waiting for the customer’s signed quote request…",
    quoted: "Waiting for the customer’s signed proposal…",
    agreed: "Waiting for the customer’s authorized evidence…",
    delivered: "Waiting for the customer’s signed review…",
    invoiced: "Waiting for the customer’s verified receipt (10-receipt.zip)…",
  };
  if (waitMap[stage] && r.enabled) {
    const box = el("section", "", "coord-panel");
    box.append(el("span", "Listening via encrypted relay", "badge signed"), el("h2", waitMap[stage]), el("p", "Durable WAL-mode SQLite preserves your state across restarts."));
    const btn = el("button", "Check for updates", "alt");
    btn.type = "button";
    btn.onclick = () => postDecision({ action: "relay_sync", revision: s.revision, consent: true });
    box.append(btn);
    host.append(box);
    return;
  }

  const localActs = s.actions.filter((a) => !["reuse", "stop"].includes(a) && !(a in ACTION_TO_INCOMING_HINT));
  if (localActs.length > 0 && stage !== "stopped") {
    const box = el("section", "", "coord-panel");
    if (stage === "quote" && Number.isSafeInteger(s.private_cost_floor_sat)) {
      const cf = el("div", "", "cost-floor");
      cf.append(
        el("strong", "Private local cost floor: " + fmt(s.private_cost_floor_sat) + " test sats. "),
        el("span", "Calculated locally from costs.json — never sent to the customer or relay."),
      );
      box.append(cf);
    }
    for (const actId of localActs) box.append(buildActionForm(s, actId, true));
    if (s.actions.includes("stop")) box.append(buildActionForm(s, "stop", true));
    host.append(box);
  }
}

function fileCard(s, name) {
  const [kind, route, reason] = guides[name],
    card = el("section", "", "transfer");
  const btn = el("button", "Save " + name, "alt");
  card.append(el("span", kind, badge(kind)), el("h2", name), el("p", route + " " + reason), btn);
  card.append(el("p", "Look in Downloads or your selected folder. Keep ZIPs intact.", "hint"));
  btn.onclick = async () => {
    try {
      save(name, await api(name));
    } catch (e) {
      failure(e);
    }
  };
  return card;
}

function displayFields(s) {
  const hasFunds = s.outpoint !== undefined;
  const rows = [
    ["Your public service key", s.stage === "pair" ? s.key : undefined, true],
    ["Driver", drivers[s.driver]],
    ["Manifest SHA-256", s.stage === "draft" ? s.evidence_sha256 : undefined, true],
    ["Ceiling · test sats", s.ceiling],
    ["Quote · test sats", s.quote_sat],
    ["Order pin", s.pin, true],
    ["Required result", s.required_true ? "Must pass · " + s.required_true : undefined],
    ["Result", s.report ? results[s.driver] : undefined],
    ["Report commitment", s.report, true],
    ["Operator destination", s.payee],
    ["Invoice expires", s.invoice_expires ? dt(s.invoice_expires) : undefined],
    ["Fee rate · sat/vB", s.rate],
    ["Funding outpoint", s.outpoint],
    ["Funding · test sats", s.funding_sat],
    ["Fee · test sats", s.fee_sat],
    ["Fee limits", hasFunds ? s.max_fee + " sat · " + s.max_rate + " sat/vB" : undefined],
    ["Change · test sats", s.change_sat],
    ["Change address", s.change_sat ? s.change : undefined],
    ["OP_RETURN · 32 bytes", s.commitment, true],
    ["Transaction ID", s.txid, true],
    ["PSBT SHA-256", s.psbt_sha256, true],
    ["Depth at observation", s.depth],
    ["Tip at observation", s.observed_tip],
    ["Verified at this tip · test sats", s.settled_sat],
  ];
  fields("terms", rows);
  $("payment").textContent = s.read_only ? "Read-only · Check your identity and records" : s.payment;
  fields("facts", [
    ["Request ID", s.request_id, true],
    ["Request expiry", s.expires ? dt(s.expires) : undefined],
    ["Your public service key", s.stage === "pair" ? undefined : s.key, true],
    ["Counterpart public key", s.peer, true],
    ["Your registered address", s.address, true],
    ["Verification code (SAS)", s.relay && s.relay.sas ? s.relay.sas : undefined, true],
    ["Declared bytes", s.bytes],
    ["Invoice ID", s.invoice_id],
    ["Local review tick", s.tick],
    ["Review head", s.review_head],
    ["Last confirmed block", s.confirmed_block],
  ]);
  fields("evidence", [
    ["Manifest SHA-256", s.stage === "draft" ? undefined : s.evidence_sha256, true],
    ...Object.entries(s.manifest?.files || {}),
    ...Object.entries(s.manifest?.pins || {}),
  ]);
  $("policies").hidden = !s.manifest;
}

function renderRelayPanel(s) {
  const area = $("relay-panel");
  area.replaceChildren();
  const r = s.relay || {};
  if (!r.enabled) {
    area.append(el("p", "Relay coordination is not enabled yet for this case."));
    return;
  }
  const meta = el("div");
  fieldsInto(meta, [
    ["Relay origin", r.relay_url],
    ["Session status", r.status],
    ["Session ID", r.session_id, true],
    ["Session expires", r.expires_at ? dt(r.expires_at) : undefined],
    ["Verification code (SAS)", r.sas, true],
    ["Your transport key", r.transport_key, true],
    ["Peer transport key", r.peer_tk, true],
    ["Last sync", r.last_sync_at ? dt(r.last_sync_at) : "Never"],
    ["Last error", r.last_error],
  ]);
  area.append(meta);
  if ((r.outbox || []).length) {
    area.append(el("h2", "Outbound queue"));
    const t = el("table", "", "relay-table");
    const hr = el("tr");
    for (const h of ["Seq", "Artifact", "Status", "Attempts"]) hr.append(el("th", h));
    t.append(hr);
    for (const row of r.outbox) {
      const tr = el("tr");
      for (const v of [row.seq, row.kind, row.status, row.attempts]) tr.append(el("td", String(v)));
      t.append(tr);
    }
    area.append(t);
  }
  if ((r.inbox || []).length) {
    area.append(el("h2", "Inbound log"));
    const t = el("table", "", "relay-table");
    const hr = el("tr");
    for (const h of ["Seq", "Artifact", "Status"]) hr.append(el("th", h));
    t.append(hr);
    for (const row of r.inbox) {
      const tr = el("tr");
      for (const v of [row.seq, row.kind, row.status]) tr.append(el("td", String(v)));
      t.append(tr);
    }
    area.append(t);
  }
}

function recover(s) {
  const area = $("recovery");
  area.replaceChildren();
  area.append(el("p", "Compare your counterpart’s public service key over a separate channel before resuming after any restart."));
  if (s.read_only) {
    area.append(el("p", "Your local identity, transport key or trust record is unavailable.", "warn"));
    return;
  }
  if (!s.peer) {
    area.append(el("p", "No trusted counterpart yet."));
    return;
  }
  const known = el("div");
  fieldsInto(known, [["Original counterpart key", s.peer, true]]);
  area.append(known);
  if (!s.fresh_allowed) {
    area.append(el("p", "A fresh case is unavailable once an invoice or reservation exists. Preserve this journal.", "warn"));
    return;
  }
  const f = el("form");
  f.id = "fresh";
  const why = el("label", "What happened?"),
    select = el("select");
  select.required = true;
  select.name = "reason";
  for (const [v, t] of [["", "Choose a reason"], ["lost", "Their original identity was lost"], ["changed", "Their public key changed"]]) {
    const opt = el("option", t);
    opt.value = v;
    select.append(opt);
  }
  why.append(select);
  const consent = el("label", "", "consent"),
    accept = el("input"),
    submit = el("button", "Create fresh case");
  accept.type = "checkbox";
  accept.required = true;
  consent.append(accept, el("span", "I reconciled prior activity. Archive this case and create a separate identity."));
  submit.disabled = true;
  f.oninput = () => (submit.disabled = !(select.value && accept.checked));
  f.onsubmit = (e) => {
    e.preventDefault();
    if (!accept.checked || !select.value) return;
    postDecision({ action: "fresh", revision: s.revision, consent: true, reason: select.value, reuse: false });
  };
  f.append(why, consent, submit);
  area.append(f);
}

function historyPanel(s) {
  $("events").replaceChildren(
    el("h2", "Case " + s.generation),
    ...s.history.map(([k, t]) => el("p", dt(t) + " · " + pages[k][1])),
  );
  for (const a of [...s.archives].reverse()) {
    const card = el("div", "", "transfer");
    const name = "case-" + a.number + "-audit.json";
    const btn = el("button", "Save " + name, "alt");
    btn.onclick = () => save(name, new Blob([JSON.stringify(a, null, 2)], { type: "application/json" }));
    card.append(el("h2", "Case " + a.number + " · Read-only"), el("p", dt(a.archived_at) + " · " + pages[a.stage][1]), btn);
    $("events").append(card);
  }
}

$("jump").onclick = () => {
  $("advanced-drawer").open = true;
  $("rescue").open = true;
  $("rescue").querySelector("summary").focus();
};
$("show-advanced").onclick = () => {
  $("advanced-drawer").open = true;
  $("advanced-drawer").querySelector("summary").focus();
  $("advanced-drawer").scrollIntoView({ block: "start" });
};
$("show-record").onclick = () => {
  $("record-title").focus({ preventScroll: true });
  $("record-title").scrollIntoView({ block: "start" });
};
$("show-log").onclick = () => {
  $("advanced-drawer").open = true;
  $("record").open = true;
  $("record").querySelector("summary").focus();
};
$("sync-now").onclick = () => {
  if (currentState) postDecision({ action: "relay_sync", revision: currentState.revision, consent: true });
};
for (const button of document.querySelectorAll(".return-case")) {
  button.onclick = () => {
    if (button.closest("details")) button.closest("details").open = false;
    focusHeading($("title"));
  };
}

let expiryTimer;
function guidance(s, step) {
  const stage = s.stage;
  $("help").open = false;
  $("why").textContent = helpByStep[step] || helpByStep[0];
  const tip =
    s.read_only || s.current === false
      ? ""
      : stage === "pair" && s.role === "operator"
        ? "Go online so customers can discover you, or share your pairing invite. Compare the 16-character code before confirming."
        : walkthrough[stage];
  $("tip-text").textContent = tip || "";
  $("tip-text").hidden = !tip;
  const expected = s.actions.map((a) => files[a]).find(Boolean);
  $("missing").textContent =
    expected === "signed.hex"
      ? "If signed.hex is missing, confirm the External Signer signing history first. Never sign again blindly to recover a file."
      : "Check Refresh or open Coordination & durable recovery. Offline ZIP import also remains available.";
  const summary = $("cost");
  summary.replaceChildren();
  if (!s.read_only && s.current !== false && Number.isSafeInteger(s.quote_sat) && stage !== "stopped") {
    const hasFee = Number.isSafeInteger(s.fee_sat);
    summary.append(el("strong", hasFee ? "Customer cost in this plan" : "Service quote"), el("span", fmt(s.quote_sat + (hasFee ? s.fee_sat : 0)) + " test sats"));
    if (hasFee) summary.append(el("small", fmt(s.quote_sat) + " for service + " + fmt(s.fee_sat) + " network fee. " + fmt(s.change_sat) + " returns as change."));
  }
  clearTimeout(expiryTimer);
  $("expiry").textContent = "";
}

function render(s) {
  currentState = s;
  generation = s.generation;
  const sig = stateSignature(s);
  updateRelayBar(s);
  if (sig === lastSig) {
    renderRelayPanel(s);
    return;
  }
  lastSig = sig;
  const coord = isCoordinated(s);
  const threeScreen = isCustomerThreeScreen(s);
  const stage = s.stage,
    [index, title, text] = pages[stage];
  const step = stage === "stopped" ? (pages[s.history.at(-2)?.[0]]?.[0] ?? 0) : index;

  $("status").hidden = true;
  $("content").hidden = false;
  $("error").textContent = "";
  $("notice").textContent = "";
  $("meta").textContent = [s.role === "buyer" ? "Customer" : "Operator", s.driver ? drivers[s.driver] : "Single order", "Case " + s.generation].join("  /  ");

  const nb = $("notice-banner");
  if (s.notice) {
    nb.hidden = false;
    nb.replaceChildren(el("span", s.notice.kind === "notice_declined" ? "Your counterpart declined this inquiry." : "Your counterpart reported they stopped this case locally."));
    const db = el("button", "Dismiss", "alt");
    db.type = "button";
    db.onclick = () => postDecision({ action: "relay_dismiss_notice", msg_id: s.notice.msg_id, consent: true });
    nb.append(db);
  } else {
    nb.hidden = true;
    nb.replaceChildren();
  }

  const ia = $("invoice-alert");
  if (s.invoice_error) {
    ia.hidden = false;
    ia.textContent = s.invoice_error;
  } else {
    ia.hidden = true;
    ia.textContent = "";
  }

  // Place #offline-zip in #offline-host when NOT coordinated (preserving 2.5 manual layout 100%),
  // or inside #advanced-drawer when coordinated.
  const offlineZip = $("offline-zip");
  if (!coord) {
    $("offline-host").append(offlineZip);
    offlineZip.open = true;
  } else {
    $("advanced-drawer").insertBefore(offlineZip, $("relay-details"));
    offlineZip.open = false;
  }

  $("builder-link").replaceChildren();
  if (s.actions.includes("reuse")) $("builder-link").append(buildActionForm(s, "reuse", false));
  if (stage === "draft" && !s.read_only) {
    const btn = el("button", "Open private request builder");
    btn.id = "open-builder";
    btn.setAttribute("aria-label", btn.textContent);
    btn.onclick = () => location.assign("/builder#" + s.driver + "/" + s.evidence_sha256);
    $("builder-link").append(btn);
  }
  $("exports").replaceChildren();
  $("saved-result").replaceChildren();
  for (const name of s.exports) {
    const keep = name === "verified-result.zip" && stage !== "verified";
    $(keep ? "saved-result" : "exports").append(fileCard(s, name));
  }
  displayFields(s);
  $("forms").replaceChildren(...s.actions.filter((k) => k !== "reuse").map((k) => buildActionForm(s, k, false)));
  renderRelayPanel(s);
  $("wallet-compat-drawer").hidden = s.role !== "buyer";
  if (s.role === "buyer") renderWalletCompatPanel(s, $("wallet-compat-panel"), "adv");
  recover(s);
  historyPanel(s);

  $("manual-report").replaceChildren();
  if (!threeScreen && !s.read_only && s.role === "buyer" && s.report) renderResultHero(s, $("manual-report"));
  if (threeScreen) {
    $("customer-flow").hidden = false;
    $("standard-card").hidden = true;
    $("main-grid").classList.add("three-grid");
    $("side-panel").hidden = true;
    $("show-record").hidden = true;
    $("show-advanced").hidden = false;
    $("advanced-drawer").open = false;
    renderCustomerThreeScreen(s);
  } else {
    $("customer-flow").hidden = true;
    $("standard-card").hidden = false;
    $("main-grid").classList.remove("three-grid");
    $("side-panel").hidden = false;
    $("show-record").hidden = false;
    $("show-advanced").hidden = !coord;
    $("progress").classList.remove("three-steps");
    $("title").textContent = s.read_only ? "Case paused" : s.current === false ? "Recheck the historical receipt" : title;
    document.title = (s.role === "buyer" ? "Customer" : "Operator") + " · " + $("title").textContent + " · Calintio";
    progress(step, "Next · " + (s.read_only ? "Check original identity files." : following[stage]), s.read_only || stage === "stopped");
    $("intro").textContent = s.read_only ? "The local identity, transport key or trust record is missing or changed." : text;
    $(step >= 4 ? "payment-status" : "order-status").append($("payment"));
    renderOperatorCoordinated(s);
    guidance(s, step);
  }

  $("returning").hidden = !(s.archives.length && stage === "pair");
  $("returning").textContent = "A fresh case is open. Confirm both keys again.";
  focusHeading($("title"));
}

function startPolling() {
  if (pollTimer) clearInterval(pollTimer);
  pollTimer = setInterval(async () => {
    if (!currentState || !isCoordinated(currentState)) return;
    if (document.hidden) return;
    let s;
    try {
      s = await api("state");
    } catch {
      return;
    }
    if (stateSignature(s) !== lastSig) render(s);
    else {
      updateRelayBar(s);
      renderRelayPanel(s);
      if (s.role === "buyer" && s.stage === "pair" && !s.relay?.enabled && discoveredOps.length === 0 && !opsLoading) {
        fetchOperatorsFor(s.driver, true);
      }
    }
  }, 1100);
}

function loadCase() {
  api("state")
    .then((s) => {
      render(s);
      startPolling();
    })
    .catch(() => {
      $("status").hidden = false;
      $("content").hidden = true;
      $("status").textContent = "This link could not open the case. Use the latest private link from the launcher.";
    });
}
window.addEventListener("pageshow", (e) => {
  if (e.persisted) loadCase();
});
loadCase();
