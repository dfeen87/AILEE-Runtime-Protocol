"use strict";
const $ = (id) => document.getElementById(id),
  token = location.hash.slice(1);
const el = (tag, text, cls) => {
  const node = document.createElement(tag);
  node.textContent = text;
  if (cls) node.className = cls;
  return node;
};
const pages = {
  pair: [
    0,
    "Confirm your counterpart",
    "Compare service keys over a separate trusted channel. Share your public key below. Use a new case for each order.",
  ],
  draft: [
    0,
    "Bring your request",
    "In the existing Calintio intake, use this driver and manifest digest. Export the unsigned draft with a ceiling of at least 546 test sats. Stop before public signing. The pilot signs only on regtest.",
  ],
  request: [
    0,
    "Review the request",
    "Check the ceiling, expiry and manifest. The operator will receive your signed inquiry, policy pins, file hashes and byte count. No raw evidence leaves yet.",
  ],
  inquiry: [
    0,
    "Receive an inquiry",
    "Select the customer's private request ZIP. Check the signed request and manifest before quoting.",
  ],
  quote: [
    1,
    "Set your quote",
    "Review the contract and declared byte count. Your private cost floor stays here. You can decline without starting work.",
  ],
  requested: [
    1,
    "Wait for a quote",
    "Send the request ZIP privately to the operator. Load the signed quote they return. No payment is due.",
  ],
  quoted: [
    1,
    "Check the proposal",
    "Return the quote ZIP. Ask the buyer for their order pin through a separate channel before importing their proposal.",
  ],
  review_quote: [
    1,
    "Review your quote",
    "This signed offer matches your request. Proposing the terms shares no raw evidence and approves no spending. Confirm your resulting order pin separately.",
  ],
  admit: [
    1,
    "Countersign this order",
    "Check the agreed price, required result, expiry and byte limit. The buyer must still authorize the evidence.",
  ],
  proposed: [
    1,
    "Receive the agreement",
    "Send the proposal ZIP. Confirm the order pin separately, then load the operator’s countersigned agreement.",
  ],
  agreement: [
    1,
    "Approve the agreement",
    "Check the authenticated order, operator, price and result criterion. Approval is recorded locally. Evidence release is a separate decision.",
  ],
  approved: [
    2,
    "Authorize these exact files",
    "Review every digest. The next ZIP contains the listed files and your signed authorization for one check. Send it only to your chosen operator.",
  ],
  agreed: [
    2,
    "Receive authorized evidence",
    "Return the signed agreement. Check the authorization and exact file hashes before deciding to execute.",
  ],
  ready: [
    2,
    "Run one verification",
    "The signed authorization and byte count match. Execution is limited to this driver. Preserve the journal if interrupted.",
  ],
  authorized: [
    2,
    "Verify the delivery",
    "Send the authorized ZIP privately. Load the delivery to replay it against your own evidence, retained pin and trust keys without a service identity.",
  ],
  delivered: [
    2,
    "Return the signed result",
    "Send the delivery, then import the customer’s signed review. A delivery by itself establishes no payment.",
  ],
  verified: [
    2,
    "Your result matched",
    "The native verifier independently reproduced the signed report below. Review the result. Continuing shares your public registration and the signed history of this one case through review.",
  ],
  invoice: [
    3,
    "Issue the invoice",
    "The signed customer review matches this delivery. Use the agreed price, your registered address, a one-hour window and two confirmations. Set the proposed fee rate.",
  ],
  reviewed: [
    3,
    "Check the invoice",
    "Send the review ZIP. Independently confirm the operator’s receiving address before checking the returned invoice.",
  ],
  invoiced: [
    4,
    "Reconcile a receipt",
    "Send the invoice. Check a returned receipt against your own evidence and an active tip from your node. No earnings are inferred.",
  ],
  inspected: [
    3,
    "Choose customer funding",
    "The invoice matches your local review. Enter a confirmed regtest output at your registered address, an internal change address and your limits. No signing occurs.",
  ],
  estimate: [
    3,
    "Review the payment plan",
    "Check the exact amounts before accepting. Acceptance reserves this output in the local journal. You can revise the estimate now. Only your external wallet can sign.",
  ],
  accepted: [
    3,
    "Inspect the commitment",
    "The unsigned PSBT matches the accepted order. Compare the recipient, commitment, fees and change again in your wallet. Export is only for the customer.",
  ],
  wallet: [
    3,
    "Continue in Bitcoin Core",
    "Save the wallet ZIP privately. Run wallet_review.py on the wallet side and compare every field. Sign only if you approve. Return finalized hex only. To refuse, leave the plan unsigned.",
  ],
  signed: [
    3,
    "Decide whether to submit",
    "The wallet signature and exact transaction passed native verification. Enter the full transaction ID to submit once to the regtest observer. If interrupted, reload and recover before doing anything else.",
  ],
  pending: [
    4,
    "Wait for confirmation",
    "Check the local observer. One confirmation is insufficient. Never resubmit while waiting.",
  ],
  proof: [
    4,
    "Verify the inclusion proof",
    "Obtain the active block hash from your separately selected node. The local proof alone cannot confirm payment.",
  ],
  confirmed: [
    4,
    "Receipt verified at a tip",
    "Share the verified receipt privately. This is historical evidence at the displayed tip. Recheck after chain changes. No batch earnings are credited.",
  ],
  reversed: [
    4,
    "Confirmation reversed",
    "The recorded block left this chain. Wait for fresh evidence. Never repeat payment automatically.",
  ],
  hold: [
    4,
    "Reconcile the chain view",
    "The earlier receipt cannot establish current status. Check your node and refresh the proof. Do not pay again.",
  ],
  stopped: [
    0,
    "Case stopped locally",
    "Notify your counterpart. Sent files and reservations cannot be revoked here. If a signed transaction exists, check your wallet and node before any further action.",
  ],
};
const acts = {
  pair: ["Trust this public key", "peer"],
  draft: ["Check unsigned draft", "file"],
  request: ["Sign private request"],
  inquiry: ["Check request", "file"],
  quote: ["Sign quote", "amount"],
  read_quote: ["Verify quote", "file"],
  proposal: ["Inspect proposal", "file", "pin"],
  propose: ["Sign proposal"],
  agree: ["Countersign agreement"],
  agreement: ["Check agreement", "file"],
  approve: ["Approve agreement"],
  authorize: ["Authorize and package evidence"],
  authorization: ["Check authorization", "file"],
  deliver: ["Run and sign result"],
  verify: ["Replay delivery", "file"],
  review: ["Sign my review"],
  receive_review: ["Verify review", "file"],
  invoice: ["Issue signed invoice", "rate"],
  inspect: ["Verify invoice", "file", "payee"],
  estimate: [
    "Calculate fees and change",
    "outpoint",
    "change",
    "max_fee",
    "max_rate",
  ],
  accept: ["Accept invoice and reserve output"],
  export: ["Export for external wallet"],
  signed: ["Check signed transaction", "file"],
  submit: ["Submit once on regtest", "txid"],
  recover: ["Recover submission status"],
  observe: ["Refresh evidence"],
  confirm: ["Verify receipt offline", "tip"],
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
  draft: "Unsigned draft JSON",
  inquiry: "01-request.zip",
  read_quote: "02-quote.zip",
  proposal: "03-proposal.zip",
  agreement: "04-agreement.zip",
  authorization: "05-authorized.zip",
  verify: "06-delivery.zip",
  receive_review: "07-review.zip",
  inspect: "08-invoice.zip",
  signed: "Finalized transaction (.hex)",
  reconcile: "10-receipt.zip",
};
const results = {
  web: "Pinned origin and mirror graph verified",
  history: "Execution history replay verified",
  custody: "Custody chain verified",
  reuse: "Deterministic computation matched",
  collective: "Collective Bitcoin inclusion verified",
};
const dt = (t) =>
  new Date(t * 1000).toISOString().replace("T", " ").replace(".000Z", " UTC");
function fields(where, rows) {
  let dl = el("dl", "");
  for (let [title, v] of rows)
    if (v !== undefined && v !== null) dl.append(el("dt", title), el("dd", v));
  $(where).replaceChildren(...(dl.children.length ? [dl] : []));
}
async function api(path, body) {
  const req = { headers: { "X-Case": token } };
  if (body) {
    req.method = "POST";
    req.headers["Content-Type"] = "application/json";
    req.body = JSON.stringify(body);
  }
  let res = await fetch("/" + path, req);
  if (!res.ok)
    throw Error(
      (await res.json()).error || "Open the private link from your terminal.",
    );
  return path.endsWith(".zip") ? res.blob() : res.json();
}
function failure(e) {
  $("error").textContent = e.message;
  $("error").scrollIntoView({ block: "nearest" });
}
function form(s, id) {
  const [title, ...keys] = acts[id],
    f = el("form", "");
  f.id = id;
  f.autocomplete = "off";
  const submit = el(
    "button",
    id === "stop" && s.stage === "quote" ? "Decline inquiry" : title,
    id === "stop" ? "stop" : "",
  );
  submit.disabled = true;
  if (id === "stop") {
    submit.disabled = false;
    submit.type = "button";
    submit.onclick = async () => {
      if (
        confirm(
          "Stop locally? Notify your counterpart separately. This cannot undo a signature or transfer.",
        )
      )
        try {
          render(
            await api("decision", {
              action: id,
              revision: s.revision,
              consent: true,
            }),
          );
        } catch (e) {
          failure(e);
        }
    };
    f.append(submit);
    return f;
  }
  for (const key of keys) {
    let l = el("label", key === "file" ? files[id] : labels[key]);
    let i = el("input", "");
    i.name = key;
    i.required = true;
    i.spellcheck = false;
    if (key === "file") {
      i.type = "file";
      i.accept = id === "draft" ? ".json" : id === "signed" ? ".hex" : ".zip";
    }
    if (["amount", "max_fee", "max_rate", "rate"].includes(key)) {
      i.inputMode = "numeric";
      i.pattern = "[0-9]+";
    }
    if (key === "amount" && s.ceiling >= 10000) i.placeholder = "10000";
    if (key === "rate") i.placeholder = "2";
    l.append(i);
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
      id === "submit"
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
      let data = { action: id, revision: s.revision, consent: true };
      for (const k of keys) {
        const i = f.elements.namedItem(k);
        if (k === "file") {
          const file = i.files[0];
          if (file.size > (["draft", "signed"].includes(id) ? 16384 : 4194304))
            throw Error("File too large");
          const bytes = new Uint8Array(await file.arrayBuffer());
          let str = "";
          for (let j = 0; j < bytes.length; j += 8192)
            str += String.fromCharCode(...bytes.subarray(j, j + 8192));
          data[k] = btoa(str);
        } else data[k] = i.value.trim();
      }
      render(await api("decision", data));
    } catch (e) {
      failure(e);
    }
  };
  return f;
}
function render(s) {
  const [step, title, text] = pages[s.stage];
  $("status").hidden = true;
  $("content").hidden = false;
  $("error").textContent = "";
  $("meta").textContent =
    (s.role === "buyer" ? "Customer" : "Operator") +
    "  /  " +
    (s.driver || "Single order");
  $("title").textContent =
    s.current === false ? "Recheck the historical receipt" : title;
  $("progress").replaceChildren(
    ...["Request", "Agreement", "Delivery", "Wallet", "Receipt"].map(
      (label, i) =>
        el("li", label, i === step ? "now" : i < step ? "done" : ""),
    ),
  );
  $("intro").textContent =
    s.current === false
      ? "The prior tip changed or is unavailable. Check the active chain before relying on the receipt."
      : text;
  $("exports").replaceChildren();
  for (const n of s.exports) {
    const btn = el("button", "Save " + n, "alt");
    btn.onclick = async () => {
      try {
        let a = el("a", "");
        a.download = n;
        a.href = URL.createObjectURL(await api(n));
        a.click();
        setTimeout(() => URL.revokeObjectURL(a.href), 1000);
      } catch (e) {
        failure(e);
      }
    };
    $("exports").append(btn);
  }
  const hasFunds = s.outpoint !== undefined;
  const rows = [
    ["Your public key", s.stage === "pair" ? s.key : undefined],
    ["Driver", s.driver],
    ["Manifest SHA-256", s.stage === "draft" ? s.evidence_sha256 : undefined],
    ["Ceiling · test sats", s.ceiling],
    ["Quote · test sats", s.quote_sat],
    [
      "Signed offer expires",
      s.stage === "review_quote" ? dt(s.quote_expires) : undefined,
    ],
    ["Order pin", s.pin],
    ["Required result", s.required_true],
    ["Result", s.report ? results[s.driver] : undefined],
    ["Report commitment", s.report],
    ["Operator destination", s.payee],
    ["Invoice expires", s.invoice_expires ? dt(s.invoice_expires) : undefined],
    ["Fee rate · sat/vB", s.rate],
    ["Funding outpoint", s.outpoint],
    ["Funding · sats", s.funding_sat],
    ["Fee · sats", s.fee_sat],
    [
      "Fee limits",
      hasFunds ? s.max_fee + " sat · " + s.max_rate + " sat/vB" : undefined,
    ],
    ["Change · sats", s.change_sat],
    ["Change address", s.change_sat ? s.change : undefined],
    ["OP_RETURN · 32 bytes", s.commitment],
    ["Transaction ID", s.txid],
    ["PSBT SHA-256", s.psbt_sha256],
    ["Depth at observation", s.depth],
    ["Tip at observation", s.observed_tip],
    ["Verified at this tip · test sats", s.settled_sat],
  ];
  if (s.stage === "approved")
    for (const [k, v] of Object.entries(s.manifest.files))
      rows.push([k + " · SHA-256", v]);
  fields("terms", rows);
  $("payment").textContent = s.payment;
  fields("facts", [
    ["Request ID", s.request_id],
    ["Request expiry", s.expires ? dt(s.expires) : undefined],
    ["Your public service key", s.key],
    ["Counterpart", s.peer],
    ["Your registered address", s.address],
    ["Declared bytes", s.bytes],
    ["Invoice ID", s.invoice_id],
    ["Local review tick", s.tick],
    ["Review head", s.review_head],
    ["Last confirmed block", s.confirmed_block],
  ]);
  fields("evidence", [
    ["Manifest SHA-256", s.evidence_sha256],
    ...Object.entries(s.manifest?.files || {}),
    ...Object.entries(s.manifest?.pins || {}),
  ]);
  $("forms").replaceChildren(...s.actions.map((k) => form(s, k)));
  $("events").replaceChildren(
    ...s.history.map(([k, t]) => el("p", dt(t) + " · " + pages[k][1])),
  );
  $("title").focus({ preventScroll: true });
  window.scrollTo(0, 0);
}
api("state")
  .then(render)
  .catch((e) => ($("status").textContent = e.message));
