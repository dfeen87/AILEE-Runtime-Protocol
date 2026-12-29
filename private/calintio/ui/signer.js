"use strict";
const token = location.hash.slice(1);
let lastState = null;

async function signerApi(path, body) {
  const req = { headers: { "X-Signer": token } };
  if (body) {
    req.method = "POST";
    req.headers["Content-Type"] = "application/json";
    req.body = JSON.stringify(body);
  }
  const res = await fetch("/" + path, req);
  const data = await res.json();
  if (!res.ok) throw Error(data.error || "Signer request refused");
  return data;
}

function showError(msg) {
  $("error").textContent = msg;
  $("error").focus();
}

function fmt(n) {
  return Number(n).toLocaleString("en-US");
}

function renderInspection(ins, signedExists) {
  const plain = $("plain-plan");
  plain.replaceChildren();
  if (!ins) {
    $("tech-details").hidden = true;
    $("inspection-fields").replaceChildren();
    $("sign-form").hidden = true;
    return;
  }
  if (ins.error) {
    showError("Independent wallet inspection refused: " + ins.error);
    $("tech-details").hidden = true;
    $("sign-form").hidden = true;
    return;
  }
  const grid = el("div", "", "plain-grid");
  for (const [k, v] of [
    ["Recipient", ins.recipient],
    ["Service amount", fmt(ins.amount_sat) + " test sats"],
    ["Network fee", fmt(ins.fee_sat) + " test sats"],
    ["Returned as change", fmt(ins.change_sat) + " test sats"],
  ]) {
    const tile = el("div", "", "plain-tile");
    tile.append(el("span", k), el("strong", v));
    grid.append(tile);
  }
  plain.append(grid);
  $("tech-details").hidden = false;
  fields("inspection-fields", [
    ["Network", ins.network],
    ["Transaction ID", ins.txid, true],
    ["Order pin", ins.order, true],
    ["OP_RETURN commitment", ins.commitment, true],
    ["Input outpoint", ins.outpoint, true],
    ["Input amount (test sats)", ins.input_sat],
    ["Change address", ins.change_address, true],
    ["PSBT SHA-256", ins.psbt_sha256, true],
    ["Sighash", ins.sighash],
  ]);
  if (signedExists) {
    $("sign-form").hidden = true;
  } else {
    $("sign-form").hidden = false;
    $("sign-consent").checked = false;
    $("sign-btn").disabled = true;
  }
}

function renderSigner(s) {
  lastState = s;
  $("status").hidden = true;
  $("content").hidden = false;
  $("error").textContent = "";
  $("chain-info").textContent =
    "Regtest height " + s.funding.height + " · tip " + s.funding.tip.slice(0, 16) + "…";
  const ul = $("utxo-list");
  ul.replaceChildren();
  if (!s.funding.utxos.length) {
    ul.append(el("p", "No confirmed non-coinbase outputs yet.", "hint"));
  } else {
    for (const u of s.funding.utxos) {
      const box = el("div", "", "transfer");
      box.append(
        el("span", u.confirmations + " confs", "badge settled"),
        el("p", fmt(u.funding_sat) + " test sats"),
        el("code", u.outpoint),
      );
      if (s.funding.utxos.length > 1) {
        const stageBtn = el("button", "Use this output in Calintio", "alt");
        stageBtn.type = "button";
        stageBtn.onclick = async () => {
          try {
            await signerApi("action", { action: "stage_funding", consent: true, outpoint: u.outpoint });
            $("notice").textContent = "Selected funding output staged locally.";
            setTimeout(() => ($("notice").textContent = ""), 3000);
          } catch (e) {
            showError(e.message);
          }
        };
        box.append(stageBtn);
      }
      ul.append(box);
    }
  }
  fields("change-info", [["Fresh internal change", s.funding.change_address, true]]);

  const pending = s.pending;
  if (!pending) {
    $("pending-summary").textContent =
      "No unsigned wallet plan waiting yet. Return to Calintio to approve your order.";
    renderInspection(null, false);
    $("signed-status").replaceChildren();
  } else {
    $("pending-summary").textContent = pending.signed_exists
      ? "Transaction signed locally (not broadcast). Return to Calintio to approve broadcast."
      : "Independently verified against your local Bitcoin Core wallet. Review the amounts below before signing.";
    renderInspection(s.last_inspection, pending.signed_exists);
    const ss = $("signed-status");
    ss.replaceChildren();
    if (pending.signed_exists) {
      ss.append(
        el("p", "Signed locally — NOT broadcast. Return to Calintio Screen 3 to approve sending once.", "good"),
        el("code", "signed.hex SHA-256: " + pending.signed_sha256),
      );
    }
  }
  $("lab-box").hidden = !s.lab_miner_enabled;
}

$("refresh-btn").onclick = () => loadSigner();
$("sign-form").oninput = () => {
  $("sign-btn").disabled = !$("sign-consent").checked;
};
$("sign-form").onsubmit = async (e) => {
  e.preventDefault();
  if (!$("sign-consent").checked || !lastState?.last_inspection?.txid) return;
  $("sign-btn").disabled = true;
  try {
    await signerApi("action", {
      action: "sign",
      consent: true,
      txid: lastState.last_inspection.txid,
    });
    await loadSigner();
  } catch (err) {
    $("sign-consent").checked = false;
    showError(err.message);
  }
};
$("mine-btn").onclick = async () => {
  try {
    $("mine-status").textContent = "Mining 2 disposable regtest blocks…";
    const res = await signerApi("action", { action: "lab_mine", consent: true, blocks: 2 });
    $("mine-status").textContent =
      "Mined to height " + res.mined.height + " · tip " + res.mined.tip.slice(0, 16) + "…";
    await loadSigner();
  } catch (e) {
    $("mine-status").textContent = e.message;
  }
};

function loadSigner() {
  return signerApi("state")
    .then(renderSigner)
    .catch(() => {
      $("status").hidden = false;
      $("content").hidden = true;
      $("status").textContent =
        "Could not open External Signer. Use the private link printed by the local launcher.";
    });
}
loadSigner();
