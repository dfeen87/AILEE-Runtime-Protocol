"use strict";
// Only the driver and digest enter the fragment. This page never requests case state.
const [driver, commitment, ...extra] = location.hash.slice(1).split("/");
function back() {
  if (history.length > 1) history.back();
  else
    $("error").textContent =
      "Reopen the private customer link printed by your local launcher.";
}
$("back").onclick = back;
$("return").onclick = back;
progress(0, "Next, save an unsigned file and return to the customer case.");
if (
  !Object.hasOwn(drivers, driver) ||
  !/^[0-9a-f]{64}$/.test(commitment) ||
  extra.length
) {
  $("error").textContent =
    "Open the builder from Bring your request in the customer case.";
} else {
  $("builder").hidden = false;
  fields("prefill", [
    ["Driver", drivers[driver] + " · " + driver],
    ["Manifest SHA-256", commitment, true],
  ]);
  let draft = null;
  function resetReview() {
    draft = null;
    $("draftConsent").checked = false;
    $("saveDraft").disabled = true;
    $("saved").hidden = true;
    $("review").hidden = true;
    $("limits").hidden = false;
    $("error").textContent = "";
  }
  $("limits").oninput = resetReview;
  $("limits").onsubmit = (e) => {
    e.preventDefault();
    resetReview();
    const max = Number($("ceiling").value),
      hours = Number($("hours").value);
    if (!Number.isSafeInteger(max) || max < 546 || max > 1e9) {
      $("error").textContent =
        "Use a whole number from 546 to 1,000,000,000 test sats.";
      $("ceiling").focus();
      return;
    }
    if (!Number.isInteger(hours) || hours < 1 || hours > 168) {
      $("error").textContent = "Use 1 to 168 whole hours.";
      $("hours").focus();
      return;
    }
    const request_id = Array.from(
      crypto.getRandomValues(new Uint8Array(32)),
      (x) => x.toString(16).padStart(2, "0"),
    ).join("");
    const expires_at = Math.floor(Date.now() / 1000) + hours * 3600;
    draft = {
      kind: "request",
      entry: {
        request_id,
        driver,
        evidence_sha256: commitment,
        max_quote_sat: max,
        expires_at,
        opt_in: true,
      },
    };
    fields("review-fields", [
      ["Maximum quote", max + " test sats"],
      ["Expiry", dt(expires_at)],
      ["Request ID", request_id],
      ["Opt-in", "Yes · request a private quote"],
    ]);
    $("limits").hidden = true;
    $("review").hidden = false;
    $("review-title").focus();
  };
  $("edit").onclick = () => {
    resetReview();
    $("ceiling").focus();
  };
  $("draftConsent").onchange = () => {
    $("saveDraft").disabled = !$("draftConsent").checked;
  };
  $("saveDraft").onclick = () => {
    if (!draft || !$("draftConsent").checked) return;
    if (draft.entry.expires_at <= Date.now() / 1000) {
      resetReview();
      $("error").textContent = "The draft expired. Review a new one.";
      return;
    }
    save(
      "unsigned-request.json",
      new Blob([JSON.stringify(draft, null, 2) + "\n"], {
        type: "application/json",
      }),
    );
    $("draftConsent").checked = false;
    $("saveDraft").disabled = true;
    $("saved").hidden = false;
    $("saved-title").focus();
  };
  window.addEventListener("pageshow", (e) => {
    if (e.persisted) resetReview();
  });
}
