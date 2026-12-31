"use strict";
if (document.documentElement.dataset.mode === "local") {
  const byId = id => document.getElementById(id);
  const token = location.hash.slice(1);
  history.replaceState(null, "", location.pathname);
  const form = byId("setup"), result = byId("result");
  byId("guide").hidden = true;
  const mode = byId("mode"), key = byId("provider"), consent = byId("consent");
  if (/^[a-f0-9]{64}$/.test(token)) form.hidden = false;
  else result.textContent = "Stop setup in Terminal and reopen the customer launcher.";
  form.oninput = e => {
    if (e.target !== consent) consent.checked = false;
    key.disabled = byId("key").hidden = mode.value === "unlisted";
    byId("fullKey").textContent = key.value.match(/.{1,8}/g)?.join(" ") || "";
    byId("note").textContent = {
      private: "The operator sends their signed listing during pairing. Publication stays unchecked.",
      published: "GitHub Pages receives your IP address and the selected public key in an HTTPS lookup. An absent or different listing stops setup.",
      unlisted: "Pair directly without a listing. Confirm all four code groups with the person you know."
    }[mode.value];
  };
  form.onsubmit = async e => {
    e.preventDefault();
    if (!consent.checked || form.hidden) return;
    form.hidden = true;
    try {
      const response = await fetch("/connect", {method:"POST",
        headers:{"X-Case":token, "Content-Type":"application/json"},
        body:JSON.stringify({mode:mode.value, provider:key.disabled ? null : key.value,
          port:byId("port").valueAsNumber, consent:true})});
      if (!response.ok) throw Error();
      result.textContent = "Return to Terminal to select your case and compare codes. A new tab will open for the request. No files sent.";
    } catch {
      result.textContent = "Check Terminal before retrying. Setup may have closed or expired.";
    }
    result.focus();
  };
}
