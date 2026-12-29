"use strict";
const $ = (id) => document.getElementById(id);
function el(tag, text = "", cls = "") {
  const e = document.createElement(tag);
  e.textContent = text;
  if (cls) e.className = cls;
  return e;
}
const dt = (t) =>
  new Date(t * 1000).toISOString().replace("T", " ").replace(".000Z", " UTC");
const drivers = {
  web: "Web comparison",
  history: "History replay",
  custody: "Custody chain",
  reuse: "Computation reuse",
  collective: "Collective inclusion",
};
const steps = [
  "Request",
  "Agreement",
  "Authorized evidence",
  "Delivery & review",
  "Invoice",
  "Wallet approval",
  "Receipt",
];
function progress(step, next, paused = false) {
  $("stepLabel").textContent =
    "Step " +
    (step + 1) +
    " of 7 · " +
    steps[step] +
    (paused ? " · Paused" : "");
  $("next").textContent = next;
  $("progress").classList.remove("expanded");
  $("all-steps").setAttribute("aria-expanded", "false");
  $("all-steps").textContent = "Show all steps";
  $("all-steps").onclick = () => {
    const expanded = $("progress").classList.toggle("expanded");
    $("all-steps").setAttribute("aria-expanded", String(expanded));
    $("all-steps").textContent = expanded
      ? "Hide step names"
      : "Show all steps";
  };
  $("progress").replaceChildren(
    ...steps.map((name, i) => {
      const item = el("li", "", i === step ? "now" : i < step ? "past" : "");
      if (i === step) item.setAttribute("aria-current", "step");
      item.append(el("span", String(i + 1), "num"), el("span", name, "label"));
      return item;
    }),
  );
}
function copyButton(label, text, source) {
  const button = el("button", "Copy", "copy");
  button.type = "button";
  button.setAttribute("aria-label", "Copy " + label);
  button.onclick = async () => {
    try {
      await navigator.clipboard.writeText(String(text));
      button.textContent = "Copied";
      $("notice").textContent = label + " copied.";
    } catch {
      const range = document.createRange();
      range.selectNodeContents(source);
      const selection = window.getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
      button.textContent = "Selected";
      $("notice").textContent = "Text selected. Use Copy on your device.";
    }
    setTimeout(() => {
      button.textContent = "Copy";
      $("notice").textContent = "";
    }, 2600);
  };
  return button;
}
function fields(where, rows) {
  const dl = el("dl");
  for (const [name, val, copy] of rows) {
    if (val == null) continue;
    const term = el("dt", name),
      entry = el("dd", String(val));
    if (copy) term.append(copyButton(name, val, entry));
    dl.append(term, entry);
  }
  $(where).replaceChildren(...(dl.children.length ? [dl] : []));
}
function save(name, blob) {
  const a = el("a");
  a.download = name;
  a.href = URL.createObjectURL(blob);
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 1500);
}
function focusHeading(node) {
  node.focus({ preventScroll: true });
  window.scrollTo(0, 0);
}
