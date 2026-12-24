"use strict";
// The browser checks only the canonical digest and presentation boundary.
// Full chain replay and semantic graph reconstruction are performed by scripts/observatory.py.
const $ = (id) => document.getElementById(id);
const canonical = (value) => {
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  if (value !== null && typeof value === "object") {
    return "{" + Object.keys(value).sort().map(k => JSON.stringify(k) + ":" + canonical(value[k])).join(",") + "}";
  }
  if (typeof value === "number" && !Number.isSafeInteger(value)) throw new Error("Unexpected numeric field");
  return JSON.stringify(value);
};
const hashRE = /^[0-9a-f]{64}$/;
const rootRE = /^0x[0-9a-f]{64}$/;
const set = (id, val) => { $(id).textContent = String(val); };
async function load(file) {
  if (!file || file.size > 2000000) throw new Error("Select a bundle smaller than 2 MB");
  const raw = await file.text();
  // Python exporter emits one canonical ASCII JSON line plus newline.
  if (!/^[\x00-\x7f]*$/.test(raw)) throw new Error("Only canonical ASCII bundles are accepted");
  const bundle = JSON.parse(raw);
  if (raw !== canonical(bundle) + "\n") throw new Error("Noncanonical envelope (or duplicate keys)");
  const p = bundle.payload;
  if (!p || p.schema !== "ailee-observatory-v1" || p.profile !== "SIMULATED_WNN_500_EMPTY_EPOCH_V1")
    throw new Error("Unsupported evidence profile");
  const bytes = new TextEncoder().encode(canonical(p));
  if (!crypto.subtle) throw new Error("WebCrypto unavailable: use a localhost static server");
  const computed = Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)), b => b.toString(16).padStart(2, "0")).join("");
  if (!hashRE.test(bundle.integrity_sha256) || computed !== bundle.integrity_sha256) throw new Error("Digest mismatch");
  const b = p.boundary, s = p.source, e = p.evidence, graph = p.graph;
  if (!b || b.mode !== "SIMULATED" || b.on_chain_settled !== false ||
      b.live_network !== false || b.external_observation !== "UNAVAILABLE" ||
      b.authorization !== "NOT_EVALUATED" || b.identity_verified !== false || b.policy_digest !== null ||
      b.previous_snapshot_digest !== null) throw new Error("Unsupported authority or settlement assertion");
  if (!s || s.provenance !== "PRODUCER_REPORTED_NOT_AUTHENTICATED" || !/^[0-9a-f]{40}$/.test(s.commit) ||
      !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(s.recorded_at_utc) ||
      (s.run_id !== null && !/^[0-9]{1,24}$/.test(s.run_id))) throw new Error("Invalid source fields");
  if (e?.report?.ticks_executed !== 500 || e.report.epochs_completed_in_run !== 10 ||
      e.independent_epoch_roots_checked !== 10 || !Array.isArray(p.checkpoints) ||
      p.checkpoints.length !== 10 || !Array.isArray(graph?.nodes) || !Array.isArray(graph.edges) ||
      graph.nodes.length !== 522 || graph.edges.length !== 521) throw new Error("Invalid bounded profile shape");
  let last = 0;
  for (let i = 0; i < p.checkpoints.length; i++) {
    const c = p.checkpoints[i];
    if (c.epoch !== i + 1 || !Number.isSafeInteger(c.tick) || c.tick <= last || c.tick > 500 ||
        !rootRE.test(c.local_commitment) || !rootRE.test(c.execution_root) || !rootRE.test(c.state_root))
      throw new Error("Invalid checkpoint record");
    last = c.tick;
  }
  set("ticks", e.report.ticks_executed); set("epochs", e.report.epochs_completed_in_run);
  set("nodes", graph.nodes.length); set("edges", graph.edges.length);
  set("commit", s.commit); set("time", s.recorded_at_utc); set("run", s.run_id ?? "Local / not specified"); set("digest", computed);
  $("rows").replaceChildren(); $("timeline").replaceChildren();
  for (const c of p.checkpoints) {
    const tr = document.createElement("tr");
    for (const val of [c.epoch, c.tick, c.local_commitment]) {
      const td = document.createElement("td"); td.textContent = String(val); tr.append(td);
    }
    $("rows").append(tr);
    const marker = document.createElement("div"); marker.className = "marker"; marker.textContent = String(c.tick);
    marker.title = "Epoch " + c.epoch + ", tick " + c.tick; $("timeline").append(marker);
  }
  set("status", "Digest consistent · full replay verification requires the CLI.");
  $("results").hidden = false;
}
$("file").addEventListener("change", async (event) => {
  $("results").hidden = true; set("status", "Checking bundle…");
  try { await load(event.target.files[0]); }
  catch (error) { set("status", "Rejected: " + error.message); }
});
