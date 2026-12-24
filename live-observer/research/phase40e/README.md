# Phase 40E — Unified Network Observatory local preview

A usable, **loopback-only read-only preview** of the two separate evidence
domains. Its left pane independently reconstructs the exact manifest-pinned
541-vertex/544-relationship simulated model graph and provides vertex-type
filtering, ID search, selectable graph neighborhoods, directed incident
relationship inspection and immutable source digests. Its right pane
shows the twelve most recent available reported observation buckets,
provider-specific outcomes and block hashes, trigger timestamps,
source agreement/disagreement and labeled report freshness.

The default mode is a frozen replay of the Phase 40C captured journal.
It is explicitly labeled FROZEN CAPTURE · NOT LIVE. Opt-in live mode reads
the existing isolated public Worker journal via one fixed HTTPS GET.
The server validates the response with the independent 40C record
validator, including authority-boundary flags and within-capture
transition semantics. It does not validate Bitcoin consensus, authenticate
producers, provide an execution command interface or infer a causal edge
between the model and observation panes.

## Run

From this directory with Python 3.10+:

```sh
python3 preview.py
# Explicit opt-in to current public source reports:
python3 preview.py --live --port 8765
```

Open http://127.0.0.1:8765/ in your local browser. Stop with Ctrl+C in the
terminal running the preview. Only nonprivileged loopback ports are
supported. There is no cloud deployment, DNS change or new API credential.

## Security, bounded transport and qualification

- Fixed asset and API route allowlist. No file browser, write endpoints,
  arbitrary upstream URLs, CORS sharing, redirects, or request-body handling.
- Explicit Host and browser origin/fetch-site checks; no public bind.
  The local preview is not a production security boundary against other
  processes already running on the same computer.
- Validated TLS, bounded response size, socket/read budget, 60-second
  success/error cache per process. Live requests go only to the already
  existing journal's read-only state route; no direct provider polling.
  A failed or malformed response clears the panel and does not silently
  reuse the previous successful observation. Freshness reflects the
  reported capture timestamps, not chain truth.
- HTML uses textContent and fixed local JS/CSS, no external assets,
  no script injection or cross-domain graph inference.
- Five Python tests exercise local HTTP routes, no-network frozen mode,
  source-gate mutations, failure handling, cache behavior, host/origin
  restrictions and redirection. Actual headless browser tests cover the
  rendered model and frozen journal, interactive vertex selection,
  incident relationships, mobile overflow and clearing failed responses
  with zero external or mutating page requests.
- A separate explicitly requested local live-mode smoke probe verified
  HTTP 200, 541 model vertices, 544 relationships and twelve genuine
  public journal records on December 24, 2026. This bounded local probe
  does not qualify production availability or create a new public service.

The fixed Phase 40A 24-hour experiment remains unchanged. The current
v39.1.0 model site and live Worker stay separate until an independently
authorized public hosting qualification after the campaign.

## Reproduction

```sh
python3 -m unittest -v test_preview
CHROME_BIN=/path/to/chrome node browser-smoke.mjs
```

The browser uses only the loopback offline preview and an injected failed
response; it never polls the public Worker. Browser version is observed
locally, not hardcoded as scientific evidence.
