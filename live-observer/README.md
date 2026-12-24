# AILEE Live Observation Laboratory (separate experimental surface)

This optional surface samples public Bitcoin mainnet chain-tip **reports**, not independently validated Bitcoin consensus. It is separate from the qualified execution observatory. It does not change the v39.1.0 publication pipeline, static evidence manifests, governance policy, execution state, or research artifact semantics.

## Two separate observation channels

- **Server-side periodic sample:** a Cloudflare Workers Cron Trigger requests the chain tip hash and associated block metadata from two fixed public Esplora-style HTTPS endpoints (mempool.space and blockstream.info). A sample is stored in an isolated D1 database. Five minutes is the configured cadence, not an availability guarantee. Cloudflare's reported trigger time is persisted verbatim as `trigger_scheduled_at_ms`; `slot_ms` is its containing five-minute UTC bucket, not a claim about the intended cron boundary. Delayed events are never assigned to an inferred earlier scheduled slot. Future, malformed, and over-age trigger times are rejected; duplicate buckets never overwrite stored history. The sources are distinct providers; infrastructure and data independence are not established.
- **Optional browser event stream:** a user must explicitly connect to the public mempool.space WebSocket. The UI presents recent reported block events separately. It closes when the page is hidden or the user disconnects. The stream is not inserted into the persistent journal, and no third-party WebSocket is opened automatically.
- **Certified evidence:** the existing [qualified static observatory](https://calintio-ailee-observatory.web.app/) is a separate link, not merged into these records.

### Classification and failure boundaries

| Report classification | Meaning |
|---|---|
| TWO_SOURCES_AGREE | Both providers report the same hash, height, previous hash and block timestamp; neither provider is independently trusted. |
| SOURCE_DISAGREEMENT | Two successful reports differ; do not choose a winner. |
| ONE_SOURCE_ONLY | One provider returned a valid-shaped report, one did not. |
| UNAVAILABLE | Neither report succeeded. |

Adjacent, agreeing 5-minute samples can report SAME_REPORTED_TIP or REPORTED_DIRECT_EXTENSION if the parent hash and height match. A same/decreasing height or nonconnecting one-block advance is labeled POSSIBLE_REORGANIZATION; unknown skipped ancestry is GAP_OR_NONADJACENT_SAMPLE. Missing samples remain missing; no block arrival or fork history is reconstructed. No classification proves consensus, an actual reorganization, or settlement. Timestamp freshness is about the **sample**, not chain truth.

The fixed URL allowlist, strict shape/size bounds, 8-second timeouts, no redirects, conservative stale labels, atomic conditional storage, bounded recent history, and GET-only endpoints prevent accidental interpretation of public reports as authorization. No wallet, keys, transaction broadcast, configurable upstream URL, user-submitted address, RPC credentials, writes from public endpoints, or execution control. The journal has seven-day retention, not cryptographically authenticated succession. The public stream explicitly warns that third-party WebSocket connections expose normal connection metadata to that provider.

## Free-tier configuration (do not enable a paid plan)

Use a new Cloudflare Workers **Free** account/project and one dedicated D1 database. The included wrangler configuration is a template, not a deployed configuration. Do not enter a paid plan, configure a custom domain, or access the existing Firebase publisher credentials.

Nominal schedule: 288 samples/day; two fixed GETs per provider per successful sample = at most 576 requests/day per provider under the nominal no-retry cadence. Network failures are stored, not retried inside a sample. Scheduled duplicates after a committed sample perform no external requests; platform-delivery overlap may make additional calls but commits are deduplicated. At most one append per slot, 7 days' retention, and one capped 12-row read per public state request. Browser polling runs no more than once/minute while visible, except explicit refresh. Public GET does not trigger provider requests. Provider terms, rate limits, availability and Cloudflare Free quotas apply; loss of quota or service should produce unavailability, not any automatic paid upgrade.

Official references:
- https://developers.cloudflare.com/workers/platform/limits/
- https://developers.cloudflare.com/workers/configuration/cron-triggers/
- https://developers.cloudflare.com/d1/platform/pricing/
- https://mempool.space/docs/api/websocket
- https://github.com/Blockstream/esplora/blob/master/API.md

## Local qualification

From this directory, Node.js 24 or newer:

```bash
node --test tests/*.test.mjs
CHROME_BIN=/path/to/chrome node tests/browser-smoke.mjs
```

The tests exercise the Worker handlers and real local SQLite schema through a D1-shaped adapter, mocked upstream responses, and actual localhost Chrome with an opt-in mocked stream. No external requests are made by the automated test suite. The suite does not qualify hosted D1 or a real live WebSocket connection.

Single explicit local network observation (two fixed public sources, no database, no recurring calls):

```bash
node --input-type=module -e 'import {capture,INTERVAL} from "./observer.mjs"; const t=Date.now(); console.log(JSON.stringify(await capture(Math.floor(t/INTERVAL)*INTERVAL,null),null,2));'
```

## Deployment checklist

1. Confirm the Cloudflare account is Free, with no billing upgrade or new paid service.
2. Install/use the official pinned Wrangler 4.177.0 on a temporary local environment. Authenticate through the account owner's approved sign-in flow.
3. Create one dedicated D1 database named ailee-live-observations. Copy wrangler.toml.example to the ignored local wrangler.toml file and set its database_id to the database UUID.
4. Apply schema.sql to this specific database through Wrangler D1 execute. Verify the table and deploy to the dedicated workers.dev hostname, not the qualified observatory or any Calintio custom domain.
5. Wait for the first real cron sample and verify the Worker response, capture, UTC bucket, and actual scheduler-reported timestamps, states from both providers, and the source-labeled UI. Observe another scheduled sample before claiming recurring operation. Authenticate neither source merely because HTTPS succeeds.
6. Verify that the existing qualified observatory still serves identical bytes. Inspect Free plan quotas and stop if unavailable. Never bypass the isolation or scope boundaries.

To stop, remove the scheduled trigger or disable the standalone Worker. The verified snapshot publisher is unaffected. Do not expose a debug/scheduled-trigger endpoint on the public service.


## Phase 40A: operator-only persistent evidence and 24-hour qualification

The first preregistered measurement window is **2026-12-24 17:00 UTC to
2026-12-25 17:00 UTC**, half-open, with 288 expected five-minute buckets. It
uses the already-deployed corrected Worker version recorded in
`campaigns/phase40a-first-24h.json`. The observer is not redeployed by this
phase. Keep that version and the configured trigger unchanged during this
campaign. No new public export API or credentials are introduced.

Run from `live-observer/` with an authenticated, already authorized Wrangler CLI:

```bash
python3 evidence_export.py capture \
  --plan campaigns/phase40a-first-24h.json \
  --out /path/to/new-qualification-capture
python3 evidence_export.py verify /path/to/new-qualification-capture
```

An operator may supply `--wrangler /path/to/wrangler`. Capture performs one
bounded remote SELECT (at most 288 records and one predecessor), bracketed
by read-only deployment listings. It records the original D1 JSON response,
the campaign and capture context, sanitized version allocations (not author
email), a deterministic report, and SHA-256 file inventory. The independent
Python verifier reconstructs provider agreement, transition classifications,
timestamps and counts from original rows; it rejects changed bytes, false
recomputed reports, malformed or duplicate records, and inconsistent context.
It does not infer missing observations, authenticate producers, or label
third-party reports as verified Bitcoin settlement.

Partial captures are explicitly provisional. A bucket is not classified as
missing until its allowed 15-minute collection delay and 30-second capture
duration have elapsed at query start. Final capture is eligible **no earlier
than 2026-12-25 17:15:30 UTC** and before retention can remove any campaign
rows. Report separately: closed-slot coverage, missing bucket list, source
success and classifications, transition counts, and scheduler/collection
timing. The completed-window status can be COMPLETE_WITH_GAPS;
COMPLETE_COVERAGE means all expected journal slots have records, not continuous
provider or service availability. Any observed deployment-version change
invalidates the single-version qualification. No percentage is reported for
a zero closed-slot denominator. The result remains a bounded operational
observation, not proof of authenticity, consensus, reorgs or uninterrupted service.


## Phase 40B: compound observation failure laboratory

A separate, deterministic and entirely offline fault campaign uses the
unchanged collector and a real in-memory SQLite implementation of the
D1 interface. The fixed matrix crosses 12 declarative provider profiles
against 12 profiles in both adjacent and skipped observation buckets
(288 cases, 576 source outcomes). Injections include conflicting tips
and metadata, reported regression, wrong parents, skipped ancestry, HTTP
failure, synthetic network rejection, malformed hashes, mismatched
block metadata, and oversized responses. The network-rejection fixture
does not measure real timeout duration.

A separate ordered eight-record scenario covers dual outage, partial
recovery, disagreement, a missing bucket, restored agreement, and
possible reorganization. Duplicate/rejected late or future deliveries
do not create history. The cross-language verifier rejects nine named
mutations of the generated evidence. All source data in this directory
are synthetic; this is not a claim of real Bitcoin reorganization,
Cloudflare resilience, independent providers, settlement or continuous
availability. The ongoing Phase 40A live measurement is not altered.

Reproduce and verify from `live-observer/` (Node 24 and Python 3):

```bash
node research/phase40b/run.mjs --check
python3 research/phase40b/verify.py
```

See `research/phase40b/README.md` for denominators, observed outcomes and
scope. The hosted CI independently recomputes both committed evidence files.


## Phase 40C: bounded read-only evidence adapter

The adapter independently reconstructs the existing published v39.1.0
synthetic model graph and co-presents it with a frozen public capture of
the separate live observer. Namespaced model and observation vertices
retain their respective inputs; the only bridge is a presentation context
root. There is **no** direct model-to-observation edge, time alignment,
authorization, verified settlement, or shared execution identity. The
source graph is not altered, the live Worker is not redeployed, and no
new service or external request is introduced by running the adapter.
See `research/phase40c/README.md` for reproducibility, input pins,
scope and the script-free inspection surface.


## Phase 40D: isolated publication and recovery laboratory

A local filesystem publication protocol verifies and stages two distinct
frozen observation captures attached to the same pinned model graph,
uses a caller-selected release catalog, and admits readers only to a
verified committed pointer. A persistent pending journal enables
conservative restoration of the previous verified release after an
interruption. A corrupted backup or malformed journal blocks readers
rather than claiming successful restoration. Twenty-five actual local
cases include six child-process self-terminations; a separate reference
table reconciles measured outcomes and rejects nine evidence mutations.
This is a local qualification, not a cloud rollback or global atomicity
claim. No cloud deployment, live database change, or interruption of the
Phase 40A campaign occurs. Details and reproduction are in
`research/phase40d/README.md`.


## Phase 40E: unified local Network Observatory preview

From `live-observer/research/phase40e/`, run:

```sh
python3 preview.py                 # frozen offline fixture, default
python3 preview.py --live          # opt-in public source observations
```

Open http://127.0.0.1:8765/ on the same computer. The model graph is
independently reconstructed from the pinned Phase 40C inputs at startup.
Search or filter vertices, select a neighborhood, and inspect directed
relationships. A separate observation panel shows frozen or explicitly
requested current verified-shape public journal reports, with source
failures and capture freshness labeled. The local proxy only reads the
fixed existing Worker URL, throttles requests, validates HTTPS peer and
payload, denies redirects or arbitrary routes, and never replaces
unavailable results with apparently fresh records. It binds only to
loopback, denies cross-origin browser requests and exposes no writes.
No changes are made to the Phase 40A deployed collector. See the local
preview qualification guide in `research/phase40e/README.md`.


## Phase 40F: governed event-driven graph extension (offline)

The separate local research engine evaluates reported Bitcoin observations
under an explicit bounded policy. It independently validates record
shape, temporal context, source agreement and the reported parent/height
relationship to its current local baseline. An admitted direct extension
can execute only the deterministic hash-receipt operation and append its
own journal/graph. It has no wallet, network command, arbitrary code,
blockchain write or authority over any external system. Uncertain
ancestry, conflicting slots and possible reorgs trigger a governed hold;
an explicitly bound local rebaseline is the only recovery operation.
No live service is activated or modified. See
`research/phase40f/README.md` for exact admissibility, receipts,
bounded results and scope.

## Phase 40G: optional VCP interoperability (offline)

A separately scoped proposal envelope projects admitted 40F local hash
receipts into a candidate VCP computation. The source journal is
semantically replayed against a separately supplied anchor; an independent
local lab grant, bounded epoch/time context and durable duplicate checks
are required for local reference recomputation. The VCP interface is
pinned to its reviewed source commit; its independent hybrid authorization,
trusted verification key, worker receipt and proof gates are not replaced.
No VCP task is submitted, no Internet work is dispatched, and the running
40A collector remains unchanged. See [the 40G qualification](research/phase40g/README.md).

## Phase 40H: offline SCITT receipt interoperability

A bounded RFC 9943/9942 application laboratory wraps the pinned 40G
local evidence digests in actual tagged COSE_Sign1 Ed25519 envelopes.
The fixture transparency log emits detached-root RFC9162_SHA256
inclusion and consistency receipts. Independent OpenSSL/Python
verification checks the exact signed bytes and proofs, and a separate
AILEE policy rejects validly registered but semantically false or stale
claims. No public TS, genuine production identity, VCP execution,
Bitcoin settlement or external execution authority is established.
See [the 40H qualification](research/phase40h/README.md).

## Phase 40I: authenticated producer continuity (offline)

Distinct lab producer, witness, and recovery-authority keys bind
signed local evidence to a prior retained checkpoint and epoch.
A valid signed fork causes a durable hold; recovery requires a separate
authority directive and replacement-key proof of possession. Actual
separate producer processes and older database restoration exercise
the local boundary. A separately protected retained checkpoint remains
mandatory; rollback of both the journal and its anchor is not detected.
Independent witness equivocation audit retains both validly signed
conflicting checkpoint records and detects size regression and raw-key
role aliasing. No real production identity, threshold-witness service,
or live execution is attested.
See [the 40I qualification](research/phase40i/README.md).

## Phase 40J: hybrid post-quantum COSE laboratory

The optional research profile requires paired Ed25519 and RFC 9964
ML-DSA-65 COSE_Sign1 signatures with RFC 9679 key thumbprints and
protected companion/context binding. SCITT-style transparency receipts
retain RFC 9942 inclusion-proof framing. Separate local authorization
policy rejects missing, spliced, downgraded or semantically false
evidence even if one or both signatures are independently valid.
Locked Rust FIPS 204 code and a distinct Python/OpenSSL-backed verifier
exercise actual signature bytes and reproducible test-only/fresh-key
campaigns. No network quorum, production PQ deployment or authority
transfer is claimed. See [the 40J qualification](research/phase40j/README.md).

## Phase 40K: strata-aware hybrid witness quorum (offline)

The prior seven-strata trust dependency hypergraph is bound to actual
40J-profile hybrid votes. Exact fault-set enumeration distinguishes
distinct public keys from declared common-cause dependence. A uniform
threshold must satisfy exclusion, liveness and honest intersection
for every modeled compromise/outage partition. Independent Python
replay checks signed split-view counterexamples, nontransitive overlap,
maximum independent-set diagnostics, unknown dependencies and
configured thresholds. This is finite synthetic evidence admission,
not an operational distributed witness quorum or production deployment.
See [40K qualification](research/phase40k/README.md).

## Phase 40L: signed failure and local crash continuity

The actual 40D local filesystem primitives are exercised under nine
real SIGKILL interruptions, including the commit-to-sign, partial
temporary file and after-sign-before-clear seams. Stable-subject bare
COSE statements commit measured bytes and explicit outcomes in a
separate continuity directory. Fresh recovery processes never sign
a transaction twice, and an independent Python/OpenSSL verifier
recomputes actual live bytes and signed predecessor linkage.
Mock transparency unavailability is distinct from local signed
persistence. This is process-crash qualification, not production
power-loss, remote rollback or live SCITT registration.
See [40L qualification](research/phase40l/README.md).
