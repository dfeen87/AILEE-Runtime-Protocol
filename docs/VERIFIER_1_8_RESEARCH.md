# ailee-verify research branch — 1.8A: query verified evidence

Status: local research candidate, not a released 1.8.0 package.
The 1.7.0 verifier and frozen protocol contracts remain the baseline.

## Objective

Expose native verifier results as a constrained relational projection.
Verification precedes projection. Every query runs against a new in-memory
SQLite instance; no database path, SQL file, caller-supplied verification
report, saved verification label, or web URL is accepted in this phase.
Queries have no operational authority.

## CLI

From the repository root after building the research candidate:

```bash
BIN=sdk/ailee-verify/target/release/ailee-verify
F=sdk/ailee-verify/tests/fixtures/interchange-v1
"$BIN" query --sql 'SELECT history_id, record_count, replay_verified,
    historical_execution_verified FROM execution_histories' -- \
  verify-history-interchange --package "$F/catalog-two.cbor" \
  --history-id a1b2c3d4e5f60718293a4b5c6d7e8f90 \
  --trust "$F/catalog-trust.cbor" \
  --trust-sha256 52a5a3744d69f4837263884622e62e52e0400db5fea9ecea7d54d44385909f94
```

The example uses public synthetic qualification files and known fixture pins,
not independent operational identities. For the custody fixture, supply the
same independent pins required by `verify-custody-transitions` after `--`.
Example SQL:

```sql
SELECT seq, transition, peer_generation, attempts_consumed
FROM custody_transitions
WHERE generation_changed = 1
ORDER BY seq;
```

```sql
SELECT path, value_type, value_json
FROM verification_fields
WHERE path LIKE '%verified'
ORDER BY path;
```

## Projection contract

All four tables exist on every invocation. A table without corresponding
source evidence has zero rows; this is not evidence that the phenomenon
does not exist. No cross-source stitching or persistence in A.

| Table | Meaning |
| --- | --- |
| verification_fields | All original report leaf values; RFC 6901 JSON pointer, value type, SQL scalar, exact JSON value. Empty objects/arrays retained as leaves. Unsigned integers beyond SQLite signed 64-bit range use decimal text. |
| custody_transitions | Eleven authenticated receipts projected from the exact trace after successful bounded semantic replay, not from a second read. First generation change is unknown (NULL); later flags compare consecutive generations. Empty for ancestry-only verification. |
| anchors | Verified single Bitcoin/bridge anchor or verified bridge pair; existing network, confidence and inclusion context retained in the original report. NULL for a field not asserted. Orphaned or invalid input is rejected by the native verifier, not invented as a row. |
| execution_histories | History ID, native profile and assessment, record count, head, executor key identifier and separate replay/historical execution predicates. An executor key is not proof of independent administration. |

Supported source commands: custody transitions/chain, Bitcoin anchor,
bridge anchor/pair, history interchange/operator history, execution replay
/assertions, dual-clock, compact evidence pair. The last two expose the
original verification fields; they do not infer specialized rows.
All source arguments and caller-controlled trust pins retain their existing
semantics. Successful query output separates the exact original native
`verification` report from arbitrary SQL-derived `columns` and array
`rows`; SQL aliases/constants must never be interpreted as verification
claims. The envelope always has `query_result_is_derived_not_proof: true`
and `operational_authority: false`. JSON null and false are distinct;
SQL booleans use integers 0/1. Result order is unspecified without ORDER BY.

## Query boundaries

- A single read-only result statement, deny-by-default authorizer for
  four known tables and a small allowlist of deterministic scalar/aggregate
  functions. SELECT, filters, grouping, and nonrecursive joins are supported.
- No writes, transaction controls, attachment, schema reads, pragmas, recursive
  CTEs, arbitrary functions, virtual tables, BLOB returns, execution plans,
  extension loading, or source commands that can write files.
- SQLite defensive mode, trusted schema off, query-only after internal
  inserts, disabled triggers/views, memory-only temp storage, 32 MiB SQLite
  heap cap, statement/column/expression/function/VM limits, progress callback.
- 8192-byte SQL, 4096 projected leaves, 1000 output rows, 64 KiB cell,
  approximately 1 MiB compact SQL output budget, two-second SQL deadline and
  approximately one million VM operations. Failure returns no partial result.
  Verification itself retains its previous independent resource bounds.
  These are application/SQLite controls, not an OS sandbox or formal
  denial-of-service guarantee.
- SQLite 3.55.0 via pinned rusqlite 0.44.0 is newly bundled and locked; previous dependency versions were
  not advanced. Review bundled C dependency and resource assumptions before
  release. No network access or wallet authority.

## Local qualification

At the main baseline 6f8913a, the 1.8A candidate passed 87 Rust tests
in debug and 87 in release, including nine new query test groups, and
all 43 frozen conformance checks. The package listing contains 115 files.
The fixtures demonstrate two generation changes (receipt sequences 3 and
4), two reserved attempts (sequences 6 and 7), a matched replay of the
two-record interchange fixture, and two regtest anchors at respective
confirmation depths 6 and 3. Invalid pins or evidence yield no SQL rows;
write, multi-statement, extension, file, schema and resource-exhaustion
probes fail closed. Existing runtime and release metadata are unchanged.
Local results are not independent review or cross-platform qualification.

## Next research gates

1.8B: separate explicit URL observation, bounded HTTPS fetch, DNS and redirect
validation preventing access to local/private/reserved destinations, no page
execution, private data retention, or automatic cross-origin crawling.
Report bytes observed, provenance, TLS context and observation limits, not the
truth of the webpage. Only independently supplied verified proof can elevate
an observation to an anchored claim.

1.8C: terminal explorer using fixed safe queries over the same projection.
Never conflate observed, cryptographically verified, unavailable, or
contradictory information. Independent adversarial review before versioning,
push, PR or publication.

## 1.8B — public HTTPS observation and offline snapshot consistency

The 1.8B candidate adds a distinct, explicitly requested observation source.
It does not elevate a webpage to authenticated execution history. A locally
authenticated TLS connection establishes the selected host's peer under
the configured Web PKI trust assumptions at capture time, not the identity,
accuracy, authorship, independent timestamp, or truth of the publisher's
claims. A local digest is not an external checkpoint.

From the research checkout, use the locally built binary:

```bash
BIN=sdk/ailee-verify/target/release/ailee-verify
"$BIN" inspect-url https://example.org/
"$BIN" inspect-url https://example.org/ --snapshot > observation.json
"$BIN" inspect-web-snapshot --snapshot observation.json
# After another explicit capture into second.json:
"$BIN" compare-web-snapshots --first observation.json --second second.json
"$BIN" query --sql 'SELECT url, status_code, body_bytes, body_sha256,
    live_https_peer_authenticated, bitcoin_anchor_verified FROM web_evidence' \
    -- inspect-url https://example.org/
"$BIN" query --sql 'SELECT * FROM web_evidence' \
    -- inspect-web-snapshot --snapshot observation.json
```

The default command emits only bounded observation metadata (no page body).
Explicit `--snapshot` exports a self-contained JSON object with the exact
bounded HTTP response-body bytes encoded as canonical standard Base64.
The user decides whether to save stdout. Treat captured bytes as untrusted
and potentially sensitive. The software does not execute, crawl, render,
interpret or transmit the captured content. A GET can still be recorded by
the remote service; only use URLs the operator is authorized to fetch.
No arbitrary cookie, credentials, custom headers, proxy or client certificate
are supplied. The URL path is requested as given subject to canonical URL
normalization; paths can contain sensitive data, so use public URLs only.

An observation contains a canonical URL; local wall-clock seconds; connected
public IP; HTTP status; optional media type; response-body byte count and
SHA-256; TLS leaf DER SHA-256; and redirect-not-followed flag. The digest
is over the returned HTTP body after HTTP transfer framing, with no
automatic content decompression; it is not a digest of the wire transcript
or guarantee of a complete resource. Non-200 status codes are observations,
not an endorsement or authenticity judgment. The local clock is not an
independent timestamp. Neither certificate chain nor TLS transcript is
retained; the leaf fingerprint alone proves no historic TLS exchange.

### Closed observation transport

- Exact explicit HTTPS, port 443, ASCII URL up to 2048 bytes; DNS hostnames
  only, no IP literals, userinfo, query strings, fragments, local suffixes,
  percent-encoded authority, search suffixes, or ambiguous separators.
  This is intentionally a restricted first profile, not a general browser.
- Resolve an absolute DNS name once, at most 32 returned addresses, and
  reject the entire set if any address is private, loopback, link-local,
  multicast, documentation, mapped/transition or reserved infrastructure.
  An exclusive resolver returns only that approved set and denies any
  other name. Validate actual connected socket address against the set.
  This is IP-address policy, not OS network isolation: custom routing,
  compromised local resolver/OS or public-address internal services are
  not independently ruled out. No DNSSEC claim.
- One GET, HTTP/1.1, no automatic redirects even within the same origin,
  proxies, retry policy, cookies, referrer, decompression or client auth.
  A redirect response reports its status; manually inspect a new explicitly
  chosen public URL if needed. Conventional TLS 1.2/1.3 uses rustls with
  explicit bundled Web PKI roots, no local custom trust roots or certificate
  bypass. No post-quantum TLS or independent certificate-revocation-status claim.
- Approximate 12-second aggregate observation deadline including bounded
  three-second OS DNS wait, async network timeout, five-second connect cap,
  and monotonic checks. OS DNS may continue on its detached worker until
  CLI exit. Header policy 100 fields/32 KiB after the HTTP library parses
  them (library parser buffers have their own bounds). Body cap 1 MiB;
  reject compressed, ambiguous or incomplete response framing. Zero partial
  result on error. These limits are application controls rather than an
  OS process/traffic sandbox.
- HTTPS certificate leaf digest recorded only after successful TLS host
  authentication. If the remote peer certificate is unavailable, fail.

### Portable snapshot semantics

Snapshot v1 consists of `version`, `observation`, `observation_sha256`, and
`body_base64`. The observation's local commitment is SHA-256 of the ASCII
domain separator `ailee-web-observation/1\0` followed by compact UTF-8
JSON in the typed field order implemented by `Observation`. The file
itself may be pretty-printed. Import is bounded to 2 MiB; require the exact
closed schema, canonical Base64, valid URL and IP profile, and matching
body length, body digest and observation digest.

`inspect-web-snapshot --expected-sha256 DIGEST` additionally compares an
operator-provided independent expected content digest. This is not a
publisher signature, certificate proof, independent live freshness,
or Bitcoin inclusion proof. A coherently rehashed forged observation is
still a consistent snapshot and will never obtain historical capture
authentication. The test suite proves this negative distinction.

### Snapshot comparison

`compare-web-snapshots --first A --second B` independently rehashes both
snapshots, requires the same canonical URL, and compares body digest, HTTP
status and TLS leaf fingerprint. Optional `--first-expected-sha256` and
`--second-expected-sha256` compare independently held content commitments.
The ordering of the two supplied wall-clock claims is presented as claimed
order only. Different response bytes can result from many causes, including
content negotiation; they do not establish that a site changed or that a
publisher was responsible. Equal bytes do not prove uninterrupted
continuity. Historical capture, historical time and website continuity
predicates remain false. The comparison is available offline to SQL with
two `web_evidence` rows labeled `first` and `second`.

### SQL separation

`query --sql ... -- inspect-url URL` explicitly fetches exactly one URL
before SQL runs. `inspect-web-snapshot` is entirely offline. Raw Base64
export is not accepted as a query source. SQL cannot fetch additional URLs.
For these sources, the SQL envelope uses `source_observer` and
`observation_report`, not `source_verifier` or `verification`.

The added `web_evidence` table contains an observation-role label and structured observation fields and
explicit assessment predicates, while `observation_fields` exposes their
JSON-pointer projection. The existing `verification_fields`, custody,
history and anchor tables remain empty for a web observation. The reverse
also holds: native verification does not invent web observations.
`live_https_peer_authenticated` is true only for a live authenticated
connection, false for offline snapshot assessment; `publisher_claims_verified`,
`historical_capture_authenticated`, `bitcoin_anchor_verified` and
`operational_authority` remain false. Missing independent content pins
remain null. SQL output is always derived, not proof. In 1.8C, use these
same distinctions in the menu rather than manufacture website trust scores.

The transport adds pinned reqwest 0.13.5, rustls 0.23.49, tokio 1.54.2,
url 2.5.9, webpki-roots 1.0.12 and their transitive dependencies. Existing
dependency versions remain unchanged. Review dependency and transport
boundaries separately before promotion. No released version changes.

### 1.8B local qualification

Final local candidate: 99 Rust tests in debug and 99 in release, no build
warnings; 43/43 frozen conformance vectors; 122 package-listed files.
Twelve new web test groups cover URL/IP policy, exclusive DNS resolution,
header/body bounds, a real isolated synthetic TLS redirect and wrong-host
test, snapshot tampering and coherently rehashed untrusted metadata,
comparison semantics, and SQL separation. All previous dependency versions
are retained; 103 new lockfile package entries include target-specific
dependencies. Runtime metadata remains 51.0.0.

A public HTTPS smoke at example.org returned 200 with 577 body bytes and
SHA-256 25ddf2c883e0d1958ea971d279a7e4f0fd446724ee3db7db19dadabd4a62e484.
A live SQL query succeeded with unreachable local proxy environment
variables set, using the approved direct connection. A separate explicit
snapshot was exported and rehashed offline, matching that body digest;
offline live authentication and historical capture authentication remained
false. The live response is a point-in-time example, not a fixed test
vector. Synthetic fixtures, not captured website contents, are committed.
Independent security and cross-platform qualification remain pending.
