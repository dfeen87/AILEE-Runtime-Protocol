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

## 1.8C — operator-friendly evidence explorer

A terminal operator does not need SQL, trust-pin syntax memorization for
ordinary observations, or knowledge of the wire format. The explorer
provides an explicit numbered menu while preserving the same native
verification and observation semantics.

```bash
BIN=sdk/ailee-verify/target/release/ailee-verify
"$BIN" explore                         # start without a capture; choose source
"$BIN" explore https://example.org/    # one explicit public HTTPS observation
"$BIN" explore --snapshot observation.json
"$BIN" explore --snapshot observation.json --expected-sha256 INDEPENDENT_DIGEST
```

Menu:

1. Observe a public HTTPS URL (one explicit GET)
2. Open a saved snapshot (offline)
3. Observation & integrity summary
4. TLS provenance & publisher limits
5. Compare against another saved snapshot
6. Check an independently supplied Bitcoin anchor proof
7. Evidence gaps & limitations
8. Advanced read-only SQL (current capture only)
9. Export assessment report (JSON; no response body)
10. Export response-byte snapshot (explicit; potentially sensitive)
0. Exit

All normal views use human-readable distinctions between matched,
unavailable and unverified evidence. The advanced query action is still
the bounded SQLite engine, with its original machine-readable result.
No webpage trust score, on-chain spending, subprocess execution, background
network requests, cookies, scripts or page rendering are introduced.

### Session architecture

```text
explicit URL             explicit saved snapshot + optional independent pin
     |                                       |
     v                                       v
bounded HTTPS capture                   offline body rehash
     +-------------------+-------------------+
                         v
      immutable WebCapture {observation, exact bytes, assessment}
                         |
          +--------------+---------------+
          |              |               |
     summary / TLS   same-URL compare    bounded SQL
          |              |               |
          +--------------+---------------+
                         |
      separate caller-supplied proof verifier + exact digest comparison
                         |
             explicit report / snapshot export
```

The session holds a single immutable current capture and at most one
retained comparison and one separate anchor assessment. Repeated menu
views and advanced SQL reuse the capture; no file reread or network
request is performed. A comparison opens only the explicitly chosen
second file, checks it with the existing snapshot engine, and calls the
same comparison logic as the standalone CLI. A new successful source
atomically replaces the previous capture and clears associations.
Unsuccessful attempted comparisons or anchor checks clear the prior
assessment of that type; a failed acquisition does not silently replace
the existing capture. The displayed current URL makes the active context
explicit. No execution or coordination permit is issued.

The session is bounded to 128 actions, prompt-specific line limits (at
most 8192 bytes), valid UTF-8 without control characters, and the existing
network and query budgets. EOF cancels unfinished input, including an
unterminated SAVE confirmation. Untrusted non-ASCII/control content is
escaped in terminal views. The application has no ambient background
polling or persistent cache. The underlying OS still owns terminal and
network isolation.

### Explicit Bitcoin digest binding without claiming web truth

For menu action 6, the operator supplies an offline Bitcoin proof bundle,
chooses the current response-body SHA-256 or domain-separated observation
SHA-256 as the binding target, optionally provides the independently
obtained validating-mainnet tip hash, and chooses a minimum confirmation
count. The existing native Bitcoin verifier validates the supplied
header chain, transaction inclusion and canonical commitment. Only then
does the explorer require exact equality between the native verified
commitment and the selected capture digest. A structurally valid proof
for a different digest is refused. The proof report is kept separate
from the immutable observation and SQL projection. A proof without a
mainnet tip pin is an unqualified supplied-chain result. A successful
tip pin remains conditional on the operator's independent trust source;
consensus and freshness are not independently established.

The anchor assessment never establishes publisher identity, historical
capture or wall-clock time, actual physical execution, or complete
dual-clock history. The capture's original `bitcoin_anchor_verified=false`
is not mutated. The separate `ailee-web-anchor-binding/1` record includes
the exact binding target/digest, current observation digest and the full
native result. No wallet, signing, broadcasting, mainnet spend, or
automatic proof discovery is performed.

### Exports

Actions 9 and 10 require an explicitly entered new file path and a
newline-terminated uppercase `SAVE` confirmation. Existing files and
final-component symlinks are not overwritten. Unix exports are created
with mode 0600 (subject to more restrictive umask). An assessment export
contains the original observation report, optional comparison and
separate anchor assessment, but no raw response body. Snapshot export
uses the same checked snapshot schema and exact retained bytes as
`inspect-url --snapshot`; it may contain sensitive content, so only
export when intended. A failed write is reported as incomplete rather
than successful; arbitrary filesystem path isolation and atomic
durability are not claimed. Neither export changes the original source.

### Next, 1.8D research question: evidence-bound reusable computation

The menu establishes an explicit reuse boundary: capture once, investigate
many times. For a future bounded compute profile, key a result by the
content digest, canonical workload identity/version, parameters and policy
digest; separate the deterministic output commitment from a verifier's
assessment and from authorization. Independently replay or verify a
result before it is reused by another participant, and refuse stale,
mismatched or ambiguous results. Require independent evidence before
associating a result commitment with a Bitcoin checkpoint. The two clocks
would coordinate local computation and external checkpoint ordering, not
create compute power from Bitcoin, change its consensus, speed up blocks,
or imply website truth.

Evaluate with matched repeated-workload arms: naive re-fetch/recompute
versus one bounded capture/reusable results; report actual requests,
bytes, worker launches, CPU/wall time, memory and failures. Test changed
content, workload versions, input parameters, policy changes, poisoned
results and reorgs. No real energy or node-efficiency conclusion is
warranted without corresponding measurements. This work is not
implemented or claimed by 1.8C.

### 1.8C local qualification

Final candidate passed 107/107 Rust tests in debug and 107/107 in release
without build warnings; 43/43 frozen conformance vectors; 124 package-listed
files; runtime version selectors remain 51.0.0. Eight new end-to-end menu
test groups exercise startup and offline source selection, human-facing
qualification limits, SQL refusal and subsequent valid querying,
same-URL comparison, in-memory reuse after deleting the original
snapshot, explicit exports and symlink/no-overwrite checks, EOF and
oversize controls, association reset, and exact body/observation digest
binding against synthetic easy-target Bitcoin proof bundles. Wrong
commitments and attempted mainnet qualification of synthetic work fail.

A live explore invocation observed example.org with HTTP 200, 577 bytes
and response-body SHA-256
25ddf2c883e0d1958ea971d279a7e4f0fd446724ee3db7db19dadabd4a62e484.
The same retained capture served summary, TLS, limitations and SQL views
without another acquisition; the menu explicitly separated local TLS
authentication from unavailable historical and dual-clock proof. No
dependency or released version changes in 1.8C. Independent adversarial
and cross-platform review remain pending.

## 1.8D — evidence-bound deterministic content computation

The first closed workload is a content-only byte profile. It is useful for
integrity inspection, repeatable fingerprints, bounded chunk-level
commitment and statistics. Unlike a browser or AI classifier, it does not
execute pages, interpret claims, infer truth or evaluate arbitrary code.

```bash
BIN=sdk/ailee-verify/target/release/ailee-verify
F=sdk/ailee-verify/tests/fixtures/web-observation-v1
"$BIN" compute-web --snapshot "$F/synthetic-snapshot.json" --chunk-bytes 256 > receipt.json
"$BIN" verify-web-computation --snapshot "$F/synthetic-snapshot.json" \
    --receipt receipt.json --chunk-bytes 256
"$BIN" query --sql 'SELECT workload,body_bytes,chunk_count,chunk_root_sha256 FROM web_computations' \
    -- verify-web-computation --snapshot "$F/synthetic-snapshot.json" --receipt receipt.json --chunk-bytes 256
"$BIN" explore --snapshot "$F/synthetic-snapshot.json"
```

Explorer now adds actions 11–14: deterministic profile/cache reuse,
independent replay of supplied receipt, explicit receipt export and
bounded SQL over the current evaluated computation. Action 6 can bind
a separately supplied Bitcoin proof to that exact evaluated receipt
digest. As before, the native inclusion checker must succeed and match
the exact selected commitment; an unpinned chain is unqualified and no
claim of historical execution, time, publisher truth or mainnet finality
is introduced. Changing the active computation clears a previous
computation-bound anchor assessment. The existing body and observation
anchor paths remain unchanged.

### Closed deterministic contract and reuse boundary

```text
checked capture bytes + content SHA-256
                 |
      fixed workload/profile + chunk size + compiled policy digest
                 |
       canonical request SHA-256 (content-only key)
                 |
           bounded local cache
             /          \
   matching verified    missing key / newly received artifact
      local result       -> deterministic compute / independent replay
             \          /
        exact typed result and result SHA-256
                 |
          portable receipt SHA-256
                 |
        optional independent Bitcoin proof binding
```

The request contains, in typed JSON field order: workload, policy_sha256,
body_sha256, body_bytes, chunk_bytes. Policy is the fixed profile
descriptor in source, hashed under the policy domain. It is not a
signed authorization or operational governance decision. The input bytes
and body length come exclusively from a checked immutable WebCapture,
not an imported result. Chunk size is selected by the operator
independently of receipt claims, power of two 256–65536 bytes.

The profile contains byte_count, ascii_printable_bytes (32–126),
ascii_whitespace_bytes (9,10,11,12,13,32), non_ascii_bytes (128–255),
line_feed_count, nul_bytes, distinct_byte_values, utf8_valid (strict),
the 256-entry byte histogram, chunk_count and chunk_root_sha256.
Printable and whitespace categories overlap for space; these are byte
statistics, not human-language analysis. The workload accepts at most
1 MiB body bytes. No raw webpage bytes are included in the receipt, but
derived statistics and hashes can themselves reveal information.

All hash domains begin with `ailee-web-compute/1/` plus the domain label
and a NUL byte. The chunk leaf is SHA-256 of domain `chunk`, zero-based
u32 big-endian chunk index, u32 big-endian byte length and exact chunk
bytes. Internal `node` hashes concatenate left and right 32-byte hashes
in order; duplicate the final child at each odd-count level. For an empty
body the tree is SHA-256 of domain `empty` alone. The final `root` hashes
u64 big-endian total byte length, u32 big-endian chunk size, u32 big-endian
leaf count and the tree root. Request and result digests hash their
compact typed UTF-8 JSON in declared field order under domains
`request` and `result`. The receipt digest uses domain `receipt` and
the raw 32-byte request and result digests in that order. No root is
represented as an anchor until independently supplied inclusion evidence
matches it. The receipt format is `ailee-web-computation-receipt/1`.

An imported receipt is a claim. The verifier independently checks the
snapshot, constructs a request from the selected content, compiled
workload/policy and caller-selected parameter, and replays the entire
profile. It requires equality to the full typed result and all three
digests. A self-consistently rehashed incorrect output fails; a hash alone
does not establish a correct result. The separate assessment explicitly
distinguishes fresh local computation, independently replayed artifact,
and reuse of a previously locally evaluated result. None proves original
remote execution or grants authority.

The explorer cache holds at most 16 evaluated receipts, FIFO eviction,
with no persistent cache, external code or network access. Different
chunk size, content digest, length, workload version, or policy produces
a different key. A hit additionally checks exact request equality; the
content-addressed boundary assumes SHA-256 collision resistance. The
profile is intentionally independent of URL, observation time and TLS
claims: identical bytes across two captures can yield the same content
result, not equivalent publisher identity or history. Imported artifacts
are admitted only after replay. Cache survives source changes within the
session, but active computation and associated anchor assessment are
cleared and re-established for the new capture. No automatic sharing
across administrative domains is implemented.

Computation SQL is separated from native verification and web-observation
tables. `web_computations` has one evaluated receipt summary,
`byte_histogram` has 256 byte-value rows, and `computation_fields` holds
its JSON pointer projection. Native and observation tables are empty in
this projection; SQL aliases and arbitrary calculated columns cannot
modify the assessed report. The direct query source independently replays
the supplied artifact; the menu's query uses its already locally
evaluated result. Neither SQL path can fetch or execute extra workloads.

### Paired local benchmark and vision for 1.8E

```bash
python3 "$F/generate_benchmark_snapshot.py" synthetic-1m.json
"$BIN" benchmark-web-computation --snapshot synthetic-1m.json \
    --chunk-bytes 4096 --requests 32 --rounds 5
```

The benchmark loads one bounded snapshot before measurement. Both arms
perform 32 logically identical content-profile requests per round,
compare every complete typed output to the same reference, and retain
the same input bytes. The baseline evaluates each request; the reuse
arm starts with an empty cache each round. Arm order alternates.
Preparation, acquisition, the reference computation and serialization
are excluded from measured arm times. The existing rustix dependency's
time feature yields process CPU time on Linux/macOS, null on other
targets; monotonic wall time is also measured. Logical input bytes
processed count full workload input sizes, not actual memory traffic or
hardware energy.

Observed on one Mac, one release-build run (milliseconds; retained raw
round data in `docs/VERIFIER_1_8D_BENCHMARK.json`):

| Body | Requests/arm | Full evaluations baseline → reuse | Wall ms baseline → reuse | Process CPU ms baseline → reuse |
|---|---:|---:|---:|---:|
| Synthetic 1 MiB | 160 | 160 → 5 | 434.353 → 13.622 | 433.979 → 13.624 |
| Synthetic 64 bytes | 160 | 160 → 5 | 1.128 → 0.400 | 1.131 → 0.400 |
| Previously observed public 577 bytes | 160 | 160 → 5 | 1.290 → 0.393 | 1.293 → 0.394 |

All complete output receipts matched; no network requests occurred during
the paired arms. The 1 MiB result demonstrates 155 avoided evaluations
and about 96.9% less measured process CPU time in this deliberately
repetitive workload. The tiny-input timing is close to measurement
resolution and should not be generalized. No independent cross-host or
Bitcoin-node workload benefit, measured joules, physical energy harvesting,
or blockchain consensus improvement is established. No power readings
were collected.

For 1.8E, estimate an empirical reuse break-even point under mixed
workloads and cache pressure, then repeat sufficiently long matched
experiments to measure power and energy with an independently calibrated
meter or explicitly approved platform instrumentation. Compare
integrated joules over equal completed requests/outputs; measure
background/idle load, order and thermal effects, memory overhead,
cache misses and replay time. Retain observations and uncertainty;
leave energy null when absent. Avoided work can reduce demand but
software does not generate or physically harvest electricity. A future
node integration must test the node and user workload together rather
than infer savings from this isolated content benchmark.

### 1.8D local qualification

118/118 Rust tests in each build mode, zero build warnings, 43/43 frozen
conformance vectors. Eleven new test groups cover independent Python
golden output, empty and odd chunk trees, coherently rehashed false
results, invalid body/policy/parameter pins, closed schema and SQL
refusal, same-content reuse and changed-content/parameter misses,
cache-capacity eviction, independently replayed imported receipt reuse,
paired benchmark accounting and exact computation-anchor binding.
All released versions and lockfile dependency versions are unchanged;
only an existing crate feature is enabled for CPU timing. Subsequent
adversarial independent and cross-platform reviews are still required.

## 1.8E — mixed-trace resource efficiency and power-evidence assessment

This phase investigates whether a bounded cache admission policy can avoid
unnecessary computation under repeated work and content churn. It does not
modify a Bitcoin node, consume or transmit funds, manage the host's power
settings, provide electrical power, or promote an adaptive production
policy. Energy conservation remains distinct from physical energy
generation/harvesting. The ordinary 1.8D explorer retains its fixed FIFO
cache; the adaptive policy is an explicitly selected research experiment.

### Research CLI

```bash
BIN=sdk/ailee-verify/target/release/ailee-verify
"$BIN" benchmark-web-efficiency --scenario mixed --body-bytes 262144 \
  --rounds 6 --repetitions 4 > mixed-benchmark.json
"$BIN" benchmark-web-efficiency --scenario repeated --body-bytes 262144
"$BIN" benchmark-web-efficiency --scenario unique --body-bytes 262144
"$BIN" benchmark-web-efficiency --scenario changed --body-bytes 262144
"$BIN" assess-web-energy --benchmark mixed-benchmark.json --meter meter-pair.json
```

The benchmark constructs a deterministic synthetic content corpus, not
web captures. No network requests or invented TLS observations are
involved. Each content has a unique four-byte ID prefix and a bounded
deterministic byte sequence; lengths vary among the selected maximum,
one quarter and one sixteenth (minimum 64 bytes). Four traces are fixed:
64 repeated requests, 64 unique requests, 128 hot/churn requests, and 80
content/parameter-changing requests. Every request uses the exact 1.8D
byte profile and typed content-bound receipt; all arms compare each
complete output with the same computed reference. Ordered request and
output trace commitments bind the fixed per-trace sequence, while
repetition count and scenario are retained separately.

Bounds: at most 262144 bytes per synthetic body, 1–6 rounds, 1–64 trace
repetitions per arm per round, 4 GiB worst-case total logical input
work across arms, and a 120-second per-arm deadline. Generate corpus
and references outside measured intervals. Each trace repetition starts
with an empty cache. Each round rotates baseline, FIFO and adaptive
execution order so six rounds balance ordinal positions.

### Three strategy arms

- Baseline evaluates every request.
- Fixed FIFO reuses exact locally evaluated content receipts using the
  existing bounded 16-entry cache.
- Research adaptive admits a locally evaluated result only upon the
  second sighting of its exact request key; initial misses enter a
  bounded 32-key FIFO ghost list without result data. Resident results
  are limited to 16 and touched LRU on hit. Exact request descriptors
  are checked alongside request digests. A ghost hit never authorizes
  reuse until a full evaluation occurs. Ghosts and resident results
  are volatile, with deterministic eviction.

Record completed requests, full evaluations, cache hits/admissions,
resident and ghost evictions, probation bypasses, and logical input
bytes processed. An independent job-ID/parameter counter oracle
reconstructs the expected exact counters for each strategy. Any
runtime output or counter mismatch refuses the result. Sample wall and
supported process CPU time; retain local UTC nanosecond window markers
and check their consistency with monotonic duration. Timings are local
measurements, not authenticated historic execution claims or direct
energy readings. No adaptive policy is automatically activated.

### Battery-powered local qualification

The following six-round, four-repetition experiment ran on one Mac
with maximum synthetic body size 262144 bytes. The host reported
Battery Power immediately before and after each of the four scenarios.
All complete outputs matched in each arm. Times in milliseconds:

| Scenario | Requests each | Evaluations baseline / FIFO / adaptive | CPU ms baseline / FIFO / adaptive |
|---|---:|---|---|
| Repeated | 1536 | 1536 / 24 / 48 | 999.490 / 19.249 / 35.175 |
| Unique | 1536 | 1536 / 1536 / 1536 | 449.374 / 450.781 / 447.292 |
| Hot/churn mixed | 3072 | 3072 / 1920 / 1728 | 1014.700 / 594.934 / 524.322 |
| Content/parameter change | 1920 | 1920 / 888 / 864 | 943.514 / 290.280 / 276.803 |

Raw per-round records and power-source labels are retained in
`docs/VERIFIER_1_8E_BENCHMARK.json`. The mixed trace's adaptive strategy
removed 1344 full evaluations relative to recomputation, 192 relative
to fixed FIFO, and all 1536 resident FIFO evictions. Measured process
CPU time was about 48.3% lower than recomputation and 11.9% lower than
FIFO in this local mixed workload. Fixed FIFO was better on the pure
repeated trace; unique work avoided zero evaluations and the small CPU
differences are not evidence of a universal improvement. Changed-input
work retained exact output correctness. These are deliberate positive
and negative workload controls, not an extrapolation to all web, AI or
Bitcoin workloads. No matched AC-versus-battery experiment was recorded.
The Mac's battery supplied its electricity; Bitcoin provided no power.

The available `powermetrics` command required superuser access and no
privilege escalation was attempted. Battery source labels are not power
readings. No joules, energy savings, actual node responsiveness benefit,
network-wide improvement or physical energy harvesting were measured.

### Meter evidence contract and integration

An operator may externally record power samples during the exact
benchmark arm windows. The optional `assess-web-energy` command checks
their arithmetic and association against the retained benchmark; it
does not authenticate the meter, verify its calibration, establish
actual execution or independently validate clock alignment. No
raw meter claim may replace the CPU/elapsed measures or establish
energy in the absence of supplied evidence.

The meter file is a closed JSON object with these fields:

- `version`: `ailee-web-energy-meter-pair/1`.
- `benchmark_sha256`: SHA-256 of the exact benchmark JSON file bytes,
  not a new serialization or an arbitrary external digest.
- `round`: the same valid benchmark round for baseline and comparison.
- `meter_id` and `calibration_reference`: explicit printable identifiers
  (1–128 bytes each); these remain operator claims.
- `scope`: `whole_system_input` or `cpu_package`. Never compare different
  scopes.
- `provenance`: `operator_supplied_meter` for supplied readings or
  `synthetic_test` for test-only numeric examples.
- `time_resolution_ns`: positive declared temporal resolution.
- `max_sample_gap_ns`: at least resolution and at most one second.
- `baseline` and `comparison`: objects containing `strategy` (baseline
  and FIFO/adaptive respectively), exact `window_start_unix_ns` and
  `window_end_unix_ns` from the corresponding sample, and `readings`.
  Each reading is `{"offset_ns": INTEGER, "power_microwatts": INTEGER}`.
  Offsets are operator-aligned to the measured monotonic duration; the
  UTC markers assist matching but are not trusted clock attestations.

Require three to 4096 readings per arm, strictly increasing offsets,
zero first offset and last offset exactly equal to the arm's wall_ns,
every gap bounded by declared resolution/maximum gap, interval at least
ten times the declared temporal resolution, and power within 0–1000 W.
Incomplete coverage, bound violations, mismatched windows/strategies,
forged report counters and mismatched trace digests are refused.
The importer reconstructs the fixed synthetic trace and checks all
counts, rotation, timings' local-clock consistency, and aggregate
arithmetic; it cannot establish that the reported times or power samples
actually occurred.

Use bounded integer trapezoidal integration:

```text
E_µJ = round_half_up( Σ (P_i + P_{i+1}) * (t_{i+1} - t_i) / (2 * 10^9) )
difference_µJ = baseline_E_µJ - comparison_E_µJ
```

Here P is in microwatts and t in nanoseconds. A positive difference
represents less integrated energy in the claimed pair, negative means
more. Treat data as operator-supplied, scope-specific arithmetic only;
for synthetic provenance it is explicitly synthetic. Calibrated actual
measurement requires suitable hardware/instrumentation, adequate
interval length and alignment, controlled background/thermal conditions,
and replicated independent observations. Do not estimate joules from
CPU seconds alone. Whole-system and CPU-package power are separate
measurement scopes and neither is automatically attributable to AILEE.

### Next gate

Review the URL/DNS/TLS/SQL/snapshot/explorer/receipt/cache and meter trust
boundaries as one independent adversarial pass before versioning or
publishing. Keep adaptive admission experimental until the mixed-workload
tradeoffs are independently reproduced. If calibrated instrument readings
become available, repeat sufficiently long controlled pairs and report
actual integrated energy with measurement uncertainty. No current
feature supplies electricity to a computer.

### 1.8E local gates

125/125 Rust tests in each build mode, zero build warnings,
43/43 frozen conformance vectors, 131 package-listed files. Seven
new test groups cover the repeated-only and unique-only negative
controls, mixed hot/churn policy and rotation, changes to content and
chunk parameters, resource budgets, exact meter integration and
negative differences, malformed/forged reports and meter windows,
and a known varying-power trapezoid integral. Tests use synthetic
meter readings, not measured power. Runtime metadata remains 51.0.0,
verifier release version remains 1.7.0, and dependency lockfile is
unchanged. No hosted or independent review yet.

## Local follow-up review and 1.8F

The [1.8A–E review](VERIFIER_1_8_REVIEW.md) describes the corrected
transport, evidence, session, query and measurement boundaries. The
[portable web evidence v1 profile](../sdk/ailee-verify/WEB_PACKAGE_V1.md)
specifies the offline sender and recipient commands, exact byte framing,
public fixture commitment, caller-selected pins and evidence limits.
These additions leave release versions and frozen specifications unchanged.

## 1.8G — Verifiable web evidence graph

The [offline comparison graph](../sdk/ailee-verify/WEB_GRAPH_V1.md)
binds named pairs of independently checked 1.8F packages. The graph root
covers the whole set and each link digest depends only on its endpoints.
The fixed two-URL example runs with the Rust CLI alone. A four-node
regression replaces one valid package and checks that only incident
comparisons fail. Strict verification fails as a whole. Explicit partial
diagnostics retain the unaffected evidence with exit 3. Read-only SQL and
the offline explorer expose the same assessment. Comparisons transfer no
publisher, operator, execution or Bitcoin claims between nodes.

## 1.8H — Ignite Evidence Beacon

The [final research profile](../sdk/ailee-verify/IGNITE_V1.md) connects
two separately signed Ignite CI report records to a pinned 1.8G graph.
The detached graph distinguishes a signed predecessor pointer from
author-selected web associations. The trusted main-branch job stages
one downloadable artifact and a separate recipient pin. This adds no
public graph publication path. Hosted provenance, latest-head selection
and independent administration remain outside local qualification.
