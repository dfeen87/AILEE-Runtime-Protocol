# Web evidence review of 1.8A–E

This local review starts at bb2aa66 on main baseline 6f8913a. It supersedes
the affected behavior in the historical [research notes](VERIFIER_1_8_RESEARCH.md).
The verifier remains 1.7.0 and the runtime remains 51.0.0.

## Reproduction and changes

Revisions b4117e3 and f46eb2e contain regressions before fixes. The first
extracts the same HTTP body reader into a testable function. Reproduce with
`cargo test --frozen --no-fail-fast --tests review_` from sdk/ailee-verify.
Loopback must be available. No public requests or local CA installation are
needed. The initial 18 checks had 15 failures. Two further checks failed
for duplicate standalone anchor fields and multiline errors. SQLite counts
expanded CTEs, so the latter revision references each CTE in the budget test.

* **HTTP framing and routing.** The previous client's response parser
  removed Content-Length when Transfer-Encoding was present, hiding a conflict
  from the verifier. It also accepted extra transfer codings, close-delimited
  data and a 205 with content. The loopback fixture reproduces all five
  accepted wire cases including two spellings of extra coding. The new path
  uses the already locked tokio-rustls, httparse and http directly. Removing
  reqwest prunes 51 lock entries and adds no new package versions. The
  original URL hostname selects TLS and Host. Only numeric peers from one
  checked absolute lookup may connect. Check the peer before the GET.
  There is no proxy or redirect machinery. A pending OS resolver blocks
  another lookup until it finishes. The DNS wait is at most three seconds,
  the connect and TLS budget five seconds and the aggregate budget twelve
  seconds on one monotonic clock. Timeouts are cooperative.
* **Narrow HTTP profile.** Require a final HTTP/1.1 response, CRLF,
  at most 100 fields and 32 KiB including the status line, identity content
  encoding and one decimal length or plain chunked framing. A 204 or 304
  carries no body. A 304 can describe a representation length. Accept up to
  8192 nonempty chunks with at most 16 hex digits per size, no extensions or
  trailers and at most 1 MiB decoded. Discard the socket after that response.
  Some legitimate servers fall outside this profile. Empty or padded ports,
  invalid percent escapes, encoded controls and backslashes are refused.
  See [HTTP message length](https://www.rfc-editor.org/rfc/rfc9112.html#section-6.3)
  and the IANA [IPv4](https://www.iana.org/assignments/iana-ipv4-special-registry/)
  and [IPv6](https://www.iana.org/assignments/iana-ipv6-special-registry/)
  special-purpose registries. Routing and the OS resolver remain trusted.
* **Evidence decoding.** Derived JSON decoders also accepted positional
  records. Check the closed typed schema before comparing object shapes,
  including nested requests and meter readings. Reject impossible 204, 205
  or 304 bodies even with a coherent rehash. Reject duplicate anchor fields
  before conversion to a JSON map. Web proofs have a closed field set,
  bounded header and branch arrays and no embedded trust decisions. The
  legacy standalone proof command still permits ancillary fields.
* **Explorer and SQL.** Invalid chunk selection, anchor target or minimum
  could leave an earlier successful assessment available for export. Clear
  affected associations before validation. Preserve the current source on
  failed acquisition. Emit terminal-safe, valid JSON including surrogate
  pairs and escape control characters in diagnostics. Preserve large unsigned
  seconds as exact decimal text. Limit SQLite parser depth to 128 and
  expanded CTEs to eight in addition to existing authorization, heap, VM,
  statement and output limits. SQL names and values are derived data only.
* **Reuse.** Existing full replay, exact request checks and bounded FIFO
  eviction held. A coherently rehashed false import before and after a valid
  admission cannot create, replace or authorize a hit. Reusing content
  across different metadata never carries an anchor or authenticates origin.
* **Measurement.** A fixed millisecond allowance could accept a collapsed
  UTC interval for a short arm. Allow 1% clock difference with a 10 µs floor
  and a 10% cap. Check ordering and consistent CPU availability at generation
  and import. For this single worker reject CPU above elapsed time plus
  the greater of 1 ms or 1%. Fail on overflow. Reject blank meter identifiers
  and bind the meter bytes in the output. One scope covers both arms and
  per-arm scope overrides fail. Signed differences may be negative. Even
  coherent clock, calibration and scope claims remain unauthenticated.

## Local reproduction

147 Rust tests passed in each mode with no compiler warnings. All 43 frozen
vectors and runtime metadata passed. The paired 1.8D synthetic 1 MiB profile
used 160 versus 5 evaluations with 420.303 versus 13.691 ms of process CPU.
For the 64-byte fixture it took 1.097 versus 0.384 ms. The historical
577-byte website body was not retained in the repository. Only its archived
round accounting was checked. No replacement capture was fetched.

The 1.8E run used maximum size 262144, six rounds and four cold trace
repetitions per arm. Order within each cell is baseline / FIFO / adaptive.

| Trace | Requests per arm | Evaluations | Process CPU ms |
|---|---:|---|---|
| Repeated | 1536 | 1536 / 24 / 48 | 970.752 / 19.244 / 33.857 |
| Unique | 1536 | 1536 / 1536 / 1536 | 438.460 / 445.683 / 439.653 |
| Mixed | 3072 | 3072 / 1920 / 1728 | 1001.053 / 588.924 / 518.010 |
| Changed | 1920 | 1920 / 888 / 864 | 930.486 / 285.406 / 270.097 |

A separate Python model using ordered dictionaries, the fixture policy
digest and independently reconstructed byte profiles matched all synthetic
trace digests and all eight counters per sample in the retained and new
runs. Measured timings vary. FIFO won on repetition, unique content avoided
no work and adaptive removed 192 additional mixed evaluations relative to
FIFO. Adaptive remains experimental. This single Mac run measured neither
power nor joules. No generation, administration, publisher truth, historical
execution, network performance or Bitcoin finality follows.
