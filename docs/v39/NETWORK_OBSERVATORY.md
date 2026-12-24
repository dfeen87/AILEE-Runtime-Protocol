# Phase 39H — Network Observatory and Governed Execution Graph

## Purpose

A portable read-only evidence utility for the bounded 500-tick simulated WNN profile. The observatory is a **research evidence viewer, not an active network node, a proof of execution provenance, or a Bitcoin settlement verifier**. It has no wallet, signing key, enrollment, RPC, command, or network-mutation capability.

The verifier reconstructs the following typed graph from accepted logical tick records:

- one research run, one genesis vertex, 500 logical tick vertices, ten model epoch vertices, ten local commitment vertices (522 total);
- one genesis/run association, 500 predecessor edges, ten epoch/tick edges and ten local commitment/tick edges (521 total);
- canonical `DERIVED_FROM`, `PART_OF`, `EXECUTED_AT`, and `COMMITTED_LOCALLY` relationships.

No `AUTHORIZED_BY` or `OBSERVED_IN` relationship is emitted because the input does not establish authorization or external inclusion. Source SHA and timestamp are producer-reported. Previous snapshot digest is null: inter-run lineage and authenticated peer identities are deliberately outside this initial scope.

## Build, verify, and inspect

Build from the existing native heartbeat target with `-DENABLE_HEARTBEAT=ON` and run a fresh bounded simulation (no state file):

```bash
set -euo pipefail
./build/ailee_node --heartbeat --simulate-wnn --ticks 500 > heartbeat_log.txt
python3 scripts/observatory.py build --log heartbeat_log.txt \
  --out observatory.json \
  --source-commit "$(git rev-parse HEAD)" \
  --recorded-at "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
python3 scripts/observatory.py verify --bundle observatory.json
```

Open `web/observatory/index.html` and select `observatory.json`. If WebCrypto is unavailable for file URLs, run `python3 -m http.server 8088 --bind 127.0.0.1` from `web/observatory/` and open `http://127.0.0.1:8088`. The browser checks the canonical digest and presentation boundary only; use the Python verifier to reconstruct the full graph and assess model consistency. No external resources or connections are required.

The committed sample at `artifacts/v39/phase39h_observatory_sample.json` was produced by a locally compiled native heartbeat driver against the qualified source snapshot; its raw 501 JSON records match the hosted ignition log from run 51532127088 byte for byte. It is a historical sample, not fresh live telemetry.

CI produces the same bundle in the `network-observatory` Actions artifact after the heartbeat gate succeeds. It includes the offline viewer. CI artifacts describe the completed run, not continuous availability. No GitHub Pages deployment, public service, scheduled mainnet observation, or wallet operation is created by this phase.

## Qualification and boundaries

The verifier is bounded to fresh genesis runs with exactly 500 accepted ticks and ten rollovers in the empty-epoch model. It reuses the independent heartbeat transition/hash-chain verifier and independently computes each epoch root as SHA-256 of three big-endian 64-bit integers (epoch and modeled height interval), the fixed 32-byte L2 state root, and four zero 32-byte roots. Rehashed fake epoch roots and authority assertions fail. It checks duplicate JSON keys, strict canonical envelope reconstruction, graph consistency, and optional caller-selected maximum age **of a reported timestamp**, not independently observed live freshness.

The hash is not a signature or trusted attestation. Anyone can create a self-consistent simulated log; a coherent result does not prove the claimed producer executed it. The verifier does not independently simulate the physical oscillator trajectory or verify a real network identity. A later signed provenance and external-observation layer must be defined separately and fail closed on unverified evidence.

Local tests:
```bash
python3 -m unittest discover -s tests -p test_observatory.py -v
node --test tests/test_observatory_viewer.cjs
```

The fixtures are synthetic negative/positive tests; actual bounded native output is separately checked by CI. The existing runtime and authority gates are untouched. Publish or deploy only after author review, explicit enablement and a fresh security assessment.

## Phase 39H.2 — Governed execution graph extension

The new graph is a composition of three **separate**, finite research executions:

1. The existing independently verified 500-tick heartbeat bundle.
2. A fresh C++ `ailee_recovery_probe bootstrap-commit` fixture, with four accepted WAL records (operation, epoch renewal, key enrollment, key revocation). The fixture's private-key file is never ingested or uploaded. Only the synthetic public journal, probe summary, and explicitly scoped observations enter the graph.
3. A fresh 60-tick simulated `ailee_dual_clock` run observing two deterministic synthetic blocks. Its local checkpoint content must match the earlier model's epoch-one checkpoint bytes; this does **not** establish shared runtime identity or a common production session.

The Python verifier independently reconstructs the native WAL record digest using the exact compact payload substring, checks sequence and predecessor links, exact native ALCOA content IDs and ledger ancestry, replay context, fixed-profile envelope digests, epoch continuity and the two synthetic observation record hashes. It reconstructs the known simulated block hashes and checks the local commitment cross-run content match. It refuses to call the reported decisions independently authorized: the accepted journal does not contain the complete signatures and key-state history necessary for that claim.

Typed relationships now include `FOLLOWS_RECORD`, `RECORDS_ENVELOPE`, `RECORDED_IN_EPOCH`, `RECORDED_BY`, `SUPERSEDES`, `RECORDED_ENROLLMENT`, `RECORDED_REVOCATION`, `REPORTED_OBSERVED_IN`, and `SAME_MODEL_COMMITMENT_BYTES`. Every node and edge is marked with an evidence class, distinguishing independent model reconstruction, hash-chain consistency, modeled contextual hash match, producer-reported acceptance, simulated observation and cross-run content equality. No `AUTHORIZED_BY` edge, authenticated peer identity, real settlement or governed recovery completion is asserted by this profile. Future phases must establish those relationships from separate evidence.

### Execute the bounded H.2 demonstration

Use a scratch directory only for the fresh synthetic recovery probe; it creates private **test-harness** key material to exercise the native runtime. Never use a production wallet, actual private keys or a real journal. Do not distribute the probe directory.

```bash
set -euo pipefail
probe_dir="$(mktemp -d)"
trap 'rm -rf -- "$probe_dir"' EXIT
./build/ailee_recovery_probe bootstrap-commit --dir "$probe_dir" > "$probe_dir/probe-summary.json"
./build/ailee_dual_clock --mode SIMULATED --fast-ticks 60 --required-confs 2 > "$probe_dir/dual-observation.json"
python3 scripts/governed_graph.py build \
  --heartbeat artifacts/v39/phase39h_observatory_sample.json \
  --wal "$probe_dir/accepted_journal.jsonl" \
  --probe "$probe_dir/probe-summary.json" \
  --dual "$probe_dir/dual-observation.json" --source-commit "$(git rev-parse HEAD)" --out governed-graph.json
python3 scripts/governed_graph.py verify --bundle governed-graph.json
```

The probe generates fresh fixture keys and journal timestamps, so separate runs need not have identical digests. Given the same input records, reconstruction is deterministic. The CLI refuses a partial journal, unsupported real network mode or arbitrary live data; this is not a generic production-WAL reader. CI generates and verifies the graph using actual isolated native outputs and uploads only `governed-graph.json`. At H.2 the browser was still H.1-only; H.3 below extends it to the governed graph.

```bash
python3 -m unittest discover -s tests -p test_governed_graph.py -v
```

The committed H.2 sample was generated by locally compiled native probe and simulated observer against the prior qualified source head; the source SHA is a producer-reported reference. Regression fixtures derived from those public native records test self-consistent but false context, predecessor/epoch errors, truncated journals, forged authorization/identity/settlement edges, missing observations, and rejection of private-key fields. Actual native and hosted verification are separately qualified; no network or settlement deployment is implied.

### Observed local H.2 qualification

At the prior source head `8d75c88257c4f56a325b98afc9583bfabf86a375`, locally compiled C++ native fixtures produced the accepted journal and simulated observation records. The committed `artifacts/v39/phase39h2_governed_graph_sample.json` independently verifies **541 vertices, 544 relationships, four native WAL records, four reconstructed envelope hashes, two ALCOA ledger content IDs, two synthetic observation records**, and one cross-run model commitment match. The underlying 39H.1 graph remains 522 vertices and 521 edges. Recorded authority/decision relationships are not reverified signatures; the graph does not claim production authority. Sixteen regression cases, including the executed-sample replay, passed locally. Fresh hosted qualification is pending.

## Phase 39H.3 — offline graph explorer and required isolated regtest gate

The same static viewer now accepts both H.1 and H.2 canonical JSON bundles.
The graph explorer presents the local heartbeat (522 vertices), governance probe
(15), and simulated observer (4) as separate domains; it displays the four
recorded operation types, six reported evidence classes, searchable vertex IDs
and types, and incoming/outgoing typed relationships. It compares the embedded
heartbeat graph projection, checks outer and inner content digests, fixed profile
bounds, identifier uniqueness, allowed classes, dangling and duplicate relations,
and the cross-run model commitment match. A rejected load hides results; switching
back to H.1 hides the H.2 explorer. All data is rendered as text, not markup.
CSP prohibits network connections. This is a **presentation boundary**, not a
second full reconstruction oracle. The Python CLI remains necessary to validate
the complete evidence and graph semantics. Self-consistent digest bytes do not
authenticate a producer. The viewer does not connect to Bitcoin Core.

### Bitcoin Core qualification (separate from the synthetic graph)

The normal CI job now installs pinned upstream Bitcoin Core 30.2 x86_64 Linux
from the [official release directory](https://bitcoincore.org/bin/bitcoin-core-30.2/),
checking the archive against the fixed SHA-256 from upstream SHA256SUMS:
`6aa7bb4feb699c4c6262dd23e4004191f6df7f373b5d5978b5bcdd4bb72f75d8`.
Only bitcoind and bitcoin-cli are extracted into an empty runner temporary directory.
This is reproducible digest pinning, not verification of upstream developer signatures.
The installer does not start the daemon. A separate CI gate runs the two existing
native CLI/regtest tests with AILEE_REQUIRE_REGTEST=1 (missing tools/binary fail,
not skip) and uploads a JUnit test report. The regular test step excludes only
that separately executed file, avoiding duplication.

The test creates its own disposable regtest data directory and wallet, binds RPC
only to localhost, disables P2P connectivity, DNS seeding and peer discovery.
The RPC-only test does not enable unused ZMQ notification endpoints. No mainnet
transaction, private key publication, or live wallet is involved. The experiment
checks the mode guard and deterministic replay, initial observation, three
confirmations without anchor inclusion, outage with continued local ticks,
a controlled reorganization, explicit reconciliation, rejection of a wrong-length
OP_RETURN, exact PUSH32 inclusion at one confirmation, qualification at three
confirmations, and loss of qualification and inclusion evidence when the actual
anchor-containing block is invalidated. This establishes only behavior within
the executed local regtest fixture and configured RPC observer; neither a
mainnet settlement qualification nor a finality guarantee.

Local checks: exact upstream archive download and digest, both native test
functions executed directly with a locally compiled C++ CLI (not full CMake/
pytest session), 10 H.1 and 16 H.2 Python unittest cases, and six Node VM viewer
test groups. The real Chromium rendering attempt was blocked by the absent
Chromium executable; visual/browser qualification is not claimed. Hosted H.3
qualification remains pending.

## Phase 39H.4 — qualified heartbeat snapshot packaging

The CI workflow has a conservative daily schedule (06:23 UTC) and manual
dispatch in addition to the existing push/pull-request triggers. After merging
to the default branch, the scheduled workflow can run there; the schedule will
not execute this draft branch on its own. A workflow run is a dated, bounded
simulation, not continuous heartbeat availability. GitHub's scheduling and
artifact retention policies apply, so neither delivery time nor indefinite
availability is guaranteed. H.4 adds **no DNS, Pages, website deployment,
credentials, network listener or mainnet observation**.

After every earlier normal and heartbeat gate succeeds, the last heartbeat
job steps build and verify a self-contained, content-addressed static directory:
`observatory.json`, `governed-graph.json`, the three fixed viewer assets,
`snapshot.html`, and `manifest.json`. The manifest binds byte length and
SHA-256 for each of the six content files; its canonical payload has a separate
integrity digest. The two raw evidence files must be canonical and independently
reconstructed by their H.1/H.2 verifiers. The embedded heartbeat must be
byte-identical to the separately supplied one, and both declared evidence
sources must match the expected checkout SHA and workflow run ID. On pull
requests the checkout may be GitHub's synthetic merge commit rather than the
PR head. The workflow attempt is a declared package coordinate, not an
independently authenticated input field.

The snapshot identifier contains the reported UTC record time, run ID, attempt,
and a full SHA-256 over the defined schema, boundary, source, evidence digests,
timestamps, trusted viewer byte hashes and generated landing template. No
previous-snapshot digest is invented. Given identical input bytes, trusted
viewer and declared coordinates/times, the package is byte-deterministic.
The stated packaging delay must fall in [0, 3600] seconds; this is only a
consistency check on the two reported times, **not** a test of current freshness,
clock synchronization or continuous network liveness. A caller can rehash an
invented coherent package; this is not signed provenance.

Verification requires the matching trusted checkout (the viewer assets are
compared to its bytes), recomputes both underlying evidence graphs, reconstructs
the manifest and landing page, and rejects any extra file, missing regular file,
symbolic link, mutation, invalid source/time or fabricated authority claims.
Build refuses an existing destination, stages the allowlisted files, verifies
the staged directory, and only then renames it into place. CI uploads this
directory under the distinct dated `observatory-snapshot-<snapshot-id>` artifact
name, requested 14-day retention. No public "latest" pointer or mutable history
is established. No hidden/unlisted files are shipped.

```bash
python3 scripts/observatory_publication.py build \
  --heartbeat observatory.json --graph governed-graph.json \
  --out observatory-publication --source-commit "$(git rev-parse HEAD)" \
  --run-id "${GITHUB_RUN_ID}" --run-attempt "${GITHUB_RUN_ATTEMPT}" \
  --packaged-at "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
python3 scripts/observatory_publication.py verify \
  --directory observatory-publication --source-commit "$(git rev-parse HEAD)" \
  --run-id "${GITHUB_RUN_ID}" --run-attempt "${GITHUB_RUN_ATTEMPT}"
```

To inspect a downloaded artifact, extract the seven files in an empty directory,
open `snapshot.html`, download or choose the included JSON, and open the
bundled offline viewer. The CLI is the semantic gate; the static viewer remains
read-only. The separate isolated Bitcoin Core regtest JUnit report is not
folded into the synthetic execution graph.

**Local qualification:** eleven publication unittest cases, ten heartbeat,
sixteen governed-graph, and six Node VM viewer groups passed. The two native
H.2 hosted artifacts (run 51537094652, artifact IDs 17748461373 and 17749050060)
were downloaded and packaged from their original unmodified canonical bytes
using the local H.4 viewer and packager. The declared evidence checkout was
a10ae5892faf6ca3ab81f90be123de8fcefece9b (the earlier PR merge commit), not the
H.4 packager checkout. That real hosted evidence was reverified successfully;
the 688-second reported interval reflects retrospective packaging, not
performance or an automatically timed H.4 run. H.4 hosted qualification is
pending. H.3 hosted build-and-test produced an independent test report with
2 regtest tests, zero skips, zero errors and zero failures; its heartbeat job
was still running when these observations were recorded.
