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

The probe generates fresh fixture keys and journal timestamps, so separate runs need not have identical digests. Given the same input records, reconstruction is deterministic. The CLI refuses a partial journal, unsupported real network mode or arbitrary live data; this is not a generic production-WAL reader. CI generates and verifies the graph using actual isolated native outputs and uploads only `governed-graph.json`. The existing H.1 browser remains an H.1 snapshot viewer; the H.2 graph is a portable JSON evidence artifact, not yet a visual governance dashboard.

```bash
python3 -m unittest discover -s tests -p test_governed_graph.py -v
```

The committed H.2 sample was generated by locally compiled native probe and simulated observer against the prior qualified source head; the source SHA is a producer-reported reference. Regression fixtures derived from those public native records test self-consistent but false context, predecessor/epoch errors, truncated journals, forged authorization/identity/settlement edges, missing observations, and rejection of private-key fields. Actual native and hosted verification are separately qualified; no network or settlement deployment is implied.

### Observed local H.2 qualification

At the prior source head `8d75c88257c4f56a325b98afc9583bfabf86a375`, locally compiled C++ native fixtures produced the accepted journal and simulated observation records. The committed `artifacts/v39/phase39h2_governed_graph_sample.json` independently verifies **541 vertices, 544 relationships, four native WAL records, four reconstructed envelope hashes, two ALCOA ledger content IDs, two synthetic observation records**, and one cross-run model commitment match. The underlying 39H.1 graph remains 522 vertices and 521 edges. Recorded authority/decision relationships are not reverified signatures; the graph does not claim production authority. Sixteen regression cases, including the executed-sample replay, passed locally. Fresh hosted qualification is pending.
