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
