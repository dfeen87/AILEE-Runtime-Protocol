# Phase 40C — Read-only evidence-domain adapter

This is an offline co-presentation experiment using a **real public
client-side capture** of two separate evidence surfaces. It does not
turn a simulated execution graph into live execution attestation.

The frozen input directory holds the v39.1.0 public site manifest at the
independently established manifest payload digest
`24017bfb541366c84c6ed125e1ddfe1217586562a1916bb9a5fa98f1b673062b`,
the exact member bytes for its governed execution graph, the original
public live-observer state response, and capture metadata. The latter was
acquired at 2026-12-24 17:35:32.389 UTC; its server-reported time was
17:35:32.346 UTC. The model-graph verifier reconstructs all 541 model
vertices and 544 relationships against its bounded evidence inputs.
The adapter checks the pinned site manifest and graph-file bytes, but
does not claim to requalify the entire live site from these three files.

## Composition and evidence boundaries

All original graph nodes and relationships are copied under a model
namespace; their exact original objects remain inspectable. The distinct
observation namespace contains 12 real reported UTC buckets and 24
provider records, including six ONE_SOURCE_ONLY, five TWO_SOURCES_AGREE
and one UNAVAILABLE classification. The oldest record's predecessor is
outside the capture, so its transition is not independently inferred;
the subsequent 11 transitions were independently reconstructed from the
captured adjacent history. A missing bucket is represented only as a
relationship gap, not an invented record.

| Inventory | Vertices | Relationships |
|---|---:|---:|
| Original model | 541 | 544 |
| Added observation / presentation context | 39 | 50 |
| Composite view | 580 | 594 |

The two domains connect only through a separate co-presentation root.
No edge directly connects a model vertex to an observation vertex.
No timestamp-derived alignment, inclusion, shared execution identity,
authority transfer, node validation, or physical execution is inferred.
The graph is a finite snapshot, not ongoing telemetry. The live source
reports, including observed failures, are retained without implying
provider independence or Bitcoin consensus validation.

## Reproduce / inspect

Run from this directory with Python 3.10+:

```sh
PIN="$(cat capture-pin.sha256)"
python3 -m unittest -v test_adapter
python3 adapter.py build --inputs inputs --capture-pin "$PIN" --bundle /tmp/ailee-40c-replay.json
cmp /tmp/ailee-40c-replay.json composite.json
python3 adapter.py verify --inputs inputs --capture-pin "$PIN" --bundle composite.json
python3 adapter.py render --inputs inputs --capture-pin "$PIN" --bundle composite.json --html /tmp/ailee-40c-replay.html
cmp /tmp/ailee-40c-replay.html inspection.html
```

Open inspection.html locally to inspect the frozen observation rows and
source digests. It has no scripts, external resources or control surface.
The full composite graph is in composite.json. The two original sources
are not overwritten or republished; the ongoing Phase 40A campaign
continues without any redeployment. The caller-selected capture-pin
establishes a fixed checkpoint for replay, not producer authenticity.
Re-pinning a semantically valid fabricated third-party report is outside
this integrity-only threat model.

Tests verify original graph preservation, exact byte replay, eleven
rehashed composite mutations, nine input/context mutations, empty and
missing-bucket controls, output-path protection, and a script-free view.
Rehashed false authority, settlement, identity, timing or direct
cross-domain edges are rejected by semantic reconstruction.
