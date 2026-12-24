# Phase 40B — Offline compound observation failures

This campaign is **synthetic only**. It neither redeploys the live observer
nor modifies the Phase 40A measurement window, D1 database, public website,
authority gates or provider configuration. It uses the actual collector with
fixed injected fetch responses and an in-memory SQLite database. No HTTP
request is sent to any external source. Provider network rejection is
injected as a TypeError, not a measured timeout; a failed source is still
recorded, not silently converted to an agreement.

## Design and observed results

The 12 fixed profiles in scenario-spec.json include seven valid block-report
patterns and five failure patterns. For each ordered pair of profiles the
runner stores a common predecessor, then attempts collection in either the
next five-minute bucket or the bucket after a missing slot. The complete
grid contains 12 × 12 × 2 = 288 executed cases, with 576 candidate source
outcomes. The prior baseline is setup evidence, not part of that denominator.

| Classification | Observed count |
|---|---:|
| TWO_SOURCES_AGREE | 14 |
| ONE_SOURCE_ONLY | 140 |
| SOURCE_DISAGREEMENT | 84 |
| UNAVAILABLE | 50 |
| Total | 288 |

| Provider outcome | Observed count |
|---|---:|
| OK | 336 |
| HTTP_ERROR | 48 |
| INVALID_RESPONSE | 144 |
| TIMEOUT_OR_NETWORK | 48 |
| Total | 576 |

| Conditional transition | Observed count |
|---|---:|
| UNCLASSIFIED | 274 |
| NO_COMPARABLE_PREVIOUS | 7 |
| POSSIBLE_REORGANIZATION | 4 |
| GAP_OR_NONADJACENT_SAMPLE | 1 |
| REPORTED_DIRECT_EXTENSION | 1 |
| SAME_REPORTED_TIP | 1 |
| Total | 288 |

All 288 cases met their declared expected source, agreement, transition,
storage and duplicate-replay outcomes. Zero discrepancies were observed.
The source request counts are measured from the injected fetch entry point.
Each case additionally checks unchanged stored bytes and false authority,
settlement, node validation and execution flags.

The separate eight-record chronological recovery sequence contains one
intentionally missing bucket. Four separate rejection cases cover an old
duplicate, stale event, future event and a missing-bucket arrival that is
still within the age bound but superseded by a newer committed record.
None initiates new provider requests or backfills a missing slot.

Independent Python replay reconstructs source outcomes from the fixed spec
and raw records, checks transition semantics and all denominators, then
rejects nine explicit evidence mutations (missing case, false storage result,
timestamp, transition, authority, count, provider result, late backfill and
false recovery). Counts from the separate sequence and mutation checks are
not pooled with the 288 matrix cases.

## Reproduction

Run from live-observer/:

```sh
node research/phase40b/run.mjs --check
python3 research/phase40b/verify.py > /tmp/ailee-phase40b-independent.json
cmp /tmp/ailee-phase40b-independent.json research/phase40b/independent-replay.json
```

The source-controlled scenario spec and raw case evidence are deterministic.
The Node replay compares the full generated evidence bytes, while the Python
checker independently reconciles the recorded observations against the
declarative fixtures. These bounded observations do not establish actual
Bitcoin reorganization, production availability, provider independence,
authenticated producer identity, settlement or execution attestation.
