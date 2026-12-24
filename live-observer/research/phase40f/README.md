# Phase 40F — Governed event-driven graph expansion

**Scope: OFFLINE_GOVERNED_REPORTED_BLOCK_REPLAY_ONLY.**

The event engine turns candidate observation evidence into a **local
computational journal and graph**. Bitcoin reports do not themselves
grant authority. The locally declared, hash-bound policy permits exactly
one bounded work function: derive a deterministic SHA-256 receipt from
the prior receipt root, policy, raw reported observation digest, prior
journal root and reported direct-extension block. It does not invoke a
wallet, sign or broadcast a transaction, execute arbitrary tasks,
contact a network, modify the public observer or claim Bitcoin consensus
validation.

## Local policy and state transitions

A verified-shape, timely two-source agreeing report can establish an
initial reported baseline without work. An identical report causes no
new receipt; identical event retry yields DUPLICATE_NO_WRITE. A subsequent
agreeing direct child (height +1 and exact reported parent hash of the
local baseline) can produce one receipt, subject to the finite budget
and held-state gate. The first captured report has no external
predecessor attestation. One-source or unavailable observations are
retained and deferred; an immediately following timely agreed direct
child may establish the reported parent relation to the last local
baseline, but not validated network ancestry.

A missing observation bucket, contradictory same-slot record, unknown
reported ancestry, wrong parent, possible reported reorganization,
repeat of a block that previously earned a receipt, or exhausted receipt
budget enters a hold. Late missing slots are audit-only and cannot
backfill the chronology. An explicit local rebaseline must bind the
current journal root, exact fresh latest agreed record digest and
acknowledgement; a disputed slot cannot be used. Rebaseline grants no
receipt and does not alter past evidence. This is a local research
operation, not signed producer authorization or a production recovery
mechanism.

Each append is a complete SQLite transaction with exact canonical byte
and semantic replay before commit. The journal hashes entries against
the fixed policy and previous root. The export creates separate local
policy, candidate report, decision and work-receipt vertices linked
by typed local edges. There is no edge claiming Bitcoin settlement or
physical execution. A modified hash-valid but semantically false journal
is rejected; hash consistency alone does not authenticate producers or
prevent a malicious party from inventing valid input reports.

## Observed bounded results

Two different evidence domains are kept separate:

| Campaign | Named checks / observations | Committed entries | Local hash receipts | Vertices | Edges |
|---|---:|---:|---:|---:|---:|
| Synthetic compound sequence | 30 checks | 22 | 5 | 46 | 70 |
| Frozen genuine third-party reports (historical replay) | 12 reported buckets | 12 | 2 | 27 | 38 |
| Separate repeated-block control | 5 entries | 5 | 1 | 11 | 14 |

The genuine input is the exact 40D capture of the public journal at
2026-12-24 17:59:41.674 UTC, not a live engine invocation. Using a declared
virtual evaluation time equal to each record's completion timestamp,
the replay produced two actual local hash receipts for reported heights
981454 and 981455. Seven observations deferred for inadequate source
evidence, one recorded a baseline, one repeated the reported tip and
one entered HOLD_UNKNOWN_REPORTED_ANCESTRY at reported height 981457.
No missing block was invented and no external work was performed.

The synthetic sequence exercises local policy admission, durable close /
reopen replay, duplicate event, partial-source recovery, unknown ancestry,
missing bucket, possible reorganization, explicit rebaseline, conflicting
slot, late arrival, stale/future input and forged authority. The repeated
block control demonstrates no duplicate receipt after a rebaseline.
A separate rehashed false-settlement journal mutation failed replay and
blocked subsequent append. Three unit tests exercise budget and wrong
policy gates, including a synthetic invalid over-limit storage fixture.
The independently implemented evidence reconciler reconstructs exact
receipt preimages, journal hashes, graph relationships and the frozen
real input inventory; nine named evidence mutations were rejected.
These distinct denominators are not pooled.

## Reproduction

From this directory on Python 3.10+:

```sh
python3 -m unittest -v test_engine
python3 qualify.py --check
python3 verify_qualification.py > /tmp/ailee-40f-independent.json
cmp /tmp/ailee-40f-independent.json independent-replay.json
```

All SQLite databases used by qualification are disposable. No live
observer, website, production configuration or Phase 40A campaign is
changed. The next potential research phase is a separately governed
interoperability contract with Ambient AI VCP, not automatically
distributing tasks from these untrusted block reports.
