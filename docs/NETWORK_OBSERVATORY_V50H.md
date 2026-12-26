# V50H: continuity and anchor lag observability

The read-only qualification panel in `web/observatory_v50/index.html` separates
local heartbeat progression, cumulative checkpoint continuity, Bitcoin connectivity
and independently replayed inclusion evidence. Open the HTML locally, select a
bundled qualification example or supply an Observatory JSON report and its
independently retained SHA-256. No client polling, RPC credentials, wallet access,
transaction creation, or authority to execute/broadcast is included.

## Evidence and operational invariants

- Recompute the entire bounded native checkpoint prefix and its scope-specific
  cumulative root; refuse rewinds, altered prefixes, malformed retained metadata
  and selection substitution.
- Report local checkpoint count, tick, epoch and root independently of the
  observed external tip and last verified inclusion height. Regtest or simulated
  evidence never populates the verified **mainnet** anchor height.
- Compare two separately timed samples to report progressing, stalled, unknown
  or stale. These are sampled observations, not proof of a currently live process.
- Report pending selection age in logical ticks and, when its independently
  pinned origin is supplied, a lower bound in sample seconds. Distinguish
  newer checkpoints after that selection from the immutable selected prefix.
- Replay the V50D bridge intent against released verifier material and exactly
  bind the single verified signed epoch to the native prefix. Later local
  checkpoints are committed evidence, not independently verified signed histories.
- Reconstruct V50E append-only inclusion and reorganization evidence for the
  exact cumulative capsule. An orphaned anchor is historical, not current
  settlement; replacement inclusion does not rewrite earlier records.

## Reproduction

Run `python -m pytest pilots/mainnet/tests` with the pinned native and released
bridge binaries specified by the phase test fixtures, then
`node --test tests/test_observatory_v50.cjs`. The separate
`python -m pilots.mainnet.tests.qualify_observatory --report-dir <directory>`
gate uses disposable Bitcoin Core regtest, checks the exact capsule's inclusion,
invalidates its block and checks replacement inclusion. See the gate for required
binary pins. Bundled reports are synthetic local qualification evidence only;
their embedded hashes demonstrate file integrity, not external attestation.

The actual qualification selected 14 native checkpoints, independently replayed
one signed bridge epoch and retained 13 local-only checkpoints. The isolated
Core run included the commitment at height 102, orphaned it, then requalified
the same transaction at replacement height 105. No AILEE mainnet settlement,
real independent node administration, production uptime, fee prediction or
automatic settlement is claimed. Bitcoin consensus and existing released
metadata are unchanged.
