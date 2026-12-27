# V50G — Native cumulative continuity during outage

## Part II begins in the native runtime

The existing C++ `DualClockRuntime::step_fast_clock` now has an explicitly
opt-in cumulative continuity profile. It is not a separate mock heartbeat.
Every locally committed epoch contributes a domain-separated leaf to one
rolling continuity root. All original checkpoint records remain available
for independent reconstruction. The cumulative root is an O(1)-size
commitment to the entire ordered local prefix; a full off-chain replay is
linear in the retained checkpoint records, not a compact Merkle proof.

Default mode is unchanged. Released v49 bridge qualification receives the
same exact default native clock report; no new fields appear without an
explicit nonzero independently selected continuity scope. When enabled,
the native fast-clock step performs no Bitcoin RPC or peer I/O. It
updates the cumulative root on each local rollover, suppresses the legacy
per-checkpoint external-anchor scan and refuses legacy single-checkpoint
settlement in this mode. ZMQ hints no longer trigger automatic synchronous
RPC reconciliation in this profile. Explicit slow-path reconciliation is
still an owner-operated synchronous call; this is not proof of a
fully asynchronous concurrent production service.

## Coalesced selection, not an anchor backlog

When a trusted configured external observer is available and the journal is
not quarantined, an explicit selection freezes **one** draft containing
the latest cumulative root/count and selected external tip context.
Connectivity failure produces HOLD rather than a backlog of individual
Bitcoin transactions. New local epochs continue behind the immutable
selection as `pending_after_selection`. Repeating the request, disconnecting,
reconnecting, or restarting preserves precisely the same selected root
and selection ID. There is no fee storm because no per-epoch transaction
is created or submitted. This native profile has no wallet, transaction
signing, Bitcoin fee policy, automatic broadcast, clearance or settlement
transition. The pending selection cannot be silently discarded.

The selection is an evidence-only native checkpoint, **not** the previously
qualified V50D fixed Bridge Pair/1 commitment or a Bitcoin transaction.
The next integration gate must bind independently verified execution and
authority evidence to the selected continuity prefix and reconcile its
actual inclusion. Native local state commitments at later epochs do not,
by themselves, establish externally verified execution authority. Genuine
mainnet AILEE inclusion and separate administration remain unqualified.

### Hash contract

Strings are joined by a single NUL byte, SHA-256 over the exact ASCII bytes.
The scope is a nonzero lowercase 32-byte digest independently chosen for
the local operator runtime, and operating mode is included in genesis.

- Genesis: domain `ailee-runtime-continuity-1/genesis`, scope, operating mode.
- Leaf: domain `ailee-runtime-continuity-1/checkpoint`, scope, ordinal,
  fast tick, epoch, checkpoint ID, normalized exact state-root and local
  anchor commitment hashes.
- Next root: domain `ailee-runtime-continuity-1/link`, previous root, leaf hash.
- Selection ID: domain `ailee-runtime-continuity-1/selection`, scope, selected
  cumulative root, checkpoint count, observed external tip height and hash.

The operator can reconstruct the ordered native prefix from the retained
checkpoint records. The selection's context is a prior external observation,
not inclusion of the new root. Every output explicitly retains false
settlement, spending, broadcast and operational-authority flags.

## Restart and local ownership

The opt-in snapshot metadata binds the cumulative scope/root/count, last
checkpoint tick/epoch, selected root, and an exact SHA-256 inventory of the
heartbeat, observation journal and checkpoint files. An independently
retained **metadata SHA-256 pin** is mandatory to reopen the cumulative
state. Load independently replays the original checkpoint prefix, verifies
the selected prefix root and recorded historical tip context, and refuses
missing/mixed/altered files, wrong scope, implicit downgrade or stale pin.
Restored connectivity is conservative: a fresh reconciliation is required
before selecting anything new. A previously selected draft is retained.

A cooperating-writer local advisory file lock and snapshot compare-and-swap
prevent a stale or unretained owner from overwriting newer metadata. A
partial initial state cannot be silently reset. The local scope binds to
one saved directory. A transient in-memory selection reports
`selection_persisted: false`; the CLI emits the saved metadata digest only
after successful snapshot publication, for independent retention. The
snapshot format retains legacy components and rejects an interrupted or
mismatched multi-file save; it does not claim adversarial OS protection,
independent rollback resistance without retained pins, atomic physical
power-loss recovery, or independently administered storage.

## Native qualification

- Three new CLI contract cases first ran RED against the released v49 build;
  its exact default report hash remained unchanged. The native feature
  passed all cases after opt-in integration.
- A native red test reproduced a stale-owner overwrite after two owners
  loaded the same old pinned snapshot. Local CAS/locking rejected the
  stale owner and preserved the newer metadata. A second red test modified
  component bytes without changing the trusted metadata; the writer now
  checks prior inventory under the lock before overwriting anything.
  An additional native test instruments Bitcoin observer calls: 6,000 simulated offline ticks
  make no external calls, reconnection does not scan individual anchors,
  and ZMQ hints do not auto-reconcile. Direct legacy settlement is refused.
- Actual native CLI: 6,000 simulated offline ticks, reconnect and 100
  additional ticks, one selected cumulative root, restart and another
  outage with 100 additional ticks. An independent Python oracle rebuilds
  the exact root from every native committed checkpoint. Transient and
  persisted selection, scope separation, stale/wrong pin, lock contention,
  mixed inventory and incomplete-state refusals are exercised.
- All ten native dual-clock tests (seven existing plus three new) passed.
- **163/163 v50A–G tests passed against the newly compiled candidate native
  clock**, using unchanged released Rust verifier 1.3.0 for v49 bridge
  replay. The frozen v49 default clock report is byte-identical.
- Full legacy v49 bridge qualification: 140/140 passed, including the actual
  isolated Core pair-recovery gate, on the candidate before final opt-in
  component-inventory-only hardening. The final binary re-runs the cumulative
  pilot and byte-stable legacy report tests.

## Explicit opt-in CLI

Example uses the simulated native clock and a disposable directory:

```sh
ailee_dual_clock --mode SIMULATED --continuity-scope "$INDEPENDENT_SCOPE" \
  --simulate-external-outage --fast-ticks 6000 --state-dir ./private-clock-state \
  --select-continuity-tip
# Retain continuity_snapshot_pin independently before restart.
ailee_dual_clock --mode SIMULATED --continuity-scope "$INDEPENDENT_SCOPE" \
  --continuity-state-pin "$RETAINED_SNAPSHOT_PIN" --fast-ticks 100 \
  --state-dir ./private-clock-state --select-continuity-tip
```

The simulated outage opt-in is forbidden for real-regtest or mainnet modes.
Legacy observer modes and explicit read-only boundaries stay intact.
No version bump, push, operational configuration changes, actual mainnet
transaction, fee spending or deployment occurred.
