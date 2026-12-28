# Decision record · one collective checkpoint, research only

**Decision before code.** Freeze against cdf8635edb8b635a7f88d5c75920320eca11dd0d.
Keep the runtime, v1 wire, CLI, policies, approvals and all release metadata unchanged.
Exercise only the missing association between separately replayable native
selections, a canonically ordered roster, a shared digest and exact consent.
Test with synthetic participants, fresh native simulated data and a local
no-send reservation. No new transport, node, chain chooser, retired selection,
signer service, ledger protocol, learning rule, public endpoint or wallet.
A single local failure domain cannot establish administrative independence.

## What already works

Paths and lines below are relative to that commit. The source is decisive where
an earlier phase document describes a future gate.

| Owner | Existing boundary and implication |
|---|---|
| src/ailee/dual_clock/DualClockRuntime.cpp 88–117, 269–331, 363–375, 415–418, 667–715, 725–771, 816–869 | Opt-in scope, O(1) rolling hash step, no observer wait on the cumulative fast path, disabled legacy settlement, one immutable selection and accumulating tail. Snapshot inventory, lease, compare-and-swap and retained restore pin protect cooperative restart. Full history storage/replay grows with epochs. Synchronous explicit observation must stay off the tick path. |
| pilots/network/topology.py 48–99, components.py 267–300,354–379,1785–1812, lifecycle.py 271–333 | Fixed A/B → W, disjoint local trust and witness pins, private locks, exclusive durable creation, generation change and exact server lease. A third producer cannot be enrolled through this contract. |
| pilots/network/sync.py 126–139,276–333,353–413,448–494, custodian.py 1145–1160,1945–1988, custodian_transport.py 1512–1570, handoff.py 288–324,416–468 | Bounded concurrent recipient pulls, per-peer attempts before I/O, intent and reference comparison, signed receipt CAS and request identity, deadline and owner-bound single-use admissions. Signer withholds output on custody failure. The two-worker tick joins workers. Never invoke it in the heartbeat. These fences do not protect joint restores. |
| pilots/bridge/evidence.py 84–110, native.py 94–121, inclusion.py 88–128, settlement.py 144–202, pair.py 31–97 | A fixed local rollover is joined to replayed execution, approvals, witness and custody. Regtest inclusion and journal replay remain separate. The pair binds two stages and compares anchor order under common context. It cannot validate arbitrary later executions. Keep 1.2.0 live custody and 1.3.0 offline replay pins. |
| pilots/mainnet/chain_view.py 103–179, observer.py 116–150,175–222, administration.py 77–156 | Independent source policy, challenge, age, height floor and 12–256 linked PoW headers. Report segment work and incomplete retarget context. The parent rechecks the isolated worker. Public agreement alone cannot replace enrollment or private trust. |
| pilots/mainnet/upstream.py 60–154,183–223, anchor_set.py 144–227,232–310, peer_exchange.py 98–164,175–216,304 onward | Rebuild exact approved intent. Digest identifies evidence, txids are carriers. Count a commitment at most once, preserve candidate inventory and require overlapping ancestry. Receiver-selected signed prefixes separate a fork or lag from same-author double signing. No global best chain or global non-equivocation. |
| pilots/mainnet/observatory.py 86–179,190–224,239 onward, fee_policy.py 71–155 | Rebuild every scoped checkpoint, metadata and chosen prefix. Project local health separately from inclusion. V50I uses ceil(base × rate / (reference × (1 + floor(count / risk_batch)))) clamped to its interval, then hard age, count, rate and total-cost gates. It defers a retained selection. Its count is local density. |
| pilots/mainnet/evidence_density.py 41–94,99–145, pilots/operations/benchmark.py 58–80,108–130 | V50J already commits a fixed pair plus one selection and peer reconciliation. The four replayed records in that fixture are distinct from local-only epochs. V51B checks both ordered paths against one exact replay per invocation. Repeating requests earns zero additional unique records. |
| pilots/mainnet/federation.py 170–226, federated_aggregation.py 81–142, federated_shadow.py 114–148 | Roster, signed updates, bounded support and shadow comparisons concern learning only. None conveys membership consent, trust in Bitcoin or fee authority. |
| pilots/operations/authority.py 52–115,141–156,195–266, scheduler.py 16–19,165–215, node_trials.py 36–45,220–274 | Separate one-use signed regtest terms, stable view, fee, funding, replacement and ambiguity checks. Pressure scheduling caps queue at four and delay at 250 ms with a 15 s reserve. The reader uses a separate mailbox. No basis to move pacing into heartbeat or grant a new submit path. |
| sdk/ailee-verify/src/bitcoin.rs 164–215,317–370,403–537, compact_evidence.rs 231–301, dual_clock.rs 253 onward | Header, branch, payload, depth and selected tip checks. Compact pair membership explicitly disclaims execution, custody, continuity and Bitcoin inclusion. The dual-clock bundle has its own profile. None accepts this experiment. |
| Same directory, web_package.rs 308–348, web_anchor.rs 107–155, web_graph.rs 314–396, ignite.rs 368–423, ignite_graph.rs 55–132 | Pinned package/body and optional exact digest inclusion, endpoint-local graph diagnostics, pinned signed CI report and finite predecessor. An association proves neither causality nor operator authority. Never count graph edges, CI claims or repeated material as fresh executions. |

Design basis in docs/ includes SYNCHRONIZATION_48C, MAINNET_CHAIN_VIEW_V50A,
MAINNET_ANCHOR_CANDIDATES_V50E, MAINNET_PEER_EXCHANGE_V50F,
NATIVE_CUMULATIVE_CONTINUITY_V50G, FEE_ADVISORY_V50I, COMPACT_EVIDENCE_V50J,
OPERATOR_AUTHORITY_V51A, LOCAL_QUALIFICATION_V51 and VERIFIER_1_8_RELEASE.
V50J reports a historical 234-vByte legacy regtest carrier. Use that only as
a matched size estimate. Its four executions are not available once per new member.

## Threat and gate

Assume withholding, duplicate work, altered or replayed messages, stalled
coordinators, partition, changing views and ambiguous publication. Assume
honest local provisioning, current policy/clock, pinned builds, protected
local files and uncompromised signing keys. A full host restore, malicious
administrator, simultaneous loss of evidence and pins or cloned credentials
requires external custody and signer fencing. Public roots can correlate
participants. Full replay exposes the underlying histories to all recipients.
Never export private material to fix availability.

Proceed only to a disposable test. Reject operational integration until
distinct administrators, authenticated transport, rolling custody, spending
review, repeated selection lifecycle, measured capacity and independent
execution-to-selection binding have their own qualification.
