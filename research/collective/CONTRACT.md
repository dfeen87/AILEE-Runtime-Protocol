# Optional research contract · collective-lab/1

This is a detached experiment with no runtime or verifier registration.
All disputed fields fail closed. A verifier works from its own retained policy.

1. Native time is ordered by scope, tick, epoch, checkpoint and cumulative
   digest. It never consumes a peer result. Keep ticking during missing,
   expired or contradictory external evidence. Observe Bitcoin separately
   by network, block hash, height, ancestry, segment work and depth
   (tip minus active anchor height plus one). A block is no elapsed-time
   guarantee. A missing or stale view blocks qualification, a fresh view
   alone proves no inclusion, and positive displacement orphans only that
   proof. Preserve every prior observation. Recheck after rollback.
2. One preselected cohort of 1–4 (one is control), one generation, one
   unretired selection per identity, one request sequence per retained
   cursor. Canonical bytes use chain_view.canonical. Pin ordered ASCII IDs,
   distinct scoped histories, compressed P-256 public keys, generation,
   previous cursor, sample and snapshot digests outside the proposal.
   Check the full simulated native prefix using observatory.inspect_sample,
   healthy connected persisted selection at the current end and exact
   authenticated body. A signed scoped native checkpoint (scope, ordinal,
   checkpoint digest) counts once within this round, including after restart.
   It does not demonstrate independent execution. Count no witness copies,
   provisional rows, pending tail, duplicates or replacement transactions.
3. Prefix each hash and signature with ASCII collective-lab/1/<role> and
   NUL. Hash canonical JSON with SHA-256. Leaves bind position and signed
   body, never the variable signature. Sort by pinned identity, pad to the
   next power of two with position-bound empty leaves, hash ordered child
   pairs. Bind count, root, policy, round and network in the final manifest.
   Require the exact indexed bottom-up sibling path per participant and
   complete independently replayed evidence. Never trust a coordinator
   count, supplied key, reported verdict or membership proof alone.
   No cross-call or cross-verifier reuse. Bound native bytes to 256 KiB per
   sample, metadata to 64 KiB and each control object to 8 KiB.
4. Every member consents separately to this exact digest, roster, modeled
   fee/rate, ceiling, nonce, simulated candidate, view, expiry and fence.
   An untrusted assembler has no authority. The local submitter model can
   reserve a one-use slot exclusively before writing a local receipt.
   Interruptions leave either unused, held or recorded. Never retry from
   ambiguity. Check deadlines and generation again before recording. Any
   changed content requires fresh approvals. A different txid with the same
   digest may have distinct proof evidence. It inherits no fee or spending
   authority. The lab performs no signing of Bitcoin transactions or send.
5. No waiting solely for economy after the oldest member is due. Compare
   at identical workload, eligibility, fee rate and confirmation floor (3).
   One pending slot per identity, oldest first, canonical tie-break, at
   most four per cohort. Overflow refuses. At a deadline with one ready,
   propose solo under fresh consent or hold. Unavailable or over-budget
   evidence cannot extend a cap. Report breaches even during outage.
   For the separate queue model use a maximum voluntary wait of 3 logical
   steps, hard age 6 steps and 8 outstanding records/member. Logical steps
   in this model have no exchange rate to seconds, blocks or native ticks.
6. F(v,r) = ceil(v × r / 1000) sat for r in msat/vB. With K distinct
   replayed records compare F(Vb,r)/K with sum F(Vi,r)/K. Undefined for
   K=0. For additional cost C in sat-equivalent, require sum F(Vi,r)
   greater than F(Vb,r)+C. With equal V, minimum beneficial N is
   floor((F(Vb,r)+C)/F(V,r))+1, at least two. Quote only a voluntary
   equal-per-unique-member split with deterministic remainder in ID order.
   No charge or transfer. Report all work, refusal, wait and byte costs.
   Changing fee, funding, inclusion, availability or risk invalidates a
   simple percentage comparison.

## Test gates before a positive result

Exercise independent local configurations, actual CLI restart, outage,
late selection, strict membership and signed replay, duplicate, malformed,
stale and oversized input, withheld data, fee and generation fences, process
death around reserve and recording, honest divergence versus double signing,
selective orphan/requalification, and blocked overload. Use the existing
Bitcoin evidence replay for real proof semantics. Keep this separate from
any modeled candidate. Record p50/p95, CPU, proof and retained bytes,
fanout, duplicate work, price shock and prolonged outage. A sustained
partition has no finite worst-case time to on-chain inclusion.

### Fence refinement after the first implementation

The synthetic submitter receives a trusted local context twice. Require a
nonregressing time, a view at most two model clock units old, matching view
and generation, a nonregressing upper bound on native tick deltas and one
nondecreasing additional checkpoint count per member. Check each retained
age and count limit including the unselected tail. A missing tail blocks
recording. Exact terms include a provisioned directory identity. A single
trusted retained directory must outlive the experiment. Status is a local
file observation only, never a fresh verification or transferable receipt.

### Denominator refinement after inspecting actual native bytes

The native simulator repeats checkpoint content across scopes. Track both
R, unique signed scope/ordinal bindings, and K, the union of normalized
(local_state_root, local_anchor_commitment) pairs inside replayed prefixes.
Use K for conservative per-payload accounting and R only for scoped density
and the explicitly hypothetical disjoint-work comparator. Neither is a count
of independently verified executions or confirmed Bitcoin records. Matching
payloads do not make one operator's signature stand for another's. The slot
never retires and does not credit a second round. Cross-round incremental
accounting would require a separately retained set of previously qualified
record identifiers.
