# Phase 41E — CORC mechanization and anchored header evidence

Three deliberately separated qualification tracks support the v41 research
release. They are not proofs of the production implementation or a new
Bitcoin consensus protocol. No deployed observation, policy, source pin,
execution authority or Bitcoin settlement configuration is changed.

## Normative sources

- Don Michael Feeney Jr., *Operational Resilience Under Compound Failures:
  Mathematical Foundations of Verifiable Distributed Computing and
  Telecommunications*, [Zenodo 25393001](https://doi.org/10.5281/zenodo.25393001);
  published PDF `Distributed_Ambient_AI.pdf`, SHA-256
  `1eca7dc5e517425ee35612724ff52b762160a2259c8e402e21202cd821711961`.
  D01/D02 §§5.1.1 and Theorem 5.11; D05 Theorems 5.23 and 5.27;
  D08 Theorem 6.1; D06 §7.2; D14 Theorem 8.3; D09 Theorem 9.3.
- *Mathematical Foundations of Information Containment and Continuity*,
  [Zenodo 25386666](https://doi.org/10.5281/zenodo.25386666), PDF
  `Information Containment and Continuity (V1).pdf`, SHA-256
  `a70a2d2130e88d5f556c256bb783b2f93cefb48acd0b5dde245b6c882a75fc72`;
  §6.3, Definition 6.2, Theorem 6.7, Corollary 6.8 and conjunctive
  dependency closure in §7.2.
- [Phase 40K seven-strata qualification](../../live-observer/research/phase40k/),
  [41A recovery](../../live-observer/research/phase41a/),
  [41C.1 absolute deadlines](../../live-observer/research/phase41c/),
  and [41D supervised native VCP](../../live-observer/research/phase41d/).
  Finite empirical evidence and abstract mathematical results are not
  interchangeable.

## Track 1 — kernel-checked mathematics

Lean **4.37.1** (no Mathlib or external proof-solver dependency), exact
`lean-toolchain` and empty Lake package dependency inventory.
The local build and generated audit cover **70 exported theorem declarations**;
their kernel-reported dependencies are drawn only from Lean's standard
`propext`, `Classical.choice`, and `Quot.sound` axioms. No admitted proof or
custom axiom is allowed. See [axiom inventory](lean/axiom-audit.json).
Individual statements are not seventy distinct scientific discoveries.

| Module | Declared theorem scope |
| --- | --- |
| `UniformQuorum.lean` | Universal natural-number threshold equivalence, arbitrary indexed scenario family with separately attained maxima, pointwise versus uniform n=8 obstruction. |
| `ResidualCutD02.lean` | CORC fixed-reachability blast algebra; exact residual hitting-set feasible sets, cost spectra, attained minima and infeasibility for target and nonempty-target families; D14 equal marginal/unequal joint availability witness and impossibility. |
| `DependencyClosure.lean` | Separate monograph conjunctive least-closed-superset semantics, extensivity/idempotence/monotonicity, explicit emergent combined cascade. |
| `ObsOracleD05.lean` | Deterministic universally safe maximal observation-class oracle, opposite-history HOLD and monotone information refinement. |
| `DriftAndBridgeD06D08.lean` | Stale relative TTL displacement, expired/epoch-drift witnesses, inclusive round deadline exclusion, conditional proof-relation refinement theorem and 41D dual-profile binding/process-success gates. |
| `CertifiedHandoff.lean` | Nonempty compatible successor set, unique representation, old safety, successor viability and causal accessibility. Finite controlled-predecessor strategy equivalence and no finite rank under adversarial stuttering. |
| `ContinuityD09.lean` | Explicit abstract runtime/grant state, fixed environmental guards, grant-specific epoch, durable-spent/armed/receipt/persistence obligations. Inductive at-most-once dispatch and commit, terminal HOLD finality, spent membership, append-only history, first-passage, no dispatch while blocked and certified key rotation. Concrete nonvacuous recovery trace preserves a terminal HOLD after activation of epoch 8. |

The 40K inequality uses **C = max compromised and L = max(c+f)**,
including the disjoint honestly unavailable witnesses; maxima can be
attained by different scenarios. It is not valid to substitute a separate
outage-only maximum for L. For n=8, scenarios (c,f)=(2,0) and (0,3) each
admit a threshold, 6 and 5 respectively, while the family has no uniform
threshold (C+2L=8).

CORC's D01 fixed reachability blast preserves unions; it cannot demonstrate
emergent effects from conjunctive premises. The monograph dependency-rule
model is therefore a separate relation, with a constructive two-trigger
example. D02's targets are fully compromised component sets, not arbitrary
quorum-availability cuts; an honest-intersection or availability application
must supply its corresponding target-family semantics. Equality of feasible
cost spectra is independent of cost choice; an attained natural-number
minimum and infeasibility are formalized. Existence of minima for arbitrary
infinite universes is not asserted.

Model persistence is a set of explicit hypotheses on the transition
relation, not axioms claiming that a filesystem actually implements fsync
semantics. The abstract gate preserves status maps while recovery rewrites
runtime keys, with a certified compatibility predicate tied to its fixed
environment and the exact pending representation. The abstract log is an
append-only list, not a proof of SHA-256 or concrete wire serialization.
The 41D laboratory's combined 41A cross-store recovery/rotation refinement
is still a concrete implementation obligation. For preparation rank,
crash-free stages descend 2→1→0; unrestricted adversarial stuttering has no
finite guaranteed preparation bound under the stated model. The generic
strategy-tree theorem assumes preparation states already encode the
available control-compatible information; it is not a general algorithm for
partially observed optimal control.

The D08 theorem separates perfect proof-relation soundness from semantic
refinement; it does not prove cryptographic primitive hardness. The D05
deterministic maximal safe oracle is quantified over compatible histories,
not a claim that those histories can always be effectively enumerated.
The randomized D05 minimax arithmetic is checked separately in Z3.

## Track 2 — independent Z3 5.5.0 cross-check

[Normalized solver results](z3/independent-results.json) contain **31 checks:
16 UNSAT and 15 SAT**, with a retained SMT-LIB2 file per check and concrete
countermodels for the selected SAT cases. Z3 is never an unchecked oracle in
Lean.

- Unbounded integer arithmetic necessity and constructive sufficiency
  are checked separately, along with the n=8 pointwise/uniform obstruction.
- Symbolic finite D02 cut/hit predicates with arbitrary relation and root
  sets at n=8,12,16; targeted conjunctive root models with b=2,3,4 verify that
  proper subsets do not activate the rule and identify the minimal affected
  witness count **within that specific model**.
- D05 real-valued minimax lower bound and attainment; D06 stale deadline
  witness; D08 relation-vs-semantics witness; D14 equal marginal supports
  with different parallel guarantees.
- Bounded projection of the continuity model uses two abstract grants,
  five key IDs, twelve and sixteen transition horizons, fixed log vector
  and explicit guards. Both base invariant-violation queries are UNSAT.
  Six deliberate mutants produce SAT countermodels: duplicate dispatch
  after cached replay, unblocked crash, clearing spent terminal HOLD on
  rotation, skipping durable receipt barrier, late effect and truncating
  prior log. These are finite falsification checks, not the proof of the
  unbounded Lean model or implementation.

## Track 3 — optional historical header/SPV lab

[Observed historical vectors](spv_adapter/test_vectors/mainnet-source.json),
[replay report](spv_adapter/qualification.json), and exact raw header
[archive](spv_adapter/test_vectors/mainnet-headers-0-32262.bin).

A bounded TLS Electrum read obtained 32,263 raw 80-byte mainnet headers
starting at the fixed Bitcoin genesis hash, ending at height 32262.
Block 32256's reported hash was separately checked against Blockstream and
mempool.space public historical height endpoints. Only one source supplied
the complete raw header window; provider-gate controls are two labels
replaying the same archived bytes, not independent full-chain providers.
The archive comprises 2,581,040 bytes at SHA-256
`fab7806edc2d4482f4cb225a4f90bd11db9d3aee525c76754c31e9f6217c7b77`.

Two independent Python implementations verify every hash, cumulative work,
median-time-past, retarget and linkage from genesis, including the first
nontrivial mainnet retarget at height 32256 (bits `1d00d86a`,
span 1,022,578 s, six subsequent headers in archive). Exact cumulative
work at the historical tip is `0x7e08c5ca4cbe`; its pinned fixture floor is
not a current network security checkpoint.

Reference rules checked against Bitcoin Core v30.2
[pow.cpp](https://github.com/bitcoin/bitcoin/blob/v30.2/src/pow.cpp),
[arith_uint256.cpp](https://github.com/bitcoin/bitcoin/blob/v30.2/src/arith_uint256.cpp),
[chainparams](https://github.com/bitcoin/bitcoin/blob/v30.2/src/kernel/chainparams.cpp),
and [merkle.cpp](https://github.com/bitcoin/bitcoin/blob/v30.2/src/consensus/merkle.cpp).
Mainnet powLimit is the full `00000000ffff...ffff` value, not the
rounded target represented by compact `1d00ffff`. The historical
2,015-interval retarget differs from an erroneous first-index shift by
3 seconds but happens to round to the same compact bits; a separate
synthetic arithmetic witness distinguishes the wrong rule.

A raw pre-SegWit transaction inclusion from block 170 (two transaction
leaves, index 1) verifies against the actual Merkle root, with independent
two-leaf root reconstruction. The supplied transaction count is pinned
metadata, not authenticated by the header alone. A restrictive legacy
parser excludes short/64-byte ambiguity and SegWit encodings; it does not
claim general transaction validity. Legal duplicated odd-width padding
is distinguished from equal real siblings.

Eighteen header/Merkle/transaction mutations fail closed and five provider
evidence/freshness/depth/work controls hold. A distinct synthetic easy-PoW
profile demonstrates that a shorter, higher-work chain outranks a longer,
lower-work chain, and that competing forks within the declared depth hold.
Synthetic forks are not mainnet blocks. All result objects preserve the
header-only network scope and false full-node/settlement/execution flags.
An adapter validating headers and inclusion cannot establish UTXO validity,
absence of withholding, mainnet consensus finality or authority. The
historical clock supplied by the archive is not live current-tip freshness.
No network calls are performed by the reproduction test.

## Reproduce

With checksum-verified Lean 4.37.1 on PATH, Z3 Python 5.5.0, and Python 3:

```sh
cd formal/41e/lean
lake build
python3 check_axioms.py > /tmp/41e-axioms.json
cmp /tmp/41e-axioms.json axiom-audit.json
cd ../z3
python3 qualify.py --check
python3 replay_archived.py
cd ../spv_adapter
python3 qualify.py --check
```

The hosted formal workflow verifies official tool release digests, rebuilds
the Lean modules, audits all exported theorems, reproduces every SMT verdict
and independently replays the pinned historical binary archive. Only the
separate author-authorized promotion workflow can publish public site files.
