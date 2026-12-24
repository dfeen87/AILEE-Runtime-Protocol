# Phase 40K — Strata-aware hybrid witness quorum admission

**Scope: OFFLINE_DECLARED_STRATA_HYBRID_WITNESS_QUORUM_ONLY.** This is
an isolated, finite evidence-admission research model over synthetic
declared topology and real fixture hybrid signatures. It does not establish
independently administered physical witnesses, global consensus,
deployment assurance, Bitcoin settlement, VCP dispatch or external
execution authority. The 40A live experiment is untouched.

## Exact mathematical contract

Source: pinned [Phase 39D mathematical analysis](../../../docs/v39/MATHEMATICAL_ANALYSIS_V39.md)
and frozen 40J hybrid COSE qualification. The prior 39D model is a
bipartite hypergraph with seven root strata: ADMINISTRATOR,
SIGNING_SYSTEM, KEY_STORE, INFRASTRUCTURE, RECOVERY_AUTHORITY,
POLICY_CONTROL, CRYPTO_MATH. Each witness must declare at least one
root per stratum. A canonical root ID is namespaced by stratum;
an actual common cause that crosses roles must be explicitly modeled
as a shared root or applicable directed mathematical reduction, not
inferred from a matching vendor string or hidden by a naming convention.

Witness IDs, raw Ed25519 and ML-DSA-65 public keys are unique. Distinct
keys do not imply distinct trust roots. Given declared admissible root
set R, prior faults F and additional-root budget B, enumerate every
subset X of eligible roots not already in F, of size at most B.
Take directed CRYPTO_MATH closure cl(F union X). Under the conservative
OR-incidence model, every witness whose root set intersects that
closure is potentially compromised. The seven-strata topology,
budget (0–2), availability, epoch, expiry and configured thresholds
are supplied independently of the vote bundle and bound by each
signed configuration digest. Unknown dependency surfaces fail closed;
missing strata, malformed roots and duplicate raw keys reject config
validation. The shared hybrid mathematical assumption is explicitly
*excluded* from the eligible-fault set in a baseline and included
in a dedicated compromise counterexample. This model does not infer
that a classical-only primitive failure breaks conjunction; its
CRYPTO_MATH roots denote complete modeled forgery/compromise causes.

For a specific admissible fault set U, let c(U) be compromised witnesses
and f(U) honest unavailable witnesses (so disjoint).
For the fixed roster n and threshold q, the three necessary modeled
conditions are:

- exclusion: c(U) < q;
- withholding/outage liveness: q + c(U) + f(U) <= n;
- honest quorum intersection: n + c(U) < 2q.

For an individual partition there exists an integer q exactly when
3c + 2f < n, with q* = n-c-f, as in Phase 39D. A fixed policy must
instead satisfy **every** admissible partition using the *same* q:

    C = max_U c(U)
    L = max_U (c(U) + f(U))
    q_min = max(C+1, floor((n+C)/2)+1)
    q_max = n-L

Existence of a common integer threshold is q_min <= q_max, equivalently
C + 2L < n (under the admitted finite model, C <= n).
The independent Python oracle searches all q in [1,n] rather than
only relying on the closed form.

**New bounded counterexample:** n=8 and two offline witnesses.
One root compromise reaches both offline witnesses (c=2, f=0,
score 6); a different root reaches an available witness (c=1,
f=2, score 7). Each partition separately has a feasible threshold
because its score is below 8. Yet C=2 and L=3, hence q_min=6
and q_max=5: no common q can preserve both guarantees. Admission
holds despite six valid available hybrid signatures. This is a
uniform-policy quantifier distinction, not a refutation of Phase
39D's pointwise theorem.

## Additional exact diagnostics and runtime requirements

Compute exact maximum independent sets (MIS) over declared direct
overlap and over eligible single-root blast overlap. The second is
an additional configurable minimum-diverse-votes gate, not a replacement
of n by MIS in the original inequality. A shared root is nontransitive:
A overlaps B, B overlaps C, but A and C may remain eligible-root
independent. Node enumerates bitmasks, Python enumerates combinations.
Per-stratum distinct-root counts and maximal single-root coverage are
reported separately. A non-adversarial common hybrid mathematical
assumption collapses all-root-disjoint MIS but is explicitly excluded
from the eligible-root MIS; this is conditional, not real independence.
No C2SP policy encoding or compatibility is claimed.

The static structural audit precedes any qualification decision;
the lab also verifies available hybrid signatures in unsafe cases to
show why cryptographic quorum alone is insufficient. The fixed q,
exact diverse-vote minimum, unique valid available votes, current
epoch, exact frozen source checkpoint, and logical expiry must *all*
pass. Hybrid vote profiles reuse the 40J COSE pair verifier; each vote
binds the policy digest, witness ID, checkpoint, source and epoch.
A changed or revealed common dependency changes the config hash, so
old votes cannot be pooled against the new graph. Undeclared hidden
roots cannot be detected from signatures alone; actual independent
root provisioning and verification remain research obligations.

## Observed results

| Experiment | Observed |
|---|---:|
| Synthetic declared-topology cases | 16 |
| Conditionally qualified local checkpoint evidence | 5 |
| Structural, uncertainty, diversity or insufficient-vote holds | 11 |
| Malformed/config/context/hybrid vote negative attempts | 16 rejected |
| Exact root-fault set evaluations (16 cases plus split-view) | 2,221 |
| Fixed-partition arithmetic equivalence checks (n=1–10) | 285 |
| Archived hybrid votes independently verified (case, split-view, and negative-context controls) | 102 pairs |
| Split-view conflicting signed quorums | 2, rejected within model |

The actual two split-view signature sets of five witnesses overlap
at w0/w1; a shared administrator root covers their entire intersection.
Although every vote pair cryptographically verifies against its own
reference, q=5 is not an honest-intersection threshold for n=8,
C=2. The alternative checkpoint is a modeled conflicting payload
and never admitted as the pinned source checkpoint. Other controls:
all role roots present; nontransitive A–B–C overlap MIS=2 among the
three; namespace collision distinguished; shared checkpoint/backup
infrastructure and common hybrid math failure both held; directional
math reduction and prior compromise; strict threshold equality,
q too low/high; duplicate key/ID, unavailable signer, stripped PQ
half, wrong checkpoint/epoch, expired vote, revised registry.

**All 102 pairs are fixture signatures over synthetic entities, not
102 independent real witnesses.** No signed vote establishes execution
authority. Root budgets and correctness are conditional on the exact
declared static OR-incidence model and honest non-equivocation,
authenticated key binding, independently retained checkpoints, and
correct local enforcement. Compromised and honest unavailable witnesses
must be disjoint in the inequality; actual deployment trust cannot be
derived from an incomplete declaration. Neither proof counts nor
signature counts are pooled with earlier phases.

## Reproduction

Build the existing locked Phase 40J Rust helper and isolated verifier
environment (see [40J](../phase40j/README.md)), then:

```sh
export AILEE_MLDSA_BIN=/tmp/ailee-40j-rust/debug/ailee-phase40j-pq-lab
node qualify.mjs --check
/tmp/ailee-40j-venv/bin/python verify.py > /tmp/ailee-40k-independent.json
cmp /tmp/ailee-40k-independent.json independent-replay.json
```

Independent Python reconstructs every configuration, direct fault-set
and fixed-quorum search, raw-key validation, proof of pair-signature
validity, and case outcomes; it independently reexecutes all 16 negative
admission cases. It imports only the independent Python 40J verifier,
never the Node quorum or Rust generation code. Exact signed fixtures
and reports remain frozen for replay.
