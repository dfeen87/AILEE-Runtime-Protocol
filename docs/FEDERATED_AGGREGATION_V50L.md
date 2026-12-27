# 50L: bounded robust aggregation for federated anchor intelligence

## Mathematical contract

Every input is reconstructed by the owning 50K signature-admission gate
from the independently pinned roster and entire selected round history.
The terminal admission-state pin, exact baseline coefficient-model hash,
and exact aggregation-policy pin are receiver-selected. No cached admit
report can authorize aggregation.

Let N be the enrolled capacity, n the number of distinct admitted operators,
and f the policy's **assumed**, not verified, adversarial-operator bound.
Require n >= max(enrollment minimum, policy minimum, 3f+1, N-f). The
3f+1 rule is a conservative local coverage requirement, not a claim that
this module implements Byzantine consensus. Each admitted operator contributes
one vector, independent of claimed training sample count.

For each coordinate, sort x_0 <= ... <= x_(n-1):
- m = x_floor((n-1)/2), the lower median, with no floating-point division.
- central interval = [x_f, x_(n-1-f)], span = high - low.
- abstain if any span exceeds the independent policy cap.

Conditional property: with n > 2f and at most f arbitrary vectors, the
median in every coordinate lies between the minimum and maximum honest
value in that coordinate. Proof: at most f coordinates can be smaller
than the honest minimum, and at most f larger than the honest maximum.
The chosen order statistic has at least f positions on both sides.
This is a coordinate range bound, not an estimate of true gradient,
convergence, prediction accuracy, or multidimensional proximity.

Require at least n-f **whole vectors** within the policy L-infinity
radius of m, not merely separate coordinate agreement. Coverage does not
identify malicious operators. A valid jointly supported vector can still
be biased or derived from correlated dishonest data. These diagnostic
requirements intentionally abstain on many legitimate heterogeneous
cohorts rather than overstate robustness.

For fixed-point baseline weights w, propose w' = w + m only if:
- max(abs(m_j)) <= component movement cap;
- sum(abs(m_j)) <= total movement cap;
- max(abs(w'_j)) <= coefficient cap;
- sum(abs(w'_j)) <= model norm cap;
- m is not the zero vector.

Excessive values cause an explicit hold rather than silent projection.
All arithmetic is exact integer arithmetic in the 50K fixed-point
coordinate schema (scale 1,000,000). The proposed canonical model binds
its baseline, exact originating round, replayed admission-state hash, and
aggregation policy. Reconstruct from original signed inputs to verify a
proposal; mere digest re-pinning is not sufficient. Candidate model
generation is not a runtime activation or a globally agreed checkpoint.

Median/trimmed-mean distributed optimization is established in the
literature: [Yin et al., ICML 2018](https://proceedings.mlr.press/v80/yin18a.html).
Our narrow order-statistic invariant and additional hold rules are tested
here; the paper's statistical or convergence guarantees are not claimed
for this different qualification profile.

## Qualification

Run `python -m pytest pilots/mainnet/tests/test_federated_aggregation.py`
and `python -m pilots.mainnet.tests.qualify_federated_aggregation`.
The isolated socketpair gate uses five synthetic signing worker processes:
four values 10, 11, 12, 13 and one bounded extreme value 1000 for each
coordinate. Four honest-profile participants claim one sample each;
the extreme participant claims 100 samples. Sample-weighted averaging
would produce 100046/104 (~962), while our median is exactly 12 with
four whole-vector supporters. With only three contributions, 50K can
still admit the round, but 50L abstains on cohort coverage. Exact replay
and reordered inputs reproduce the same proposal digest.

Negative tests exercise invalid signatures and pins, baseline swap,
re-signing, stale state, impossible policies, even-sized lower median,
coordinated coordinate disagreement, dropout, sample-claim inflation,
whole-vector support, movement/model bounds, and no-op generation churn.
An exhaustive small-value scenario checks the conditional honest interval.

## Limits and next step

No real independent node administration, honest data, arbitrary-fault
tolerance, quorum agreement, privacy, predictive improvement, production
model activation or Bitcoin transaction authority is proven. A malicious
majority or shared data source can defeat the learning assumptions;
receiver-retained pins and the deterministic 50I policy remain mandatory.

50M must define an exact normalized feature/label contract, compare
unchanged 50I, single-source learning and federated learning using identical
preselected decision times, quote information and risk bounds, and retain
a reproducible train/test split with no future data in features. First
qualify in shadow mode. Compare modeled fee efficiency and risk without
claiming actual miner inclusion or automatic spending. If there is no
reliable improvement, leave the adaptive deterministic baseline unchanged.
