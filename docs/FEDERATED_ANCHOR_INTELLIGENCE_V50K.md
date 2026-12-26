# V50 Part III: governed federated anchor intelligence

## 50K admission contract

50K establishes an evidence-only, transport-independent learning admission
boundary. 50I remains unchanged. A fixed synthetic cohort and its distinct
registrar/coordinator/learning keys are independently pinned before a round.
The registrar signs the full roster; each member signs its consent to that
exact roster. An independently selected exclusion inventory prevents reusing
known existing node, administrator, registrar or peer-exchange role keys.
The qualification fixture excludes all eight 50C and 50F keys. This proves
declared key separation, not separate physical control or Sybil resistance.

The independently pinned coordinator-signed round commits to the roster,
prior state hash, ordinal, nonce, baseline-model hash, fixed feature contract,
training interval, issue/close interval, and update/sample bounds. Round
admission uses the caller's selected close-time policy, not a claimed current
wall clock from a peer. Training intervals cannot overlap the prior admitted
round; a signed window is still only a claim, not proof of unique raw data.

Each update is a domain-separated, canonical low-S P-256 signature over its
operator ID, exact round hash, monotonic operator sequence, prior body digest,
claimed sample count, issue time and six fixed-point coefficient deltas.
Booleans, floats, unknown fields, duplicate submissions, invalid signatures,
expired rounds, replayed sequences, model substitution, and excessive deltas
are refused. Every contribution has one operator weight regardless of claimed
samples. An aggregate must never treat a signed sample claim as verified data.

Admission is all-or-nothing with a minimum cohort threshold; 3 of 5 in the
qualification is not a general Byzantine quorum guarantee. The deterministic
receipt orders accepted operator IDs and commits to signed **body** digests
rather than randomized signature representations. Exact envelope hashes
remain in the audit result; re-signing identical facts cannot fork semantic
state. A conflicting valid signed body from the same operator in the same
round/cursor is explicit equivocation evidence, not proof of global misconduct.

The pure gate does not mutate local state. It validates a receiver-retained
prior state hash, produces an append-only receipt head and next state, and
supports full bounded replay from the pinned genesis roster to an independently
retained terminal state hash. Durable compare-and-swap storage, recovery and
distributed agreement over conflicting coordinator proposals are not proven;
an adversary controlling all receiver pins can select a different history.
No claim of autonomous non-equivocation or independently administered nodes.

## Local networking qualification

`python -m pytest pilots/mainnet/tests/test_federation.py` checks admission,
strict types, scope, replay, quorum, signature re-randomization, excluded
roles and bounded packet framing. `python -m pilots.mainnet.tests.qualify_federation`
uses three local child processes communicating signed updates through bounded
socketpairs. Five synthetic members are enrolled, three distinct update
signatures admitted, and the state is replayed from the exact roster.
It does not open public listeners or exchange real operator data.

## 50L and 50M boundaries

50L should reconstruct the owning 50K admission gate from original evidence
before any aggregation, use equal operator weight and bounded robust
aggregation, and explicitly record uncertainty, cohort coverage and poisoning
limits. A malicious majority and genuinely correlated clients are not solved
by signed messages alone.

50M should compare unchanged deterministic 50I, a single-node forecaster and
a federated forecaster on identical decision-time inputs and risk constraints.
Only the third-versus-second comparison tests the incremental value of
federation. Verify historical fee units/coverage, preserve sub-sat precision,
freeze decision times in advance, and avoid future information leaking into
forecast features. Multiple clients reading the same feed are a control, not
independent signals. Begin in shadow mode; use no wallets, transactions or
runtime mutation. Lack of a fresh qualified model must preserve 50I behavior.

50K verifies signatures and structural admission, not training truth, a
model's predictive value, real independent administration, settlement,
execution authority, fee savings, or privacy guarantees. No raw history is
requested by the update schema, but parameter updates can still leak data;
this is not differential privacy or secure aggregation.
