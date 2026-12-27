# 50M: causal historical learning and guarded shadow test-drive

## Modeling contract

V50M introduces a narrow fixed-point local regression learner and independent
shadow comparison. It never replaces the current 50I recommendation, creates
a transaction or mutates the native runtime. Model evidence is fully replayed
through 50L and 50K from original signed round material. Invalid, unavailable,
future-dated or stale model/feature evidence returns the unmodified 50I
recommendation. A current fee cap, connectivity hold, retained selection and
urgency bound cannot be overridden by the shadow comparison.

The evaluation profile explicitly uses the intercept, current quote and
30-minute quote trend. All values are scaled by 1,000,000; fee normalization
is 20,000 milli-satoshis/vByte. Missing mempool-pressure, confirmation-delay
and outage features are zeroed **as unavailable**, not inferred. A separately
selected evaluation-profile hash prevents silently selecting another
normalization, but does not establish that arbitrary externally signed
operators trained with it.

A local training example contains two input quotes with observation times
no later than their predetermined decision cutoffs, and the p50 fee of the
first archived height observation in the next fixed 30-minute horizon.
Only labels already observed by the local training cutoff are permitted.
A batch gradient step with learning rate 1/2 uses exact integer arithmetic:

    y_q = fee_msat_vb * 1,000,000 / 20,000
    prediction_q = truncate(sum(w_j * x_j) / 1,000,000)
    delta_j = -truncate(sum((prediction_q - y_q) * x_j) / (2 * n * 1,000,000))

The local round caps each delta, then 50L independently decides whether the
signed vectors support a bounded proposal. Forecast outputs are clamped to
the defined normalized rate range. The test-drive intentionally does not
claim arbitrary real operator training honesty, convergence or privacy.

For shadow scheduling, use the exact existing 50I target, adjust hypothetically
by current actual quoted fee / predicted fee and bound the adjustment to a
factor of 1/2 to 2 and the original absolute interval bounds. The current
quote still governs the fee/risk check. A risk-due baseline decision cannot
be postponed. Neither the shadow recommendation nor a model digest is
operational authorization.

## Historical excerpt and leakage controls

Source: [Block's Augur fee benchmark archive](https://github.com/block/bitcoin-augur-benchmarking).
The source's published fee unit is sat/kB, numerically equivalent to milli-sat/vByte.
This evaluation does **not** use the stock backtest or its fee floor. Only two
bounded HTTPS ranges of the source ZIP are required:

- `block-range`: bytes 0–2200260; SHA-256
  `1de3caeba48737acee643eb22240336ab2daa24a2711b1ad2f5f3f09c19dccb7`.
  Verify complete member CRC and decompressed length.
- `provider-range`: bytes 2200202–4297353; SHA-256
  `10a0c3e1e0656967567ce1495406bc61def29a7f6549f52082d6933e074ea90e`.
  This is an exact compressed **prefix**, not a CRC-verified full member.
- ETag `efe875f68071b0b9650ec1dfd80c1cb4-10`. No raw third-party archive
  is tracked or required by the regular offline unit tests.

The bounded excerpt covers four provider streams: Augur, WhatTheFee,
Blockstream and Bitcoiner.Live. Use their 3-block/30-minute quoted rate
as a historical **proxy** for 50I's live hour-fee input. The archive does not
provide actual 50I quotes or proof of miner inclusion. Observe quotes at
fixed UTC half-hour boundaries with at most 10 minutes of lag, not relative
to future block arrival. Use the next observed block's p50 only as a later
label, deduplicating archive height observations by first appearance. A
future label cannot change a scheduling decision. Missing quotes continue
to accumulate modeled backlog and risk rather than using a favorable
forward-filled quote.

## Actual historical qualification, corrected held-out interval

Training: Jan 1–2, 2025 UTC, eight nonoverlapping six-hour windows, 91
selected labeled examples per source, 364 source-example observations total
(not 364 independent block outcomes). Four actual local worker processes
per round perform local gradient training and send signed updates over
bounded socketpairs. All eight rounds produced bounded shadow proposals.
The five-member synthetic enrollment had one inactive member; no real
separate administration or independent signals are attested.

Evaluation: Jan 3, 00:30–15:30 UTC. The first decision is after final
round close at 00:01, deliberately excluding midnight to avoid look-ahead.
31 common decision windows, 30 later observed labels. Identical quote
inputs, feature profile, risk limits, estimated 200-vByte transaction and
checkpoint simulation for all methods. All weights were frozen before the
holdout window. The learned models are not retrained on the holdout.

| Metric | Deterministic 50I proxy | Single-node learner | Federated learner |
|---|---:|---:|---:|
| Decision windows | 31 | 31 | 31 |
| Sum absolute forecast error, milli-sat/vByte (30 labels) | 26,688 | 26,021 | 26,023 |
| Modeled fee, sats | 1,214 | 1,214 | 1,214 |
| Modeled anchors | 2 | 2 | 2 |
| Covered checkpoints | 24 | 24 | 24 |
| Pending checkpoints at end | 7 | 7 | 7 |
| Maximum pending age, logical ticks | 550 | 550 | 550 |
| Risk-breach decision steps | 0 | 0 | 0 |

The federated forecast improves baseline absolute error by 2.49% in this
narrow holdout, but is slightly worse than the single-source learner with
identical modeled fee/coverage, so the promotion criterion is **false**.
No claim of federated incremental predictive value or fee savings.
The live read-only check separately rejected the year-old model and retained
the unchanged 50I recommendation. Both test-drive and abstention worked.

The repeated-anchor scheduling comparison is hypothetical immediate selection
retirement, not production implementation or real settlement. Pending counts
must remain visible: do not prefer a smaller total fee when coverage differs.

## Reproduce

Local offline: `python -m pytest pilots/mainnet/tests/test_federated_shadow.py pilots/mainnet/tests/test_historical_fee_replay.py`.
For historical gate, obtain the two exact byte ranges above from the
documented archive URL with bounded Range GETs, store as `block-range` and
`provider-range`, and run
`python -m pilots.mainnet.tests.qualify_federated_shadow --archive-dir <directory>`.
The gate validates each hash, reads only bounded compressed/decompressed
members, generates synthetic signatures and qualifies the historical model.
With `V50_CONTINUITY_CLOCK`, it also runs a live read-only fee query and
native simulated heartbeat fallback. The old historical model must not
be applied operationally. Signature and model-evidence digests may vary
with randomized ECDSA signatures; numeric results are reproducible.

Further work: broader disjoint time windows and genuine operator-local
signals, confidence calibration, adaptive training evaluation, durable
federation-state fencing, and independent operator administration. Keep
the deterministic 50I policy as the release authority; 50M remains a
shadow qualification feature.
