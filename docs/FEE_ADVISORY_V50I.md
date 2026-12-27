# V50I: fee-aware adaptive anchoring advisory

V50I makes price a scheduling input, not a heartbeat dependency or authority
to spend. The public endpoint is [Mempool's precise recommendation API](https://mempool.space/docs/api/rest).
Its estimate is not a consensus fact, a fee guarantee, or independent provider
attestation. A hard-bounded worker performs one fixed HTTPS GET, refuses redirects,
oversized and malformed responses, and returns no stale positive fallback.
The canonical quote preserves the raw response hash, source, nonce and observed
local time. An independent caller supplies the expected quote/policy hashes,
time, native samples and continuity scope for replay.

## Optimization curve

All rates are integer millisatoshis per vByte. For checkpoint count N and quote F:

    W = clamp(W_min, W_max, ceil(W_base * F / (F_ref * (1 + floor(N / N_risk)))))
    estimated_fee_sats = ceil(F * estimated_vbytes / 1000)

Use the greater of the provider's hour and minimum estimates. With fixed N,
W is nondecreasing in price; with fixed price, W is nonincreasing in N.
The oldest local checkpoint's tick age and checkpoint count provide separate
urgency bounds. The rate cap and absolute fee cap cannot be overridden by risk.
If a risk bound is reached without a valid affordable quote, raise the risk flag
with a hold result; do not send a transaction.

Only healthy, connected sampled continuity with nonempty unselected evidence
can recommend selecting the latest cumulative root. The candidate exposes one
32-byte commitment slot, not a transaction or its actual vSize. The supplied
vSize is an estimate and the full funding/output/fee overhead remains external.
Already selected roots are immutable: report hold rather than manufacture a
second candidate, including after an outage. Recurring selection retirement and
authorization remain separate work; this phase does not claim automated cadence.

The local checkpoint count per estimated vByte is a rational density metric,
not independently verified executed work. The report explicitly leaves the
independently verified execution count unknown. A later capacity demonstration
must count only fully replayed evidence per operator, not raw events or bytes.
No Bitcoin consensus changes, mainnet spending, fee revenue prediction, miner
guarantee, production qualification, or heartbeat liveness claim.

## Qualification

`python -m pytest pilots/mainnet/tests/test_fee_policy.py` exercises monotonic
curves, exact decimal ingestion, cap/urgency priority, fresh nonce and pin
checks, no-op on invalid/timeout quotes and immutable selection. With the
phase-pinned `V50_CONTINUITY_CLOCK`, run
`python -m pilots.mainnet.tests.qualify_fee_policy` for the live public estimate
against actual simulated native samples and controlled low/high quote cases.
Unavailability is reported as a blocked live quote, not converted to a fake rate.

The final integration regression uses an actual persisted simulated native
runtime. The adviser has no side effects: at a low price it proposes the exact
latest root; at a higher price it defers. The separate explicit native
selection command, using the independently retained snapshot CAS pin, selects
that precise root and rejects a replay of the prior snapshot pin. This is
operator-controlled local selection, never permission to sign or broadcast.
