# V50A — Test-first mainnet chain-view contract

## Direction

V50 is deliberately two parts:

1. Demonstrate independently verifiable execution evidence, authority,
   continuity, and externally anchored checkpoint ordering across operators.
2. Integrate the qualified contract in the operating AILEE protocol:
   off-chain heartbeat → governed execution → evidence → external checkpoint
   → independently verifiable observation and reconciliation.

This first increment is only the read-only chain-view foundation. It makes
no Bitcoin transaction, changes no deployed configuration, claims no live
mainnet observation, and modifies no released runtime, verifier, SDK, frozen
specifications, or historical qualification artifacts.

## Executable invariants

Design the test oracle before implementation. The first local revision is
intentionally RED: 36 acceptance/refusal cases encode the expected contract,
including a positive oracle using genuine historical Bitcoin mainnet headers
from the existing, frozen 41E archive. No new external credentials or chain
data were supplied; the two public observation records used in the tests are
synthetic archive replay reports, **not separately administered live nodes**.

The second revision implements the contract. A hardening pass found an
unreported retarget boundary when the first header is an adjustment height;
the new test reproduced it before correction. The final suite has 39 cases.

| Invariant | Required behavior |
| --- | --- |
| Scope | Closed canonical JSON records, Bitcoin mainnet genesis, fixed versions |
| Trust | Distinct verifier-selected source labels and separately retained SHA-256 pins; neither report sets policy |
| Challenge | Both reports bind to the same independently selected nonzero 32-byte nonce |
| Time policy | Strict verifier-selected clock, report age 1–300 seconds maximum, no future report; independent timestamp exchange still unproven |
| Hold | Missing, stale, disagreeing, malformed, replayed-challenge, or incorrectly pinned evidence refuses |
| Height | Independently selected height floor; bounded window height matches agreeing reports |
| Bitcoin evidence | 12–256 exact 80-byte headers, valid mainnet compact targets and PoW, linked suffix, available median-time-past, unchanged difficulty outside retarget boundaries |
| Retarget | Report every unrecomputed adjustment boundary, including at window start. A 256-header suffix cannot recompute a complete 2016-block adjustment |
| Binding | Last computed header hash equals the common pinned tip; report segment work (not global cumulative chainwork) |
| Authority | Reject with no positive verdict; success explicitly does not authorize execution, signing, settlement, live freshness, global non-equivocation, or independent administration |

The pinned validating-node reports supply the chain-view and height context.
Neither a truncated header segment nor labels can prove full Bitcoin
consensus, chain selection, independence, eclipse resistance, or fresh live
observation. The timestamp policy is a check of supplied data against a
verifier-selected clock, not cryptographic evidence of observation time.

## Historical qualification

The actual mainnet archive is already committed in
`formal/41e/spv_adapter/test_vectors/mainnet-headers-0-32262.bin`.
The test pins the complete archive SHA-256 and then the exact 16-header
suffix at heights 32247–32262. Expected results are fixed independently
of the new implementation:

- Tip height 32262, hash
  `00000000ac0ed7590ab09965d1f477df5588485944aee4797c13ef2b09f62089`.
- 16 valid headers, five available median-time-past checks.
- Segment work `0x1147d2cec7`.
- Unrecomputed historical retarget at height 32256.
- Refuse valid header evidence if both pinned observations assert a different
  tip. Reject unknown schemas, malformed hexadecimal and proof-of-work,
  regtest targets, wrong challenges, unequal views, age/height violations,
  duplicate JSON keys, oversized input, or missing evidence.

Run from repository root:

```sh
python -m pytest -q pilots/mainnet/tests
python -m pilots.mainnet.chain_view --help
```

The standalone CLI accepts only local bounded regular-file evidence.
For actual use, select two separately administered validating-node channels,
issue the same fresh challenge under verifier control, and retain each report
digest independently of the supplied files. Obtain the exact header suffix.
Do not treat digests copied from a publisher as independent trust.

```sh
python -m pilots.mainnet.chain_view \
  --header-window ./window.json \
  --a-observation ./a.json --a-source operator-a --a-sha256 "$A_PIN" \
  --b-observation ./b.json --b-source operator-b --b-sha256 "$B_PIN" \
  --request-nonce "$NONCE" --now "$VERIFIER_TIME" \
  --max-age 60 --minimum-tip-height "$MINIMUM_HEIGHT"
```

The JSON result is a **conditional view**, never a settlement verdict.
A refusal exits nonzero and emits only a structured error on stderr.

## Next gates

- **50B:** Independently authenticated, read-only live mainnet observation
  with liveness/failure domains and coherent snapshot acquisition. No wallet,
  signing or broadcast capability in an observer. Continue local heartbeat
  during observation outage; unavailable/conflicting views never settle.
- **50C:** Bind exact approved execution-history/authority/continuity
  commitments to actual Bitcoin inclusion evidence under the independently
  selected view. Mainnet transaction creation/spending requires separate
  operator authorization.
- **50D:** Append-only observation and retained-checkpoint journal with
  explicit reorganization detection, conservative holds on incomplete
  evidence, and selective requalification without rewriting histories.
- **50E:** Distinct operator identities, keys, administrative and recovery
  domains, independent verification and failure injection. Loopback/synthetic
  keys cannot qualify genuine independence.
- **50F:** Full evidence-driven demonstration, then separately integrate
  only qualified contracts into the actual runtime. Keep heartbeat and
  settlement claims distinct; test fail-closed restart/reconciliation first.

No v50 version bump, push, PR, deployment or release has occurred.
