# ailee-verify 1.7.0 — Native custody recovery-transition evidence

## Scope and compatibility

Extends merged Runtime Protocol v51.0.0 and verifier 1.6.0
(`3469aefc58e920aed63bba981fd2dbfd7dbec511`). The new command
`verify-custody-transitions` independently reconstructs a **closed first-import
recovery trace** from exact v48 state bytes. It is not a general validator
for every scheduler transition and never accepts a partial trace.

No runtime, Wire Spec v1, frozen conformance vectors, operational verifier
pins, existing CLI outputs or dependency versions are changed. This additive
profile is separate from the existing signed receipt and wire formats.

## Evidence contract

The input is canonical compact ASCII JSON, at most 262,144 bytes, with four
fields: version `ailee-custody-transitions/1`, public enrollment, exactly
eleven receipt objects, and exactly ten original canonical state snapshot
strings, individually bounded to 16,384 bytes. The existing Rust receipt
authentication verifies signature, domain-separated record digest, unique
request identity, scope, predecessor and retained/terminal pins. The new
checker verifies the enrollment digest, bounded closed enrollment context,
distinct declared role keys, signed deterministic-CBOR policies and the
selected witness checkpoint/signature. The caller supplies both independent
endpoint record pins (sequences 1 and 11) and SHA-256 of the canonical
expected import row. A digest obtained from the same untrusted evidence
alone is not an independent reference.

The supported sequence is precisely:

| Receipt | Transition | Reconstructed state meaning |
|---:|---|---|
| 1 | enroll | Signed witness head, initial empty accepted row |
| 2 | state_sync | Initial scheduler snapshot |
| 3 | disable | Generation increments; disabled |
| 4 | reenable | Generation increments; enabled |
| 5 | state_sync | Poll round and bounded budgets |
| 6 | reserve_attempt | One index reservation |
| 7 | reserve_attempt | One package reservation |
| 8 | intent | Pinned import target and durable intent |
| 9 | state_sync | Interrupted outcome; intent retained |
| 10 | state_sync | Recovery round with zero new fetch budget |
| 11 | commit_complete | One accepted-version advance; intent cleared |

At each step the checker reconstructs all supported state fields, compares
the exact snapshot bytes and record state digests, and recalculates request
identities and digests. Reasons, deadline/eligibility values and reported
delivery status are bounded observations, not independently timed events.
The final result identifies the exact supported scope. Invalid or missing
snapshots, unsupported shapes, generation jumps, budget violations,
unbound request/intent changes and conflicting recovery outcomes refuse.
The receipt-only reader intentionally still reports
`transition_semantics_verified: false`.

## Qualification (local, 27 December 2026)

| Check | Result |
|---|---:|
| Initial positive/adversarial groups before new command | 4 failed (command not present) |
| Final Rust debug suite | 78 passed, 0 failed / ignored |
| Final Rust release suite | 78 passed, 0 failed / ignored |
| New native transition groups (included in 78) | 8 passed per build mode |
| Frozen Wire Spec v1 conformance | 43/43 |
| Metadata regression suite | 13/13 |
| Runtime metadata selectors | All 13 remain 51.0.0 |
| Locked offline Cargo package and packaged-source verification | PASS; 113 files |
| Packaged-source installed CLI with empty PATH | 1.7.0; positive fixture passes, wrong target refuses |
| Public fixture regeneration | Exact byte equality for evidence and pins |

The two additional coherent re-signing cases mutate generation and attempt
counts throughout the subsequent state and receipt trace, regenerate
record links, requests, signatures and endpoint pins, and demonstrate
that receipt-only authentication remains positive while transition replay
refuses. These are in addition to the initial six groups: captured and
resigned positive controls, boundary and malformed cases, validly signed
state and record contradictions, re-signed enrollment contradictions, and
truncated or duplicated traces. This is adversarial local qualification,
not a proof over all interleavings.

### Fixture origin

The retained fixture is from an isolated v48 local-custodian synthetic-role
lab with the existing `pilots/network/tests/test_custody_48d.py` clab.
The capture enabled the run, disabled and reenabled peer A from generation
2 to 4, injected a lost import result after the import committed, and
reopened the scheduler to reconcile the pending intent. The original local
capture test passed. It retained exact signed receipts and scheduler state
strings; no production credentials or decryption/signing secrets are
included. Public role keys, synthetic inventory digests, signed witness
and observations are reproduced from `observations.json`. The regeneration
script reuses pinned v48 Python domain and canonical encoding functions
only to reconstruct and authenticate the captured artifact; it cannot
sign new receipts. The native verifier itself needs no Python.

| Artifact | Ordinary SHA-256 |
|---|---|
| evidence.json | `48d1da60b592d363421e65f2e188577fefbe82423e8bc8dc52e1a2acfc6028d5` |
| pins.json | `5d44676e2504f3e8a24c9f34f73e6b3099e757c057aa2cff7f237f1d859c89ee` |
| observations.json | `2b5bd0570995f4bae95b894f531d7f7f77d4bce28a95d4481af2f42f134ca98c` |

From the repo root using the v48 Python test environment:

```sh
F=sdk/ailee-verify/tests/fixtures/transitions-v1
scratch=$(mktemp -d)
PYTHONPATH="$PWD" python "$F/generate.py" "$scratch/rebuilt"
cmp "$F/evidence.json" "$scratch/rebuilt/evidence.json"
cmp "$F/pins.json" "$scratch/rebuilt/pins.json"
```

Run the published lab fixture from a checkout after installing 1.7.0:

```sh
F=sdk/ailee-verify/tests/fixtures/transitions-v1
ailee-verify verify-custody-transitions \
  --evidence "$F/evidence.json" \
  --custodian-key 04182431c25546a537827cd1717cf619253794656d5ee3688d58cdf47d106c71 \
  --custodian-id cust-c \
  --run-id dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd \
  --peer-id a \
  --enrollment-digest 298c5335473b8efa6528e0732dce745f0145451c49a3d6df75e0f9da8a8d037a \
  --retained-seq 1 \
  --retained-digest f8a124b61adfa58cd3b98e8948feb414d71debfe9ebf1703a6f0ec8a0007e9f4 \
  --expected-head-seq 11 \
  --expected-head-digest 21dc05143fd316257874ac1d55b632024ec875bf6a49d73702984bf8ce4b027b \
  --target-sha256 97e316a4b797769151bf8a04a8105f9bc5dfc34beeacfeaacaa3de8598b6431d
```

Expected: `custody_chain_verified: true`,
`transition_semantics_verified: true`, matched retained and expected head,
11 authenticated receipts, 10 reconstructed snapshots, 2 verified control
transitions, 2 verified reservations, 1 recovery round, 1 accepted-version
advance. The accepted head remains a declared, independently pinned import
row, not fresh evidence of the underlying execution.

## Evidence boundaries

The result never asserts actual RPC permit consumption, real-time expiry
or listener ownership, live freshness, actual package import/replay or
decision correctness, physical execution, configuration availability,
independent administration, global non-equivocation, joint rollback
resistance, Bitcoin finality or operational authority. It does not prove
that an unsupplied mutation never happened. Other v48 lifecycles (later
witness advances, additional retries, further imports or different recovery
branches) remain outside the closed profile. This release changes no
runtime behavior or authority; it adds a verifier for supplied evidence.

## Review map

- `sdk/ailee-verify/src/custody.rs`: shared authentication, unchanged legacy
  semantics.
- `sdk/ailee-verify/src/custody/transitions.rs`: bounded profile, context,
  witness and exact state reconstruction.
- `sdk/ailee-verify/src/history/operator.rs` and `history.rs`: shared pinned
  trust parsing and policy signature checks.
- `sdk/ailee-verify/tests/transitions.rs`: positive and signed adversarial
  tests, including controls where the legacy reader succeeds.
- `pilots/network/custodian.py` and `sync.py`: reference transitions,
  unchanged.
- `sdk/ailee-verify/tests/fixtures/transitions-v1/`: frozen public evidence,
  independent fixture pins and regeneration.
