# Phase 41B.1 — Frozen Cross-Layer Composition

**Scope:** bounded offline historical evidence composition, not the final 40A
operational campaign. Based on the immutable v40.0.0 source and fully qualified
41A head. The input is exactly the previously frozen genuine third-party
40D capture (12 recorded buckets), not a fresh mainnet query, full-node
validation or tomorrow's expected 288-slot export. Its raw state and capture
SHA-256 digests, prior implementation files and existing independent verifier
sources are pinned and checked by the independent auditor.

## Executed chain

1. Run the actual 40F SQLite engine over every record in chronological order at
   its recorded completion time. Independently reconstruct observational decisions,
   receipt and journal digests, and typed graph. No implicit local rebaseline is
   allowed. Preserve holds, nonadmitted and partial observations without granting
   them hash-work receipts.
2. Produce fresh *fixture-context* paired Ed25519 and ML-DSA-65 statements for
   each exact journal entry, including holds. Both halves bind the source,
   predecessor, observation digest, decision, receipt digest (or null) and
   explicit false external-authority flags. Register all 24 bare statement
   halves in the restricted 40J RFC 9942/RFC 9162 lab profile; create two
   signed inclusion receipts per half. Cryptographic acceptance is deliberately
   distinct from local receipt admission.
3. The frozen 40K `admit` gate pins a historical 40J checkpoint by design. The
   new adapter uses the unchanged validated config, root-fault enumeration,
   diversity, vote-body and hybrid signature primitives, with a new exact
   checkpoint derived from the verified claim, both bare statement digests,
   registration root and leaf-pair index. The independently implemented Python
   adapter recomputes this checkpoint and all votes. This is a bounded local
   fixture adapter, not a production admission API or live witness deployment.
   The already-qualified clean topology and the shared-administrator topology
   are separately reused. The second upstream-admitted receipt is deliberately
   assigned the shared-root case to exercise a downstream structural hold even
   when both signatures and receipts are valid.
4. Every row remains audit-visible. Only an upstream admitted local hash
   receipt with a qualified structural witness result is eligible for the
   *local publication of evidence*. A separate Python/OpenSSL auditor must
   accept the entire pre-write bundle and reconstruct each outcome before the
   actual driver calls the unchanged 40L signed publisher. One local verified
   40D inspection package is switched; the exact capture is retained. A separate
   hybrid-signed binding links its actual bare 40L event digest to the qualified
   claim, checkpoint, registration root, quorum result and candidate pointer.
   This sidecar is not part of the immutable 40D package and does not convey
   external execution authority. The unchanged 40L publisher and independent
   actual disk verifier remeasure the active package. The original 41A recovery
   lifecycle remains separately qualified; integrating that entire lifecycle
   into cross-layer publication is outside this bounded fixture.

## Measured historical fixture

| Observation | Result |
| --- | ---: |
| Genuine frozen input rows replayed | 12 |
| Hybrid evidence claims | 12 |
| Individually registered signed statement halves | 24 |
| Hybrid inclusion-receipt pairs (48 signatures) | 24 |
| Independent hybrid witness vote pairs | 61 |
| Actual eligible local publication | 1 |
| Other rows did not advance active pointer / signed head / inventory | 11 |
| Actual signed continuity records including genesis | 2 |
| External execution authorization | 0 |

The independently recomputed 40F journal contains two local hash receipts
and a final unknown-ancestry hold. Of these two candidate receipts, one is
qualified for bounded local evidence publication and one is structurally held
by the declared shared-administrator topology. All 12 rows are signed and
receipted as evidence, including a held observation with a passing witness
quorum. The hold never becomes execution authority or a local publication.

The driver also attempts four real pre-write mutations (wrong source context,
forced upstream hold promotion, forced structural hold promotion, and spliced
checkpoint votes); every attempt is independently denied and the actual seeded
publisher remains unchanged. Actual after-write disk corruption is refused by
the independent verifier. A valid dual-signed false-authority claim and
receipt/vote splices are negative wire controls, separately rechecked. The
archive auditor rejects ten mutated complete composition records.

## Reproduce

Use the existing locked Phase 40J Rust signer and Python cryptography environment
from the isolated CI workflow. From this directory:

```sh
export AILEE_MLDSA_BIN=/absolute/path/to/ailee-phase40j-pq-lab
/path/to/40j-venv/bin/python campaign.py --check
/path/to/40j-venv/bin/python audit.py --mutations > /tmp/41b1-independent.json
cmp /tmp/41b1-independent.json independent-replay.json
```

The campaign runs the auditor in a separate process against the exact raw frozen
capture, then actual local files. The archive-only mode rechecks signatures,
receipt proofs, dynamically bound votes, journal and publication binding, but
never claims to have observed actual disk bytes. The application does not use
an external network or expose a command/dispatch endpoint.

## Boundary and 41B.2

This is a fixed, independently recomputed 12-row historical fixture with a
bounded per-batch envelope profile of at most 32 claims. The final 40A export
must first pass the preregistered independent D1 export validation, preserve its
actual missing/available slots and provider uncertainty, then be adapted into
chronological bounded batches while retaining the same journal and predecessor
context. No figure of 288 observed records is asserted now. The synthetic
structural-hold selection is a laboratory control, not an empirically discovered
trust topology. A separate campaign must qualify batch boundaries and failure
semantics over the final export. No universal noninterference proof, arbitrary
crash safety of the supplemental publication/binding seam, public transparency
service, producer identity, external VCP execution, Bitcoin settlement, or
production security is established. The deployed 40A Worker/D1 and v40 release
remain untouched.
