# Phase 40H — SCITT interoperability and governed receipt qualification

**Scope: OFFLINE_SCITT_RECEIPT_LAB_ONLY.** This is a restricted, local
research application profile, not a deployed transparency service or a
claim of universal SCITT conformance.

## Standards and explicit boundaries

Normative format/design references (published Proposed Standards in June
2026): [RFC 9943, SCITT architecture](https://www.rfc-editor.org/rfc/rfc9943.html),
[RFC 9942, COSE Receipts](https://www.rfc-editor.org/rfc/rfc9942.html).
Also [RFC 9052, COSE](https://www.rfc-editor.org/rfc/rfc9052.html),
[RFC 9162, Merkle tree proofs](https://www.rfc-editor.org/rfc/rfc9162.html),
and [RFC 9864, fully specified algorithms](https://www.rfc-editor.org/rfc/rfc9864.html).
The experiment does not implement the SCITT HTTP reference API or claim
interoperability with CCF/MMR receipt-profile Internet-Drafts.

- 40G local work/verification receipts are **not SCITT Transparency
  Receipts**. The adapter preserves canonical JSON bytes and their
  digests, then signs a separate digest-bearing application statement.
  The bounded profile uses JSON payloads of frozen evidence identifiers,
  COSE_Sign1 CBOR tag 18, protected Ed25519 algorithm -19, a key ID,
  CWT issuer/subject and content type. Keys are fixed, distinct,
  public deterministic fixtures. No production identity is provisioned.
- The local transparency log registers authenticated fixture statements
  without treating their domain claims as true. The RFC9162_SHA256
  Merkle tree hashes the canonical signed envelope with empty unprotected
  map as the entry; receipt proof headers use 395/396 with proof types
  -1 and -2, detached root payload, and extra protected application
  parameters binding proof kind and tree size. The transparent envelope
  carries the CBOR-serialized inclusion receipt under label 394.
  This narrow profile rejects single-entry inclusion (nonempty path
  domain), unknown parameters, nonminimal/indefinite CBOR, duplicate keys,
  malformed paths, unsupported algorithms and trailing bytes.
- The verifier selects issuer and service verification keys independently
  of submitted bytes, reconstructs Merkle root before signature verification,
  and checks consistency against a previously retained root/size. A local
  application decision also requires the independently selected expected
  checkpoint, source claim, current epoch, revocation and hold context.
  Mere registration cannot establish execution permission, truth, Bitcoin
  settlement, VCP authentication, or physical attestation.
- Log integrity in this finite campaign is established relative to a
  retained checkpoint. A dishonest transparency service can sign
  inconsistent histories for isolated observers; no global gossip,
  public-witness, replicated-log, deployed key management, live
  revocation service or shared-observer non-equivocation is claimed.
  The key-revocation flag is a modeled input to the relying-party policy,
  not detection of an actual compromised key. A preselected expected
  source root is trusted local context, not a caller-supplied receipt
  assertion. Producer continuity is a separate 40I qualification.

## Executed bounded observations

Frozen 40G report SHA-256 is pinned. Two historical local receipt results
at reported heights 981454 and 981455 become digest-bearing statements;
three further statements intentionally make altered claims. All five
are registered under the fixture issuer credential in the local test log.
The signed transparency receipts themselves are not authority grants.

| Experiment | Observed result |
|---|---:|
| Independent COSE statement signatures | 5 verified |
| Inclusion receipt signatures and paths (five at size five, one at size two) | 6 verified |
| Consistency receipt (size two to five) | 1 verified |
| Positive local evidence evaluations | 2 accepted as evidence only |
| Valid transparent registrations denied by AILEE policy | 6 evaluation cases |
| Cryptographic/profile mutation attempts | 25 rejected |
| Merkle proof matrix (all leaf indices for sizes 2–32) | 527 inclusion proofs |
| Merkle proof matrix (all strict positive prefix sizes for sizes 2–32) | 496 consistency proofs |
| Independent evidence-report mutations | 10 rejected |

The valid-registration denials include false authority, stale epoch,
wrong source root, revocation, source hold and changed local epoch.
Cryptographic/profile cases include altered payload/signature, cross-entry
receipt substitution, wrong key, forged path, wrong index/size, valid
signed fork inconsistent with retained checkpoint and a re-signed algorithm
downgrade. Different denominators are not pooled.

The separate Python/OpenSSL verifier parses and re-encodes the actual CBOR
bytes without importing the Node implementation, verifies the Ed25519
signatures, independently reconstructs all selected Merkle paths and roots,
reconciles the case inventory, and rejects altered reports. The larger
proof matrix is a direct Node implementation test, not a separate external
conformance suite. No remote TS, no network task, no deployment or Bitcoin
write exists in this experiment. No claims about PQ signature strength.

## Reproduction

Node 24, Python 3.10+ and OpenSSL 3.x:

```sh
node qualify.mjs --check
python3 verify.py > /tmp/ailee-40h-independent.json
cmp /tmp/ailee-40h-independent.json independent-replay.json
```

Phase 40A live collection and the 40G offline VCP boundary remain unchanged.
