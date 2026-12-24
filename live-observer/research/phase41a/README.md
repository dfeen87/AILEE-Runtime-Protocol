# Phase 41A — Governed Quarantine Exit, Key Rotation and Asynchronous Receipt Backfill

**Scope:** isolated local filesystem and fixture/ephemeral signing keys. The
source is the immutable [v40.0.0 checkout](https://github.com/dfeen87/AILEE-Runtime-Protocol/tree/a48d1cbc8f2295895fc4fec31a829018cee80ea3).
The earlier 40D/H/I–L.1 sources and evidence are unchanged. The campaign
pins the reused 40L publisher, signer, archive and reference verifier as well
as the 40H COSE and Merkle implementation and independent reference.

## The local lifecycle

1. Generate a real, separate temporary publication tree through the unchanged
   40L publisher. Seed a verified package; genuinely terminate a child at
   the durable commit-to-sign seam; recover it in a fresh process; trigger
   a verified rollback failure ending in actual quarantine. Retain the exact
   three signed predecessor statements and independent head/count context.
2. The authorization request binds the invariant subject, unique transaction,
   retained head/count, exact quarantine marker and prior disk truth, candidate
   pointer and complete inventory, old/new key epochs and thumbprints, recovery
   key thumbprint, trusted logical time window and explicit evidence-only limits.
   An independent lab recovery-authority key must sign the identical request;
   the separately provisioned replacement producer must prove possession by
   signing the identical request under a different role/profile. Key identities
   are validated against separately supplied public-key context and distinct
   underlying Ed25519 bytes. No old producer authorizes its own exit.
3. Under the existing permanent advisory lock, stage and verify the fresh
   candidate before any pointer change. Retain the signed approval and exact
   historical quarantine marker outside the active inventory; persist a pending
   transaction. Re-measure the actual target, sign the exit with the replacement
   producer, and only then clear quarantine and pending. A cooperative reader
   cannot advertise an incomplete exit. The exit has epoch 2 and the previous
   bare 40L head; the unchanged 40L prefix stays readable as historical evidence.
4. The new reader independently checks retained prefix, authorization, disk
   bytes, epoch and signed suffix. The original 40L reader is deliberately not
   upgraded to accept the rotated state. A new epoch-2 checkpoint links to the
   exact signed exit. A replay cannot repeat the exit.
5. While the mock transparency service is unavailable, local continuity does not
   wait for a receipt. After recovery, register all five bare statements in the
   restricted RFC 9942/RFC 9162 application profile. Detached signed SHA-256 Merkle
   roots cover inclusion and consistency; attach inclusion receipts to separate
   copies using COSE unprotected header 394. Persist the wrapped copies and
   checkpoint receipts in a separate sidecar directory. The complete original
   bare bytes, predecessor digests and signed historical failures remain exactly
   unchanged. Corrupted sidecar evidence fails independent verification without
   altering the local recovery/admission decision. No network service is deployed.

## Qualification design

- A deterministic public fixture campaign and genuinely generated fresh-key
  campaign, with all private keys held in disposable directories and excluded
  from the archive. The fixed role keys are public test fixtures, not secrets.
- Rejected live admission mutations: absent / wrong role signatures, including a valid retired-producer signature over an exit request; valid
  dual signatures over wrong subject, predecessor, count, epochs, thumbprints,
  clock, quarantine identity, inventory or false authority; actual candidate-byte
  mutation, history truncation, duplicate underlying role key, replay; actual
  post-exit disk and receipt-sidecar corruption; and a correctly signed old-key checkpoint after rotation (rejected by the epoch-2 reader).
- Three extra OS-terminated children in the fixed campaign stop after pointer
  switch, after durable signed exit, and after quarantine clear but before
  pending clear. Each requires return code -9, a held reader before recovery,
  a fresh recovery process, exact idempotent reopen and independent disk/log
  validation. These are distinct from the v40.0.0 crash campaign.
- Independent Python/OpenSSL validation reconstructs legacy signatures, the
  rotated successor chain, authorization/request, RFC 9162 tree and exact
  wrapped COSE bytes, and directly measures the active release and receipt
  sidecar. It rejects modified archived reports. The archive-only replay does
  not claim to inspect live filesystem bytes; the executable campaign does.

## Local executed results

| Observation | Fixture campaign | Fresh-key campaign |
| --- | ---: | ---: |
| Historical signed entries verified | 3 | 3 |
| Rotated signed exit/checkpoint | 2 | 2 |
| Recovery and proof-of-possession authorizations verified | 2 | 2 |
| Inclusion proofs (five current, one prior) | 6 | 6 |
| Checkpoint consistency proofs | 1 | 1 |
| Executed negative admission/integrity cases rejected | 22 | 22 |
| Supplemental exit SIGKILL seams | 3 | Not repeated |

The archive-only independent replay rejects 12 mutated reports. Each actual
fixture and fresh-key campaign verifies the original disk and receipt sidecar
against actual signed bytes; the supplemental crash cases are distinct from
the primary fixture and from the existing 40L evidence. Normalized fixture
publication and independent archive evidence replay byte for byte. Hosted
qualification of the new exact branch is a separate gate.

## Reproduction

Node 24, Python 3.10+ and OpenSSL 3.x, no external network or runtime dependency:

```sh
python3 campaign.py --check
python3 audit.py --archive-mutations > /tmp/41a-independent.json
cmp /tmp/41a-independent.json independent-replay.json
python3 campaign.py --fresh
```

`fixture-trust.json` is the independently provided fixed lab trust context
(SHA-256 `bfdfc8afabe3bdfc9f2f275b95f6b5d38aa601f74a0b06acd5aa36b30f205ed6`);
`qualification.json` is the normalized deterministic archive. The verifier
must be given the trusted role keys and retained predecessor head/count out of
band. The fresh run provides its own separately held context. Neither an
untrusted report nor a receipt may provision trusted identity.

## Boundaries

This is one finite quarantine exit and one post-rotation evidence checkpoint,
not a production identity-management system, public SCITT registration, live
witness network, new Bitcoin settlement or external VCP dispatch. Advisory
locking presumes cooperating processes and a local filesystem. The selected
crash seams do not prove arbitrary process crash, storage power loss, hostile
filesystem mutation, joint rollback of the log and retained context, distributed
atomicity, or arbitrary future key epochs. Unqualified interruption windows
hold rather than silently asserting a successful exit. 41A does not change the
live 40A Worker, D1, campaign clock or deployed publication settings.
