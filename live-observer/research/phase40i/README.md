# Phase 40I — Authenticated producer identity and cross-run continuity

**Scope: OFFLINE_AUTHENTICATED_PRODUCER_CONTINUITY_LAB_ONLY.** This phase
authenticates a producer's *endorsement of frozen evidence*, not physical
execution or an established Internet identity. It builds on the pinned
40H SCITT experiment and does not change the live collector or VCP.

## Trust and continuity contract

The lab provisions four distinct Ed25519 keys: initial producer, replacement
producer, witnessing journal, and recovery authority. The trust policy
binds their public keys and the SHA-256 of the exact 40H corpus. Both a
public deterministic fixture campaign (archived signatures) and a fresh
ephemeral-key campaign (not archived key material) execute the same
tests. The roles have distinct keys, **not independently administered
hardware or organizational domains**. No live key, certificate, DID,
network identity, or remote authority is created.

The producer signs a versioned canonical JSON body binding the policy,
producer identity/key ID, local epoch, run number, prior witnessed
checkpoint, logical clock, and digest of the actual frozen 40H transparent
statement. The two source entries are historical local receipt results
at reported heights 981454 and 981455; this is neither mainnet validation
nor fresh live computation. The independent witness checks the signature,
policy, expected evidence, exact current anchor and epoch, monotonic
clock and sequence, then transactionally records and signs the next
checkpoint. Replay reconstructs every verdict/state independently of the
stored state fields, verifies both roles' signatures, and compares the
resulting head against a separately supplied exact retained checkpoint.

A conflicting **validly signed and context-bound** claim for a previously
accepted run/root triggers a persistent hold. It is logged with its
witnessed fork digest but does not advance the successful-run count or
consume the alternate evidence. No new work is admitted during hold.
A separately signed recovery authority directive plus replacement key
proof of possession bind the exact held checkpoint, fork digest, old and
new key IDs, and exact next epoch. Recovery creates a new witnessed
checkpoint without promoting a run or rewriting prior evidence. The
old producer key cannot authorize its own recovery; duplicate evidence
remains disallowed across rotation.

## Actual finite experiments

Each of the two local campaigns runs three separate producer child
processes: original accepted run, signed fork, and new producer after
rotation. Private keys are passed via local process stdin, never written
to the archive or printed. The fixed fixture seeds are public, not
credentials. A separate host, secure provisioning, and attested workload
execution remain future qualification obligations.

| Per campaign | Observed |
|---|---:|
| Accepted local evidence runs | 2 |
| Negative attempts rejected | 28 |
| Signed fork causing hold | 1 |
| Independently authorized rotation/recovery | 1 |
| Verified close/reopen checkpoint controls | 3 |
| Limitation control (old DB plus old anchor) | 1 |
| Actual producer child processes | 3 |

The restored-database experiment copies a genuinely older SQLite file
back over the closed witness journal and retains the latest checkpoint
in a separate local test file. Replay rejects the rolled-back database
when evaluated against that retained root. Supplying the old root makes
the old history valid again; that limitation is explicitly demonstrated,
not hidden. The independent verifier accepts four witness signatures,
three producer signatures and two recovery signatures in the frozen
fixture campaign and rejects ten altered evidence reports. Fresh
ephemeral private keys are discarded and their campaign is rerun, not
independently reconstructed from the frozen fixture.

## Limits and deployment separation

This is a cooperating single-host SQLite transaction experiment, not
global non-equivocation, distributed consensus, hardened HSM custody,
remote producer attestation, or crash-consistent external anchor
publication. The anchor is a logical external-to-journal input stored on
the same lab host; it must be retained independently and protected from
rollback or substitution in a deployment. If both journal and anchor
roll back, or trusted witness/recovery keys and policy are jointly
compromised, this experiment cannot detect all histories. The injected
fork is an actual valid signature on an alternative **modeled** run; no
real attack or malicious production key compromise is claimed. The
logical clock is supplied by the harness, not authenticated wall time.
No Bitcoin settlement, VCP dispatch or external execution authority is
granted by the witness.

## Reproduction

Node 24 (including the built-in experimental SQLite module), Python
3.10+, OpenSSL 3.x:

```sh
node qualify.mjs --check
python3 verify.py > /tmp/ailee-40i-independent.json
cmp /tmp/ailee-40i-independent.json independent-replay.json
```

The frozen 40H source, 40G evidence and all prior qualification files are
preserved byte-for-byte. Phase 40A's ongoing 24-hour experiment is unchanged.
