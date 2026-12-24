# Phase 40L — Signed failure and local process-crash continuity

**Scope: OFFLINE_LOCAL_SIGNED_FAILURE_CONTINUITY_ONLY.** This phase
extends the actual Phase 40D local publisher helpers, immutable package
builder, manifest and semantic checks, atomic pointer updates, and OS
`flock` lock. The frozen 40D implementation and prior results remain
unchanged. All modifications to release bytes occur only inside
disposable host-local directories. Eight artificial local release
sequence numbers reuse the two fixed 40D input captures; this is a
filesystem laboratory, not eight new public Bitcoin measurements.

## Signed statement & journal boundary

The continuity directory is a sibling of the pointer, lock and pending
journal—not inside an active/staged release package. Each transaction
has a unique signed event ID; the stable logical subject and previous
bare COSE_Sign1 statement digest link the sequence. The Ed25519 fixture
key thumbprint uses RFC 9679. Each entry binds previous verified byte
inventory, candidate source inventory, actual rejected staged candidate
inventory where available, recomputed terminal live inventory, result
class, failure reason, interruption flag, quarantine and explicit null
freshness/external anchor. Byte verification and operational service
health are different; health remains `NOT_TESTED`.

Local statements are always bare tagged COSE_Sign1 with an **empty
unprotected header**. The predecessor commits the exact signed bytes,
not any subsequent transparency-service receipt attachment. The
qualification checks the bare byte linkage by stripping an injected
unprotected receipt field back to empty, but rejects that malformed
receipt as an unregistered-statement profile violation. No actual
registration/receipt issuance is performed. Stable subject/key epoch
1 are fixed; key rotation or exit from quarantine are not qualified
by 40L (see 40I for its separate governed recovery model).

This is a restricted application profile inspired by
[RFC 9943](https://www.rfc-editor.org/info/rfc9943),
[RFC 9942](https://www.rfc-editor.org/info/rfc9942), and the individual
work-in-progress
[Continuity Receipts draft](https://datatracker.ietf.org/doc/draft-nikolaichuk-scitt-continuity-receipts/01/).
It does not claim conformance to that non-normative individual draft,
full SCITT registration, PQ authorization or witness-quorum admission.

## Filesystem protocol and crash window

1. Within the inherited OS-enforced exclusive writer lock, reverify the
   extant release, independently measure file bytes, and atomically
   write/fsync a pending attempt binding its transaction ID, prior
   pointer, candidate pointer, inventory and predecessor. Pending
   exists even before staging. Cooperative readers and new writers
   cannot proceed on unresolved transactions.
2. Stage, verify, and switch using 40D's actual facilities. On failure,
   verify and restore the old pointer, or preserve a separate quarantine
   marker if verification cannot be restored. Persist
   `COMMITTED_AWAITING_STATEMENT` with the disk action.
3. Resolve and recompute the actual on-disk live inventory without
   copying the manifest digest. Sign, write the statement to a unique
   same-directory temporary file, fsync it, atomically rename it and
   fsync the continuity directory. Only then remove pending and fsync
   its parent. If a crash leaves an orphan temporary file, the
   transaction-bound orphan is recorded and cleaned under the lock,
   with directory sync. Unexpected or unbound artifacts fail closed.
4. A fresh recovery process encountering an unfinished pending attempt
   conservatively restores the previous verified package or quarantines
   it, or resumes signing the already completed disk action as
   `recovered-degraded`. If a valid exact statement for that transaction
   already exists at the chain tail, verify its context and current disk
   bytes and clear pending instead of signing again. A crash *after*
   pending clear is after durable statement commit; recovery is a no-op
   and the harness records the process exit, not an invented extra
   statement.

The subprocess harness explicitly requires **returncode -9 (SIGKILL)**
for each injected process termination and starts a *fresh* recovery
process. Normal local failure, signed recovery, quarantine, and external
transparency remain separate. A deliberately unavailable mock TS is
probed only after local commit; local recovery is independent of remote
registration and no receipt is fabricated.

## Executed campaign

| Observation | Result |
|---|---:|
| Actual publication attempts after signed genesis | 13 |
| Bare COSE signed entries independently verified | 14 |
| Actual SIGKILL children followed by fresh recovery subprocess | 9 |
| Pending-state new-writer attempts denied | 8 |
| Mock unavailable TS controls after local signed outcome | 13 |
| Registered receipts | 0 |
| Actual disk or log mutations rejected | 11 |
| Independent on-disk checks after each attempt | 13 |

The six inherited cut locations (before stage, after stage, after
journal, after switch, after verify, after pending clear) are exercised
in the signed extension, plus three new seams: after disk outcome
before signature, partial temporary statement, and after durable
signature before journal clear. Seven interruptions require a new
recovered statement; the after-sign seam clears pending idempotently
without duplicate signing, and the after-clear seam has nothing
left to recover. Distinct pre-switch source failure, real post-switch
candidate byte corruption with restoration, and rollback failure
with final quarantine are also executed.

The independent Python/OpenSSL verifier reconstructs the complete
signed predecessor chain and recomputes the actual live directory
inventory from disk on every attempt. Negative controls remove an
intermediate failure, alter a live byte, validly re-sign an altered
subject or missing disclosure, assert a fabricated but internally
rehashed inventory, inject a forged 394 header, add a valid signed
same-index conflict, add an extra file/symlink, or truncate the log.
The self-consistent inventory lie is tested even against its changed
signed head, so rejection depends on disk truth, not merely an old
head hash. Both signatures in the same-index conflict are preserved
and verified independently. The archive verifies signed statements
and case inventory; **actual disk testing is rerun by the driver**,
not claimed from archived signatures alone.

These results concern cooperative local processes and a trustworthy
local filesystem within the named faults; they are not guarantees of
physical power-loss durability, cache persistence, remote rollback,
hostile filesystem races, independent remote custody, or prevention
of simultaneous rollback of retained external head and entire log.
No production service, 40A live collector or VCP runtime is changed.

## Reproduction

Python 3.10+, Node 24 and OpenSSL 3.x (Ed25519 CLI support):

```sh
python3 qualify.py --check
python3 verify_archive.py > /tmp/ailee-40l-independent.json
cmp /tmp/ailee-40l-independent.json independent-replay.json
```

The driver invokes the separate Python/OpenSSL disk verifier as a
subprocess against real temporary release directories, including
the eleven mutated variants. The separate archive verifier checks
the exact immutable report signatures and case inventory.
