# Phase 40D — Local publication, interruption and recovery qualification

**Scope: OFFLINE_LOCAL_PUBLICATION_LAB_ONLY.** This experiment exercises a
real temporary filesystem, not Firebase or Cloudflare publication APIs.
It does not change the fixed Phase 40A Worker, D1 database, DNS, public
sites, existing promotion workflow or final execution authority.

## Inputs and admission

The previous package uses the frozen Phase 40C public capture. The
candidate uses a distinct public observer response obtained at
2026-12-24 17:59:41.674 UTC, with 12 recorded buckets and the same
manifest-pinned v39.1.0 synthetic model graph. The operator-selected
catalog records exact capture digests for the two sequences. Each
package is rebuilt using Phase 40C, checked against the catalog,
independently reconstructed, and inventoried by SHA-256. No capture
claims producer identity, node validation, Bitcoin settlement, or
physical execution attestation.

The lab rejects stale and future capture timestamps using a fixed
local test admission clock, and rejects superseded release sequences,
altered input bytes, extra files, incorrect pins and even a fully
rehashed composite that falsely claims settlement. The same-package
replay is a verified no-op.

## Local protocol and threat model

1. Obtain the exclusive cooperative lock; validate the currently active
   immutable release and the candidate. Stage and fsync the exact
   candidate package in a unique same-filesystem staging directory.
2. Independently validate staged bytes before writing a durable pending
   journal that names the prior and candidate pointers.
3. Atomically replace the local active pointer. A pending journal
   prevents cooperating readers from admitting either unqualified state.
4. Independently reverify the candidate from the staged release directory.
   Remove the pending marker only after verification and fsync the parent
   directory. Readers can now admit the new verified pointer.
5. After an interruption before commit, recovery validates the journal and
   prior release, restores the old pointer and verifies it again before
   clearing the journal. A corrupted prior release or malformed journal
   must leave the pending barrier and block readers.

The experiment assumes a trusted local catalog and cooperative readers
and writers; arbitrary hostile filesystem mutation, external processes
that bypass the reader API, and distributed atomicity are outside its
scope. Filesystem fsync calls are exercised, but the campaign does not
simulate physical power loss or prove durability under every filesystem.
An interruption is a real child process self-termination at a specified
checkpoint, not an assertion of a cloud rollback.

## Observed qualification

25 named executed cases matched their reference outcomes, zero observed
discrepancies. Six actual child process exits covered the stages below:

| Interruption point | Reader state after exit | Recovery outcome |
|---|---|---|
| Before stage | Old | No pending release |
| After staging | Old | No pending release |
| After pending journal | Blocked | Previous restored |
| After pointer switch | Blocked | Previous restored |
| After post-switch verification | Blocked | Previous restored |
| After commit | New | No pending release |

Additional cases exercised corruption before admission and after pointer
switch, postverification failure, malformed recovery evidence, a genuinely
corrupted previous package (blocked, not a claimed rollback), exclusive
writer/reader admission, verified replay, freshness and sequence rejection,
and retry after successful restoration. The separate expected-outcome
verifier reconstructs both source package manifests, checks all 25 cases,
and rejects nine evidence mutations, including self-consistent changed
expected/observed fields. No evidence is pooled with the 40A/40B/40C counts.

## Reproduce (local only)

From this directory on Python 3.10+ on macOS or Linux:

```sh
python3 qualify.py --check
python3 verify_qualification.py > /tmp/ailee-40d-independent.json
cmp /tmp/ailee-40d-independent.json independent-replay.json
```

The qualification script uses disposable temporary directories and child
processes only. No deploy command, credentials, network request, DB write,
or user directory serving occurs. It reproduces qualification.json exactly.
The subsequent production decision must still independently evaluate the
completed 24-hour Phase 40A campaign and a separately authorized isolated
hosting qualification; this successful local lab is not yet a public
unified observatory.
