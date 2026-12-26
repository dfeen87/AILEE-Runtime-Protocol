# Phase 48C bounded recipient pulls

The local 48B gate was committed at
`e512ccb734b464e4be1b9c0ca7cc6307ec5991df` after review of
`b534e7b166593145f96b123dde0c2abfd097a9bd`.
See [the review evidence](QUALIFICATION_48B_REVIEW.md),
[48A contract](NETWORK_CONTRACT_V48.md) and
[qualification matrix](QUALIFICATION_48A.md).

**Production operation is blocked.** No independently controlled
rollback-resistant reference is available. The only executable path is an
explicit disposable exercise. It accepts neither remote permits nor
peer-supplied trust. A single administrator can restore both directories.
No scheduler, service, system account, remote signer or listener is installed.

## Scope and invocation

W pulls from two fixed outboxes, one per approved local peer slot. Use
the [48B components](OPERATOR_RUNBOOK_48B.md) and the same synthetic,
non-root environment. This test library runs in the trusted source
checkout with the existing v47 pilot modules. It is outside the 48B CLI
installation closure. The installed SDK is checked as 1.1.0. The importer
and HTTPS functions are the unchanged project v47 implementations.
Only the pinned native 1.2.0 executable handles independent replay.

Run the exercise from the repo with the venv on PATH and the absolute
`AILEE_VERIFY_BIN` set as in the review. The real TLS test requires
loopback sockets. The fixtures redirect only TCP destinations to
127.0.0.1 and ephemeral ports. No configured private address is contacted.

```sh
python -B -m pytest -o addopts='' -p no:cacheprovider -q -ra pilots/network/tests/test_sync_48c.py
```

[The test lab](../pilots/network/tests/test_sync_48c.py) shows the complete
fixture and call sequence. Build a disposable W from the approved two-peer
topology. Approve peer eligibility explicitly and separately enable W.
The fixture supplies two genuine public signed checkpoint envelopes from
synthetic keys, independently of the index and package fetch path. Its
test-only approval copies the reviewed local inventory at genesis.

```python
from pilots.network import sync

# root is a new private disposable directory outside W. Each value in
# heads is the public witness envelope, never a signer key.
approval = sync.inventory(w)
reference = sync.DisposableReference.provision(
    root, inventory=approval, run_id=run_id, signed=heads
)
permit = dict(
    run_id=run_id, expected_generation=approved_generation,
    expected_config_sha256=approved_digest, authorize=True,
    disposable_test=True, reference=reference,
)
runner = sync.open_run(w, create=True, **permit)
observations = runner.tick()
# After process loss, supply the permit again and omit create.
reopened = sync.open_run(w, **permit)
```

Use a fresh nonzero 64-character lowercase hex run ID and the expected
component generation and file digest from the local authorization.
`open_run` refuses by default. Supplying a directory, a valid configuration,
a Python object of another type or the test reference alone cannot grant
permission. A new run requires empty genesis rows, no prior sync directory
and unused reference slots. Never delete state to reset a budget.
The adapter's `record_signed(peer, envelope)` simulates a separate signing
record advancing. No GET can invoke it. The runner cannot sign, enroll
a peer, publish evidence, dispatch a job or select a verifier from evidence.

## Scheduling, custody and recovery

* `tick()` checks both slots concurrently. `step(peer_id)` checks one.
  The caller drives these finite operations. Each owner takes an exclusive
  nonblocking directory lease for the full step. Overlapping callers cannot
  start a second operation for the same slot. There are only two slots.
  Calls before eligibility return immediately. No catch-up work is queued.
* Persist an admitted round and each individual attempt before I/O. Use
  one 47C index and one selected digest per round. Deduplicate at most 64
  validated entries and select the next sorted digest after the durable
  cursor, wrapping once. Ignore the hinted identity, size and count when
  selecting policy. A completed acceptance, duplicate, stale refusal or
  package 404 moves the cursor. Empty listings imply nothing about history.
* Allow 0–3 retries per GET, 5 s connect including TLS, 5 s request,
  underlying retries zero. Only unavailable and rate-limit responses
  receive backoff of 1, 2 and 3 seconds. At most eight requests per peer
  per round, 16 total. Three consecutive transient exhaustions suspend that
  peer. Stop at 128 rounds per peer including interrupted and recovery
  rounds. A pending final round without budget requires manual review.
* Each round has a monotonic 150 s deadline including verification.
  Check remaining time before starting a GET, preflight or import. Reserve
  time for both internal 15 s verifier attempts in the single v47 import.
  On expiration with a possible commit, withhold success and reconcile.
  Time checks cannot cancel a blocked filesystem call or reverse a commit.
* Read trust and prior checkpoint bytes from the recipient's sealed
  snapshot. Pin the approved component and topology digests, generation,
  seal public key, enrolled set, local trust, local policy and edge
  credential hashes. Revalidate each edge before a request and at
  admission. Check required witness presence first. Native
  `verify-history-interchange` preflights the private snapshot with
  `PATH=''`, pinned witness and retained checkpoint pair after genesis.
  An advance also requires exact agreement with the separately recorded
  signed envelope. No replacement witness is selected during an outage.
* Keep the immutable candidate, exact prior and expected next row,
  including checkpoint bytes and digest, count, head, policy, package,
  version and predicted v47 decision hash. Save intent before the unchanged
  importer replays those same bytes under the local gate. Inspect the
  actual sealed row and compare the returned verdict digest before
  recording completion. A duplicate preserves the original verdict, hash
  and version. A different package at the same head produces a conflict.
  Fork, conflict, false output, bad credentials, malformed evidence and
  unexpected continuity require review. Preserve the original refusal.
* On reopen compare approval, budgets, files and sealed rows. An
  interrupted step closes without refund on its first inspection. Wait
  a full 30–3600 s interval on the new monotonic clock. A pending import
  may consume exactly one subsequent round, with no GET. Only the exact
  prior or the exact predicted result is eligible. The first repeats the
  import and the second replays a duplicate. Another interruption holds
  the peer. A split reference/local write, missing file, unexplained state
  or mismatched seal blocks operation. Never infer success from residue.
* During an authorized window a failing edge can stop while the other
  progresses. Opening a new handle validates the entire two-slot enrollment
  and requires both complete records. Corrupt shared store integrity
  prevents further admission for either peer. Restrict direct store and
  v47 CLI access outside the runner.

### Local state and controls

`ailee-local-pull-state/1` adds only local scheduling and intent fields
which v47 sealed history cannot represent. No bytes are added to the
network protocol, evidence or conformance formats. Use private 0700
directories, 0600 records, atomic replacement and directory sync. The
disposable reference holds a separate approval, signed head and exact
ordered copy of each slot's state. Any divergence stops reuse.

| Location | Contents and limit |
| --- | --- |
| W `sync/<peer>/state.json` | At most 256 KiB. Bound run, approval and generations, phase, counters, attempts remaining, timers, cursor, pending digest and target, last signed and accepted references, decision and control history |
| W `sync/<peer>/<sha256>` | Retained immutable package bytes. The 32 MiB per-run quota is partitioned into 16 MiB per slot including state and replacement room. Preserve history and stop before overflow |
| W `store` | Existing sealed v47 store capped at 16 MiB |
| Transport and scratch | At most 64 outbox packages per server, one index up to 65536 bytes and one selected package per worker up to 307200 bytes or 36864 without an anchor |

`disable_peer(peer_id, expected_generation=..., reason=...)` retires
the local slot under W's commit gate, increments its generation and
drains the owner before confirming. A late fetch cannot commit.
`resume_peer` additionally needs explicit `authorize=True` and permits
only the already approved, unchanged enrollment after review of a local
disable or transient suspension. Preserve receipts, counters and control
history. Wait a new interval and reject stale handles. An ineligible
topology entry, changed pin, integrity hold or unresolved intent cannot be
cleared by this operation. When the external check is unavailable, stop
calling the runner and disable W locally using the 48B generation CAS.
Do not claim the remote relationship has been revoked.

Component disable, generation changes and changed configuration or
credentials invalidate prior work. Transport replacement and evidence
rotation remain manual procedures under the [48A rules](NETWORK_CONTRACT_V48.md#disable-re-enrollment-and-manual-rotation).
There is no live pin replacement or automatic migration. A fresh evidence
domain cannot inherit the old history. The 48B signer is offline and
outside this recipient gate. A local slot change cannot fence a separate
signer, publisher, host or administrator.

## Local evidence and qualification boundary

The 48B follow-up at `25c386ce9c08d5e9d669a32aadd91b9f444e5ac3`
also revokes listener ownership on marker loss and directory relocation.

All 44 local 48C cases passed. They exercise the following portions of
the matrix in a disposable, single-host environment.

| Matrix rows | Observations | Limits |
| --- | --- | --- |
| 01–05 | Default refusal and disabled eligibility, A1 and B1 replay 42, duplicate decision equality, A2 extension, stale A1, changed attachment conflict, substituted signer and transport pin, wrong history, fully signed fork, missing witness and signed false output | Synthetic keys and generated histories. No real operator identity assertion |
| 06–08 | Restoring W including its seal and scheduler blocked against the newer test copy. Missing signing record stopped A while B advanced. Partition and rate-limit controls exhausted the configured attempts and suspended one peer | A second directory cannot detect joint rollback. No independent witness outage or actual private-route partition was demonstrated |
| 09–12 | Lost GET results, reserved attempts, real child exits immediately before and after import, timeout following commit, one charged reconciliation, second interruption hold, split writes, corrupt files and quota refusal | The child tests exit at the import call boundaries. The separate v47 suite covers internal CAS and staging interruptions. No real power-cut claim |
| 13–14 | Paused fetch against disable, higher W generation and reference loss. Explicit same-pin reapproval, stale handle denial, concurrent slots with no third owner, malformed hints, one selection per round and 64 hashes visited twice in 128 rounds through restart | Synthetic clock and faults. No live distributed credential rollover, production timer or capacity claim |

One test ran two actual v47 TLS 1.3 mTLS servers on loopback with distinct
per-edge credentials and a bearer on A. The other transport and timing
faults use injected test functions. The peer-store checks, replay and
v47 import use real sealed rows and native verification. The replay
exercises prove consistency of reported outputs under the pinned policy.
They grant no execution authority or proof of historical execution.

**48D remains blocked** pending independent authenticated custody,
durable budget and signer fencing outside the restore domain, and reviewed
whole-domain backup and recovery. **48E remains blocked** pending the three
actual hosts, credential, issuer, administrator and restore-domain evidence
and countersigned matrix runs required by 48A. Hosted CI, public service
operation, deployment, production PKI and independent third-party adoption
were outside this run.
