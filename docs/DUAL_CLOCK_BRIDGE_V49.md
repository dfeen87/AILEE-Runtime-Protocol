# Dual-clock bridge v49

## 49A contract and trust boundary

Bridge/1 is a deliberately small offline qualification profile. It selects the
first two authenticated catalog events from fresh peer A at the first local
rollover of a fresh simulated clock. B stays separately enrolled. There is no
production scheduling, host independence, new authority, or Bitcoin evidence.
Only this logical schedule is defined. A verifier refuses other schedules,
profiles and later heads. This is a test of coordination through signed
requests and an independently retained close, with no claim that the heartbeat
engine executes the catalog, that one machine observed another, or that any
event occurred at a particular physical time.

### Ceremony and permitted transitions

1. **Retain before opening.** W supplies its approved v48 two-peer
   `CustodianPin`, the separately installed A trust file and a fresh random
   32-byte challenge to a trusted local boundary observer. Check both signed
   enrollment receipts, distinct histories/witnesses and A's trust, role keys,
   policy, catalog, empty accepted row and genesis witness. Use fresh A for
   one opening per run. Retain the challenge before dispatch. A new challenge,
   peer, enrollment or epoch invalidates old grants. Neither publisher nor
   artifact can supply or replace verifier pins. The relying party also pins
   separate local executable paths and SHA-256 values out of band.
2. **Open.** Issue ordinary A catalog add(17,25) with the first 32 lowercase
   hex characters of O as nonce. The operator executes and signs event 1.
   Verify the grant, receipt, chain and replay before using its head F.
3. **Close.** Run the existing `ailee_dual_clock --mode SIMULATED --fast-ticks
   50 --required-confs 2` from genesis with no persisted state. Read the
   exact rollover and journal. With that report and F compute C. The last
   in-scope request is the ordinary mul(2,3) with the first 32 characters
   of C as nonce. Verify the immutable handoff for exactly two events from
   genesis including F and the terminal grant. The boundary observer retains
   S using its own clock, scope and the authenticated checkpoint from this
   handoff **before** package publication or custody acceptance. A different
   checkpoint or an omitted/added event fails even with valid signatures.
   Closure is this logical barrier including the terminal grant. Between
   rollover and sealing, the profile permits only that grant.
4. **Witness and accept.** The separate guarded witness signs that exact
   checkpoint using `handoff.sign_handoff` with custody continuity. Export
   using v47 without a Bitcoin attachment. Open v48 with explicit one-shot
   authorization and perform the ordinary first A sync. W retains its own
   terminal (sequence, record digest) from the completed CAS separately from
   the receipt export. Reject stale or divergent views including a correctly
   re-signed suffix. Neither W's retained terminal nor S may be recovered
   from received evidence. A pinned historical view says nothing about a
   newer live tip or a joint rollback of protected local inputs.
5. **Recheck and stage.** A read-only verifier repeats the native rollover,
   exact package replay, witness and custody checks below with its own pins.
   Only matching evidence can be published. One immutable file per run,
   peer and epoch contains both manifest and source evidence. Atomic
   create-if-absent, file sync and parent sync are required. Re-read on
   retry, reverify and require byte equality. A conflicting file, unsafe
   link or ambiguous I/O fails closed. A successful duplicate is an
   idempotent read of the same result. Never resume signing or sync on retry.

The boundary observer is trusted to provision and retain the opening and
selection in order and to use the enrolled public materials. It has no new
signing key. The relying party must obtain these references locally or by an
independently authenticated channel. A publisher-provided pair of hashes,
report, clock output, timestamp, TLS session or approval flag is insufficient.
The trusted host, approved binaries and dependencies, private storage and
out-of-band pin distribution are assumptions. Untrusted inputs include all
package, journal, receipt, staged and transport bytes. A compromised observer
or colluding administrators can fabricate a retrospective narrative. The
clock is deterministic and independently replayable, so predicting a result
does not prove chronology.

### Source bindings

* `src/ailee/dual_clock/DualClockRuntime.cpp` steps the real oscillator and
  `HeartbeatOrchestrator::step_record`. At rollover the orchestrator hashes
  its prior root, tick, phase representation, epoch, outcome and local epoch
  execution root. `BitcoinAnchoringInterface.cpp` hashes big-endian uint64
  epoch followed by ASCII state root including `0x`. Neither preimage includes
  a v46 digest. `CheckpointStateMachine` commits `ckpt-1-e0` at epoch 1,
  tick 50. The new provisional checkpoint is excluded from selection.
  The CLI reconciles a simulated tip via `SimulatedChainObserver` in
  `BitcoinRpcObserver.cpp` after stepping. Its two `ObservationJournal`
  entries at tick 50 are fully present in the tail. Require exact native
  report equality including both entries, observed simulation state, no
  quarantine, rollback, inclusion or settlement. The simulated
  EXTERNALLY_OBSERVED state counts only as **heartbeat-local**.
* `pilots/execution_history/profile.py` restricts nonce to 32 lowercase
  hex characters. `runtime_execution/auth_profile.py` extends the signed
  request with the catalog module digest. The issuer signs the request
  including nonce, input, history and policy. The executor signs the grant
  digest, module, sequence, previous head, slot, idempotency key and
  reported output. Each event digest covers both signatures. Check both
  nonces, exact jobs and F from the actual signed prefix. The two 128-bit
  nonce projections give at most 128-bit fixed-target binding each, with
  generic collision resistance of only 64 bits per projection. Never use
  either alone as a commitment. S retains the full-width opening, close and
  checkpoint binding transitively. This uses existing signed fields without
  extending any released format. Policy epoch 1 is a separate coordinate.
* **Replay-verified** requires the pinned standalone 1.3.0 native
  `verify-history-interchange` report plus v47 strict parser and pin checks.
  Match scope, role key IDs, hashes, checkpoint, assertion sequence, event
  digests, modules, nonces, input, node version, reported and replayed
  output, engine and negative authority claims. Retain v47's exact
  checkpoint digest from `make_checkpoint`. **Witness-verified** adds
  a pinned Ed25519 witness signature on exactly that checkpoint and the
  digest of its envelope. A valid signature on a later head is insufficient.
* **Custody-verified** requires standalone 1.3.0 `verify-custody-chain`
  with both retained and expected-head options. `sdk/ailee-verify/src/custody.rs`
  checks signatures, scope, monotonicity, request uniqueness and predecessor
  links but does not certify application semantics. Require the enrolled
  genesis receipt and exactly the initial success path through
  `network/custodian.py` and `sync.py` in order, namely enroll,
  witness_signed, state_sync (initialize), state_sync (poll), two
  reserve_attempt records, intent, commit_complete. Require unchanged peer
  and config generation, genesis acceptance until the last step, a single
  witness advance to the exact envelope, and identical checkpoint,
  count, head and package at acceptance. Check intent and completion against
  the locally reconstructed v47 policy and decision for row version 1 from
  genesis via `interchange/importer.py`. Refuse later, ahead, missing,
  mismatched or partial heads. This profile omits retry/disable histories.
  No claim of a full audit of scheduler internals or of live freshness.
  v48 remains pinned to 1.2.0 for live work.
* **Bitcoin settlement** remains absent. Any future independently versioned
  attachment must reference the immutable bridge digest. No transaction or
  inclusion material may enter this preimage. v47 Bitcoin evidence refers
  only to its original checkpoint digest. 49C/D need separate inclusion,
  chain/tip, confirmation and reorg evidence. Mainnet pinned-tip validation
  and isolated regtest are distinct. Unavailability or reorg may change
  attachment status only. History, witness, custody and bridge stay intact.
  See `tests/test_regtest_dual_clock.py` for the existing invalidation test.
  Separate-host 48E.2, global non-equivocation, live finality, completeness
  beyond this prefix and historical execution proof remain unestablished.

### Canonical wire and limits

All named maps are closed. The manifest is exactly the map below. Each
row lists the keys of one map. The executable specification
is [contract.py](../pilots/bridge/contract.py). The
[structural vector](../pilots/bridge/tests/vector.json) includes exact bytes.

```text
manifest   version scope heartbeat execution accepted
scope      history_id trust_sha256 policy_digest witness_key custodian_key
           custodian_id run_id enrollment_digest peer_id retained_seq retained_digest challenge
heartbeat  mode checkpoint_id epoch tick state_root local_anchor journal_size journal_head report_sha256
execution  count first_head head checkpoint_digest package_sha256 envelope_sha256
accepted   seq record_digest decision_sha256 local_policy_sha256
```

Version is `ailee-dual-clock-bridge/1`. Integers are strict unsigned values
fixed by this profile (retained_seq 1, seq 8, count 2, journal_size 2).
Target T contains exactly mode SIMULATED, checkpoint_id ckpt-1-e0, epoch 1
and tick 50. Peer ID is a, custodian ID matches `[a-z][a-z0-9-]{0,31}`,
history ID is 32 lowercase hex characters. Remaining scalars are nonzero
64-character lowercase hex strings, stripping exactly the native `0x` from
root and local anchor. SHA-256 file hashes cover exact bytes. For JSON
reports and receipt arrays use UTF-8, recursively sorted keys, compact
separators, ASCII escapes and no terminal LF. Reject duplicate keys,
noninteger numbers, nonfinite constants, type confusion and unknown fields.
Preserve receipt order. Ignore paths, export times and JSON layout.

Let H(label,map) be lowercase hex SHA-256 of ASCII
`ailee-dual-clock-bridge-1/` followed by ASCII label, one zero byte and
RFC 8949 deterministic CBOR of map via v47 strict encoding. Names below
are literal text keys. F is the lowercase hex v46 event-1 digest.

```text
O = H(open,      {scope: scope, target: T, count: 2, version: version})
C = H(close,     {opening: O, heartbeat: heartbeat, first_head: F})
S = H(selection, {closing: C, checkpoint_digest: execution.checkpoint_digest})
D = H(manifest,  manifest)
```

Manifest/preimage limit 4,096 bytes, 16 entries per map, no arrays, tags,
duplicates or noncanonical encodings. SDK CBOR depth bound 16. Clock report
16,384 bytes, v47 unanchored package 36,864, bundle 32,768, checkpoint
and witness 512 each, trust file 1,024. Custody JSON at most 327,680 bytes
and eight records (20,480 compact bytes each). JSON nesting at most 16.
Stage limit 409,600 bytes. Executable snapshots at most 256 MiB each,
native calls at most 15 seconds each with 131,072 stdout and 16,384 stderr
bytes. Use private scratch, no network options, no caller-supplied commands.
Any malformed input, pin disagreement, native error or limit breach refuses
the bridge. Only staging can create durable bridge state. No bridge API can
mutate a peer, promote trust, or confer execution, signing or sync authority.

### Gate A

From the repository root using the installed SDK and existing dependencies, run the following.

```sh
python -B -m pytest -o addopts='' -q -p no:cacheprovider pilots/bridge/tests/test_contract.py
python -B -m pilots.bridge.tests.test_contract | cmp - pilots/bridge/tests/vector.json
```
