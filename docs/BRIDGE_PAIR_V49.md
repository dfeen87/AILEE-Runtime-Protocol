# Two independently scoped closures on one regtest view

## 49E boundary

This local pilot has exactly two members, A and B, in one explicitly
approved v48 enrollment with one custodian. The verifier W supplies the
two approval SHA-256 values separately. Neither is discovered from a
package or stage. The existing [Bridge/1](DUAL_CLOCK_BRIDGE_V49.md)
verifier and all of its preimages are unchanged. Both trust files are
checked against enrollment, including the two genesis receipts and
distinct history IDs, root, issuer, executor, witness and custodian keys.
Distinct challenges and policies are required. This tests identity
separation on one host. Both producers use the fixed simulated local
epoch 1, tick 50. Matching ticks do not establish simultaneity.

B uses the single-add operator profile exercised by the v48 transport
smoke test. There are two real grants. Their little-endian i32 operands
are (17, 25) and (2, 3). Both operations are add. B's legacy request has
no catalog module field. Check the single-add artifact on the native
report and check each nonce, signed request, input, event digest, output
and node version against its matched replay. A continues to run add and
mul. Only public evidence enters either offline verifier.

For B define H(label, map) as lowercase SHA-256 of ASCII
`ailee-bridge-single-add-1/`, the ASCII label, one zero byte and the same
strict canonical CBOR encoding as Bridge/1. Use its bounds, exact scope
fields and target with peer b's own enrolled history, policy, witness and
retained enrollment digest. B's version is `ailee-bridge-single-add/1`.

1. Before either grant W retains the opening scope with a fresh independent
   32-byte challenge. O = H(open, {version, scope, target, count=2}).
   The first signed nonce is the first 32 hex characters of O.
2. Verify the first prefix and roll the native clock. Retain
   C = H(close, {opening=O, heartbeat, first_head}). The second grant
   must use the first 32 hex characters of C. Recheck both events and
   the exact first head at handoff.
3. Before witnessing or export W retains S = H(selection, {closing=C,
   checkpoint_digest}). After guarded acceptance W pins the exact
   terminal receipt sequence and digest. The approval uses Bridge/1
   fields with version `ailee-bridge-single-add-approval/1`.
4. A single terminal handoff for the two events gives each peer one
   witnessed and accepted head. Require the real eight transitions
   enroll, witness_signed, state_sync twice, reserve_attempt twice,
   intent and commit_complete. Check both terminal heads and the exact
   first-import decision, package, checkpoint and intent. A higher
   witness is refused. Live v48 still uses 1.2.0. Offline 1.3.0 verifies
   each independent receipt chain from sequence 1 through 8.
5. B commits H(manifest, {version, scope, heartbeat, execution, accepted})
   using the original field layout and its own scope. Its stage version
   is `ailee-bridge-single-add-stage/1`. Rebuild every byte from verified
   evidence. Substitution of any derived value is refused.

## Pair and view

The closed canonical CBOR pair map (4,096 bytes maximum, no arrays) has
exact keys `version, epoch, tick, a, b`. Version is `ailee-bridge-pair/1`.
Each fixed slot contains exactly `peer_id, commitment, stage_sha256,
approval_sha256, challenge, enrollment_sha256, history_id, trust_sha256,
policy_digest, witness_key, accepted_digest`. Each value is reconstructed
from the approved enrollment, approval and validated immutable stage.
The enrollment hash binds the common run, custodian and both genesis
pins. Hash ASCII `ailee-bridge-pair-1/manifest`, one zero byte and the
exact map bytes with SHA-256. There is no third anchor. More members or
different workloads need a new version.

Use disjoint 0700 directories `a` and `b`, each with its own `pins`
and immutable `store`, plus `pair`, `views/a` and `views/b`. The
create-only `pair/pair.cbor` is the publication boundary. An identical
retry syncs again. A partial stage, missing manifest or conflicting
publication gives no verified comparison. The manifest never changes
with settlement. `seal` creates it after both checks, `verify` rechecks
it without settlement and `status` also replays both bounded journals.

W independently samples one active chain before proof export, fixes the
minimum (3 through 8), and retains SHA-256 of the closed canonical JSON
`ailee-bridge-pair-selection/1` object outside publisher control. Its
only fields are `version, network, pair_digest, minimum_confirmations,
tip, tip_sha256, a, b`. The last two are distinct current 49D observation
digests. The shared 49C tip and its digest are both null on outage.
The 4,096-byte selection and all [49C/D](BRIDGE_SETTLEMENT_V49.md)
limits apply, including eight active headers and sixteen generations.
The lab uses W's separate selection files for reproducibility. Operationally
fence the old cursor before recording either next entry. W retains the
pending inputs and serializes updates. An interrupted pair of appends
can be resumed by exact per-journal retry. Until both succeed the pending
comparison is refused. Never fall back to a previous cursor. Joint rollback
of local storage and W's external cursor remains outside the model.

For each operator reverify its immutable stage, exact journal and every
proof. Require both current results to match W's one tip hash, height,
network and minimum. A stale head, mixed tips or inconsistent evidence
is a hard refusal with no order. Missing inclusion, outage, unknown
lineage, orphaning, shallow proof or equal heights yields unresolved.
Only two confirmation-qualified inclusions at different heights give
`a_before_b` or `b_before_a`. These labels describe inclusion of the two
commitments in that selected regtest chain only. Neither chronology of
execution, finality, authority, independent administration nor global
non-equivocation follows. No reader contacts a wallet or changes trust.

For Gate E follow the pinned environment setup in the linked guides,
using a fresh private scratch directory. Run from the checkout root.

```sh
python -B -m pytest -o addopts='' -p no:cacheprovider -q \
  --basetemp="$scratch/e" pilots/bridge/tests/test_pair.py
```

## 49F selective reorganization

Run the following as a single qualification from the same environment
as Gate E. The live lab requires the installed 1.2.0 operator verifier.
The isolated reader requires approved 1.3.0 and clock binary hashes.
Use pinned Core 30.2 binaries on PATH and the 49C Core digest variables.
Use a new scratch directory. Pytest clears its chosen base on startup.

```sh
umask 077
scratch=$(mktemp -d)
scratch=$(cd "$scratch" && pwd -P)
python -B -m pytest -o addopts='' -p no:cacheprovider -q -s \
  --basetemp="$scratch/f" pilots/bridge/tests/test_pair_recovery.py
sample="$scratch/f/test_selective_recovery0"
```

The disposable v48 fixture creates separate producer, witness and edge
directories. Only the two enrolled TCP routes are redirected to loopback
as in the existing v48 smoke. The pinned TLS peers, actual guarded
handoffs, index and package fetches, RPC/2 custody and relying CAS run
without bypass. The private signing lab is torn down before mining starts.
The miner uses only the isolated synthetic regtest wallet. The retained
49A–D sample supplies no history, signing state, enrollment or approval.

W keeps the ordered selection pins and the two approval hashes separately.
For local replay of this test only, W's original values are in
`approvals.json` and the numbered `.pin` files. Retain them outside the
delivered evidence. With W's original approval variables and terminal
selection digest, use the following after shutdown.

```sh
check_pair() {
  python -B -m pilots.bridge.pair "$@" --bridge "$sample" \
    --approval-sha256 "$A_APPROVAL" --b-approval-sha256 "$B_APPROVAL" \
    --clock "$BRIDGE_CLOCK" --clock-sha256 "$BRIDGE_CLOCK_SHA256" \
    --verifier "$BRIDGE_VERIFY" --verifier-sha256 "$BRIDGE_VERIFY_SHA256" \
    --minimum-confirmations 3
}
check_pair verify
check_pair status --selection "$sample/07.selection" --selection-sha256 "$W_SELECTION"
```

| Observation | A depth | B depth | Comparison |
| --- | --- | --- | --- |
| Initial inclusions | 2 | 1 | Unresolved |
| Both qualified | 4 | 3 | A before B |
| Core stopped | Unavailable | Unavailable | Unresolved |
| Restart and extension | 5 | 4 | A before B |
| B block invalidated and replaced | 3 | Orphaned | Unresolved |
| Same B transaction mined again | 4 | 1 | Unresolved |
| Replacement qualified | 6 | 3 | A before B |

The test retains A's block at 102, replaces B's block at 103 with an
empty block and mines the same B transaction at 105. The new tip at
107 qualifies both proofs. A's proof is exported again at every available
tip. A separate native clock continues from 60 to 120 during the outage
without creating any new paired histories. A second CLI process verifies
the last result after shutdown. The `views` journals retain the raw
headers, transactions and Merkle evidence. Numbered `.result` files and
`trajectory.json` are reports only. The latter includes elapsed lab
milliseconds and the pre/post SHA-256 inventories for both members.
A fresh run changes keys, challenges, commitments and block IDs.
Separate-host 48E.2 qualification and broader scalability remain open.
