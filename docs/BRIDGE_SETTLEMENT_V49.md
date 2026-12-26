# Bridge settlement on isolated Bitcoin Core regtest

## 49C inclusion/1

[Bridge/1](DUAL_CLOCK_BRIDGE_V49.md) is immutable. The [offline reader](../pilots/bridge/inclusion.py)
reopens the original 0400 stage, checks the caller's local approval digest,
both public trust files and pinned binaries and repeats the original clock,
execution, witness and custody checks. Only that result supplies D. No new
digest enters Bridge/1, the heartbeat checkpoint or the v47 interchange.
A v47 Bitcoin attachment still commits solely to its own checkpoint.

All new documents are closed compact UTF-8 JSON with recursively sorted
keys, ASCII escaping, no whitespace outside strings and no terminal LF.
Reject duplicates, unknown fields, floats, negative numbers, implicit flags,
noncanonical hex, over 16 levels or over 4,096 container starts plus commas.
File identifiers and independent pins are lowercase SHA-256 of the exact
canonical bytes. Block and transaction IDs use Bitcoin display order.

* The verifier retains its own `ailee-bridge-regtest-tip/1` object (512 bytes
  maximum), exactly `version, network, genesis, height, hash`. It pins that
  file's digest separately. Network must be `regtest`, genesis is
  `0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206`,
  height is an integer 1 through 1,000,000. The independent local minimum
  is an explicit integer 3 through 16. No publisher value can set it.
* The untrusted `ailee-bridge-regtest-inclusion/1` attachment (24,576
  bytes maximum) has exactly `version, network, commitment_hex, anchor_tx_hex,
  txid, tx_index, merkle_branch_hex, anchor_height, anchor_block_hash,
  headers_hex`. The commitment is the 32-byte D in lowercase hex. This
  lab deliberately mines one legacy transaction after the coinbase.
  Index is 1, branch is the single coinbase txid in **internal** byte
  order. Legacy transaction size is 10 through 8,192 bytes. A txid proof
  cannot authenticate arbitrary SegWit witness bytes, so the reader rejects
  witness serialization and checks display-order SHA256d of the entire
  transaction. A substring, bare key, witness item, local heartbeat hash
  or original execution checkpoint cannot substitute for `6a20 || D`.
* The 1 to 16 raw 80-byte headers run from anchor through selected tip.
  Require the fixed regtest bits, SHA256d of the final header equal to the
  separately selected hash, and the anchor height equal to selected height
  minus segment length plus one. Send the bounded native fields to the
  approved 1.3.0 `verify-bitcoin-anchor` in consistency mode with index zero
  for the anchor header and inclusion minimum one. The pinned Rust code
  verifies PoW, header linkage, transaction parsing, txid Merkle inclusion
  and the exact OP_RETURN script. Match native txid, block, commitment,
  kind, depth and negative mainnet fields. No regtest pin is ever passed
  to the mainnet option. The independent minimum is applied **after**
  inclusion so a genuine shallow proof remains distinguishable.
* With a valid tip, omitted evidence yields `absent`. A supplied malformed,
  mismatched or unpinned proof is refused. Verified depth below the local
  minimum yields `regtest_included`, otherwise
  `regtest_confirmation_qualified`. These are historical conditional
  results at an explicit tip. An observation or count alone never qualifies.
  There is no independent longest-chain or live freshness determination.

### Real source and reproduction

Only [the disposable test harness](../pilots/bridge/tests/regtest.py)
creates a miner, spends synthetic coinbases or drives mining. It follows
`tests/test_regtest_dual_clock.py` with a unique temporary data directory,
cookie auth, no P2P, loopback-only RPC and a disposable legacy miner address.
It snapshots pinned Core 30.2 binaries and limits each client call to 10 s,
131,072 stdout and 16,384 stderr bytes, with at most 256 calls per lab.
The verifier reads the selected node's synced height, best hash and genesis
separately. The exporter reads block transaction IDs, raw transaction and
headers by active height. No proof field supplies the verifier's pin.
The same local administrator controls the lab. 48E.2 remains outstanding.

Follow the 49B environment setup for the original approved binary hashes
and retained stage. Use a private Mac-local scratch directory outside
Documents. On Linux x86-64 use the existing
`scripts/install_regtest_bitcoin_core.sh` against an empty directory.
On the review Mac use the approved native ARM64 30.2 installation.
Set `CORE_DAEMON_SHA256` and `CORE_CLI_SHA256` from its independently
reviewed binary pins and put those binaries on PATH. `BRIDGE_SAMPLE`
contains the original separate `pins` and `store` directories.
`BRIDGE_APPROVAL` is the preexisting separately held approval digest.

```sh
umask 077
scratch=$(mktemp -d)
scratch=$(cd "$scratch" && pwd -P)
python -B -m pytest -o addopts='' -q -s -p no:cacheprovider \
  --basetemp="$scratch/inclusion" pilots/bridge/tests/test_inclusion.py
verify_regtest() {
    python -B -m pilots.bridge.inclusion \
      --bridge "$BRIDGE_SAMPLE" --approval-sha256 "$BRIDGE_APPROVAL" \
      --clock "$BRIDGE_CLOCK" --clock-sha256 "$BRIDGE_CLOCK_SHA256" \
      --verifier "$BRIDGE_VERIFY" --verifier-sha256 "$BRIDGE_VERIFY_SHA256" \
      --minimum-confirmations 3 "$@"
}
v=pilots/bridge/tests/regtest_v1
verify_regtest --attachment "$v/attachment.json" --tip "$v/tip.json" \
  --tip-sha256 aac1ca1c03957c079286a2b5dfdf5e0352252c59838fe4dc9836dd348706b779
```

The historical Bridge/1 review stage and its four explicit **public-only**
synthetic pin files are tracked under `pilots/bridge/tests/regtest_v1/bridge`.
The materializer verifies an exact five-file hash inventory and creates a
private, new destination with read-only files. It reconstructs the three public
source sidecars from the exact stage and checks each digest for the before/after
inventory; no signing lab or key files
are included. CI uses this exact historical fixture, while fresh A/B and
pair labs independently generate new evidence. For local reproduction:

```sh
python -B -m pilots.bridge.tests.materialize_public_fixture "$scratch/public-fixture"
export BRIDGE_SAMPLE="$scratch/public-fixture"
export BRIDGE_APPROVAL=fdc6f03340abda1fe76aec5f3fe085d1aac789926bfdca3f584a316169e38848
```

The frozen public vector uses the retained 49B review stage. A newly
generated lab has different trust material and D. The frozen transaction
`e49c8a159cad2c244757d2d9f960ab516ecb6f35b2b48b2028bd1565062512ea`
was included at height 102 in
`3e5630b0b1fa9d6304d19b8f6bf4cb6b99dbf92cb9c30e25cc6177878adec2d0`.
It reached depth 3 at height 104 under
`6aa544af3f7249601f595e2756c3d61a8467c525d809a82a0977c422568bbd5b`.
This pin applies only to that historical vector. The fresh test retains its
own proof, tip and result files separately.

All results deny operational, execution and signing authority, proof of
physical time or historical execution, independent administration,
completeness, global non-equivocation, mainnet anchoring and live finality.
The source heartbeat remains a local simulation. This reader never accesses
a wallet or node and makes no change to Bitcoin consensus or published SDKs.

## 49D conditional view and recovery

The [settlement CLI](../pilots/bridge/settlement.py) has no RPC client.
It appends public evidence to a separate private directory and derives the
view anew. No mutable status field, checkpoint update, reimport, signing,
automatic trust update or publisher-supplied boolean exists. All 49C
nonclaims apply to every successful view and every refusal.

### Independent observation

W, the relying party, holds the existing bridge approval, binary pins and
a fixed local minimum (3 through 8 in this narrower profile). W selects
an active regtest tip from its validating node **before** seeing the proof,
walks backwards at most eight headers and reads the node tip again. Accept
only a stable sample. The [disposable lab](../pilots/bridge/tests/test_settlement.py)
uses two independent reads of chain, sync state, height, best hash and
genesis, plus at most eight raw header calls (12 CLI calls per sample).
An inaccessible node yields no tip. The harness has the same bounded
transport as 49C. A synchronized node is assumed to validate its active
chain. Neither this reader nor the public exporter determines chainwork.

The local selection is SHA-256 of one canonical, closed
`ailee-bridge-regtest-observation/1` object, at most 4,096 bytes.

| Field | Required value |
| --- | --- |
| `version`, `network` | Observation version above and `regtest` |
| `commitment`, `stage_sha256` | Reverified D and SHA-256 of the entire original stage |
| `generation`, `previous` | Next integer from 1 to 16 and W's previous selection digest, 64 zeroes for generation 1 |
| `minimum_confirmations` | Exact local policy, constant across all generations |
| `tip`, `tip_sha256` | Independent 49C tip object and digest, both null for outage |
| `recent_headers` | Raw lowercase 80-byte headers, **tip first**, exactly min(8, height) entries excluding genesis, empty on outage |
| `attachment_sha256` | Digest of the exact proposed 49C proof or null if no proof, always null on outage |

W binds the candidate bytes to prevent a different delivery at the same
generation. A digest authenticates a selection only under W's external
retention. It says nothing about inclusion. W keeps a single monotonic
cursor outside the journal, serializes selection, and fences off the
previous view as soon as it selects a new generation. Keep the proposed
bytes and pin across interruption and retry exactly. If the proposal
cannot be validated, quarantine it and report no current verdict. Never
read a fallback pin from the journal, exporter or an old result. Never
promote a result whose selection is no longer current. Loss or joint
rollback of the external cursor and storage is outside this pilot.
This is a single local verifier trust assumption. There is no autonomous
freshness or independent administration claim.

### Reconciliation rules

Every invocation verifies Bridge/1 first, then authenticates the entire
contiguous selection chain under W's supplied head before projecting any
status. Replay includes all historical inclusion proofs through the
pinned 1.3.0 binary. Each ancestry window is checked by recomputing
display-order header hashes and following the previous-block field from
the pinned tip. For shallow windows check the genesis parent too. The
highest matching height shared with the previous available window is the
common ancestor. No shared block in bounds means refusal, even for an
honest long extension. Detached hashes cannot return in a later window.
A selected tip can recur only on exact retry of the latest record.
After an outage this deliberately requires a new node tip.

Each `ailee-bridge-regtest-view/1` reports generation, selection digest,
scope, depth, inclusion, minimum, tip coordinates, common height when
known, and the nonclaims. Current transaction and anchor fields exist
only for a freshly verified inclusion.

| Evidence under W's selection | Derived status |
| --- | --- |
| No tip, no proof | `unavailable`, retain last available window and anchor for later comparison |
| Active view without proof or tracked anchor | `absent`, no statement about all transactions on the chain |
| Tracked anchor without proof or established conflict | `unknown`, including when the new tip is below the anchor |
| Different active hash **at the tracked anchor height** with a common ancestor | `orphaned`, identify the old block separately, clear current inclusion and depth |
| Exact 49C inclusion on the active window | `regtest_included` below the minimum or `regtest_confirmation_qualified` at or above it |

A different tip, inability to contact the node, missing file or smaller
height alone cannot establish orphaning. Missing promised evidence,
invalid proofs and conflicting authorizations are errors. Record a
positive orphan transition before a replacement. A different active
anchor is otherwise refused. A new proof must again bind D and reach
the minimum on its own. No depth transfers, even if the txid repeats.
The original proof remains valid historical evidence at its own pin
under 49C.

### Durable evidence

Use a disjoint, stable 0700 directory on a private local filesystem with
working locks, atomic hard links and fsync. Cooperating writers lock the
directory exclusively, readers share it. Files `01.json` through `16.json`
are immutable single-link 0400 canonical `ailee-bridge-regtest-entry/1`
objects up to 32,768 bytes each. Exactly three fields are allowed,
`version`, `observation` and `attachment` (object or null). There is no
separate mutable pointer. Each call scans at most 20 entries plus one
overflow check, reads at most 16 records and replays at most 16 native
proofs in addition to Bridge/1. Existing 15-second native invocation
and 10-second lock limits apply. Reaching the limit stops publication.
There is no pruning or automatic cursor reset.

The v48 create-only writer fsyncs the temporary file, links without
replacement, unlinks its temporary name and syncs the directory. An
identical last record can be replayed and synced again. A dropped reply
does not advance the generation twice. A crash before link can leave
a private unreferenced temporary file. Up to four such names are ignored.
A two-link record after interruption, gap, corruption, divergent write or
uncertain read is refused. Preserve the evidence for manual recovery.
No result from a failed operation can serve as a current view.

### Repeat the experiment

Follow the 49C setup and use a fresh private scratch location. For the
original 57 bridge regressions select `test_contract.py` and `test_bridge.py`
explicitly under `pilots/bridge/tests`. Later tests additionally require
the retained 49B review sample and Core pins.

```sh
python -B -m pytest -o addopts='' -q -s -p no:cacheprovider \
  --basetemp="$scratch/settlement" pilots/bridge/tests/test_settlement.py
run="$scratch/settlement/trajectory0"
bridge_view() {
    python -B -m pilots.bridge.settlement "$@" \
      --bridge "$BRIDGE_SAMPLE" --approval-sha256 "$BRIDGE_APPROVAL" \
      --clock "$BRIDGE_CLOCK" --clock-sha256 "$BRIDGE_CLOCK_SHA256" \
      --verifier "$BRIDGE_VERIFY" --verifier-sha256 "$BRIDGE_VERIFY_SHA256" \
      --minimum-confirmations 3 --journal "$run/journal" \
      --selection-sha256 "$W_SELECTION"
}
# The lab's verifier-side selection for the terminal positive observation.
# In operation retain the current cursor separately from all delivered files.
W_SELECTION=$(cat "$run/10.pin")
bridge_view status
bridge_view record --observation "$run/10.obs" --attachment "$run/10.proof"
```

The harness queries unavailability after actually stopping Core and
advances a separate native REGTEST_OBSERVATION clock against that outage.
The tick transition from 60 to 120 creates no new Bridge/1 history.
After recovery it shows an extension, then a rollback above the anchor
that reduces depth to two. It requalifies, invalidates the actual anchor
at 102, generates three replacement blocks with empty transaction lists,
then mines the original synthetic transaction again and waits for two
additional blocks. `trajectory.json` records the before/after byte hashes,
observed tips, transaction, blocks, proof identifiers and local elapsed
milliseconds. These times measure the test only. The depth-bound refusal
after a nine-block jump runs against a separate journal copy. The harness
disposes of the miner, cookie and node. No network is deployed.
