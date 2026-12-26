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
