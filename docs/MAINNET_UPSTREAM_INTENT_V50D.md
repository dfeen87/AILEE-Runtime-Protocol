# V50D — Upstream execution-evidence commitment

Bitcoin remains unchanged. This pilot constructs an immutable candidate
commitment for the upward evidence flow, without creating a transaction or
granting approval to publish/spend. The separate downward chain-view
context is the prior selected Bitcoin tip, not proof of inclusion of this
new commitment.

## What is actually re-verified

1. Independent, retained pair digest and member approval pins select the
   exact public v49 Bridge Pair/1 manifest, two independently replayable
   histories, trust material and custody artifacts.
2. The immutable released v49 native verifier (1.3.0) and native
   simulated-clock binary are separately pinned and executed through the
   existing bridge routines. Peer A's catalog profile and peer B's
   separately versioned single-add profile are reconstructed byte-for-byte.
   This replays signed bounded execution, witness, receipt continuity and
   acceptance, including the exact simulated heartbeat checkpoint.
3. The pair manifest is reconstructed from the **same input byte snapshots**
   just verified, never a cached result or mutable directory reread.
4. The 50C administration gate independently verifies the selected enrollment,
   role endorsements, observation pins, fresh challenge and prior chain
   view. The Bitcoin observer roles are separate from execution-history
   origin roles; their endorsements authenticate the selected view rather
   than grant transaction authority.
5. The new closed-by-reconstruction canonical JSON intent binds both stage
   digests, pair/approval pins, history IDs/heads, witness, custody sequence
   and head digest, decision and policy digests, logical heartbeat, prior
   tip, administration enrollment and exact observation/proof hashes.

## Immutable commitment format

The 32-byte commitment is SHA-256 of the ASCII domain
`ailee-mainnet-upstream-intent-1/manifest`, a single NUL byte, and exact
compact canonical intent JSON (no newline). The candidate Bitcoin script is
`6a20 || commitment` (OP_RETURN followed by a canonical 32-byte push).
This is **script evidence only**, not a transaction, txid, PSBT, wallet
operation, signature, fee selection, or broadcast.

Same immutable evidence and independent pins produce the same commitment
while the caller's age policy permits verification. Re-verification
requires the separately retained commitment and exact input evidence; it
reconstructs the intent and compares exact bytes. Replaying historical
construction with a retained historical verifier-clock policy does not
establish current freshness. A future reorganization changes the
observation of the anchor, never the originally retained intent.

## Qualification

19 initial tests ran RED against the scaffold. After implementation,
additional tests exercise cryptographic re-pinning attacks, bounds, wrong
native binary pin, command-line reconstruction and the exact frozen
public qualification intent. An oversized trust file incorrectly surfaced
as a generic replay error rather than the early bounds gate; a targeted
red test reproduced and corrected that behavior.

The public v49 Bridge Pair/1 fixture contains eight allowlisted public
files, no private key, wallet or runtime state. Pair digest:
`a59d2f6f0511320ab715d3ccefa81706531c5214bafb730227160362ab8b6647`.
A/B bridge commitments, respectively:

- `0e4a987cf84fc686040405134c65768dac73c5624ea5a7919e63f23ae2f1a536`
- `7d7ea8a0a6c28c05de04735a934ef3d7d196472622b0745c8a729038ea17700e`

Both histories carry independently validated eight-receipt chains and
their original simulated tick-50 checkpoint. The prior view uses the
genuine historical mainnet observation captured in V50B at height 981744,
with explicitly synthetic V50C node/admin/registrar credentials. The final
fixture contains only public bytes and synthetic signatures:

- Intent SHA-256 `09ab45247162108b149561da6572325a6f8cc9bda742e36c55adf39b8f6ee2a8`.
- Qualification commitment
  `056c2b41da48b0ed6092cd2e0cdeb2152b1e119811ede6f9a52989693dc4a8e7`.
- Retained fixture pins SHA-256
  `983f76b074759803245cfb3daed744285ca6b20e46076323b4346b4d243fec99`.

This frozen intent is **not anchored**. It establishes independently
reconstructed evidence binding, not real independent administration or
historical physical execution. Never spend or broadcast the qualification
script as though it were an approved operational commitment.

Run the local tests with independently pinned native artifacts:

```sh
export BRIDGE_CLOCK=/path/to/qualified/ailee_dual_clock
export BRIDGE_CLOCK_SHA256='<independently retained binary hash>'
export BRIDGE_VERIFY=/path/to/released/ailee-verify-1.3.0
export BRIDGE_VERIFY_SHA256='<independently retained binary hash>'
python -m pytest -q pilots/mainnet/tests
python -m pilots.mainnet.upstream --help
```

The CLI accepts only local, bounded public inputs. `build` emits a
qualification-only result; `verify` additionally requires an exact
intent file and independently selected commitment. No writes to the bridge
store, Bitcoin accounts, or operational state occur.

Next: conditional Bitcoin inclusion verification and append-only reorg
reconciliation against separately selected current chain evidence.
A genuine live mainnet AILEE anchor is a separate qualification constraint
requiring real approved operators and an explicitly authorized transaction;
a historical Bitcoin transaction or regtest anchor cannot substitute for it.
Runtime 49.0.0 and released verifier versions remain unchanged.
