# V50E — Commitment-centric anchor candidates and reconciliation

## The authorization boundary

The immutable V50D commitment is the identity. A transaction ID is only a
candidate carrier of that commitment. A fee replacement, re-broadcast,
mempool eviction, or independently created transaction can change the
candidate txid without requiring re-authorization of the underlying
execution evidence.

That does **not** authorize Bitcoin spending, fee changes, signing or
submission. Wallet/fee authorization is independent and remains outside
this verifier. No mainnet wallet or transaction was used in qualification.

## Candidate and observation invariants

- Verify the exact V50D intent from independently retained inputs and
  replay its evidence, not a cached report. Every candidate transaction's
  txid serialization must contain exactly one zero-valued canonical
  `OP_RETURN PUSH32` for that commitment.
- The txid serialization may be legacy or the stripped non-witness bytes
  of a SegWit transaction. The witness is neither provided nor asserted
  verified. Strict CompactSize parsing, length and count bounds, no
  coinbase or duplicate input, checked output value bounds and exact
  txid eliminate alternate encodings and unbound payloads.
- At most eight distinct candidates, sorted by txid. The cumulative
  inventory cannot silently drop a previously seen candidate.
- Each candidate may have no proof (unconfirmed or unknown) or an
  independently evaluated inclusion attachment. No mempool membership,
  actual RBF ancestry or fee authorization is inferred from absent proof.
- Inclusion requires the exact current-view block hash/height, a
  canonical Merkle branch/index/count (claimed transaction count is not
  intrinsically committed in the header), and the pinned native verifier
  rechecking txid, exact commitment, proof of work, linkage and
  confirmations. Mainnet additionally requires the independently pinned
  validating-view tip through the V50C contract; regtest has a distinct,
  closed window schema and fixed regtest target.
- The caller independently chooses a confirmation floor (3–16). Report all
  qualified txids, but count the commitment **once** if at least one
  candidate is qualified. Two proofs never double-count one commitment.
- Each canonical observation record binds network, commitment, monotonic
  generation, previous record digest, independently selected view digest
  and exact candidate material. The domain-separated terminal record
  digest is independently retained; reject truncation, wrong cursor,
  input profile or invalid independent view.
- An unavailable view has no current qualification and does not infer
  orphaning. A positively different active block hash at a previously
  observed anchor height orphans only that inclusion; another surviving
  candidate stays qualified. The same txid can subsequently requalify
  at a replacement block. Incomplete ancestry without a common ancestor
  refuses rather than making unsupported reorganization inferences.
- This is **bounded read-only journal replay**, not a persistent remote
  CAS journal or a full Bitcoin consensus engine. The records and
  independent selection context must be retained externally.

## Actual disposable Core 30.2 RBF test

In a strictly isolated loopback regtest wallet with disposable test coins,
the fixed qualification commitment was bound to an unconfirmed transaction.
Core's `bumpfee` produced a distinct transaction carrying the same
commitment and a higher synthetic fee. That replacement was mined.
A second separate transaction carried the same commitment, was mined and
then selectively orphaned by invalidating its block. The previous
replacement remained in the active chain; the second transaction was
re-mined at a new block and requalified.

The exact public captured sequence is in
`pilots/mainnet/tests/fixtures/anchor-candidates-regtest/`.
Original, RBF replacement and second txid:
- `8e60e7e792169094907b81cd42c7b46f481f74251d93369ac1975357ce1e5a07`
- `95e11e71aec33e8f8c185f382fc26a4e680415d81b9cf3a1542abd1ff77f7ee6`
- `486d6dde5aaa79a4f59b3545e1d0323597e5ad57098eb19c291452a280b51477`

One commitment throughout:
`056c2b41da48b0ed6092cd2e0cdeb2152b1e119811ede6f9a52989693dc4a8e7`.

The six-generation journal contains the exact proof sets plus an unavailable
observation. Its retained terminal selection digest:
`5d4363ec481260a2b2a5b32847de2e655e2d7c2e7fd4fbb825ce0d1a8318568f`.
Qualified commitment counts: **0 → 0 → 1 → 0 → 1 → 1**.
Files are public inclusion evidence only. Synthetic wallet, private keys,
credentials and private runtime data were not copied.

The tests begin with the 13 RED acceptance/refusal cases. Further
controls exercise conditional mainnet no-inclusion, cross-network refusal,
confirmation-policy change without rewriting the commitment and malformed
context type/size rejection. A second fresh native Core regtest run passed
the same lifecycle against newly generated distinct transaction IDs after
the disposable wallet/node had been stopped.

```sh
# Same independently pinned binaries as the 50D gate.
python -m pytest -q pilots/mainnet/tests
# Explicit isolated regtest qualification only: use pinned Core 30.2 binaries.
python -m pilots.mainnet.tests.qualify_rbf
```

## Mainnet boundary

V50E has a separate mainnet proof path that re-verifies the V50C authenticated
view and passes its independently selected mainnet tip to the released native
Bitcoin verifier. It refuses to treat a regtest attachment as mainnet proof.
The actual public historical mainnet view at 981744 remains verifiable but
contains **no** confirmed transaction for the newly constructed AILEE
qualification commitment. A true live mainnet AILEE inclusion gate therefore
remains outstanding, along with real independently administered nodes.

Neither this observed regtest lifecycle nor a fee bump constitutes mainnet
settlement, Bitcoin finality, real node independence, or operational authority.
Version 49.0.0 remains untouched, with no push, deployment or publication.
