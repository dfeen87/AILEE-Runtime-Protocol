# V50J: compact replayed evidence qualification

A single domain-separated 32-byte commitment binds the exact V50H native
selection, the two independently replayed V49 signed history materials,
their authorization and custody evidence, and the exact V50F signed
peer-journal reconciliation. The manifest includes a domain-separated
two-leaf Merkle root and each history has its own sibling proof. Verification
reconstructs the capsule, verifies both signed peer journals and replays the
original pinned history material; a Merkle proof alone is not a signature,
an execution attestation, or an authority grant.

The two-history profile rejects duplicate history IDs, signed execution
heads, stage/package identifiers, approval digests, witness keys, envelopes
and receipt heads. Count execution records only from the reconstructed
verified source material. Later local-only native checkpoints are counted
separately. The reconciliation preserves historical regtest fork divergence
and records that reconciliation is required; it does not pick a best chain
or assert global non-equivocation.

## Real vByte measurement, narrow scope

The explicit `python -m pilots.mainnet.tests.qualify_evidence_density` gate
uses the same independently pinned bridge binaries, public synthetic
authority material and isolated Core regtest as V50H. It creates one legacy
transaction for the complete batch and checks that Core's reported vSize,
raw serialized bytes and weight agree; then verifies both membership proofs
and the anchor journal after shutdown, including orphaning and requalification.
No real bitcoin, production network, or public listener is involved.

The measured evidence count per actual transaction vByte is not the number
of real operators, throughput, or a forecast. Two distinct replayed histories
and their keys are not proof of two independently administered machines.
A later larger profile must prove distinct authentic histories and operator
administration before counting them. Each operator may retain its own
compact commitment without flooding block space with per-event transactions.
No automatic anchoring or recurring selection retirement is introduced here.

This is a fixed two-history qualification profile, not a claim of arbitrary
multi-operator scale. Bitcoin consensus is unchanged. The 32-byte payload
does not include the full off-chain evidence bytes or transaction overhead.

The first fresh local gate measured 234 vBytes, 2 distinct replayed signed
histories and 4 replayed execution records in one transaction, covering 14
selected native checkpoints (13 local-only). Its measured ratios are 2/234
histories/vByte and 4/234 replayed records/vByte; the actual payload is
32 bytes. The commitment was
`05907058e1a6c9686af717375708f248a184d62bcc1f4442afb737f4c2fb78b6`.
The qualified inclusion sequence was 1 → 0 → 1 after invalidation and
replacement. Transaction signatures and block hashes may vary by run.
