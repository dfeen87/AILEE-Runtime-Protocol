# V50F — Bidirectional signed evidence exchange and honest divergence

## Protocol contract

AILEE peers exchange an exact public evidence bundle: the canonical upstream
intent, original public v49 execution-history/authority/custody materials,
50C administration-view evidence, and a complete signed 50E observation
journal. The recipient supplies its own independently retained trust and
commitment/approval/observation/enrollment pins, peer head/prefix pins,
native executable pins and independently selected historical view contexts.
They are **not** adopted from a publisher's bundle. Each receiver fully
reconstructs the original intent and independently verifies the observation
journal, not a sender-provided verdict.

A versioned exchange trust record pins network, run ID, commitment,
intent digest, confirmation policy, and two distinct compressed SEC1 P-256
peer keys, separate from the Bitcoin-view administrator/node/registrar keys.
This is a qualification trust profile, not unilateral operational admission.

Each peer publishes an append-only signed statement binding:

- Exact independently selected exchange-trust digest, scope, network and
  upstream immutable commitment.
- Peer identity and monotonic sequence.
- Previous canonical signed-body digest and the exact 50E journal record
  digest for this sequence.

Signatures use low-S fixed `r || s` P-256 ECDSA over
`ailee-mainnet-peer-observation-1/signature\0 || canonical_body`.
The immutable sequence/body identity is the SHA-256 of
`ailee-mainnet-peer-observation-1/body\0 || canonical_body`. The domain
terminator is a single NUL byte. Identical bodies may have different valid
ECDSA signature bytes; those are not equivocation. A receiver MUST retain
both a previously observed sequence/body digest and independently selected
terminal body digest. New signed history cannot silently erase that prefix.

No proof is overwritten by a later observation. The exchange contains all
records and original signed statements, bound by their digests and the
receiver-held cursor. Transfer uses a bounded canonical public bundle and
a four-byte network-order length prefix over an already supplied connection.
The transport prototype opens no listener and does not change Bitcoin's
peer-to-peer protocol or runtime deployment.

## Chain-view divergence versus equivocation

| Situation | Reconciliation classification |
| --- | --- |
| Both peer views agree | Common chain view; compare inclusion evidence |
| Shared history, one newer view | Chain-view lag, not a violation |
| Shared ancestor but diverging block hashes | Chain-view divergence, not a violation |
| No bounded common context | Unresolved view, not a violation |
| Missing/outage view | Peer view unavailable, not a violation |
| Same tip, one shallow proof absent | Evidence asymmetry; no inference of mempool state or dishonesty |
| Same enrolled peer/run/sequence, different validly signed bodies | Explicit signed equivocation evidence |
| Same peer, same body, different valid signature bytes | Same assertion, no equivocation |
| Invalid signature or unpinned scope | Refusal, not evidence of equivocation |

A legitimate reorganization appears as a new signed sequence retaining the
prior evidence. The equivocation checker needs two valid conflicting signed
statements, returns both public signed envelopes and their digests, and does
not claim that a Bitcoin fork was itself malicious. Neither an honest-view
comparison nor a negative conflict test proves global non-equivocation.
The receiver does not select a best chain by peer height or merge settlement
views. Reconciliation requires independently selected current chain context.

## Actual two-way local demonstration

Two separate disposable peer processes exchanged complete proof bundles via
a local socket pair. Each received and reverified the other's public source
material; the receiving verification entry point was *not* supplied with
preinstalled bridge/admin materials. Both used the exact pinned upstream
intent and separately selected trust/observation contexts from the archived
real Core regtest RBF/reorg qualification.

Peer A received B's later head at tip 107; peer B received A's older
head at tip 105. Each independently verified inclusion of the same
transaction `486d6dde5aaa79a4f59b3545e1d0323597e5ad57098eb19c291452a280b51477`
in different historical active blocks:

- Older block `61a5ddfd86378adee36139dd99c4556e319d187f852fca876fa2fd29367b2a47`.
- Replacement block `659e6527a2bcec23f61d10fa80bf432cf290b0b040e11ec36314f583eebfaa40`.

Their last common height was 102. Each separately qualified the commitment
once. No false equivocation flag, no aggregate settlement assertion.
A separate deliberately synthetic same-peer double-sign at sequence 3
detected a conflict. Both signed artifacts remain public and retained.

The exact public peer exchanges and pins are in
`pilots/mainnet/tests/fixtures/peer-exchange-v50f/`.
Trust digest `b3561f9822c789109b5d5f1c19e942f6e7671083c9582becaf4c3cc386fecd97`;
peer A head `a0655e9c31295096e6d6d37e5a31daf88eef12663535ebd6688afadbaaff95fa`;
peer B head `825b06d5ccdac823ab4ce6d140125edb17fb82b07e526b027b34990f7bc3e7ac`.
All keys are explicitly synthetic qualification identities; no private key,
wallet, credential or private operational data is retained.

## Qualification

16 initial test-first cases ran RED. Additional red controls found a
missing receiver-retained prefix guard, missing recognition of asymmetric
shallow proof evidence, and missing complete transportable source-material
envelope. All were implemented and re-tested.
The actual local two-process qualification emits
`V50F_TWO_WAY_PEER_GATE_PASS`.

```sh
# Use the independently pinned native clock and released verifier
# environment from the V50D/V50E gate.
python -m pytest -q pilots/mainnet/tests
python -m pilots.mainnet.tests.qualify_peer_exchange
```

This is an append-only evidence exchange qualification, not a durable
distributed escrow, write-authorized listener or proof of genuinely
separate operators. Live mainnet AILEE commitment inclusion and genuine
separate administration remain outstanding. The next part integrates
the qualified contract into the running AILEE protocol, preserving the
heartbeat, durable one-shot sequence state, and its fail-closed settlement
boundary. Runtime version 49.0.0 is unchanged. No publication, deployment
or mainnet transaction occurred.
