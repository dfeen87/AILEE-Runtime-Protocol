# Signed execution assertions • qualification profile 1

This offline pilot runs a single synthetic integer addition with the local
Node WebAssembly API. The independent Rust command checks what the public
fixture keys signed and whether the supplied events form a linked prefix.
**No execution replay, proof, operational authority, history completeness
or wall-clock evidence is established.** The signing seeds are publicly
derivable. Anyone can produce an authenticated false result. See the
[design and threat model](../../docs/EXECUTION_HISTORY.md).

## Verify a portable prefix

Use this checkout's source build. Its crate version remains unchanged.
The pilot command is unreleased. From the repository root with Rust 1.93.1
and the locked dependencies already cached, run

```sh
cargo +1.93.1 build --locked --offline --manifest-path sdk/ailee-verify/Cargo.toml
verify=./sdk/ailee-verify/target/debug/ailee-verify
pilot_history_id=0123456789abcdef0123456789abcdef
"$verify" verify-execution-assertions --qualification --history-id "$pilot_history_id" \
  --bundle sdk/ailee-verify/tests/fixtures/execution-history-v1/two-events.cbor
```

The binary only needs the file and the locally chosen ID. Never derive the
expected ID from the file under test. The two-event vector records 17 + 25
and wrapping −1 + 1, with reported outputs `2a000000` and `00000000`.
Its head is `27a2118ed805e7d7cf3b0808a43a20fae6c9567fde4d5a3c5e46036c9fde16e9`.
An exit of zero means `authenticated_fixture_assertions` only. The report
keeps `execution_verified`, `proof_verified`, `operational_authority` and
`history_complete` false. A missing file, required field or receipt gives
`ERR_HISTORY_MISSING`. Invalid, malformed, untrusted, unreadable or
unsupported evidence also exits nonzero with its own diagnostic. No
qualification flag means refusal.

## Produce a prefix

The producer uses the local interop SDK, Python 3.10+ with its
`cryptography>=48` dependency, SQLite with rollback journaling, and a local
Node installation. The checked-in vector used Node 24.3.0. The signed
policy permits stable Node 20, 22, 24 and 26. Other versions within these
families change the signed version, signatures and head. No production
keys, wallet, service or external module download is involved.

```sh
export PYTHONPATH="$PWD/sdk/ailee-interop"
work=$(mktemp -d)
pilot_history_id=0123456789abcdef0123456789abcdef
python3 -m pilots.execution_history init --qualification \
  --history-id "$pilot_history_id" --state "$work/state.sqlite"
python3 -m pilots.execution_history run --qualification \
  --history-id "$pilot_history_id" --state "$work/state.sqlite" \
  --nonce 00000000000000000000000000000001 --input-hex 1100000019000000 \
  --out "$work/one.cbor"
python3 -m pilots.execution_history run --qualification \
  --history-id "$pilot_history_id" --state "$work/state.sqlite" \
  --nonce 00000000000000000000000000000002 --input-hex ffffffff01000000 \
  --out "$work/two.cbor"
./sdk/ailee-verify/target/debug/ailee-verify verify-execution-assertions \
  --qualification --history-id "$pilot_history_id" --bundle "$work/two.cbor"
```

Keep one protected local store per history. Use a fresh history ID for
each separate experiment. The repeated example ID is for vector reproduction
only. Initialization exclusively creates a new file. Submission opens an
existing regular file and rechecks the signed snapshot, policy, grants,
receipts and head. Each SQLite transaction takes an immediate write lock,
with DELETE journaling, EXTRA synchronization and fullfsync requested.

1. Commit the complete signed pending grant before starting any worker.
2. Dispatch once. The fixed, memory-free code has no imports or loops. The
   worker gets a three-second subprocess timeout. This bounds the expected
   workload only. No general host memory or process-tree isolation is claimed.
3. Recheck the exact reservation and commit the signed receipt, updated
   prefix and cleared reservation together. Only then write a new export.
4. On lost response, retry the identical request and use a fresh output
   filename. Canonical re-encoding returns the original byte-identical
   prefix, even after later events. A different input on the same nonce
   yields `IDEMPOTENCY_CONFLICT` without returning the original receipt.
   A pending grant blocks all fresh dispatches with `UNRESOLVED_HOLD`.
   This includes timeouts or crashes after reservation. Previously completed
   requests remain readable. There is no automatic reset, timeout override
   or assumed success. Store rollback, deletion and cloning are out of scope.

## Portable encoding

The entire prefix is one deterministic CBOR map, up to 32 KiB, with no
tags, float values, trailing data or extra fields. Depth, array and map
bounds are 16. Binary data and digests are CBOR byte strings. History IDs
and nonces are 32 lowercase hexadecimal characters. Each history has
1–16 events. [profile.py](profile.py) defines the closed schemas.

Let `M(kind, x)` concatenate ASCII `ailee-history-1/`, the ASCII kind,
one NUL byte and deterministic CBOR of x. Let `D(kind, x)` be SHA-256 of
M. Ed25519 signatures cover M directly. Raw module, input and output hashes
use plain SHA-256. The Rust verifier pins the public root key in source.
It also requires the following value of `D(policy, policy)` on the full policy
map, including all delegated keys and limits.

`dd88ff8434933f91e9811516ea510f68ead0540e9898a5b9ace36c6c23894fa3`.

| Object | Binding |
| --- | --- |
| Bundle | History ID, policy, root signature on kind `policy`, exact 41-byte Wasm artifact, ordered events and head. Policy binds profile, mode, algorithm, three distinct public keys, network, epoch, operation, ABI, artifact digest, engine family, guest limits and maximum event count. |
| Grant | Request plus issuer signature on kind `request`. Request binds policy digest, history ID, nonce, eight input bytes and their digest. Inputs are two little-endian i32 bit patterns. |
| Receipt | One-based sequence, previous head, `D(grant, grant)`, slot, idempotency key, Node version, outcome `reported_output`, four little-endian output bytes and their digest. |
| Event | Grant, receipt and executor signature on kind `receipt`. Start with 32 zero bytes and advance the head to `D(event, event)`. No slot may repeat. |
| Local snapshot | Executor signature on kind `state` over the entire history and nullable pending grant. The local state is never required to check an exported prefix. |

Use the existing SDK 42B slot and idempotency helpers with lowercase hex
Ed25519 COSE key thumbprints as issuer and executor IDs, epoch 1,
`history_id + "/" + nonce` as nonce and lowercase hex `D(request, request)`
as request digest. The profile has its own signing domains and conveys
no Wire Spec v1 hybrid, VCP, TEE or ZK verdict.

## Regression commands

With the debug verifier built above and pytest available, run

```sh
PYTHONPATH=sdk/ailee-interop python3 -m pytest -o addopts='' -q pilots/execution_history/tests
cargo +1.93.1 test --locked --offline --manifest-path sdk/ailee-verify/Cargo.toml
```

The cross-language tests also accept `AILEE_VERIFY_BIN` for a separately
built command. They exercise process exits, retries, tampering and the
deliberately false, correctly signed output that future replay must reject.
