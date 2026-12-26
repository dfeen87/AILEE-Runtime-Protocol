# Offline operator pilot

This opt-in command has a different trust source from the public
[qualification fixture](README.md). Use only synthetic data. A successful
report means that a policy selected locally authorized these signatures and
the Rust interpreter reproduced every result. It cannot establish production
authority, independent control of the keys, historical execution or time.

## Select local trust

Start at the repository root on Unix with Python 3.10+, the dependencies of
the local Python SDK (including cryptography with raw Ed25519 serialization),
Node 20, 22, 24 or 26, and Rust 1.93.1 with the locked crates cached.
Use a fresh shell for the examples. They simulate separate roles in a private scratch directory
outside the checkout. Keep secrets out of git. Provisioning generates three
independent random Ed25519 keys in exclusive 0600 files under a new 0700
directory. The root signs the closed policy once. Store that key offline.
Give the issuer and executor only their respective key. The verifier needs
only public material.

```sh
set -e
umask 077
export PYTHONPATH="$PWD/sdk/ailee-interop"
cargo +1.93.1 build --offline --locked --manifest-path sdk/ailee-verify/Cargo.toml
verify="$PWD/sdk/ailee-verify/target/debug/ailee-verify"
work=$(mktemp -d "${TMPDIR:-/tmp}/ailee-history.XXXXXXXX")
keys="$work/operator"
pilot_history_id=0123456789abcdef0123456789abcdef
pilot_operator() { python3 -B -m pilots.execution_history.operator "$@"; }
pilot_read_field() { python3 -B -c 'import json,sys; print(json.load(sys.stdin)[sys.argv[1]])' "$1"; }
pilot_operator provision --directory "$keys" --history-id "$pilot_history_id" > "$work/provision.json"
pin=$(pilot_read_field trust_sha256 < "$work/provision.json")
trust="$keys/trust.cbor"
pilot_operator init --trust "$trust" --trust-sha256 "$pin" \
  --executor-key "$keys/executor.key" --state "$work/operator.db"
pilot_append_call() {
  pilot_operator issue --trust "$trust" --trust-sha256 "$pin" --issuer-key "$keys/issuer.key" \
    --nonce "$1" --input-hex "$2" --out "$work/$3.grant"
  pilot_operator run --trust "$trust" --trust-sha256 "$pin" --executor-key "$keys/executor.key" \
    --state "$work/operator.db" --grant "$work/$3.grant" --out "$work/$3.cbor"
}
pilot_append_call 11111111111111111111111111111111 1100000019000000 one
pilot_check_prefix() {
  env -i PATH='' "$verify" verify-operator-history --history-id "$pilot_history_id" \
    --trust "$trust" --trust-sha256 "$pin" "$@"
}
pilot_check_prefix --bundle "$work/one.cbor"
```

In a separate verifier installation, obtain the history ID and lowercase
SHA-256 of the public trust file from your own provisioning records over
a trusted channel. Do not copy pins from the publisher or compute them
from delivered evidence. Changing all pins selects a different authority.
File contents alone cannot tell the verifier who controls that authority.
Private keys are unencrypted local test material. Discard the scratch
directory after the experiment. Do not reset a continuing history by
reprovisioning or reinitializing a missing database.

## Policy and command boundary

The public deterministic CBOR file (at most 1024 bytes) has exactly
`version = ailee-operator-trust/1`, `history_id`, `root`, `issuer`,
`executor`, `policy_digest` and `policy_signature`. Keys and the digest
are 32-byte strings. The 64-byte signature covers the policy message.
The Python and Rust implementations separately reconstruct the only
permitted policy. It uses the qualification workload and limits with
`profile = ailee-execution-history/operator-v1`, `mode = offline_operator`,
these three distinct role keys and a signed history ID. No public fixture
identity is allowed in any role. The artifact, ABI, engine, epoch, maximum
16 events, offline network and resource limits are fixed even for an
otherwise correctly signed policy.

The grant, journal seal, receipt, domain separation, 32 KiB bound and
idempotent retry rules follow the [pilot design](../../docs/EXECUTION_HISTORY.md).
An ambiguous dispatch holds the nonce and prevents further dispatch.
Run with a new output path on exact retry to recover the original prefix.
Operator verification always replays. There is no qualification fallback.
The initial report should show `matched_offline_operator_replay`,
`replay_verified = true` and output `2a000000`.
Missing files yield `ERR_HISTORY_MISSING` in Rust. Wrong trust pins or
scope yield `ERR_OPERATOR_TRUST`. Invalid signatures, malformed data and
mismatched outputs are fatal. A nonzero exit never carries a success report.

## Remember and compare prefixes

Continue the example in the same shell. Keep each checkpoint and its
reported digest in verifier-controlled storage outside the evidence.
Retain a digest separately so that substituting an older file fails.
Choose which head to retain after checking the report. A new checkpoint
never overwrites an existing path.

```sh
pilot_check_prefix --bundle "$work/one.cbor" --checkpoint-out "$work/prior.cbor" > "$work/first.json"
prior_pin=$(pilot_read_field checkpoint_digest < "$work/first.json")
first_event=$(pilot_read_field head < "$work/first.json")
pilot_append_call 22222222222222222222222222222222 ffffffff01000000 two
pilot_check_extension() {
  pilot_check_prefix --bundle "$work/two.cbor" --previous "$work/prior.cbor" \
    --previous-digest "$prior_pin" --event-index 1 --event-digest "$first_event" "$@"
}
pilot_check_extension --checkpoint-out "$work/next.cbor"
pilot_operator status --trust "$trust" --trust-sha256 "$pin" --state "$work/operator.db"
```

A checkpoint is deterministic CBOR (maximum 512 bytes) with exactly
`version = ailee-history-checkpoint/1`, `history_id`, `policy_digest`,
`count` (integer 1–16) and `head`. Both digests are 32-byte strings.
Use the existing domain-separated digest function with kind `checkpoint`
for the whole map and kind `event` for a signed event. An event digest
is also the head through that one-based position. The verifier checks
the full chain from genesis and compares the prior head at its exact
count. Inclusion uses the same authenticated, replayed bytes.

| Observation | Scope of the result |
| --- | --- |
| No prior supplied | `unpinned` validates the submitted prefix alone |
| Same count and head | `equal` covers the retained prefix |
| Longer with matching head at the prior count | `extension` covers that prefix and validates the additional events |
| Shorter or divergent | `ERR_HISTORY_ROLLBACK` or `ERR_HISTORY_FORK` |
| Wrong expected event or position | `ERR_HISTORY_INCLUSION` |

A missing member of a requested pair or a missing file fails closed.
A bad checkpoint pin, scope or count also fails. Save only the result of
a successful command. Disk errors can leave a partial new file.
Never discard a valid prior just because a newer file exists.

`complete_through_retained_head` refers only to the pinned prefix.
A fork after that position and a withheld suffix can be invisible.
An exported prefix omits pending reservations. The verifier reports
`unknown` even when every included event matches. The local `status`
command reads the sealed journal and distinguishes an unresolved hold
from a snapshot with no pending grant. This local observation has no
freshness guarantee and is never an offline completeness certificate.

## Witness the current checkpoint

An optional fourth key signs the exact current checkpoint. Provision it
separately, ideally under another custodian. The example simulates this
with a separate directory. Preserve the witness public key from its own
provisioning record. A key carried by the publisher has no authority.

```sh
pilot_witness_history() {
  python3 -B -m pilots.execution_history.witness "$@" --directory "$work/witness" \
    --trust "$trust" --trust-sha256 "$pin"
}
pilot_witness_history init > "$work/witness-init.json"
witness_pin=$(pilot_read_field witness_key < "$work/witness-init.json")
pilot_witness_history sign --witness-key "$witness_pin" --bundle "$work/one.cbor" --out "$work/one.sig"
pilot_witness_history sign --witness-key "$witness_pin" --bundle "$work/two.cbor" --out "$work/two.sig"
pilot_check_extension --witness "$work/two.sig" --witness-key "$witness_pin"
```

The witness authenticates the entire prefix, checks its own retained
count and head in a locked journal, commits the signed checkpoint, then
exports deterministic CBOR with exactly `checkpoint` and `signature`
(512 bytes maximum). The signature covers the checkpoint message with
kind `witness`. Retrying the same head can recover a lost response.
An older or divergent presentation fails. A missing or corrupt witness
store never initializes on sign. Protect its database and key separately.

The verifier checks the independently supplied public key against all
three operator roles and public fixture identities. It requires an exact
checkpoint match, verifies the signature and separately replays every
event. A witness can sign a correctly authenticated false output.
Replay still refuses that output.

No witness arguments yields `witness_evidence = missing`. Both arguments
are required to obtain `pinned_signature_matched`. Stale, malformed or
wrongly signed evidence is fatal. A previously signed prefix can still be
presented if the verifier has no newer pin. Key separation alone cannot
establish administrative independence, global non-equivocation or
freshness. Restoring an older valid snapshot and its keys can undo local
memory. Retain checkpoint digests beyond the operator and witness stores.

## Optional conditional Bitcoin evidence

The default is `bitcoin_evidence = missing`. An operator may require
an external offline Bitcoin JSON file with `--bitcoin-bundle` and the
last block hash in lowercase display order via `--trusted-mainnet-tip`.
Obtain the hash independently from a trusted validating node. Never take
a tip from the evidence publisher. `--minimum-confirmations` sets a
local floor (default 1). The higher of the local and file minima applies.
If a required input is unavailable, treat the check as unavailable.
Omitting requested evidence to get a positive verdict defeats the check.

The file is a strict subset of the existing Bitcoin verifier format with
exactly seven required fields. The object is limited to 256 KiB.

| Field | Expected value |
| --- | --- |
| `commitment_hex` | Lowercase domain-separated digest of the exact current checkpoint |
| `anchor_tx_hex` | At most 65,536 transaction bytes with canonical OP_RETURN PUSH32 |
| `tx_index`, `merkle_branch_hex` | Zero-based transaction index and at most 32 sibling hashes in internal byte order |
| `headers_hex`, `anchor_header_index` | 1–256 linked 80-byte headers and the zero-based inclusion header position |
| `required_confirmations` | Positive integer, including the inclusion block |

The existing trusted-tip verifier checks txid-bound commitment, Merkle
inclusion, headers, proof of work, confirmations and the supplied tip.
Invalid evidence fails the entire command before checkpoint export.
A conditional match would bound checkpoint existence by the inclusion
block in the pinned chain. It would establish neither consensus nor
freshness. Execution time remains unknown and `time_evidence` stays
`missing`. No node lookup or broadcast is performed.

The isolated test uses a dummy zero-value transaction and two synthetic
low-difficulty headers. The evidence-only command validates their internal
consistency. The operator command rejects them even with a matching hash.
This test exercises no live chain and provides no positive mainnet result.
