# Portable web evidence interchange v1

This is a local 1.8F research profile. Released verifier metadata stays at
1.7.0. No additional executable, network service, Bitcoin node, browser,
wallet, script runtime or external database is required to exchange files.

## A reproducible offline exchange

From the crate directory, build with `cargo build --release --locked`.
The example uses a synthetic snapshot and a fixed, independently generated
byte-profile receipt. Keep the fixture bytes unchanged, including newlines.
Choose a fresh output path.

```sh
BIN=target/release/ailee-verify
F=tests/fixtures/web-observation-v1
"$BIN" export-web-package --snapshot "$F/synthetic-snapshot.json" \
  --receipt "$F/byte-profile-256-receipt.json" --chunk-bytes 256 \
  --output sample.aweb
```

For your own snapshot, create the receipt first using
`ailee-verify compute-web --snapshot capture.json --chunk-bytes 256`.
The export command independently checks both inputs and any proof before
creating a new file. Unix permissions are 0600 or more restrictive.
Existing paths are refused. An interrupted write can leave an incomplete
file. The output contains the exact snapshot including untrusted, possibly
sensitive response bytes. Export neither executes nor renders them.

Transfer only the package. Obtain the expected package commitment and the
body digest through an authenticated channel independent of the received
package. Establish the workload and parameters locally. The following
public test pins apply only to the two tracked fixture files.

```sh
"$BIN" verify-web-package --package sample.aweb \
  --expected-package-sha256 2c9a7f76286fd918a377d0da98e812554f1199865260f1b72ad0b8ffa66a4d78 \
  --expected-sha256 92eeec3de829c1ea4c18edb811928707781d4a3cc85941ac2d39186cd673b796 \
  --workload ailee-web-byte-profile/1 --chunk-bytes 256
```

All four selections are mandatory. A digest copied from untrusted input
has no independent evidentiary value. The verifier cannot determine who
provided the pins. One bit of changed whitespace in a member changes
the expected package commitment even if the computation is identical.

## Wire format

The package is one uncompressed file with no archive extraction, member
paths, references, URL fetch, plugins, code slots, metadata extension
points or trailing data. The maximum size is 2,393,102 bytes.

| In order | Encoding and bound |
|---|---|
| Magic and version | Ten bytes, hex `41494c45452d57454201` |
| Manifest length | Four-byte unsigned big-endian integer, 1 through 1024 |
| Manifest | Exactly that many bytes of canonical compact UTF-8 JSON |
| Snapshot | Exact `ailee-web-snapshot/1` JSON file, 1 through 2,097,152 bytes |
| Receipt | Exact `ailee-web-computation-receipt/1` JSON file, 1 through 32,768 bytes |
| Optional anchor | Exact native Bitcoin proof JSON file, 1 through 262,144 bytes if present |

Manifest fields always occur in order `version`, `snapshot`, `receipt`,
`anchor`, `anchor_target`. Every member descriptor has `bytes` followed
by `sha256`. Use unsigned decimal integers without leading zeroes,
lowercase 64-digit hex digests and literal ASCII strings without escape
substitutions. No whitespace, BOM, duplicate or omitted fields, or other
keys are permitted. Both optional fields are explicitly null when absent.
Otherwise anchor is a descriptor and anchor_target is exactly `receipt`
or `observation`. The example manifest is 270 bytes, printed on one line
without the display newline.

```json
{"version":"ailee-web-package/1","snapshot":{"bytes":716,"sha256":"eb590d72481ff6488f9b8b7c13f26d3de596326f44a4f76550b5a42a37654cde"},"receipt":{"bytes":3283,"sha256":"ffd5a6ffa5e47410a0e2998431d5ea9d965fa43b33f48051548d21d150d0445b"},"anchor":null,"anchor_target":null}
```

Each descriptor hashes the exact member bytes with SHA-256. The field
`package_sha256` is the lowercase hex SHA-256 of the ASCII bytes
`ailee-web-package/1`, one NUL byte, then the canonical manifest bytes.
It differs from a plain file checksum. The framing has a unique encoding.
The example file is 4,283 bytes. The replayed typed receipt digest is
`7b5ab914aedb58a808936c0d914cca18d1b9f3f9d1296836196efea43e9f4f3d`.

The recipient reads one bounded regular file, matches the expected
commitment, verifies exact canonical re-encoding, consumes each exact
range once, verifies every member digest and refuses excess input. The
recipient rehashes the observation and body, compares its independent
body pin, constructs the compiled byte-profile request for the selected
power-of-two chunk size from 256 through 65536 and recomputes the full
typed output and receipt. No cache hit substitutes for import replay.

## Optional anchor policy

Export with `--anchor-proof proof.json --anchor-target receipt` or choose
`observation`. The former binds the portable typed receipt digest and
the latter binds the domain-separated observation digest. Neither binds
the manifest itself. The proof uses the existing native header chain,
transaction, Merkle branch and canonical OP_RETURN or recomputed Taproot
checks. A successful export qualifies no chain. No pin is included.

For an anchored import the recipient must specify the matching target,
`--minimum-confirmations N` (1 through 10000), and
`--trusted-mainnet-tip HASH` obtained independently from a validating
mainnet node in lowercase display order. The native verifier also checks
the mainnet target limit and applies the greater required depth.
There is no fallback to an unpinned chain. The alternative
`--expected-synthetic-tip HASH` explicitly selects a test fixture only,
with exactly one header, bits 0x207fffff, one confirmation and the
matching caller-supplied hash. It never qualifies mainnet. A package
without a proof accepts no anchor options. Proof membership, the
recipient target and both digests must agree.

Required proof fields are `headers_hex`, `anchor_tx_hex`,
`merkle_branch_hex` and `commitment_hex`. Optional fields are
`anchor_header_index`, `required_confirmations`, `tx_index`,
`enforce_retarget`, `start_height`, `taproot_internal_key_hex`,
`taproot_metadata_hash_hex` and `expected_taproot_output_pubkey_hex`.
No nulls, duplicate keys, embedded trust selections or extra fields.

## Inspection and evidence limits

Pass the same complete verification command after
`ailee-verify query --sql 'SELECT body_bytes, chunk_count FROM web_computations' --`.
The replayed report remains in `package_report`. SQL exposes the existing
verification, observation, computation, histogram and separate anchor
projections. Aliases and rows never set evidence predicates.

Alternatively append `--explore` to verification. This opens the existing
menu with the checked in-memory capture and replayed computation. The
session stays offline and disables live capture. A cache hit creates a
fresh local assessment and never inherits a computation anchor. Explorer
exports are separate working artifacts. Only package verification checks
the complete original package.

A successful verification establishes byte consistency against the
chosen pins, deterministic replay and any separately qualified inclusion.
It grants no operational authority. It cannot prove historic capture,
publisher truth, physical or remote execution, independent administration,
clock accuracy, consensus, freshness or Bitcoin finality.
