# V50C — Authenticated node-administration gate

## Why this gate precedes settlement

V50B observed genuine public Bitcoin mainnet data through two explorers.
That did **not** establish two independent, administered validating nodes.
A public explorer label and a locally calculated digest cannot grant trust.

V50C adds an offline relying-party administration contract. An independent
verifier retains an exact enrollment digest and both observation digests,
selects a fresh challenge, minimum enrollment generation, tip-height floor,
clock and age policy. A successful result binds an agreed header view to
distinct cryptographically enrolled roles and separately endorsed declared
administration domains. It is not a proof of actual physical host control,
live TLS sessions, human identity, independent administration, or settlement.

## Enrollment and challenge

The closed canonical JSON enrollment body has version
`ailee-mainnet-admin-enrollment-body/1`, mainnet network/genesis, profile
(`synthetic_qualification` or `operator_enrolled`), positive generation,
valid-from/until interval (up to 31 days), and exactly two records `a` and `b`.

Each record binds the source, node, administrator, registrar, host, credential
and restore-domain labels, separate node/admin/registrar public keys,
node TLS SPKI digest, and a digest of the independently reviewed
administration evidence. Labels, role public keys and relevant evidence
pins must be distinct across the declared inventory. Known public explorer
labels are refused. The enrollment envelope carries two distinct registrar
endorsements of the identical body. Registrar credentials and the enrollment
digest MUST be obtained through verifier-controlled, independently authorized
channels; self-declared enrollment is not independent trust.

For a particular window, each node and its administrator issue a separate
proof signature, both binding the exact enrollment digest, generation,
role identities, fresh challenge, observation digest, header-window digest
and issuance time. The observation and proof must both be inside enrollment
validity. The verifier still replays the underlying 50A header view under the
externally supplied observation pins and explicit policy.

Signature encoding uses canonical compressed SEC1 P-256 public keys (33
bytes, lowercase hexadecimal), SHA-256 ECDSA, and fixed 64-byte big-endian
`r || s` low-S signatures (128 lowercase hexadecimal digits). Existing
cryptography library performs on-curve validation and signature verification.
The four role-specific domains, each followed by the exact canonical JSON
body, are:

- `ailee-mainnet-admin-enrollment-1/registrar-a\0`
- `ailee-mainnet-admin-enrollment-1/registrar-b\0`
- `ailee-mainnet-admin-proof-1/node\0`
- `ailee-mainnet-admin-proof-1/admin\0`

The terminator is one NUL byte, not the printable characters backslash-zero.
Tests generate deterministic **synthetic** signing keys solely for this
qualification. No production credential is generated, stored or deployed.

## Executable qualification

- 34 initial contract tests failed RED against a deliberate scaffold.
- GREEN after implementation; a subsequent targeted test reproduced an
  observation just before enrollment validity. Corrected before the final
  gate.
- Final 38 V50C tests pass, cumulative **98/98** across V50A–C.
- Real historical mainnet header evidence from the exact V50B public capture
  at block 981744 is replayed with explicitly synthetic re-enrollment and
  genuine separate role signatures.
- Refusal covers even correctly re-signed shared keys/domains, wrong roles,
  replaced enrollment, stale/future observation/proof, challenge or pin
  mismatch, old generation, invalid keys, signature substitution and
  high-S malleability, duplicate fields, and public-explorer-only evidence.
- The CLI returns nonzero without an affirmative verdict for malformed or
  invalid evidence.

```sh
python -m pytest -q pilots/mainnet/tests
python -m pilots.mainnet.administration --help

python -m pilots.mainnet.administration \
  --enrollment ./enrollment.json --enrollment-sha256 "$ENROLLMENT_PIN" \
  --header-window ./window.json \
  --a-observation ./a.json --a-sha256 "$A_PIN" --a-proof ./a-proof.json \
  --b-observation ./b.json --b-sha256 "$B_PIN" --b-proof ./b-proof.json \
  --request-nonce "$FRESH_NONCE" --now "$VERIFIER_TIME" \
  --max-age 60 --minimum-tip-height "$MIN_HEIGHT" --minimum-generation "$GEN"
```

## What remains genuinely blocked

The offline gate verifies possession of the enrolled signing keys and
signatures on declared domain evidence, **not the factual content or
administrative independence of that evidence**. A real launch requires
separately administered actual validating nodes and distinct administrators,
reviewers, credential/restore domains, and live challenge/channel/SPKI
verification. The external administration evidence must be independently
reviewed, not inferred from labels or a public explorer. Even an
`operator_enrolled` label and valid signatures leave
`real_independent_administration_verified`, `live_tls_identity_verified`,
and `physical_host_control_verified` false here. No execution, signing,
settlement, or Bitcoin finality is authorized. The next gate should bind
actual approved execution-history commitments to independent Bitcoin
inclusion/observation evidence while maintaining the declared trust boundary.

No version bump, push, publication, operational changes, or mainnet
transaction creation/broadcast occurred.
