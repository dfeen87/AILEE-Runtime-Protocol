# AILEE Runtime Protocol v47 — Portable Execution-History Interchange (`ailee-history-interchange/1`)

Status: **Phase 47A design and Phase 47B offline implementation checkpoint (local only; not a release, not peer transport, not production authority).**

Baseline: `d7f0330` (PR #276, `ailee-verify 1.1.0`, directly on top of `a359fde` / PR #275, ARP `v46.0.0`).
Frozen `spec/v1`, `conformance/v1`, `sdk/ailee-interop` (`1.0.0`), `sdk/ailee-verify` (`1.1.0`), historical v45/v46 artifacts, and runtime version metadata (`46.0.0`) remain unchanged.

Phase 47C (peer transport / HTTPS / key-rotation operations), Phase 47D (separate-host adversarial qualification / external operator run), and Phase 47E (release packaging) are **intentionally out of scope** for this checkpoint.

---

## 1. Purpose and Role Separation

`ailee-history-interchange/1` is an additive, explicitly versioned offline envelope that wraps an existing signed v46 canonical execution-history bundle (`ailee-execution-history/operator-v1` or `ailee-runtime-execution/operator-v1`), its deterministic checkpoint, and optional witness and Bitcoin anchor evidence so that two separately operated trust domains (A and B) can exchange histories without sharing private keys, databases, runtime credentials, or privileged filesystems.

Three roles remain strictly non-interchangeable:

1. **Executor**: holds role keys for its own history and produces signed assertions in its own runtime store.
2. **Verifier** (existing independently installed `ailee-verify 1.1.0`): checks canonical encoding, pinned authority, role separation, signatures, chain linkage, retained checkpoints, optional witness/Bitcoin evidence, and independently replays supported fixed Wasm modules (`add` and `mul`).
3. **Relying Operator (Recipient)**: obtains peer trust pins out-of-band, evaluates local acceptance policy, retains peer checkpoint state in a dedicated peer store separate from its own local runtime store, and records an explicit multi-axis verdict.

Importing a peer's history **never** registers that peer as a local issuer/executor, never mutates the recipient's local runtime `state.db` or trust configuration, and never authorizes local execution.

---

## 2. Wire Contract (`ailee-history-interchange/1`)

### 2.1 Encoding and Domain Separation

- Format: **single strict RFC 8949 §4.2 deterministic CBOR map** (no tag 18, no indefinite lengths, no floats, no simple values other than `bool`/`null`, strict UTF-8 text, minimal integer encodings, bytewise-sorted unique map keys, zero trailing bytes).
- Using a single CBOR file instead of a tar/zip archive eliminates path traversal, archive symlinks, duplicate archive members, compression bombs, UID/mode/timestamp drift, and hidden sidecar files.
- Domain-separated manifest digest:
  ```text
  manifest_digest = SHA-256(ASCII("ailee-interchange-1/manifest") || 0x00 || encode_cbor(manifest))
  ```
- Content-addressed package digest:
  ```text
  package_sha256 = SHA-256(raw_package_bytes)
  ```
- All inner v46 objects retain their existing `ailee-history-1/<kind>\0` domain separation unchanged (`policy`, `request`, `grant`, `receipt`, `event`, `checkpoint`, `witness`).

### 2.2 Outer Envelope (exact closed map, 7 keys)

| Key | CBOR Type | Constraint |
| --- | --- | --- |
| `version` | `tstr` | Must equal `"ailee-history-interchange/1"` |
| `manifest` | `map` | Exact 24-key canonical manifest map below |
| `manifest_digest` | `bstr(32)` | Must equal `SHA-256("ailee-interchange-1/manifest\0" \|\| encode_cbor(manifest))` |
| `bundle` | `bstr` | Exact signed v46 canonical CBOR history bytes (`1..=32768` bytes) |
| `checkpoint` | `bstr` | Exact `ailee-history-checkpoint/1` deterministic CBOR bytes (`1..=512` bytes) matching `bundle` |
| `witness` | `bstr \| null` | Optional raw witness CBOR (`1..=512` bytes; exact keys `checkpoint`, `signature`) or `null` |
| `bitcoin_anchor` | `bstr \| null` | Optional raw strict UTF-8 JSON bytes (`1..=262144` bytes; exact 7 v46 anchor keys, no duplicate JSON keys) or `null` |

No unknown keys, no missing keys, no local filesystem paths, no secret keys, no pending reservations, no runtime credentials, and no wall-clock timestamps are permitted.

### 2.3 Manifest (exact closed map, 24 keys)

| Key | CBOR Type | Semantics |
| --- | --- | --- |
| `format` | `tstr` | `"ailee-history-interchange/1"` |
| `history_profile` | `tstr` | `"ailee-execution-history/operator-v1"` or `"ailee-runtime-execution/operator-v1"` |
| `trust_version` | `tstr` | `"ailee-operator-trust/1"` (for single-add) or `"ailee-runtime-operator-trust/1"` (for catalog-v1); must pair strictly with `history_profile` |
| `history_id` | `tstr` | Exactly 32 lowercase hex digits |
| `epoch` | `uint` | Exact integer (`1` in v1 profiles; bool rejected) |
| `network` | `tstr` | `"synthetic-offline"` |
| `operator_key_id` | `bstr(32)` | COSE Ed25519 key thumbprint of `root` (cryptographic key ID, **not** human/org identity or trust) |
| `issuer_key_id` | `bstr(32)` | COSE Ed25519 key thumbprint of `issuer` |
| `executor_key_id` | `bstr(32)` | COSE Ed25519 key thumbprint of `executor` |
| `policy_digest` | `bstr(32)` | `SHA-256("ailee-history-1/policy\0" \|\| encode_cbor(bundle.policy))` |
| `declared_trust_sha256` | `bstr(32)` | Publisher's self-claimed SHA-256 of `trust.cbor`; matched against recipient's independently pinned `trust_sha256`, **never** used as a trust root |
| `bundle_sha256` | `bstr(32)` | `SHA-256(envelope.bundle)` |
| `bundle_bytes` | `uint` | Exact byte length of `envelope.bundle` (`1..=32768`) |
| `event_count` | `uint` | Exact count of signed events in `bundle` (`1..=16`) |
| `head` | `bstr(32)` | Exact digest of the final event (`bundle.head`) |
| `complete_history` | `bool` | Must be `true` (bounded full history from genesis; ambiguous partial prefixes refused in v1) |
| `checkpoint_digest` | `bstr(32)` | `SHA-256("ailee-history-1/checkpoint\0" \|\| envelope.checkpoint)` |
| `checkpoint_sha256` | `bstr(32)` | `SHA-256(envelope.checkpoint)` |
| `checkpoint_bytes` | `uint` | Exact byte length of `envelope.checkpoint` (`1..=512`) |
| `artifact_refs` | `array` | Canonical list of exact `{sha256: bstr(32), export: tstr, bytes: 41}` maps: `[ADD]` for `single-add`, `[ADD, MUL]` for `catalog-v1` |
| `witness_sha256` | `bstr(32) \| null` | `SHA-256(envelope.witness)` iff `envelope.witness != null`, else `null` |
| `witness_bytes` | `uint \| null` | Exact byte length of `envelope.witness` (`1..=512`) iff present, else `null` |
| `bitcoin_anchor_sha256` | `bstr(32) \| null` | `SHA-256(envelope.bitcoin_anchor)` iff `envelope.bitcoin_anchor != null`, else `null` |
| `bitcoin_anchor_bytes` | `uint \| null` | Exact byte length of `envelope.bitcoin_anchor` (`1..=262144`) iff present, else `null` |

*(Note: verify count when editing — the exact closed field list is 24 keys; `contract.py` is normative and tests assert exact parity between doc and code.)*

Fixed artifact references (no arbitrary Wasm):

- `add`: `sha256 = f61fd62f57c41269c3c23f360eeaf1090b1db9c38651106674d48bc65dba88ba`, `export = "add"`, `bytes = 41`
- `mul`: `sha256 = 887740eb3ee4bdebda9e3c13e06046464ae634f6e66cb537acb5fd2131ed2cf0`, `export = "mul"`, `bytes = 41`

### 2.4 Finite Resource Bounds

| Bound | Limit |
| --- | --- |
| Package size without `bitcoin_anchor` | `36,864` bytes (36 KiB) |
| Package size with `bitcoin_anchor` | `307,200` bytes (300 KiB) |
| `bundle` | `1..=32,768` bytes |
| `trust.cbor` (recipient-pinned only; never in package) | `1..=1,024` bytes |
| `checkpoint` | `1..=512` bytes |
| `witness` | `1..=512` bytes |
| `bitcoin_anchor` | `1..=262,144` bytes (256 KiB); `1..=256` headers; `<= 32` Merkle siblings; tx hex `<= 131,072` chars |
| Events per history | `1..=16` |
| CBOR nesting depth | `<= 16` |
| CBOR map entries | `<= 32` (envelope/manifest), `<= 16` (v46 bundle/checkpoint/witness) |
| CBOR array items | `<= 16` (events), `<= 2` (`artifact_refs`) |
| Enrolled peers per recipient store | `<= 256` |
| Recipient peer store file size | `<= 16 MiB` |
| `ailee-verify` subprocess timeout | `15` seconds |
| `ailee-verify` stdout / stderr capture | `<= 131,072` / `<= 16,384` bytes |
| CAS retry attempts on concurrent state change | `1` retry (max `2` total attempts) |

These are format and application bounds, not host RSS, scheduler, or network denial-of-service guarantees.

---

## 3. Identity, Onboarding, and Local Trust Policy

1. **Out-of-band pinning**: the recipient obtains `(trust.cbor, trust_sha256, history_id)` from its own operator onboarding channel and enrolls it via `pin-peer` before importing any package. Self-signed announcements, registry records, or fields inside the package never establish trust.
2. **Key IDs vs. identity claims**: `operator_key_id`, `issuer_key_id`, and `executor_key_id` are cryptographic COSE thumbprints. Optional `peer_label` is strictly a local, informational operator annotation stored only in the recipient's peer store and never placed in exported packages.
3. **Role separation**: `root`, `issuer`, and `executor` must be three distinct 32-byte Ed25519 keys, disjoint from all v46 public qualification fixture keys (`ROOT`, `ISSUER`, `EXECUTOR`). Optional pinned `witness_key` must be disjoint from those three role keys, the public fixture keys, and the recipient's `store.key`. Recipient's `store.key` must be disjoint from all peer and registered local keys.
4. **Local/peer separation**: recipients may register their own local runtime trust via `register-local`. Any attempt to pin a peer with an identical `trust_sha256` or overlapping `root`/`issuer`/`executor` key fails closed. Imported peer checkpoints live solely in `peer_store.db`, never in local runtime `state.db`.
5. **No implicit rotation or pin replacement**: re-pinning an existing `(trust_sha256, history_id)` fails closed (`ERR_INTERCHANGE_PIN_EXISTS`). In v47B, key/policy rotation requires manually pinning a new trust domain out-of-band; automated transition protocols belong to later work.
6. **Optional witness and Bitcoin policies**:
   - `require_witness`: when `true`, packages without witness bytes fail (`ERR_INTERCHANGE_WITNESS_REQUIRED`), and enrolling without `--witness-key` fails (`ERR_INTERCHANGE_WITNESS_PIN_MISSING`). If a package carries witness bytes and the recipient has **no** pinned `witness_key`, the witness is **never** trusted as valid; the verdict records `witness_verification = "unpinned_evidence_not_trusted"`.
   - `require_bitcoin`: when `true`, packages without `bitcoin_anchor` fail (`ERR_INTERCHANGE_BITCOIN_REQUIRED`), and enrolling without `--trusted-mainnet-tip` fails (`ERR_INTERCHANGE_BITCOIN_TIP_MISSING`). If a package carries `bitcoin_anchor` and the recipient has no pinned tip, JSON schema/bounds/commitment are still validated strictly and the verdict records `bitcoin_inclusion = "unpinned_tip_not_verified"`.

---

## 4. Recipient-Owned Store and Compare-and-Swap Semantics

Each recipient initializes a private `0700` directory containing:
- `store.key` (`0600`, regular, `nlink=1`, `euid`-owned, Ed25519 seed for sealing local store records only — never exported).
- `peer_store.db` (`0600`, regular, `nlink=1`, `euid`-owned, SQLite `journal_mode=DELETE`, `synchronous=EXTRA`, `fullfsync=ON`, `trusted_schema=OFF`, `PRAGMA quick_check(1)`).

Exact schema (checked on every open):
- `store_meta (id INTEGER PRIMARY KEY CHECK (id=1), snapshot BLOB NOT NULL, signature BLOB NOT NULL)` — binds `recipient_seal_pub`, `local_trust_sha256s`, `local_role_keys`, and the sorted exact list of `enrolled_pins`.
- `peer_pins (pin_key TEXT PRIMARY KEY, record BLOB NOT NULL, signature BLOB NOT NULL)` — stores exact pinned `trust_cbor` bytes, `trust_sha256`, `history_id`, `history_profile`, `trust_version`, `epoch`, `policy_digest`, and local policy parameters.
- `peer_states (pin_key TEXT PRIMARY KEY, row_version INTEGER NOT NULL, snapshot BLOB NOT NULL, signature BLOB NOT NULL)` — initialized at `pin-peer` time with `row_version = 0`, `count = 0`, `head = GENESIS`.

Composite key:
```text
pin_key = f"{trust_sha256_hex}:{history_id}:{policy_digest_hex}"
```

Missing, extra, swapped, tampered, or unsigned rows in any table fail closed with `ERR_INTERCHANGE_STATE_CORRUPT`. Every accepted update executes an atomic compare-and-swap inside `BEGIN IMMEDIATE`:

```sql
UPDATE peer_states
SET row_version = ?, snapshot = ?, signature = ?
WHERE pin_key = ? AND row_version = ? AND snapshot = ? AND signature = ?
```

| Prior state vs. incoming package | Outcome |
| --- | --- |
| No prior (`row_version = 0`), valid & replayed | Commit (`row_version = 1`), `retained_relation = "unpinned"`, `delivery = "new"` |
| `count > prior.count`, extends `prior.head`, valid & replayed | CAS commit (`row_version + 1`), `retained_relation = "extension"`, `delivery = "new"` |
| `count == prior.count`, `head == prior.head`, identical `package_sha256` and matching `local_policy_sha256` | No write; return exact recorded `verdict` with `delivery = "duplicate"`, `observed_retained_relation = "equal"` |
| `count == prior.count`, `head == prior.head`, **different** `package_sha256` (e.g., stripped witness or altered manifest) or changed `local_policy_sha256` | Refuse (`ERR_INTERCHANGE_CONFLICT`); no write |
| `count < prior.count` (including older valid package) | Refuse (`ERR_HISTORY_ROLLBACK`); no write |
| `count >= prior.count`, divergent event at `prior.count` | Refuse (`ERR_HISTORY_FORK`); no write |
| Concurrent writer changed `row_version` between verify and CAS | Retry at most once against new committed snapshot; if still racing, refuse (`ERR_INTERCHANGE_CONCURRENT_CONFLICT`) |

Every import re-authenticates and replays through `ailee-verify` (with `env={"PATH": ""}`, fresh `0700` temp directory, `trust.cbor` drawn solely from recipient's sealed `peer_pins`) **before** any duplicate check or state write. Local policy requirements are evaluated before returning a duplicate verdict.

---

## 5. Machine-Readable Verdict Contract

No all-purpose `verified: true` field is emitted anywhere. The recorded `verdict` exposes distinct axes:

| Field | Possible Values |
| --- | --- |
| `interchange_format` | `"ailee-history-interchange/1"` |
| `authentication` | `"matched_pinned_peer_signatures"` |
| `authorization_scope` | `"remote_peer_history_only"` |
| `local_execution_authorized` | `false` |
| `trust_policy_modified` | `false` |
| `operational_authority` | `false` |
| `independence_proven` | `false` |
| `replay` | `"matched"` |
| `replay_engine` | `"ailee-wasm-i32/1"` or `"ailee-catalog-i32/1"` |
| `replay_verified` | `true` |
| `execution_verified` | `false` |
| `historical_execution_verified` | `false` |
| `retained_relation` | `"unpinned"` or `"extension"` (duplicate wrapper reports `observed_retained_relation: "equal"`) |
| `complete_through_retained_head` | `true` (on `extension`) or `false` (on `unpinned`) |
| `witness_verification` | `"pinned_signature_matched"` \| `"unpinned_evidence_not_trusted"` \| `"missing"` |
| `bitcoin_inclusion` | `"conditional_on_pinned_tip"` \| `"unpinned_tip_not_verified"` \| `"missing"` |
| `event_inclusion` | `"matched"` \| `"not_requested"` |
| `relying_party_policy` | `"accepted_under_local_policy"` |
| `history_complete` | `false` |
| `omitted_suffix` | `"unknown"` |
| `unresolved_reservations` | `"unknown"` |
| `global_non_equivocation` | `false` |
| `time_evidence` | `"missing"` |

---

## 6. Closed Error Codes

Interchange-layer codes (all fail closed, exit `1`, empty stdout, JSON `{"error": CODE, ...}` on stderr):

- Framing / CBOR / bounds: `ERR_INTERCHANGE_FILE`, `ERR_INTERCHANGE_SIZE`, `ERR_INTERCHANGE_CBOR`, `ERR_INTERCHANGE_DUPLICATE_KEY`, `ERR_INTERCHANGE_FIELDS`, `ERR_INTERCHANGE_EMPTY_HISTORY`.
- Format / profile / epoch / manifest: `ERR_INTERCHANGE_UNKNOWN_VERSION`, `ERR_INTERCHANGE_UNKNOWN_PROFILE`, `ERR_INTERCHANGE_PROFILE_MISMATCH`, `ERR_INTERCHANGE_EPOCH_MISMATCH`, `ERR_INTERCHANGE_MANIFEST_DIGEST`, `ERR_INTERCHANGE_MANIFEST_MISMATCH`, `ERR_INTERCHANGE_ARTIFACT_MISMATCH`, `ERR_INTERCHANGE_CHECKPOINT_MISMATCH`, `ERR_INTERCHANGE_WITNESS_INVALID`, `ERR_INTERCHANGE_ANCHOR_INVALID`.
- Trust / policy / keys / verifier: `ERR_INTERCHANGE_UNKNOWN_PEER`, `ERR_INTERCHANGE_TRUST_MISMATCH`, `ERR_INTERCHANGE_HISTORY_MISMATCH`, `ERR_INTERCHANGE_POLICY_MISMATCH`, `ERR_INTERCHANGE_PIN_EXISTS`, `ERR_INTERCHANGE_ROLE_OVERLAP`, `ERR_INTERCHANGE_LOCAL_KEY_OVERLAP`, `ERR_INTERCHANGE_WITNESS_REQUIRED`, `ERR_INTERCHANGE_WITNESS_PIN_MISSING`, `ERR_INTERCHANGE_BITCOIN_REQUIRED`, `ERR_INTERCHANGE_BITCOIN_TIP_MISSING`, `ERR_INTERCHANGE_VERIFIER_BIN`, `ERR_INTERCHANGE_VERIFIER_MISMATCH`.
- Store / state / concurrency: `ERR_INTERCHANGE_STATE_MISSING`, `ERR_INTERCHANGE_STATE_CORRUPT`, `ERR_INTERCHANGE_CONFLICT`, `ERR_INTERCHANGE_CONCURRENT_CONFLICT`.

Underlying `ailee-verify` normative codes are preserved verbatim on verifier rejection, including: `ERR_REPLAY_OUTPUT_MISMATCH`, `ERR_HISTORY_ROLLBACK`, `ERR_HISTORY_FORK`, `ERR_HISTORY_INCLUSION`, `ERR_OPERATOR_TRUST`, `ERR_SIGNATURE_INVALID`, `ERR_CHECKPOINT_WITNESS`, `ERR_CHECKPOINT_INVALID`, `ERR_CHECKPOINT_BITCOIN`, `ERR_BTC_TRUST`, `ERR_BTC_CONFIRMATIONS`, `ERR_HISTORY_INVALID`, `ERR_HISTORY_MISSING`.

---

## 7. Threat Model and Custody Assumptions

| Threat | Mitigation in 47A/47B | Residual Limit |
| --- | --- | --- |
| Replayed / stale valid prefix | Retained peer checkpoint checked by `ailee-verify`; shorter valid prefix rejected (`ERR_HISTORY_ROLLBACK`). | A **fresh** recipient with no prior checkpoint cannot detect an older valid prefix or withheld suffix. |
| Valid divergent fork | Divergent event at retained count rejected (`ERR_HISTORY_FORK`); witness checks continuity against its own DB. | A fork created *after* the last retained head or shown to two disjoint recipients without shared witness state can escape detection. |
| Trust substitution / unknown authority | Recipient pins `trust.cbor` and `trust_sha256` out-of-band; package never supplies trust roots; `declared_trust_sha256` must match pin. | If an attacker replaces *both* the recipient's out-of-band pin and the package, signatures verify under the attacker's trust. |
| Signed false output | `ailee-verify` independently replays exact `add`/`mul` Wasm bytes after authentication; fails closed (`ERR_REPLAY_OUTPUT_MISMATCH`), even if witnessed. | Applies only to the two fixed 41-byte `i32` modules, not arbitrary Wasm or physical host execution. |
| Storage corruption / tampering / row deletion | `store.key` signs `store_meta` (binding `enrolled_pins`), `peer_pins`, and `peer_states`; schema & `quick_check(1)` enforced; missing/corrupt store never resets. | Restoring an older consistent snapshot of *both* `peer_store.db` and `store.key` (whole-host rollback) is outside local defense. |
| Relays / untrusted delivery / malformed JSON/CBOR | Single strict deterministic CBOR envelope; pre-auth size/depth/field/digest limits; duplicate CBOR and JSON key rejection; no archive extraction; no outbound network calls. | Untrusted packages may carry public fixture test inputs; confidentiality of workload inputs is out of scope in v47. |
| Aliases / symlinks / unsafe permissions | `O_NOFOLLOW`, `S_ISREG`, `st_nlink == 1`, `0700` dirs, `0600` key/store files, `euid` check, explicit absolute verifier binary path outside the package. | Assumes trusted OS kernel and local filesystem semantics (POSIX advisory/SQLite locking, honest `fsync`). |
| Key overlap / role confusion | Enforces distinct `root`/`issuer`/`executor`/`witness`/`store.key`, disjoint from qualification fixtures and registered local operator keys. | Key separation on one host does not prove independent human/organizational administration. |
| Cross-profile downgrade / mixed epochs | Explicit `(history_profile, trust_version)`, `epoch`, and `policy_digest` in manifest, pinned store, and `ailee-verify` policy reconstruction. | Only `epoch = 1` exists in v46/v47B; rotation requires pinning a new trust domain manually. |
| Replaced pins / authority escalation | Re-pinning refused; `peer_store.db` is strictly isolated from local `state.db` and ARP runtime server config. | An administrator with host root access can intentionally modify local configuration. |
| Recipient crash / interrupted persistence | Export writes sibling temp + `fsync` + atomic `os.link` (never leaves truncated output); import commits via atomic SQLite `BEGIN IMMEDIATE` CAS; pre-commit crash leaves prior state, post-commit crash replays exact recorded verdict on retry. | Power loss on filesystems ignoring `fullfsync` is outside software guarantees. |
| Compromised host / role keys | Out of scope for local verification alone; honest flags report `execution_verified: false`, `independence_proven: false`, `global_non_equivocation: false`. | Physical execution, host attestation, TEE quotes, exact wall-clock time, and live Bitcoin finality are **not** claimed. |

Who must protect which state:
- **Operator A** protects A's `root.key` (offline), `issuer.key`, `executor.key`, `state.db`, API bearer credentials, and (if separate) Witness A protects `witness.key` + `witness.db`.
- **Operator B** protects B's `root.key` (offline), `issuer.key`, `executor.key`, `state.db`, API bearer credentials, and (if separate) Witness B protects `witness.key` + `witness.db`.
- **Each recipient** protects its own `peer_store.db`, `store.key`, independently obtained peer `trust_sha256` / `witness_key` / `trusted_mainnet_tip` pins, and its local installation of `ailee-verify`.

---

## 8. Deterministic Test Vector Matrix (`pilots/interchange/fixtures/interchange-v1/`)

Generated deterministically by `python3 -B -m pilots.interchange.vectors` (using dedicated test-only seed keys strictly distinct from v46 `ROOT`/`ISSUER`/`EXECUTOR` qualification identities — **zero operational authority**).

Positive vectors:
1. `single-add-one.cbor` — single-add profile, 1 event (`add`).
2. `catalog-two.cbor` — catalog-v1 profile, 2 events (`add`, `mul`).
3. `catalog-two-witnessed.cbor` — catalog-v1 profile, 2 events with separate witness signature.
4. `catalog-one-prefix.cbor` — catalog-v1 prefix (1 event) for extension/rollback vector pairing.

Negative vectors (covering every rejection class):
- Malformed CBOR / framing: `cbor-noncanonical-int`, `cbor-duplicate-key`, `cbor-unsorted-keys`, `cbor-tagged`, `cbor-trailing-bytes`, `cbor-truncated`.
- Envelope / manifest integrity: `unknown-version`, `unknown-profile`, `profile-trust-mismatch`, `wrong-epoch`, `extra-envelope-field`, `extra-manifest-field`, `bad-manifest-digest`, `bundle-sha256-mismatch`, `checkpoint-mismatch`, `empty-witness-mismatch`, `witness-malformed`, `anchor-duplicate-json-key`, `anchor-wrong-commitment`, `artifact-ref-mismatch`, `complete-history-false`, `empty-bundle`, `oversized-package`.
- Cryptographic / semantic / policy (verified via real `ailee-verify` in tests): `signed-false-output`, `signed-false-witnessed`, `wrong-trust-authority`, `fork-at-event-1` (plus `history-id-mismatch`, `stripped-witness-conflict`, rollback, cross-profile, and epoch mismatch exercised in `test_interchange_offline.py`).

---

## 9. Explicit Non-Claims and Next Phase

This milestone demonstrates bounded, offline, bidirectional portable execution-history exchange between two separately configured operators with independent keys, storage, and recipient-owned retained checkpoints. It does **not** prove or claim:
- independently administered organizations or separate physical hosts (two-process / separate-directory local runs are a stepping stone only),
- peer transport, TLS/mTLS, discovery, gossip, consensus, or peer-authorized execution,
- arbitrary Wasm or native WasmEdge execution,
- physical/historical execution proof, ZK proofs, exact wall-clock time, global non-equivocation, or live Bitcoin finality.

Next phase (only after Don and DOT review 47A/47B): **Phase 47C — Peer transport and independent operator tooling**.
