# AILEE Frozen Wire Specification v1 (`spec/v1/WIRE_SPEC_V1.md`)

**Status:** Frozen Normative Specification (Phase 43 External Adoption Kit, anchored to `v42.0.0`)
**Normative Keywords:** The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**, **SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **MAY**, and **OPTIONAL** in this document are to be interpreted as described in RFC 2119.

---

## 1. Scope, Operator Roles & Normative Epistemic Invariants

This specification defines the complete, self-contained wire protocol, cryptographic profiles, idempotency state machine, transparency and witness qualification profile, and opt-in public evidence graph format for interoperable AILEE Runtime Protocol nodes. An independent implementer **SHALL** be able to build a conformant node or offline verifier from this specification and [`schema.cddl`](./schema.cddl) alone.

### 1.1 Logical Roles

| Role | Responsibility | Key Isolation Requirement |
| --- | --- | --- |
| **Issuer** | Constructs bounded workload grants, persists `DISPATCH_PERSISTED` prior to send, maintains bare continuity chain, and enforces local monotonic deadlines. | Holds Issuer Ed25519 + ML-DSA-65 + mTLS EC keys only. |
| **Executor** | Enforces mTLS 1.3 allowlist, pre-auth CBOR bounds, durable `UNIQUE(slot_key)` admission, single-spawn execution (`spawn_count <= 1`), epoch fencing, and signed receipts. | Holds Executor VCP Ed25519 + ML-DSA-65 + mTLS EC keys only. |
| **Transparency / Receipt Service** | Operates restricted SCRAPI (`POST /entries`, `GET /entries/<id>`), RFC 9162 Merkle log, RFC 9942 receipts, and C2SP log checkpoint signing. | Holds `log_key` Ed25519 and `ts_role` Ed25519 + ML-DSA-65 keys only. |
| **Witness** | Operates restricted C2SP `tlog-witness v1.1.0` CAS checkpoint persistence and hybrid round voting under CORC `D02`+`D14` blast-radius strata. | Holds only its own Ed25519 + ML-DSA-65 keys and isolated disk state. |
| **Public Graph Publisher / Verifier** | Exports opted-in salted commitments (`PRIVATE_UNPUBLISHED` by default) and audits public batches, openings, and warning-only dependency manifests offline. | Public Verifier requires **zero** private keys or private opening bundles. |

### 1.2 Six Central Normative Invariants

Every conformant node, SDK, and offline verifier **MUST** uphold these six invariants unconditionally:

1. **Lost connection != new authority:** A lost mTLS socket, timeout, or partial response **MAY** delay knowledge of an outcome, but **MUST NEVER** create new execution authority or permit the same grant (`slot_key`) to execute a second time.
2. **No universal exactly-once:** Conformance qualifies **single-executor-scoped durable at-most-once execution with authenticated idempotent state/receipt retrieval** under a deterministic bounded workload profile—**NEVER** universal exactly-once across uncoordinated coordinators or external side-effecting systems.
3. **Inclusion != authorization != completeness:** A verified RFC 9942 inclusion receipt proves log inclusion under the specified root only—**NEVER** authorization, execution validity, or complete execution history.
4. **Commitments != zero-knowledge proofs:** Randomized 32-byte CSPRNG salted SHA-256 commitments conceal private workload attributes in the public graph, but full verification of private workload semantics **MUST** still require authorized openings (`private_workload_verified` **MUST** be `false` in public-only mode).
5. **Warnings != independence proofs:** Signed dependency manifests and observable infrastructure overlap signals support structured warnings only and **NEVER** prove operational, administrative, or physical independence (`independence_proven` **MUST ALWAYS** be `false`).
6. **Default-closed opt-in & no automatic failover:** Every private execution defaults to `PRIVATE_UNPUBLISHED` (`publish_opt_in = false`) unless explicitly opted in via an issuer-signed `OptInDecision`. Uncertain outcomes **MUST** remain `HOLD` (`TERMINAL_HOLD`) with **zero** automatic failover creating competing execution authority.

---

## 2. Transport Perimeter & Pre-Authentication Bounds

### 2.1 Mutual TLS 1.3 Profile (RFC 8446)

Conformant transport endpoints **MUST** enforce all of the following prior to reading any application frame bytes:

1. **TLS Version Lock:** `minimum_version = TLSv1_3` and `maximum_version = TLSv1_3`. Any `TLS 1.2` or earlier ClientHello/ServerHello **MUST** be rejected at the TLS handshake (`ERR_TLS_HANDSHAKE` / `ERR_TLS_VERSION_DOWNGRADE`).
2. **Mutual Certificate Authentication:** `verify_mode = CERT_REQUIRED`. Anonymous or unauthenticated clients/servers **MUST** be rejected.
3. **0-RTT / Early Data Disabled:** Both client and server **MUST** forbid TLS 1.3 early data and session resumption tickets:
   - `OP_NO_TICKET` **MUST** be set on both client and server contexts.
   - Server `num_tickets` **MUST** be `0`.
   - `max_early_data_size` **MUST** be `0`.
   - `do_handshake_on_connect` **MUST** be `False`; explicit `do_handshake()` **MUST** succeed before any socket read.
   - `session_reused` **MUST** be `False`.
4. **Static Peer Allowlist & SPKI SHA-256 Pinning:**
   - Endpoints **MUST** verify the peer's DER-encoded X.509 certificate and DER-encoded `SubjectPublicKeyInfo` (SPKI) SHA-256 digest against a static allowlist (`ailee-42a-allowlist-v1` / `ailee-42d-allowlist-v1`).
   - Hostname verification (`check_hostname`) **MAY** be disabled when explicit SPKI SHA-256 and certificate SHA-256 pinning are enforced against the static allowlist.
   - Unlisted certificates, even if signed by a trusted CA, **MUST** be rejected with `ERR_PEER_NOT_ALLOWLISTED`.
   - All allowlisted peers **MUST** have pairwise distinct `tls_spki_sha256`, 32-byte Ed25519 public keys, and 1,952-byte ML-DSA-65 public keys (`ERR_RAW_KEY_ROLE_COLLISION`, `ERR_TLS_SPKI_COLLISION`).

### 2.2 Binary Framing & Pre-Authentication Resource Bounds

Every wire message **MUST** be transmitted over an authenticated mTLS 1.3 stream as:

```text
+-----------------------------------+------------------------------------------+
| frame_len (4 bytes, u32be)        | canonical_cbor_body (frame_len bytes)    |
+-----------------------------------+------------------------------------------+
```

All pre-authentication bounds **MUST** be enforced **strictly prior to any Ed25519 or ML-DSA-65 verification**. A frame rejected during pre-authentication **MUST NOT** increment cryptographic verification counters (`crypto_verifications` invariant).

| Constant / Bound | Normative Value | Failure Code |
| --- | --- | --- |
| `MAX_FRAME_BYTES` | `65536` (64 KiB) | `ERR_FRAME_TOO_LARGE` / `ERR_FRAME_EMPTY` |
| `MAX_CBOR_DEPTH` | `16` | `ERR_CBOR_DEPTH_EXCEEDED` |
| `MAX_MAP_ENTRIES` | `64` | `ERR_CBOR_MAP_LIMIT` |
| `MAX_ARRAY_ITEMS` | `64` | `ERR_CBOR_ARRAY_LIMIT` |
| `PRE_AUTH_TIMEOUT_S` | `2.0` seconds (local monotonic deadline) | `ERR_FRAME_READ` |
| `MAX_CONCURRENT_CONNECTIONS` | `8` | Connection refused / dropped |
| `MAX_INFLIGHT_FRAMES` | `16` frames per connection | Connection closed |

---

## 3. Strict RFC 8949 §4.2 Deterministic CBOR Rules

All wire envelopes, signed inner payloads, canonical requests, COSE structures, and commitment preimages **MUST** encode and decode under strict RFC 8949 §4.2 deterministic CBOR:

1. **Integer & Length Widths (Shortest Encoding):**
   - Values `0 <= n < 24` **MUST** use additional info `ai = n` directly in the initial byte.
   - `24 <= n < 256` **MUST** use `ai = 24` (1 byte).
   - `256 <= n < 65536` **MUST** use `ai = 25` (2-byte big-endian).
   - `65536 <= n < 2^32` **MUST** use `ai = 26` (4-byte big-endian).
   - `2^32 <= n < 2^64` **MUST** use `ai = 27` (8-byte big-endian).
   - Any non-minimal width **MUST** be rejected with `ERR_CBOR_NONCANONICAL_INT`.
   - Negative integers encode as major type `1` with value `-1 - n` using shortest width.
2. **Definite Lengths Only:** Indefinite-length byte strings, text strings, arrays, maps, and break markers (`ai = 31`, `0xff`) **MUST** be rejected with `ERR_CBOR_INDEFINITE_LENGTH`.
3. **Permitted Types:**
   - Unsigned integers (`major 0`) and negative integers (`major 1`) within 64-bit unsigned magnitude.
   - Byte strings (`major 2`, `len <= MAX_FRAME_BYTES`).
   - Strict UTF-8 text strings (`major 3`, `len <= MAX_FRAME_BYTES`, invalid UTF-8 rejected with `ERR_CBOR_INVALID_UTF8`).
   - Arrays (`major 4`, `len <= MAX_ARRAY_ITEMS`).
   - Maps (`major 5`, `len <= MAX_MAP_ENTRIES`):
     - Map keys **MUST** be `int` or `str` only (`ERR_CBOR_KEY_TYPE`).
     - Map keys **MUST** be unique (`ERR_CBOR_DUPLICATE_KEY`).
     - Map keys **MUST** appear in strictly ascending lexicographical order of their encoded CBOR bytes (`prev_key_bytes < cur_key_bytes`, otherwise `ERR_CBOR_UNSORTED_KEYS`).
   - Simple values (`major 7`): `False` (`0xf4`, `ai=20`), `True` (`0xf5`, `ai=21`), `Null` (`0xf6`, `ai=22`) only. Floating-point numbers and reserved simple values **MUST** be rejected (`ERR_CBOR_UNSUPPORTED_TYPE`).
   - Tag `18` (`major 6`, `tag = 18`, byte `0xd2`) is permitted **ONLY** for `COSE_Sign1` envelopes (`allow_tag18 = true`). Inner signed payloads and canonical requests **MUST** reject all CBOR tags (`allow_tag18 = false`).
4. **Zero Trailing Bytes & Round-Trip Equivalence:**
   - After parsing the root item at depth `0`, parser offset `pos` **MUST** equal `len(raw)` (`ERR_CBOR_TRAILING_BYTES`).
   - Re-encoding the decoded value **MUST** yield byte-for-byte identity with `raw`.

---

## 4. Exact Domain-Separation Strings & Byte-Level Digest Formulas

All hashes use SHA-256 (`32` raw bytes; `64`-char lowercase hexadecimal when serialized as hex strings). Domain separators include an explicit NUL (`0x00`) byte where specified below.

Let `u32be(n)` be the 4-byte big-endian unsigned integer representation of `n`, `cbor(x)` be strict RFC 8949 §4.2 CBOR encoding of `x`, and `canon_json(x)` be UTF-8 JSON with sorted keys, separators `("," , ":")`, `allow_nan=false`, terminated with a single `0x0a` (`\n`) byte.

1. **Canonical Request Digest (42B / 42D):**
   ```text
   canonical_request_digest = SHA-256("ailee-42b-req-v1\0" || canonical_request_bytes)
   ```
   where `canonical_request_bytes = cbor(CanonicalRequest)`.
2. **Dispatch Slot Key (42B / 42D):**
   ```text
   slot_key = SHA-256("ailee-42b-slot-v1\0" || cbor([issuer_node_id, executor_node_id, epoch, nonce]))
   ```
3. **5-Tuple Idempotency Key (42B / 42D):**
   ```text
   idempotency_key = SHA-256("ailee-42b-idem-v1\0" || cbor([issuer_node_id, executor_node_id, canonical_request_digest, epoch, nonce]))
   ```
4. **AILEE Hybrid COSE Pair Digest:**
   ```text
   ailee_grant_pair_digest = SHA-256(
       "ailee-vcp-cose-pair-v1\0"
       || u32be(len(ed_cose)) || ed_cose
       || u32be(len(pq_cose)) || pq_cose
   )
   ```
   (Identical formula applies to `private_bare_pair_digest` over `[bare_ed, bare_pq]`.)
5. **COSE_Key Thumbprints (RFC 9679) & `ailee-pair-id`:**
   ```text
   ed_kid = SHA-256(cbor({1: 1, -1: 6, -2: ed25519_pub_32B}))
   pq_kid = SHA-256(cbor({1: 7, 3: -49, -1: mldsa65_pub_1952B}))
   ailee_pair_id = SHA-256(canon_json({
       "ed_kid": hex(ed_kid),
       "epoch": epoch,
       "kind": kind,
       "payload_sha256": hex(SHA-256(payload_bytes)),
       "pq_kid": hex(pq_kid),
       "profile": "AILEE_ED25519_AND_MLDSA65_V1"
   }))
   ```
6. **Public Evidence Graph Field Commitments (42E):**
   Each field commitment uses an independent 32-byte CSPRNG salt (`os.urandom(32)` in live/fresh mode):
   ```text
   commit_<field> = SHA-256("ailee-42e-commit-v1\0" || utf8(field_tag) || salt_32B || cbor(value))
   ```
   Exact committed tuples:
   - `commit_grant_ref` (`field_tag = "grant_ref"`): `[idempotency_key, ailee_grant_pair_digest]`
   - `commit_workload_spec` (`field_tag = "workload_spec"`): `[wasm_module_sha256, fuel_limit, memory_limit_bytes]`
   - `commit_io_pair` (`field_tag = "io_pair"`): `[input_digest, output_digest_or_reason]` where `output_digest_or_reason` is `output_digest` if `outcome == "VERIFIED_SUCCESS"`, else `reason` string.
   - `commit_private_continuity_ref` (`field_tag = "continuity_ref"`): `private_bare_pair_digest` (64-hex string).
7. **Opaque Public Vertex ID (42E):**
   ```text
   public_event_id = SHA-256(
       "ailee-42e-vertex-v1\0"
       || salt_vertex_32B
       || cbor([commit_grant_ref, commit_workload_spec, commit_io_pair])
   )
   ```
8. **RFC 9162 Merkle Leaf, Internal Node, and Window Batch Root:**
   ```text
   leaf(x)        = SHA-256(0x00 || x)
   parent(l, r)   = SHA-256(0x01 || l || r)
   empty_root()   = SHA-256("")
   window_batch_root = hex(RFC9162Root([bytes.fromhex(vid) for vid in sorted_vertex_ids]))
   batch_digest   = hex(SHA-256(batch_payload_cbor))
   ```

---

## 5. Dual-Profile Hybrid Cryptography

Conformant nodes **MUST NOT** invent or substitute alternative cryptographic primitives. Every signature is conjunctive: **both** Ed25519 and pure FIPS 204 ML-DSA-65 **MUST** verify over the exact same message binding.

### 5.1 Profile A: AILEE COSE Pair (`ailee-hybrid-ed25519-mldsa65-v1`)

Used by Issuer, Transparency Service, Witnesses (round votes), and Public Graph Publisher. Encoded on the wire as `auth = {"kind": "cose_pair_v1", "pair": [ed_cose_sign1, mldsa65_cose_sign1]}`:

- **Algorithms:** `ED = -19` (Ed25519, 32-byte raw pubkey, 64-byte sig), `PQ = -49` (pure ML-DSA-65, 1,952-byte raw pubkey, 3,309-byte sig).
- **FIPS 204 Context & HashML-DSA:** Pure ML-DSA-65 **MUST** be invoked with empty context `ctx = ""` (`0x` empty byte string). Any signature produced with a non-empty FIPS 204 context or via `HashML-DSA` pre-hashing **MUST** fail verification (`ERR_SIGNATURE_INVALID`).
- **Protected Header Map (`ph`):**
  ```text
  {
    1: alg,                                // -19 or -49
    2: critical_labels,                    // ["ailee-hybrid-profile", "ailee-pair-id", "ailee-companion-kid", "ailee-epoch", ...]
    3: content_type,                       // "application/cbor" (wire/manifests/graph) or "application/json" (round votes); omitted on RFC 9942 receipts
    4: kid,                                // 32B COSE_Key thumbprint
    15: {1: "urn:ailee:40j:" + role, 2: "urn:ailee:40j:" + kind},
    "ailee-hybrid-profile": "AILEE_ED25519_AND_MLDSA65_V1",
    "ailee-pair-id": ailee_pair_id,
    "ailee-companion-kid": comp_kid,       // companion algorithm's 32B thumbprint
    "ailee-epoch": epoch
  }
  ```
  RFC 9942 receipts add `395: 1`, `"ailee-tree-size": n`, `"ailee-leaf-index": i` (and list `"ailee-tree-size"`, `"ailee-leaf-index"` in `crit` header `2`, omitting header `3`).
- **COSE Sig_structure Preimage:**
  ```text
  preimage = cbor(["Signature1", ph, b"", payload_or_detached_digest])
  ```
- **Bare vs. Transparent Storage:** Registered/bare COSE entries **MUST** have `unprotected_headers == {}`.

### 5.2 Profile B: Ambient VCP Hybrid Bundle (`ambient-vcp-v4-hybrid-auth`)

Used by the Executor (`signer_key_id = "vcp-executor"`). Encoded on the wire as `auth = {"kind": "vcp_hybrid_v1", "bundle": HybridSignatureBundle}` where `ed25519_sig` (64B) and `mldsa65_sig` (3,309B) are CBOR byte strings (`major 2`):

- **Canonical Preimage Construction (`lp(b) = u32le(len(b)) || b`):**
  ```text
  preimage = lp("AMBIENT-VCP-V4-SIG-ENVELOPE-V1")
          || lp("hybrid_ed25519_mldsa65")
          || lp(utf8(signer_key_id))
          || u64le(epoch)
          || lp(utf8(nonce))
          || u64le(expires_at)
          || lp(payload_cbor)
  ```
- **Verification Rules:**
  1. `bundle.algorithm == "hybrid_ed25519_ml_dsa65"` (legacy/classical-only rejected).
  2. `bundle.epoch == expected_epoch`, `bundle.nonce != ""`, `now < bundle.expires_at`.
  3. Ed25519 verifies `(ed25519_sig, preimage)` against pinned 32-byte raw pubkey.
  4. Pure ML-DSA-65 verifies `(mldsa65_sig, preimage)` with explicit FIPS 204 context `ctx = "ambient-vcp-v4-hybrid-auth"`.

### 5.3 Raw Decoded Public-Key Distinctness

All implementations **MUST** decode every role's Ed25519 public key (exactly 32 raw bytes) and ML-DSA-65 public key (exactly 1,952 raw bytes) and verify pairwise distinctness across all distinct logical roles and epochs (`ERR_RAW_KEY_ROLE_COLLISION`).

---

## 6. Wire Envelopes, Dispatch & Idempotency State Machine

### 6.1 Outer Wire Envelope & Protocol Version Binding

Every framed CBOR message decodes to an outer map with exact keys `{"auth", "msg_type", "payload_cbor", "profile_id", "protocol_version", "wire_schema"}`:
- `wire_schema`: `"ailee-42a-wire-frame-v1"`
- `protocol_version`: `"ailee-vcp-wire/42a-v1"`, `"ailee-vcp-wire/42b-v1"`, or `"ailee-vcp-wire/42d-v1"`
- `profile_id`: `"ailee-hybrid-ed25519-mldsa65-v1"` or `"ambient-vcp-v4-hybrid-auth"`
- **Anti-Downgrade Rule:** Outer `protocol_version`, `profile_id`, and `msg_type` **MUST** match the corresponding fields decoded inside `payload_cbor`; `sender_node_id` and `sender_tls_spki_sha256` inside `payload_cbor` **MUST** match the verified mTLS 1.3 peer certificate pin **prior to** signature verification.

### 6.2 Canonical Request Bounds (`CanonicalRequest`)

| Field | Type / Bounds |
| --- | --- |
| `execution_timeout_ms` | `int` in `[1, 30000]` |
| `fuel_limit` | `int` in `[1, 1000000000]` |
| `input_digest` | 64-hex SHA-256 of `input_bytes` (`len(input_bytes) <= 8`) |
| `max_output_bytes` | `int` in `[1, 4096]` |
| `memory_limit_bytes` | `int` in `[4096, 16777216]` |
| `profile_id` | `"ailee-hybrid-ed25519-mldsa65-v1"` |
| `protocol_version` | `"ailee-vcp-wire/42b-v1"` or `"ailee-vcp-wire/42d-v1"` |
| `wasm_module_sha256` | 64-hex digest present in executor's allowlisted Wasm catalog |

### 6.3 Issuer & Executor State Machines

1. **Issuer Durable Persistence (`DISPATCH_PERSISTED` -> `DISPATCH_PENDING_OUTCOME` -> Terminal):**
   - Issuer **MUST** commit `DISPATCH_PERSISTED` (SQLite WAL `synchronous=FULL` + directory `fsync`) **before** transmitting a single byte on the wire.
   - Upon network drop or `IN_PROGRESS` status, Issuer transitions to `DISPATCH_PENDING_OUTCOME` and retries **exclusively** with the persisted `grant_frame_bytes` (preserving original `epoch` and `nonce`) or signed `StatusQuery`.
   - If the local `CLOCK_MONOTONIC` deadline expires before a valid terminal receipt is verified, Issuer **MUST** seal `TERMINAL_HOLD` (`reason = "DISPATCH_UNKNOWN_HOLD"`, `promotion_allowed = false`) and **MUST NOT** re-issue under a fresh nonce to bypass the hold.
2. **Executor Durable Admission (`ADMITTED_PRE_SPAWN` -> `WORKER_ARMED` -> `EXECUTING` -> Terminal):**
   - Executor **MUST** acquire `BEGIN IMMEDIATE`, enforce `UNIQUE(slot_key)`, check `epoch >= min_accepted_epoch` and admission ceilings (`PILOT_CEILING_EXCEEDED`), and commit `ADMITTED_PRE_SPAWN` (`spawn_count = 0`) **before** spawning a worker process.
   - Once armed (`WORKER_ARMED`, `spawn_count = 1`), worker execution continues independently of client mTLS disconnects.
   - Terminal states (`VERIFIED_SUCCESS`, `VERIFIED_EXECUTION_FAILURE`, `TERMINAL_HOLD`) are **strictly immutable**. Exact serialized `receipt_frame_bytes` **MUST** be persisted and served verbatim on retries.
   - On crash recovery where a worker process is `CONFIRMED_GONE`, Executor **MUST** seal durable `TERMINAL_HOLD` (`spawn_count = 1`, `promotion_allowed = false`). On live orphan or corrupt journal, Executor **MUST** enter `QUARANTINED`.

### 6.4 Retry, Conflict & Exact `IDEMPOTENCY_CONFLICT` Schema

- Same `slot_key` + same `idempotency_key` + non-terminal -> signed `DispatchStatus(state = "IN_PROGRESS", executor_state)`.
- Same `slot_key` + same `idempotency_key` + terminal -> verbatim persisted `ExecutionReceipt` bytes.
- Same `slot_key` + different `idempotency_key` -> signed `WireReject` with `error_code = "IDEMPOTENCY_CONFLICT"`.
  **Strict Collision Privacy Rule:** The signed `payload_cbor` of an `IDEMPOTENCY_CONFLICT` `WireReject` **MUST** contain **ONLY** the exact 14 keys:
  `authority_granted`, `detail`, `epoch`, `error_code`, `idempotency_key`, `msg_type`, `nonce`, `pre_auth`, `profile_id`, `protocol_version`, `receiver_node_id`, `sender_node_id`, `sender_tls_spki_sha256`, `slot_key`.
  Any extra key (such as leaked receipt fields, output digests, or execution metadata) **MUST** cause rejection by conformant auditors.
- Existing `slot_key` queried or retried by a different peer (`sender_node_id != owner`) -> signed `WireReject(UNAUTHORIZED_REQUESTER)`.
- Standby / unpromoted coordinator peer -> signed `WireReject(AUTHORITY_FENCED)`.
- `epoch < min_accepted_epoch` -> signed `WireReject(ERR_STALE_EPOCH)` / `WireReject(STALE_EPOCH)`.
- Governed rotation (`GovernedEpochAdvance`) requires joint valid signatures from `recovery_authority` (`ailee-42d-recovery-auth-v1`) and replacement issuer (`ailee-42d-replacement-pop-v1`, pairwise distinct keys) plus `new_epoch == min_accepted_epoch + 1`.

### 6.5 Local Monotonic Clocks

All timeouts (pre-auth read deadline, dispatch deadline, worker execution timeout, witness round cutoff `round_deadline_ns`) **MUST** use `CLOCK_MONOTONIC` (`time.monotonic_ns()`). Advisory UTC fields (`advisory_utc_ns`, C2SP cosignature timestamps) **MUST NEVER** reorder authority, override epoch fencing, or admit late witness votes.

---

## 7. Transparency, Witnessing & 5-Axis Epistemic Qualification

### 7.1 Restricted SCRAPI & RFC 9942 Header `394`/`396` Receipts

- `POST /entries` (`Content-Type: application/cose`) accepts **ONLY** bare `COSE_Sign1` entries (`unprotected_headers == {}`) signed by an authorized role; returns `202` + `Location` + `Retry-After: 0`. Duplicate bare entries are idempotent. Unavailable service returns `503` without inducing worker re-spawn.
- `GET /entries/<sha256>` returns `204` when `tree_size < 2` or unpolled, else `200` with detached RFC 9942 `COSE_Sign1` receipt (`protected: {..., 395: 1, "ailee-tree-size": n, "ailee-leaf-index": i}`, `unprotected: {396: {-1: [cbor([n, i, path])]}}`, `payload: null`).
- Sidecar wrapping attaches the Ed25519 receipt in unprotected header `394` on a **copy** only (`{394: [ed_receipt_bytes]}`). Bare entries in `continuity_bare.jsonl` **MUST** remain unmodified (`uh == {}`) with `prev_event` hashing bare pair digests only.

### 7.2 Restricted C2SP `tlog-witness v1.1.0` & `Ed25519 cosignature v1.0.1`

- Checkpoint note body **MUST** consist of **exactly 3 LF-terminated lines**:
  `origin\n<canonical_decimal_size>\n<canonical_base64_32B_root>\n`
  followed by `\n\n` and `— <logname> <base64(4B_key_id || 64B_ed25519_sig)>\n` signature lines.
- **Extension Line Rejection:** Any checkpoint carrying `>= 4` body lines (extension lines) **MUST** be rejected (`400`) even when cryptographically validly signed by `log_key`.
- **Compare-and-Swap (CAS) Persistence:** Witnesses **MUST** enforce `old_size == persisted_size` under atomic single-writer durability (`write -> fsync -> rename -> dir fsync`) before returning `200` cosignature (`— ailee.invalid/witness/<wid> <base64(4B_key_id || 8B_u64be_ts || 64B_sig)>\n`, signing `"cosignature/v1\ntime " + ts + "\n" + body`). Stale `old_size` returns `409` (`text/x.tlog.size`, `<persisted_size>\n`); equivocating same-size root forks or invalid consistency proofs return `422` and forensically persist the conflicting notes without cosigning.

### 7.3 CORC `D02` + `D14` Structural & Diversity Evaluation

Given witness roster `R`, blast roots across 7 strata (`ADMINISTRATOR`, `SIGNING_SYSTEM`, `KEY_STORE`, `INFRASTRUCTURE`, `RECOVERY_AUTHORITY`, `POLICY_CONTROL`, `CRYPTO_MATH`), adversary root budget `budget`, threshold `q`, and diversity floor `min_independent_votes`:
1. Across all admissible fault sets of size `<= budget` (plus `prior_roots`), compute `max_c` (max compromised witnesses) and `max_loss` (max compromised + unavailable witnesses).
2. Structural eligibility (`D02`): `max(max_c + 1, floor((n + max_c) / 2) + 1) <= q <= n - max_loss` and `unknown_dependencies == []`.
3. Only timely hybrid votes (`arrival_mono_ns <= round_deadline_ns`) from eligible available witnesses are admitted into the frozen round record; late votes **MUST** be archived separately and **MUST NOT** alter a frozen `HOLD`.
4. Diversity (`D14`): compute exact Maximum Independent Set (`eligible_blast_mis`) over single-root blast overlap among valid timely voters. Admission requires `eligible_blast_mis >= min_independent_votes` (`QUALIFIED_TRANSPARENT_EVIDENCE`).

### 7.4 5-Axis Verdict Table & Chain-Walk Completeness

An execution record promotes to `ADMIT_QUALIFIED` **if and only if** all 5 axes evaluate to `true` (`[true, true, true, true, true]`):

| Axis | Name | Fail-Closed Condition |
| --- | --- | --- |
| 1 | `ailee_native_cose_valid` | Reject if Ed25519 or ML-DSA-65 (`ctx = ""`) fails or retired key used. |
| 2 | `vcp_native_bundle_valid` | Reject if VCP `HybridSignatureBundle` (`ctx = "ambient-vcp-v4-hybrid-auth"`) fails. |
| 3 | `raw_key_roles_distinct` | Reject if any two roles share decoded 32B Ed25519 or 1,952B ML-DSA-65 key. |
| 4 | `shared_context_binding_valid` | Reject if `slot_key`, `idempotency_key`, `canonical_request_digest`, `ailee_grant_pair_digest`, or `outcome` diverge (`[true,true,true,false,true]` -> **REJECT**). |
| 5 | `transparency_and_witness_valid` | Reject if 1-to-1 RFC 9942 receipts, RFC 9162 consistency, witness quorum, or full `(head_digest, expected_count)` bare `prev_event` chain walk fails (`INCOMPLETE_HISTORY_HOLD`). |

---

## 8. Public Evidence Graph & Dependency Manifests

1. **Default-Closed Opt-In:** Records default to `PRIVATE_UNPUBLISHED`. Only an issuer-signed `ailee-42e-opt-in-decision-v1` with `publish_opt_in == true` and `public_graph_scope == "ailee-42e-public-graph-v1"` permits exporting a `PublicVertex`.
2. **Salted Commitments & Privacy Redaction:** Live/fresh exports **MUST** generate 5 independent 32-byte CSPRNG salts (`os.urandom(32)`). Public vertices and window batches **MUST NOT** contain `slot_key`, `idempotency_key`, `nonce`, `wasm_module_sha256`, `input_digest`, `output_digest`, `input_hex`, `output_hex`, `advisory_utc_ns`, `exec_elapsed_mono_ms`, `elapsed_ms`, `stdout`, `stderr`, `hostname`, `host_a_ip`, `host_b_ip`, `file_path`, or `gas_used`.
3. **Coarse Windows & Lexicographic Ordering:** `coarse_window_id = floor(advisory_utc_s / coarse_window_seconds)`. Within each `PublicWindowBatch`, `vertex_ids` **MUST** be sorted strictly lexicographically by `bytes.fromhex(public_event_id)` (never chronologically), with `prev_window_batch_digest` chained (`"0"*64` initially).
4. **Selective & Full Openings:**
   - Selective (`ailee-42e-selective-opening-v1`): verifies `vertex_salt_hex`, `all_commitments`, `public_event_id`, and disclosed `revealed_fields`; yields `private_workload_verified = false`.
   - Full (`ailee-42e-authorized-opening-v1`): verifies all 4 salted commitments, `outcome_class == private_record.outcome`, signed `OptInDecision`, and (with private key context) full 5-axis private signatures + `spawn_count == 1`.
5. **Signed `DependencyManifest` & Overlap Warnings:**
   - Roles publish signed `ailee-42e-dependency-manifest-v1` declaring operator, provider, ASN, region, PKI CA, trust root, and runtime lineage.
   - Verifiers check signatures and raw keys, emit warnings (`MISSING_OR_INVALID_MANIFEST`, `SHARED_DECLARED_*`, `CORC_POTENTIAL_COLLECTIVE_CASCADE_WARNING`, `OBSERVED_CORRELATED_TIMEOUT_OVERLAP`, `OBSERVED_SHARED_ENDPOINT_PREFIX`), and **MUST** set `overlap_status` to `"OVERLAP_WARNINGS_PRESENT"` or `"NO_DECLARED_OR_OBSERVED_OVERLAP_DETECTED"`.
   - **`independence_proven` MUST ALWAYS be `false`.** Any bundle or dependency report asserting `independence_proven == true` **MUST** be rejected fail-closed.
