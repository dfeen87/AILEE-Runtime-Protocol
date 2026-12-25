# AILEE Wire & Auditor Error Codes (`spec/v1/ERROR_CODES.md`)

All rejection codes below are fail-closed. Pre-authentication rejections (`pre_auth = true`) **MUST** occur strictly before Ed25519 or ML-DSA-65 verification. Non-retryable rejections **MUST NOT** be retried by generating a fresh nonce on the same logical authorization.

## 1. Transport, Allowlist & Raw Key Errors

| Code | Layer | `pre_auth` | Retryable | Fail-Closed Action |
| --- | --- | --- | --- | --- |
| `ERR_TLS_HANDSHAKE` | Transport | `true` | No | Close connection immediately; increment `tls_handshake_rejections`. |
| `ERR_TLS_VERSION_DOWNGRADE` | Transport | `true` | No | Reject any non-TLS-1.3 session prior to frame read. |
| `ERR_TLS_NO_PEER_CERT` / `ERR_PEER_CERT_MISSING` | Transport | `true` | No | Reject peer missing X.509 client/server certificate. |
| `ERR_UNEXPECTED_TLS_SESSION_REUSE` | Transport | `true` | No | Close connection if session ticket/reuse occurred (`0-RTT` forbidden). |
| `ERR_PEER_NOT_ALLOWLISTED` | Allowlist | `true` | No | Reject cert SPKI/SHA-256 absent from static peer allowlist. |
| `ERR_ALLOWLIST_SCHEMA` / `ERR_ALLOWLIST_PEERS` / `ERR_ALLOWLIST_KEY_LEN` / `ERR_ALLOWLIST_VERSION` | Allowlist | `true` | No | Refuse startup on malformed allowlist, unsupported wire version, or non-32B Ed25519 / non-1,952B ML-DSA-65 key. |
| `ERR_RAW_KEY_ROLE_COLLISION` / `ERR_TLS_SPKI_COLLISION` | Allowlist | `true` | No | Refuse startup or reject verification on duplicate raw key or SPKI across roles. |

## 2. Pre-Authentication Framing & Deterministic CBOR Errors

| Code | Layer | `pre_auth` | Retryable | Fail-Closed Action |
| --- | --- | --- | --- | --- |
| `ERR_FRAME_HEADER_TRUNCATED` / `ERR_FRAME_EMPTY` | Framing | `true` | No | Send `WireReject` if socket open; drop connection; `crypto_verifications` unchanged. |
| `ERR_FRAME_LENGTH_MISMATCH` | Framing | `true` | No | Reject frame whose body length != 4-byte `u32be` header; zero crypto. |
| `ERR_FRAME_TOO_LARGE` | Framing | `true` | No | Reject frame with `frame_len > 65536` or string/bytes `> 65536`; zero crypto. |
| `ERR_FRAME_READ` | Framing | `true` | Transient socket only | Enforce `PRE_AUTH_TIMEOUT_S = 2.0` monotonic read deadline; zero crypto. |
| `ERR_CBOR_EMPTY` / `ERR_CBOR_TYPE` | CBOR | `true` | No | Reject empty or non-bytes CBOR input prior to decoding; zero crypto. |
| `ERR_CBOR_DEPTH_EXCEEDED` | CBOR | `true` | No | Reject nesting depth `> 16`; zero crypto. |
| `ERR_CBOR_ARRAY_LIMIT` / `ERR_CBOR_MAP_LIMIT` | CBOR | `true` | No | Reject arrays `> 64` or maps `> 64`; zero crypto. |
| `ERR_CBOR_INDEFINITE_LENGTH` | CBOR | `true` | No | Reject `ai == 31` / `0xff` indefinite encodings; zero crypto. |
| `ERR_CBOR_NONCANONICAL_INT` | CBOR | `true` | No | Reject non-minimal integer/length widths; zero crypto. |
| `ERR_CBOR_DUPLICATE_KEY` / `ERR_CBOR_UNSORTED_KEYS` / `ERR_CBOR_KEY_TYPE` | CBOR | `true` | No | Reject duplicate, non-`(int,str)`, or non-bytewise-sorted map keys; zero crypto. |
| `ERR_CBOR_TRAILING_BYTES` / `ERR_CBOR_TRUNCATED` / `ERR_CBOR_INVALID_UTF8` | CBOR | `true` | No | Reject trailing bytes, truncated items, or malformed UTF-8; zero crypto. |
| `ERR_CBOR_UNSUPPORTED_TYPE` / `ERR_CBOR_UNSUPPORTED_AI` / `ERR_CBOR_UNSUPPORTED_INT` / `ERR_CBOR_INT_RANGE` | CBOR | `true` | No | Reject floats, forbidden tags, reserved `ai`, invalid lengths, or `>= 2^64` ints; zero crypto. |
| `ERR_HEX` / `ERR_HEX_LEN` | Encoding | `true` | No | Reject malformed or unexpected-length hexadecimal encodings. |

## 3. Envelope, Anti-Downgrade & Identity Binding Errors

| Code | Layer | `pre_auth` | Retryable | Fail-Closed Action |
| --- | --- | --- | --- | --- |
| `ERR_ENVELOPE_SHAPE` / `ERR_WIRE_SCHEMA` / `ERR_MSG_TYPE` | Envelope | `true` | No | Reject malformed outer envelope prior to signature verification. |
| `ERR_PAYLOAD_TYPE` / `ERR_PAYLOAD_SHAPE` | Envelope | `true` | No | Reject non-bytes or non-map signed `payload_cbor` prior to signature verification. |
| `ERR_VERSION_MISMATCH` / `ERR_PROFILE_MISMATCH` | Anti-Downgrade | `true` | No | Reject unsupported or downgraded outer version/profile prior to crypto. |
| `ERR_DOWNGRADE_OR_PROFILE_MISMATCH` | Anti-Downgrade | `true` | No | Reject when signed `payload_cbor` version/profile disagrees with frozen contract. |
| `ERR_MSG_TYPE_SPLICE` | Anti-Downgrade | `true` | No | Reject when inner `msg_type` differs from outer `msg_type`. |
| `ERR_SENDER_NODE_ID_MISMATCH` / `ERR_RECEIVER_NODE_ID_MISMATCH` | Identity | `true` | No | Reject when signed sender/receiver IDs mismatch authenticated mTLS peer or self. |
| `ERR_TLS_SPKI_BINDING_MISMATCH` | Identity | `true` | No | Reject when `sender_tls_spki_sha256` != verified mTLS peer cert SPKI. |
| `ERR_EPOCH_MONOTONICITY` / `ERR_EPOCH_SHAPE` / `ERR_NONCE_SHAPE` | Identity | `true` | No | Reject invalid epoch or malformed nonce prior to signature verification. |
| `ERR_AUTH_SHAPE` / `ERR_HYBRID_PAIR_INCOMPLETE` | Auth Shape | `true` | No | Reject stripped ML-DSA-65 or malformed `auth` container before crypto. |
| `ERR_COSE_SHAPE` / `ERR_COSE_ALG` / `ERR_COSE_PAYLOAD` / `ERR_PAIR` / `ERR_PAIR_DIGEST_MISMATCH` | COSE Envelope | `false` | No | Reject malformed COSE_Sign1 structure, wrong alg, wrong payload presence, or pair digest mismatch. |
| `ERR_VCP` / `ERR_VCP_EXPIRED` | VCP Envelope | `false` | No | Reject downgraded VCP algorithm, epoch mismatch, or expired `HybridSignatureBundle`. |
| `ERR_HELLO_KEY_BINDING` / `ERR_SESSION_UNBOUND_PREVIEW` | Session | `false` | No | Reject `NodeHello` key mismatch or preview unbound to session `hello_digest`. |
| `ERR_AUTHORITY_BOUNDARY` | Boundary | `false` | No | Reject any `WireReject` or preview attempting to grant execution authority (`authority_granted != false`). |

## 4. Cryptographic, Dispatch, Idempotency & Fencing Errors

| Code | Layer | `pre_auth` | Retryable | Fail-Closed Action |
| --- | --- | --- | --- | --- |
| `ERR_SIGNATURE_INVALID` / `SIGNATURE_INVALID` | Crypto | `false` | No | Reject failed Ed25519, failed ML-DSA-65, cross-context (`ctx`), or HashML-DSA signature. |
| `ERR_FOUR_AXIS_REJECTED` / `ERR_SHARED_CONTEXT_BINDING` | Verification | `false` | No | Reject receipt when `[ax1, ax2, ax3, ax4] != [true, true, true, true]` or private 5-axis bindings diverge; hold promotion. |
| `IDEMPOTENCY_CONFLICT` | Idempotency | `false` | No | Reject `slot_key` reuse with differing `idempotency_key`; emit exact 14-key `WireReject`; zero spawn. |
| `ERR_IDEMPOTENCY_CONFLICT_LEAKAGE` / `ERR_IDEMPOTENCY_CONFLICT_SHAPE` / `ERR_REJECT_PAYLOAD_TYPE` / `ERR_REJECT_SHAPE` | Idempotency Privacy | `false` | No | Reject `IDEMPOTENCY_CONFLICT` `WireReject` payloads missing required fields or leaking extra receipt/execution keys. |
| `ERR_IDEMPOTENCY_TUPLE_MISMATCH` | Idempotency | `false` | No | Reject mismatched computed `slot_key` or `idempotency_key`. |
| `ERR_TERMINAL_STATE_IMMUTABLE` / `ERR_TERMINAL_RECEIPT_MUTATED` / `ERR_RECEIPT_MISMATCH` / `ERR_INVALID_STATE` | State Machine | `false` | No | Reject transition out of terminal state (`VERIFIED_*`/`TERMINAL_HOLD`) or mutated persisted receipt bytes. |
| `UNAUTHORIZED_REQUESTER` | Idempotency | `false` | No | Reject retry/query from non-owning peer; log anomaly; zero spawn. |
| `AUTHORITY_FENCED` | Anti-Failover | `false` | No | Reject standby or unpromoted coordinator unconditionally; zero spawn. |
| `ERR_STALE_EPOCH` / `STALE_EPOCH` | Epoch Fence | `false` / `true` | No | Reject `epoch < min_accepted_epoch`; preserve prior `TERMINAL_HOLD` slots immutable. |
| `EXECUTOR_QUARANTINED` / `QUARANTINED` | Containment | `false` | No | Reject new dispatches while retaining historical slot receipts immutable. |
| `PILOT_CEILING_EXCEEDED` | Budget Gate | `false` | No | Persist zero-spawn denial (`spawn_count = 0`) and return signed `WireReject`. |
| `ERR_UNKNOWN_DISPATCH` / `UNKNOWN_SLOT` | Lookup | `false` | No | Reject `StatusQuery` for unknown `slot_key`. |
| `ERR_CANONICAL_REQUEST_SHAPE` / `ERR_CANONICAL_REQUEST_NONCANONICAL` / `ERR_REQUEST_BYTES_TYPE` | Request | `false` | No | Reject malformed or non-deterministic `CanonicalRequest` CBOR bytes. |
| `ERR_REQUEST_TIMEOUT_BOUNDS` / `ERR_REQUEST_FUEL_BOUNDS` / `ERR_REQUEST_MEMORY_BOUNDS` / `ERR_REQUEST_OUTPUT_BOUNDS` / `ERR_INPUT_TOO_LARGE` / `ERR_UNKNOWN_WASM_MODULE` / `ERR_INPUT_DIGEST_MISMATCH` | Request | `false` | No | Reject out-of-bounds timeout/fuel/memory/output, oversized input (`> 8B`), unpinned Wasm module, or input SHA-256 mismatch. |
| `ERR_SPAWN_COUNT` | Execution | `false` | No | Reject opening whose private record violates single-spawn execution (`spawn_count != 1`). |
| `DISPATCH_UNKNOWN_HOLD` | Deadline | N/A | No | Seal local `TERMINAL_HOLD` on monotonic deadline expiry; block promotion permanently. |

## 5. Transparency, Witness, Public Graph & Auditor Errors

| Code / Condition | Layer | Retryable | Fail-Closed Action |
| --- | --- | --- | --- |
| `INCOMPLETE_HISTORY_HOLD` | Chain Walk | No | Reject log subset omitting locally persisted records in `(head_digest, expected_count)`. |
| `ERR_INCLUSION_PATH` / `ERR_CONS_BOUNDS` / `ERR_CONSISTENCY_MISMATCH` | RFC 9162 / 9942 | No | Reject malformed or root-mismatching inclusion or consistency proofs. |
| `ERR_C2SP_EXTENSION_REJECTED` | C2SP Witness | No | Reject `>= 4`-line extension checkpoint (`400`) even with valid log signature. |
| `ERR_C2SP_FRAMING` / `ERR_C2SP_ORIGIN` / `ERR_C2SP_BODY` / `ERR_C2SP_SIZE` / `ERR_C2SP_ROOT` / `ERR_C2SP_NO_SIG` / `ERR_C2SP_SIG` / `ERR_C2SP_SIG_LINE` / `ERR_C2SP_SIG_LEN` / `ERR_C2SP_SIG_MISSING` | C2SP Checkpoint | No | Reject malformed LF framing, wrong origin, noncanonical size, bad root, or missing/invalid log signature. |
| `ERR_C2SP_COSIG` / `ERR_C2SP_COSIG_LF` / `ERR_C2SP_COSIG_SIGNER` / `ERR_C2SP_COSIG_KID` / `ERR_C2SP_COSIG_TS` | C2SP Cosignature | No | Reject malformed cosignature line, wrong witness key ID, timestamp overflow, or bad signature. |
| `ERR_C2SP_STALE_SIZE` (`409`) | C2SP Witness | Re-sync proof | Return `text/x.tlog.size` `<persisted_size>\n` with zero cosignature. |
| `ERR_C2SP_EQUIVOCATION` (`422`) | C2SP Witness | No | Persist conflicting same-size roots in `rejected` store; refuse cosignature. |
| `HOLD_STRUCTURAL_THRESHOLD` / `HOLD_INSUFFICIENT_DISTINCT_VOTES` / `HOLD_INSUFFICIENT_DIVERSE_VOTES` / `ERR_CORC_SCHEMA` / `ERR_CORC_VOTER` / `ERR_LATE_VOTE_FOLDED` / `ERR_WITNESS_VERDICT_MISMATCH` | CORC D02+D14 | Next round | Freeze round `HOLD`; reject invalid voters or folded late votes; require exact CORC verdict match. |
| `ERR_OPT_IN_SIGNATURE_INVALID` / `ERR_OPT_IN_KEY_MISMATCH` / `ERR_OPT_IN_CONSENT_MISMATCH` | Public Graph | No | Refuse export; keep event `PRIVATE_UNPUBLISHED`. |
| `ERR_PUBLIC_BUNDLE_PATH` | Public Audit | No | Reject operator bundle paths that escape the supplied bundle root or traverse symlinks. |
| `ERR_PUBLIC_LEAKAGE_DETECTED` | Public Audit | No | Reject any public graph/batch/edges/context containing canary tokens or forbidden private fields. |
| `ERR_NON_LEXICOGRAPHIC_BATCH` / `ERR_BATCH_SCHEMA` / `ERR_BATCH_MISMATCH` / `ERR_BATCH_CHAIN_BROKEN` / `ERR_BATCH_DIGEST_MISMATCH` / `ERR_BATCH_ROOT_MISMATCH` / `ERR_BATCH_VERTEX_WINDOW` / `ERR_BATCH_OUTCOME_COUNTS` / `ERR_EDGES_BATCH_DIGEST` | Window Batch | No | Reject non-lexicographic `vertex_ids`, broken `prev_window_batch_digest`, count/root/edges mismatches, or window mismatches. |
| `ERR_SCHEMA` / `ERR_VERTEX_SCHEMA` / `ERR_VERTEX_MISMATCH` / `ERR_VERTEX_ID_DUP` / `ERR_WINDOW_SECONDS` / `ERR_COMMITMENT_SHAPE` / `ERR_ORPHAN_VERTEX` | Vertex Audit | No | Reject malformed public schemas, duplicate/orphan vertices, mismatched CBOR, or wrong commitment fields. |
| `ERR_TS_LEAF_COUNT` / `ERR_MISSING_PUBLIC_RECEIPT` / `ERR_STALE_RECEIPT_ROOT` | Public TS Audit | No | Reject missing public TS leaves, missing sidecars, or stale RFC 9942 receipt roots. |
| `ERR_EPISTEMIC_VIOLATION` / `ERR_DEPENDENCY_REPORT_STATUS` / `ERR_OVERLAP_STATUS` | Public / Dep Audit | No | Reject any artifact claiming `independence_proven = true`, `private_workload_verified = true` in public-only mode, or invalid overlap status. |
| `ERR_OPENING_COMMITMENT_MISMATCH` / `ERR_OUTCOME_CLASS_MISMATCH` / `ERR_UNKNOWN_VERTEX` / `ERR_EMPTY_OPENING` / `ERR_UNKNOWN_OPENING_FIELD` / `ERR_OPENING_SCHEMA` | Opening Audit | No | Reject tampered salt, swapped vertex opening, unknown field/vertex, empty opening, or dishonest outcome flip. |
| `ERR_MANIFEST_SCHEMA` / `ERR_INSUFFICIENT_FIXTURES` / `ERR_FIXTURE_SHA256` / `ERR_VERDICT_MISMATCH` / `ERR_CODE_MISMATCH` / `ERR_UNKNOWN_KIND` / `ERR_UNINDEXED_VECTOR_DRIFT` | Conformance Audit | No | Reject fixture manifest schema, count (`< 42`), SHA-256 drift, unindexed vector drift, or verdict/code mismatches. |
