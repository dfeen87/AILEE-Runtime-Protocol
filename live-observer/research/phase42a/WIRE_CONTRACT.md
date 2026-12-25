# Phase 42A Wire Contract Specification (`ailee-vcp-wire/42a-v1`)

## 1. Transport Perimeter (RFC 8446)

- **Loopback Mutual TLS 1.3 Only:** Both `node-issuer` and `node-executor`
  require `minimum_version = TLSv1_3`, `maximum_version = TLSv1_3`, and
  `verify_mode = CERT_REQUIRED` (`check_hostname = False`, verified via explicit
  SPKI SHA-256 and certificate SHA-256 pinning against `allowlist.json`).
  TLS 1.2 and below are rejected at the handshake layer.
- **0-RTT / Early Data Disabled:** Both nodes set `ssl.OP_NO_TICKET`, the
  server explicitly sets `num_tickets = 0`, `max_early_data_size = 0`, and
  `do_handshake_on_connect = False` so `do_handshake()` and allowlist SPKI
  pinning complete before any frame bytes are read.
- **Concurrency & Pre-Auth Bounds:** `PRE_AUTH_TIMEOUT_S = 2.0`,
  `MAX_CONCURRENT_CONNECTIONS = 8`, `MAX_INFLIGHT_FRAMES = 16`.

## 2. Length-Prefixed Framing & RFC 8949 §4.2 Deterministic CBOR

```
+---------------------------+----------------------------------------+
| frame_len (u32 big-endian)| strict deterministic CBOR (frame_len B)|
+---------------------------+----------------------------------------+
```

Pre-authentication bounds enforced strictly **before** Ed25519 / ML-DSA-65
verification (`crypto_verifications` remains unchanged on rejection):

| Bound / Rule | Constant / Requirement | Rejection Error Code |
| --- | --- | --- |
| Frame ceiling | `0 < frame_len <= 65536` (64 KiB) | `ERR_FRAME_TOO_LARGE` / `ERR_FRAME_EMPTY` |
| Nesting depth | `depth <= 16` | `ERR_CBOR_DEPTH_EXCEEDED` |
| Container sizes | `arrays <= 64`, `maps <= 64` | `ERR_CBOR_ARRAY_LIMIT` / `ERR_CBOR_MAP_LIMIT` |
| Lengths | Definite lengths only (`ai != 31`) | `ERR_CBOR_INDEFINITE_LENGTH` |
| Integer widths | Shortest canonical integer/length encoding | `ERR_CBOR_NONCANONICAL_INT` |
| Map keys | `(int, str)` only, unique, bytewise sorted | `ERR_CBOR_DUPLICATE_KEY` / `ERR_CBOR_UNSORTED_KEYS` |
| Trailing bytes | `pos == len(frame_body)` exact EOF | `ERR_CBOR_TRAILING_BYTES` |

## 3. Static Allowlist Schema (`ailee-42a-allowlist-v1`)

Each allowlisted node entry pins:
- `node_id`: `"urn:ailee:42a:node:issuer"` or `"urn:ailee:42a:node:executor"`
- `protocol_version`: `"ailee-vcp-wire/42a-v1"`
- `profile_id`: `"ailee-hybrid-ed25519-mldsa65-v1"` (issuer) or `"ambient-vcp-v4-hybrid-auth"` (executor)
- `tls_cert_sha256` & `tls_spki_sha256`: 64-hex SHA-256 fingerprints of the node's X.509 certificate and DER SPKI
- `ed25519_pub_hex` (32 bytes = 64 hex) & `mldsa65_pub_hex` (1,952 bytes = 3,904 hex)
  — enforced pairwise disjoint across all roles (`ERR_RAW_KEY_ROLE_COLLISION`).

## 4. Outer Wire Envelope & Dual-Profile Signing

Every wire frame decodes to a deterministic CBOR map:
```
{
  "auth": <cose_pair_v1 | vcp_hybrid_v1>,
  "msg_type": "NodeHello" | "NodeHelloAck" | "GrantEnvelopePreview" | "EnvelopeAck" | "WireReject",
  "payload_cbor": <bytes>,
  "profile_id": "ailee-hybrid-ed25519-mldsa65-v1" | "ambient-vcp-v4-hybrid-auth",
  "protocol_version": "ailee-vcp-wire/42a-v1",
  "wire_schema": "ailee-42a-wire-frame-v1"
}
```
- **Issuer signatures (`cose_pair_v1`):** Ordered 2-element array `[ed_cose_sign1, mldsa65_cose_sign1]` reusing Phase 40J `COSE_Sign1` (`alg = -19` and `-49`, content-type `'application/cbor'`, FIPS-204 `ctx = ""`), signing exact `payload_cbor`.
- **Executor signatures (`vcp_hybrid_v1`):** Ambient VCP `HybridSignatureBundle` (`AMBIENT-VCP-V4-SIG-ENVELOPE-V1`, `Ed25519` + `ML-DSA-65`, FIPS-204 `ctx = "ambient-vcp-v4-hybrid-auth"`, raw signature fields encoded as CBOR byte strings), signing exact `payload_cbor`.

### Signed Identity & Anti-Downgrade Fields Inside `payload_cbor`

All four signed message types bind directly inside `payload_cbor` (never trusted from outer framing alone):
- `protocol_version` (`"ailee-vcp-wire/42a-v1"`), `profile_id`, `msg_type`
- `sender_node_id`, `receiver_node_id`, `sender_tls_spki_sha256`
- `epoch` (`>= 1`, monotonic within session), `nonce` (32-hex)
- `boundary`: `{"dispatch_executed": false, "execution_authorized": false, "external_authority": false, "settlement": false, "zero_rtt_allowed": false}`

### Message Types & Explicit Handoff Contract into Phase 42B

1. `NodeHello` / `NodeHelloAck`: Establishes authenticated identity, raw-key binding (`sender_ed25519_pub_hex`, `sender_mldsa65_pub_sha256`), capabilities, monotonic `epoch`, and `hello_digest` session anchor.
2. `GrantEnvelopePreview` / `EnvelopeAck`: Carries the exact **Phase 42B idempotency tuple**:
   ```
   idempotency_key = {
     "canonical_request_digest": sha256(preview_request_cbor),
     "epoch": epoch,
     "executor": "urn:ailee:42a:node:executor",
     "issuer": "urn:ailee:42a:node:issuer",
     "nonce": nonce
   }
   ```
   with `preview_request.execute == false` and `EnvelopeAck.status == "WIRE_CONTRACT_VALIDATED_NO_EXECUTION"`, binding `preview_digest` and `cose_pair_digest` (`sha256("ailee-vcp-cose-pair-v1\0" || u32be(|ed|) || ed || u32be(|pq|) || pq)`). Phase 42B plugs distributed dispatch, retry idempotency, and journal persistence onto this exact authenticated tuple without changing 42A wire framing.
3. `WireReject`: Machine-readable rejection frame (`error_code`, `detail`, `pre_auth`, `authority_granted: false`).

## 5. Structured Rejection Error Codes

- Pre-handshake / allowlist: `ERR_TLS_HANDSHAKE`, `ERR_PEER_NOT_ALLOWLISTED`, `ERR_RAW_KEY_ROLE_COLLISION`
- Pre-auth framing / CBOR: `ERR_FRAME_TOO_LARGE`, `ERR_FRAME_EMPTY`, `ERR_CBOR_DEPTH_EXCEEDED`, `ERR_CBOR_INDEFINITE_LENGTH`, `ERR_CBOR_NONCANONICAL_INT`, `ERR_CBOR_DUPLICATE_KEY`, `ERR_CBOR_UNSORTED_KEYS`, `ERR_CBOR_TRAILING_BYTES`, `ERR_CBOR_ARRAY_LIMIT`, `ERR_CBOR_MAP_LIMIT`
- Identity / downgrade / shape: `ERR_VERSION_MISMATCH`, `ERR_PROFILE_MISMATCH`, `ERR_DOWNGRADE_OR_PROFILE_MISMATCH`, `ERR_SENDER_NODE_ID_MISMATCH`, `ERR_RECEIVER_NODE_ID_MISMATCH`, `ERR_TLS_SPKI_BINDING_MISMATCH`, `ERR_HYBRID_PAIR_INCOMPLETE`
- Crypto / binding: `ERR_SIGNATURE_INVALID`, `ERR_ENV_ACK_BINDING_MISMATCH`
