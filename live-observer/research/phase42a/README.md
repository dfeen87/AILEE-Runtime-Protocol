# Phase 42A — Federated Node Identity and Wire Contract

**Scope: `FEDERATED_TWO_NODE_MTLS13_WIRE_CONTRACT_ONLY`.**
Phase 42A opens the V42 research track by qualifying an authenticated two-node
loopback transport, strict RFC 8949 §4.2 deterministic CBOR framing, static
allowlist SPKI pinning, dual-profile Ed25519 + pure ML-DSA-65 identity binding,
and anti-downgrade wire contract between two separate OS processes (`node-issuer`
and `node-executor`) over `127.0.0.1` ephemeral ports. See
[WIRE_CONTRACT.md](WIRE_CONTRACT.md) for byte-level schemas and error codes.

## Implemented Perimeter & Qualification

1. **Mutual TLS 1.3 Only, Zero `0-RTT`:** `node-executor` and `node-issuer`
   run as separate OS processes enforcing `TLSv1.3` min/max, `CERT_REQUIRED`,
   `OP_NO_TICKET`, server `num_tickets = 0`, `max_early_data_size = 0`, and
   completed handshake + SPKI pin verification prior to reading frame bytes.
2. **Pre-Auth Strict Deterministic CBOR (`cbor42a.py`):** 4-byte `u32be` framing
   with `MAX_FRAME_BYTES = 65536`, `MAX_CBOR_DEPTH = 16`, `MAX_MAP_ENTRIES = 64`,
   `MAX_ARRAY_ITEMS = 64`, shortest canonical integer widths, definite lengths
   only, sorted unique map keys, strict UTF-8, and zero trailing bytes. All
   pre-auth rejections happen **before** crypto verification counters increment.
3. **Dual-Profile Cryptography & Identity Binding:** Reuses AILEE's Phase 40J
   paired `COSE_Sign1` (`ctx = ""`) for `node-issuer` and Ambient VCP's native
   `HybridSignatureBundle` (`ctx = "ambient-vcp-v4-hybrid-auth"` via `AILEE_41D_AUTH`)
   for `node-executor`, enforcing raw Ed25519 (32B) and ML-DSA-65 (1952B) key
   distinctness and `(protocol_version, profile_id, sender_node_id, receiver_node_id, sender_tls_spki_sha256, epoch, nonce)`
   inside the signed `payload_cbor`.
4. **42B-Compatible Preview Tuple (`GrantEnvelopePreview` / `EnvelopeAck`):**
   Exchanges the exact `(issuer, executor, canonical_request_digest, epoch, nonce)`
   idempotency header with `execute = false` and status
   `WIRE_CONTRACT_VALIDATED_NO_EXECUTION`.
5. **19 Recorded Negative Controls + 12 Archived Transcript Mutations:**
   Covers non-allowlisted CA and CA-signed unlisted certs, TLS 1.2 downgrade,
   impersonated `sender_node_id`, mismatched `sender_tls_spki_sha256`,
   pre-handshake raw TCP bytes + zero-0RTT config checks, oversized frame,
   over-deep CBOR, indefinite map and byte string, non-canonical integer,
   duplicate map key, unsorted map keys, trailing garbage bytes, outer and
   signed-payload version/profile downgrades, stripped ML-DSA-65 signature,
   wrong FIPS 204 context, broken shared-context binding (`[true, true, true, false]`
   for both mismatched `receiver_node_id` and mismatched `canonical_request_digest`),
   and raw public-key role collision.

## Reproduction

Requires Node 24+, built `AILEE_MLDSA_BIN` (`../phase40j/rust`), built
`AILEE_41D_AUTH` (`../phase41d/build_native.sh`), and Python 3 with
`cryptography==48.0.0` (`../phase40j/requirements.txt`):

```sh
AILEE_MLDSA_BIN=/path/to/ailee-phase40j-pq-lab \
AILEE_41D_AUTH=/path/to/native-target/debug/examples/ailee_phase41d_auth \
PYTHON_BIN=/path/to/40j-venv/bin/python \
bash reproduce.sh
```

Standalone offline verifier (Python 3 + `cryptography==48.0.0` only):

```sh
/path/to/40j-venv/bin/python audit.py --mutations > /tmp/42a-independent.json
cmp /tmp/42a-independent.json independent-replay.json
```

## Explicit Non-Claims & Strict 42A Boundary

- **Local two-node loopback lab only:** no multi-host networking, public node
  discovery, DNS/BGP security, or internet-scale transport claims.
- **No Phase 42B–43 features:** `GrantEnvelopePreview` validates the wire
  contract without executing workloads or implementing 42B distributed
  dispatch/retry state machines, 42C separated external witnessing, 42D
  multi-host fault injection, 42E public evidence graph, 42F pilot, or 43 SDK.
- **No live 40A or release changes:** live 40A Worker, D1, release tags
  (`v40.0.0`, `v41.0.0`), and all `phase40*`/`phase41*` artifacts are unchanged.
