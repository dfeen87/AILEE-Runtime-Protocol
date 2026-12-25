# `ailee-interop` (`1.0.0`, Wire Spec v1)

Standalone external interoperability SDK and conformance CLI for the **AILEE Runtime Protocol** (`spec/v1/`).

Intentionally pinned to **`1.0.0`** tracking frozen Wire Spec v1 independently of repository milestones.

## Features
- Strict RFC 8949 §4.2 deterministic CBOR with pre-authentication bounds
- Conjunctive Ed25519 + pure FIPS 204 ML-DSA-65 (`ctx = ""` and `"ambient-vcp-v4-hybrid-auth"`)
- Mutual TLS 1.3 (`0-RTT` disabled) with static SPKI SHA-256 pinning
- Persist-before-act `slot_key` / `idempotency_key` helpers and strict 14-key conflict reject guard
- RFC 9942 / RFC 9162 / restricted C2SP `v1.0.1` transparency auditing
- Default-closed opt-in salted public graph verification (`private_workload_verified = false`, `independence_proven = false`)

## Quickstart
```bash
pip install ailee-interop
ailee-interop verify-public-bundle --bundle-dir ./public_evidence_bundle
ailee-interop conformance --conformance-dir ./conformance/v1
```
