# `ailee-verify` (`v1.0.1`)

Standalone independent Rust verifier and conformance runner for AILEE Runtime Protocol Wire Specification v1 (`spec/v1/`).

`ailee-verify` tracks frozen `spec/v1` (`1.0.x` patch series), contains zero Python/Node/research-directory dependencies, and independently verifies:
- Strict RFC 8949 §4.2 deterministic CBOR with pre-authentication bounds prior to crypto,
- Dual-profile Ed25519 + pure FIPS 204 ML-DSA-65 signatures (`ctx = ""` vs. `ctx = "ambient-vcp-v4-hybrid-auth"`), HashML-DSA rejection, and decoded raw public-key distinctness (`32B` / `1,952B`),
- `canonical_request_digest`, `validate_canonical_request_bytes`, `slot_key`, `idempotency_key`, and 14-key `IDEMPOTENCY_CONFLICT` reject privacy,
- RFC 9162 inclusion & consistency proofs, RFC 9942 sidecars, restricted 3-line C2SP checkpoints/cosignatures, bare continuity chains, CORC D02+D14 qualification, and fail-closed 4-axis / 5-axis admission gates,
- Salted SHA-256 commitments/openings, offline public-only evidence bundles (`private_workload_verified: false`, `independence_proven: false`) with traversal/symlink-safe `bundle_subdir` resolution (`ERR_PUBLIC_BUNDLE_PATH`), and CBOR-bound warning-only `DependencyManifest`s (`ERR_MANIFEST_BINDING`).

## CLI Usage

```bash
ailee-verify conformance --conformance-dir ./conformance/v1
ailee-verify verify-wire --frame-hex-file ./frame.hex --allowlist ./allowlist.json
ailee-verify verify-public-bundle --bundle-dir ./public_evidence_bundle
ailee-verify verify-opening --public-graph ./public_graph.json --public-context ./public_context.json --opening ./opening.json
ailee-verify analyze-manifests ./operators/*/dependency_manifest.json
```
