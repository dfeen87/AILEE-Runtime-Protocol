# AILEE Open External Operator & Witness Registry (`operators/`)

This directory hosts self-registered external operators, witness nodes, and reference public heartbeat nodes participating in the AILEE Protocol v1 (`spec/v1/`) public evidence graph—with **$0 central hosting infrastructure**.

## Participation & Epistemic Guarantees
- Every entry under `operators/<operator-id>/` is reviewed and cryptographically checked by `.github/workflows/operator-registry-verify.yml`.
- **Mandatory non-claims:**
  - `private_workload_verified` is **ALWAYS `false`** in public-only graph verification.
  - `independence_proven` is **ALWAYS `false`**, even when zero declared or observed overlaps appear across all registered operators.
  - Registration in `operators/` does **NOT** grant execution authority on any external coordinator (`allowlist` admission and `slot_key` / `idempotency_key` rules remain strictly local per operator).

## Directory Layout for New Operators

Create `operators/<operator-id>/` (lowercase ASCII `^[a-z0-9][a-z0-9-]{2,62}$`) containing:

1. `operator.json` — Must validate against [`REGISTRY_SCHEMA.json`](REGISTRY_SCHEMA.json):
   - `schema`: `"ailee-operator-entry-v1"`
   - `operator_id`: must match `<operator-id>`
   - `role`: `"issuer"`, `"executor"`, `"witness"`, `"reference_node"`, or `"public_verifier"`
   - `topology_mode`: `"external_operator"`, `"witness_node"`, or `"single_operator_public_heartbeat"`
   - `spec_version`: `"v1"`
   - `protocol_version`: `"ailee-vcp-wire/42b-v1"` (or `"42a-v1"` / `"42d-v1"`)
   - `ed25519_pub_hex`: raw 32-byte Ed25519 public key (64 hex chars, globally distinct across `operators/`)
   - `mldsa65_pub_hex`: raw 1,952-byte FIPS 204 ML-DSA-65 public key (3,904 hex chars, globally distinct across `operators/`)
   - `tls_spki_sha256`: SHA-256 hex digest of your mTLS 1.3 leaf SPKI DER (64 hex chars, globally distinct)
   - `dependency_manifest_file`: `"dependency_manifest.json"`
   - `bundle_url` (optional): read-only `https://` URL where your public-only manifest/bundles can be fetched
   - `public_bundle_dir` (optional): relative subdir (e.g. `"public_bundle"`) containing an exported public-only bundle if hosted directly in-repo (zero private files or openings!)
   - `epistemic_guarantees`: `{ "independence_proven": false, "private_workload_verified": false }`

2. `dependency_manifest.json` — Signed dual-profile (`ailee_cose` or `vcp_hybrid_bundle`) `ailee-42e-dependency-manifest-v1` envelope matching the public keys in `operator.json`, with `role_id` and `declared_operator_id` equal to `<operator-id>`.

## Onboarding Steps via GitHub Pull Request

```bash
# 1. Install the standalone SDK (version 1.0.0 pinned to spec/v1)
pip install ./sdk/ailee-interop

# 2. Generate isolated CSPRNG role keys (keep secret keys OUTSIDE this repository!)
ailee-interop keygen --role executor --node-id urn:ailee:op:my-operator --out-dir ~/.config/ailee/my-operator

# 3. Create operators/<operator-id>/operator.json and signed dependency_manifest.json
#    (using build_dependency_manifest from ailee_interop.graph; never commit private keys!)

# 4. Verify locally before opening your PR
python operators/verify_registry.py --operators-dir ./operators
```
