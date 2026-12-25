# Phase 42E Public Evidence Graph Specification

> **Epistemic & Privacy Invariants:**
> 1. **Default-Closed Publication:** Every private execution record defaults to `PRIVATE_UNPUBLISHED` (`publish_opt_in = false`) and enters the public graph ONLY with an issuer-signed opt-in consent (`publish_opt_in = true`, `public_graph_scope = "ailee-42e-public-graph-v1"`).
> 2. **Salted Commitments (No Private Metadata):** Public vertices reveal salted SHA-256 commitments (`commit_*`) and coarse outcome classes—never WASM bytes/digests, input/output digests, private nonces, slot keys, idempotency keys, hostnames, IPs, or sub-window timestamps/durations.
> 3. **Warning-Only Dependency Analysis:** Signed dependency manifests and observable infrastructure overlap signals support structured warnings only. **`independence_proven` MUST ALWAYS be `false`.**

---

## 1. Salted Commitment & Opaque Vertex Formulas (RFC 8949 §4.2 CBOR)

Each opted-in run generates 5 independent 32-byte CSPRNG salts (`os.urandom(32)` in live/fresh runs; deterministic SHA-256 fixture salts in `--check` replay):
- Field commitment formula:
  $$C_{\text{field}} = \text{SHA-256}(\texttt{"ailee-42e-commit-v1\0"} \parallel \text{field\_tag} \parallel \text{salt}_{32\text{B}} \parallel \text{cbor}(\text{value}))$$
- Required 4 committed tuples:
  1. `commit_grant_ref` (`field_tag = "grant_ref"`): `[idempotency_key, ailee_grant_pair_digest]`
  2. `commit_workload_spec` (`field_tag = "workload_spec"`): `[wasm_module_sha256, fuel_limit, memory_limit_bytes]`
  3. `commit_io_pair` (`field_tag = "io_pair"`): `[input_digest, output_digest_or_trap]` (`output_digest` for `VERIFIED_SUCCESS`, else deterministic failure/hold `reason`)
  4. `commit_private_continuity_ref` (`field_tag = "continuity_ref"`): `private_bare_pair_digest`
- Opaque vertex ID formula:
  $$\text{public\_event\_id} = \text{SHA-256}(\texttt{"ailee-42e-vertex-v1\0"} \parallel \text{salt\_vertex}_{32\text{B}} \parallel \text{cbor}([\text{commit\_grant\_ref}, \text{commit\_workload\_spec}, \text{commit\_io\_pair}]))$$

---

## 2. Coarse Time Windows & Lexicographic Batching

- Bucket assignment: `coarse_window_id = floor(advisory_utc_s / coarse_window_seconds)` (`coarse_window_seconds = 900` in default profile; virtual parameterized timestamps used cleanly in automated lab runs).
- **Window-close canonicalization:** All opted-in vertices in `coarse_window_id` are held until window close and sorted strictly in **lexicographic byte order of `bytes.fromhex(public_event_id)`** inside `PublicWindowBatch`. Chronological execution order and exact timestamps/durations are never published.
- `window_batch_root = RFC9162MerkleRoot([bytes.fromhex(vid) for vid in sorted_vertex_ids])`.
- Windows chain sequentially via `prev_window_batch_digest = SHA-256(prev_batch_cbor)` (`00...00` for initial window).
- Public bare COSE vertices and batches are logged on an isolated **Public Transparency Service** with RFC 9942 header `394`/`396` inclusion receipts and C2SP + CORC `D02`+`D14` witness rounds, completely separated from the private continuity transparency service.

---

## 3. Selective & Full Authorized Opening Schemas

- **Selective Opening (`ailee-42e-selective-opening-v1`):** Releases `vertex_salt_hex` + `all_commitments` + a subset of `revealed_fields` (e.g., `workload_spec` while keeping `io_pair` sealed in `unrevealed_fields`). Verifies disclosed commitments and opaque vertex ID binding without exposing unrevealed fields.
- **Full Authorized Opening (`ailee-42e-authorized-opening-v1`):** Releases all 4 salts/values, signed `OptInDecision`, and the full private 42B/42C execution record (`DispatchGrant`, VCP `HybridSignatureBundle`, bare private COSE continuity record, private RFC 9942 receipt, `spawn_count == 1`).

---

## 4. Signed Dependency Manifests & Overlap Warning Taxonomy

Participating roles (`node_issuer`, `node_executor`, `receipt_service`, `w0..w6`) publish signed `DependencyManifest`s (`ailee-42e-dependency-manifest-v1`, signed with role Ed25519 + ML-DSA-65 via AILEE COSE or VCP `HybridSignatureBundle`) declaring operator/provider/ASN/region/PKI-CA/trust-root/runtime-lineage.

Verifiers validate manifest signatures & raw keys first and emit structured `warnings`:
- `MISSING_OR_INVALID_MANIFEST` (unsigned, tampered signature, raw key mismatch, missing role)
- `SHARED_DECLARED_OPERATOR` / `SHARED_DECLARED_PROVIDER` / `SHARED_DECLARED_ASN` / `SHARED_DECLARED_REGION` / `SHARED_DECLARED_PKI_CA` / `SHARED_DECLARED_TRUST_ROOT`
- `CORC_POTENTIAL_COLLECTIVE_CASCADE_WARNING` (`>= 2` witnesses sharing declared operator/provider/ASN/trust-root)
- `OBSERVED_CORRELATED_TIMEOUT_OVERLAP` (independent telemetry signal: `>= 2` rounds where multiple witnesses simultaneously time out / fail to respond in time, regardless of disjoint self-declared manifests)
- `OBSERVED_SHARED_ENDPOINT_PREFIX` (shared observable `/24` routing prefix)

Hard asymmetric output invariants:
- `overlap_status`: `"OVERLAP_WARNINGS_PRESENT"` or `"NO_DECLARED_OR_OBSERVED_OVERLAP_DETECTED"`
- `independence_proven`: **`false` ALWAYS** (all verifiers fail closed if any report emits `true`).
