# Conformance & Offline Public Bundle Audit Checklist (`CONFORMANCE_CHECKLIST.md`)

External implementers and independent auditors use the exact commands below to verify wire conformance, check zero-circularity fixture integrity, and audit another operator's public evidence bundle offline without private bundle access.

---

## 1. Run the Frozen 43-Vector Conformance Suite

Verify the SDK (or your own implementation via `--target-cmd`) against all frozen vectors in `conformance/v1/`:

```bash
ailee-interop conformance \
  --conformance-dir ./conformance/v1 \
  --output ./conformance_report.json
```

Expected output fields:
- `"all_passed": true`
- `"fixture_count": 43`
- `"passed": 43`, `"failed": 0`
- All 6 layers verified: `wire_cbor`, `dual_crypto`, `idempotency`, `transparency_witness`, `public_graph`, `dependency_epistemic`.

---

## 2. Sign Your Conformance Report

Bind your conformance report to your operator identity using your isolated Ed25519 + ML-DSA-65 keys:

```bash
python3 -c '
from pathlib import Path
from ailee_interop.crypto import load_role_keys, sha256_hex, sign_ailee_cose_pair, raw_json
kp = load_role_keys("./state/issuer-keys/issuer.keys.json")
report_bytes = Path("./conformance_report.json").read_bytes()
pair = sign_ailee_cose_pair(kp, report_bytes, 1, "ailee-v1-conformance-report")
Path("./conformance_report.signed.json").write_bytes(raw_json({
    "report_sha256": sha256_hex(report_bytes),
    "signer_ed25519_pub_hex": kp.ed_pub_raw.hex(),
    "signer_mldsa65_pub_hex": kp.pq_pub_raw.hex(),
    "cose_pair_hex": [x.hex() for x in pair],
}))
print("Signed conformance report written to ./conformance_report.signed.json")
'
```

---

## 3. Run the Independent Zero-SDK Fixture & Mutation Audit

Verify that all 43 conformance fixtures match `FIXTURES_MANIFEST.json` SHA-256 digests and pass independent cryptographic/CBOR checks without importing `ailee_interop` (plus 17 mutation rejections):

```bash
python3 conformance/v1/independent_fixture_audit.py \
  --conformance-dir ./conformance/v1 \
  --mutations
```

Expected invariants:
- `"sdk_imported": false`
- `"all_fixtures_passed": true`
- `"mutations_rejected": 17`, `"all_mutations_rejected": true`

---

## 4. Audit Another Operator's Public Evidence Bundle Offline

Copy **only** the operator's public bundle (`PILOT_MANIFEST.json` if present, `public_evidence_bundle/public_graph.json`, `public_evidence_bundle/public_context.json`—or a merged `multi_operator_bundle.json`) into a clean temporary directory containing **no** private files, then run:

```bash
ailee-interop verify-public-bundle \
  --bundle-dir /path/to/isolated_public_bundle \
  --canaries-file /path/to/known_private_canaries.txt
```

Verify the resulting JSON verdict satisfies every normative invariant:
- `"public_relationships_valid": true`
- `"private_workload_verified": false` (NEVER `true` in public-only mode)
- `"independence_proven": false` (NEVER `true`)
- `"canary_leaks": 0`

---

## 5. Audit Selective or Full Authorized Openings

When authorized to inspect a private execution behind a public vertex:

```bash
ailee-interop verify-opening \
  --public-graph /path/to/public_graph.json \
  --public-context /path/to/public_context.json \
  --opening /path/to/opening_bundle.json \
  --private-keys-context /path/to/private_keys_ctx.json
```

- Selective openings (`ailee-42e-selective-opening-v1`) omit `--private-keys-context` and emit `"private_workload_verified": false`.
- Full authorized openings (`ailee-42e-authorized-opening-v1`) reconcile all 4 salted commitments, the signed `OptInDecision`, outcome class, and 5-axis private signatures (`"private_workload_verified": true`, `"independence_proven": false`).

---

## 6. Analyze Signed Dependency Manifests

```bash
ailee-interop analyze-manifests --input /path/to/manifests.json
```

Verify `"independence_proven": false` and inspect `"warning_codes"` and `"overlap_status"`.
