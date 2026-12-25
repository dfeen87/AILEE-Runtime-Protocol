# Dependency Manifest & Overlap Warning Guide (`DEPENDENCY_MANIFEST_GUIDE.md`)

External operators publish signed `DependencyManifest` records (`ailee-42e-dependency-manifest-v1`) so independent verifiers can detect shared infrastructure, PKI, or failure-mode concentrations across participating roles.

> **Normative Epistemic Rule:** Signed `DependencyManifest`s and observable overlap checks support **warnings only**. Even when `overlap_status == "NO_DECLARED_OR_OBSERVED_OVERLAP_DETECTED"`, **`independence_proven` MUST ALWAYS be `false`**.

---

## 1. Required Manifest Fields

Every participating role (`node_issuer`, `node_executor`, `receipt_service`, `w0..w6`, or scoped `<operator>:<role>`) signs a deterministic CBOR `DependencyManifest` declaring:

| Field | Description |
| --- | --- |
| `role_id` | Stable identifier for the role instance (e.g., `node_issuer`, `operator-alpha:node_issuer`, `w0`). |
| `role_kind` | One of `issuer`, `executor`, `receipt_service`, `witness`, `publisher`. |
| `declared_operator_id` | Legal/administrative entity operating the role. |
| `declared_provider` | Cloud, colocation, or bare-metal hosting provider. |
| `declared_asn` | Autonomous System Number (integer) for the role's egress/ingress network. |
| `declared_region` | Physical geography or availability region. |
| `declared_pki_ca` | Issuing CA lineage for transport certificates. |
| `declared_trust_root` | Administrative or key-custody root identifier. |
| `declared_runtime_lineage` | Software/OS/container build lineage. |
| `ed25519_pub_hex` / `mldsa65_pub_hex` | Role's raw 32B Ed25519 and 1,952B ML-DSA-65 public keys. |
| `epoch` / `coarse_window_id` | Active epoch and coarse publication window. |

---

## 2. Authoring & Signing a Manifest

Use `build_dependency_manifest` (AILEE COSE for Issuer/Witness/TS roles, VCP `HybridSignatureBundle` for Executor roles):

```python
from ailee_interop.crypto import load_role_keys
from ailee_interop.graph import build_dependency_manifest

iss_kp = load_role_keys("./state/issuer-keys/issuer.keys.json")
manifest = build_dependency_manifest(
    role_id="operator-alpha:node_issuer",
    role_kind="issuer",
    role_kp=iss_kp,
    epoch=1,
    coarse_window_id_val=1963584,
    declared_operator_id="operator-alpha-org",
    declared_provider="Hetzner-FSN",
    declared_asn=24940,
    declared_region="eu-central-fsn1",
    declared_pki_ca="ca-operator-alpha-v1",
    declared_trust_root="tr-alpha-hsm-01",
    declared_runtime_lineage="ubuntu-22.04-ailee-interop-1.0.0",
    use_vcp_bundle=False,
)
```

---

## 3. Key Rotation & Epoch Advancement

When rotating keys across epochs:
1. Execute a governed epoch advance (`min_accepted_epoch` increments monotonically).
2. Re-generate isolated Ed25519 + ML-DSA-65 keys (`ailee-interop keygen`) and update `ed25519_pub_hex` / `mldsa65_pub_hex` in the new epoch's manifest.
3. Publish a newly signed manifest referencing the new `epoch` and `coarse_window_id`. Never backdate or re-sign past closed windows.

---

## 4. Warning Taxonomy & Why Manifests Never Prove Independence

Running `ailee-interop analyze-manifests --input manifests.json` verifies signatures and raw key bindings, then checks both **self-declared attributes** and **independent observable telemetry**:

| Warning Code | Trigger |
| --- | --- |
| `MISSING_OR_INVALID_MANIFEST` | Unsigned, tampered signature, raw key mismatch, duplicate, or missing expected role. |
| `SHARED_DECLARED_OPERATOR` | `>= 2` verified manifests declare the same `declared_operator_id`. |
| `SHARED_DECLARED_PROVIDER` | `>= 2` verified manifests declare the same `declared_provider`. |
| `SHARED_DECLARED_ASN` | `>= 2` verified manifests declare the same `declared_asn`. |
| `SHARED_DECLARED_REGION` | `>= 2` verified manifests declare the same `declared_region`. |
| `SHARED_DECLARED_PKI_CA` | `>= 2` verified manifests declare the same `declared_pki_ca`. |
| `SHARED_DECLARED_TRUST_ROOT` | `>= 2` verified manifests declare the same `declared_trust_root`. |
| `CORC_POTENTIAL_COLLECTIVE_CASCADE_WARNING` | `>= 2` witnesses share declared provider, ASN, operator, or trust root. |
| `OBSERVED_CORRELATED_TIMEOUT_OVERLAP` | Independent telemetry observes `>= 2` rounds where multiple witnesses time out simultaneously—**regardless of disjoint self-declared manifests**. |
| `OBSERVED_SHARED_ENDPOINT_PREFIX` | Multiple roles share an observable routing prefix. |

**Why `independence_proven` is ALWAYS `false`:**
1. Manifests are **self-declared**; an operator can inaccurately declare disjoint providers/ASNs while sharing hidden upstream fiber, DNS, HSM firmware, supply-chain dependencies, or corporate control.
2. Observable telemetry (`OBSERVED_CORRELATED_TIMEOUT_OVERLAP`, routing prefixes) is inherently incomplete and only detects *presence* of correlated faults, never absence of hidden common-cause failures.
3. Any tool, report, or bundle claiming `independence_proven: true` violates `spec/v1/WIRE_SPEC_V1.md` and **MUST** be rejected fail-closed (`ERR_EPISTEMIC_VIOLATION`).
