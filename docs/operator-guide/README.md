# AILEE External Operator & Adoption Guide (`docs/operator-guide/`)

This guide explains how genuinely independent operators and third-party implementers participate in the AILEE Runtime Protocol ecosystem using the frozen wire contract ([`spec/v1/`](../../spec/v1/WIRE_SPEC_V1.md)), standalone interoperability SDK ([`sdk/ailee-interop/`](../../sdk/ailee-interop/pyproject.toml)), and offline conformance suite ([`conformance/v1/`](../../conformance/v1/FIXTURES_MANIFEST.json)).

> **SDK Versioning Boundary:** The standalone `ailee-interop` package (`ailee_interop.__version__ == "1.0.0"`) is intentionally pinned to the frozen [`spec/v1/`](../../spec/v1/WIRE_SPEC_V1.md) wire specification (`1.0.0`) independently of the AILEE-Core repository release version (`43.0.0`).

## 1. Participation Roles

| Role | What You Operate | Private Key Material Held | What You Can Independently Verify |
| --- | --- | --- | --- |
| **Issuer** | Submits deterministic bounded grants over mTLS 1.3; persists `DISPATCH_PERSISTED` prior to send; enforces local `CLOCK_MONOTONIC` cutoffs. | Issuer Ed25519 + ML-DSA-65 + Issuer mTLS EC keypair | Executor VCP receipts, 4-axis/5-axis admission, RFC 9942 sidecars, witness quorum verdicts |
| **Executor** | Enforces mTLS 1.3 SPKI pinning, pre-auth CBOR bounds, `UNIQUE(slot_key)` admission, single-spawn WasmEdge execution (`spawn_count <= 1`), epoch fencing, and budget ceilings. | Executor VCP Ed25519 + ML-DSA-65 + Executor mTLS EC keypair | Issuer grant COSE signatures, governed `min_accepted_epoch` rotation proofs |
| **Witness / Receipt Service** | Runs isolated restricted SCRAPI/RFC 9942 transparency log or C2SP `tlog-witness v1.1.0` CAS node (`3`-line notes only) + CORC hybrid round voter. | Own Witness / Log / TS Ed25519 + ML-DSA-65 keys only | Log consistency proofs, checkpoint authenticity, CORC structural eligibility |
| **Public Graph Verifier (Offline)** | Audits opted-in `PublicWindowBatch` bundles, selective/full authorized openings, and signed `DependencyManifest`s offline. | **None required** for public graph verification | Public commitments, batch lexicographic ordering, public TS receipts, overlap warnings |

## 2. Hardware & Cost Expectations

- **CPU / Memory:** Any 64-bit Linux or macOS host with 2+ vCPUs and 512 MiB–2 GiB RAM suffices for Python `ailee-interop` verification, mTLS 1.3 framing, and bounded WasmEdge execution ceilings (`max_memory_per_worker_bytes <= 16 MiB`).
- **Storage:** Durable SQLite WAL (`synchronous=FULL`) + append-only journals fit comfortably under fixed local ceilings (`<= 64 MiB` per pilot window pack).
- **Zero Cryptocurrency / Zero Paid Hosting Requirement:** External adoption, conformance testing, and public evidence graph verification require `$0.00` token spend and run on standard consumer/VPS machines or isolated local network namespaces.

## 3. Explicit Non-Claims & Epistemic Boundaries

Running conformant software or publishing an error-free public graph **does NOT establish**:

1. **Universal exactly-once execution:** Only single-executor-scoped durable at-most-once execution with idempotent receipt retrieval under bounded deterministic workloads.
2. **Authorization or completeness from inclusion alone:** RFC 9942 inclusion receipts prove inclusion under a stated root only—never authorization, validity, or complete execution history.
3. **Zero-knowledge privacy:** Salted SHA-256 commitments conceal private workload attributes in public vertices, but authorized verification of private workload content requires selective or full openings (`private_workload_verified = false` in public-only mode).
4. **Operational or physical independence:** Signed `DependencyManifest`s and observable overlap checks emit warnings only; **`independence_proven` is ALWAYS `false`**.
5. **Automatic failover authority:** Uncertain or dropped outcomes remain `TERMINAL_HOLD` (`DISPATCH_UNKNOWN_HOLD`). Standby coordinators are fenced (`AUTHORITY_FENCED`) unless rotated via governed epoch advance.

## 4. Guide Index

- [Opt-In Node Setup & Ceilings](./OPT_IN_NODE_SETUP.md)
- [Dependency Manifest & Overlap Warning Guide](./DEPENDENCY_MANIFEST_GUIDE.md)
- [External Conformance & Offline Audit Checklist](./CONFORMANCE_CHECKLIST.md)
