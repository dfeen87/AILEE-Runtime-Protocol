# Opt-In Node Setup & Hardening Guide (`OPT_IN_NODE_SETUP.md`)

Follow these steps to install the standalone `ailee-interop` SDK, provision isolated cryptographic identities, pin peer SPKI allowlists, enforce resource ceilings, verify `0-RTT` is disabled, and enable opt-in public graph export without leaking private runs.

---

## Step 1: Install `ailee-interop` in an Isolated Environment

`ailee-interop` depends only on `cryptography>=48.0.0` (with zero dependencies on `live-observer/research/`):

```bash
python3 -m venv ~/.venv-ailee-interop
source ~/.venv-ailee-interop/bin/activate
pip install ./sdk/ailee-interop
ailee-interop --help
```

---

## Step 2: Generate Isolated Role Keys & mTLS 1.3 Certificates

Generate **separate** Ed25519 + pure ML-DSA-65 + mTLS 1.3 identities for each role (never share keys across Issuer, Executor, Witness, Transparency Service, or Publisher):

```bash
ailee-interop keygen \
  --role issuer \
  --node-id urn:op-alpha:node:issuer \
  --san-ip 192.0.2.10 \
  --out-dir ./state/issuer-keys

ailee-interop keygen \
  --role executor \
  --node-id urn:op-alpha:node:executor \
  --san-ip 192.0.2.20 \
  --protocol-version ailee-vcp-wire/42b-v1 \
  --profile-id ambient-vcp-v4-hybrid-auth \
  --out-dir ./state/executor-keys
```

Confirm private key permissions are `0600` (`ls -l ./state/*/issuer.keys.json`) and verify pairwise distinctness of `ed25519_pub_hex`, `mldsa65_pub_hex`, and `tls_spki_sha256` across all roles.

---

## Step 3: Pin Peer SPKI Allowlists

Combine each peer's generated `<role>.allowlist-entry.json` into a static allowlist (`allowlist.json` conforming to `ailee-42a-allowlist-v1` or `ailee-42d-allowlist-v1`):

```json
{
  "schema": "ailee-42a-allowlist-v1",
  "peers": {
    "urn:op-alpha:node:issuer": { "...": "from issuer.allowlist-entry.json" },
    "urn:op-alpha:node:executor": { "...": "from executor.allowlist-entry.json" }
  }
}
```

Verify the allowlist before starting any socket listener:

```bash
python3 -c '
import json
from ailee_interop.transport import validate_allowlist
validate_allowlist(json.loads(open("allowlist.json").read()))
print("ALLOWLIST VALIDATED: 32B Ed25519, 1952B ML-DSA-65, pairwise distinct SPKIs")
'
```

---

## Step 4: Verify TLS 1.3 & Zero `0-RTT` Enforcement

Confirm your runtime TLS contexts reject TLS 1.2, require mutual certificates (`CERT_REQUIRED`), disable session tickets (`OP_NO_TICKET`), and lock `num_tickets = 0` and `max_early_data_size = 0`:

```bash
python3 -c '
from ailee_interop.transport import build_tls_context, transport_policy_snapshot
ctx = build_tls_context(
    server=True,
    cert_file="./state/executor-keys/certs/executor.crt.pem",
    key_file="./state/executor-keys/certs/executor.key.pem",
    ca_file="./state/executor-keys/certs/ca.crt.pem",
)
pol = transport_policy_snapshot(ctx)
assert pol["tls_min_version"] == "TLSv1_3"
assert pol["tls_max_version"] == "TLSv1_3"
assert pol["verify_mode"] == "CERT_REQUIRED"
assert pol["no_ticket_option"] is True
assert pol["num_tickets"] == 0
assert pol["max_early_data_size"] == 0
print(pol)
'
```

---

## Step 5: Configure Fixed Resource Ceilings

Before accepting grants on an Executor, configure explicit bounded resource ceilings in your operator configuration (matching the Phase 42F pilot ceiling model):

```json
{
  "schema": "ailee-42f-ceiling-config-v1",
  "max_total_grants": 8,
  "max_concurrent_workers": 2,
  "max_fuel_per_grant": 300000000,
  "max_total_wasm_fuel": 2100000000,
  "max_memory_per_worker_bytes": 65536,
  "max_output_bytes_per_grant": 64,
  "max_total_disk_bytes": 67108864,
  "max_total_wire_bytes": 4194304,
  "max_campaign_monotonic_ms": 180000
}
```

Any dispatch exceeding `max_total_grants` or request ceilings **MUST** fail closed at admission (`PILOT_CEILING_EXCEEDED`, `spawn_count = 0`) with a signed `WireReject`.

---

## Step 6: Default-Closed Opt-In Public Graph Export

Private executions **MUST** default to `PRIVATE_UNPUBLISHED` (`publish_opt_in = false`). Only records explicitly signed by the issuer with `publish_opt_in = true` and `public_graph_scope = "ailee-42e-public-graph-v1"` are exported to `PublicWindowBatch`:

```python
from ailee_interop.crypto import load_role_keys
from ailee_interop.graph import export_opted_in_event, make_opt_in_decision

issuer_kp = load_role_keys("./state/issuer-keys/issuer.keys.json")
pub_kp = load_role_keys("./state/publisher-keys/publisher.keys.json")

# Default private run: stays PRIVATE_UNPUBLISHED
dec_private = make_opt_in_decision(
    issuer_kp=issuer_kp,
    idempotency_key=private_record["idempotency_key"],
    epoch=private_record["epoch"],
    publish_opt_in=False,
)
vertex, status = export_opted_in_event(
    publisher_kp=pub_kp,
    issuer_ed_pub=issuer_kp.ed_pub_raw,
    issuer_pq_pub=issuer_kp.pq_pub_raw,
    private_record=private_record,
    opt_in_decision=dec_private,
    declared_manifest_digests=[],
)
assert vertex is None and status["status"] == "PRIVATE_UNPUBLISHED"
```

When `publish_opt_in=True`, `export_opted_in_event` draws five fresh 32-byte `os.urandom(32)` salts so repeated identical workloads remain unlinkable in the public graph. Always audit exported bundles offline with `--canaries-file` before sharing externally.
