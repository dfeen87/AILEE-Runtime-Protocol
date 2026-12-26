# Operator Interoperability Guide (Offline & Bounded HTTPS, v47A–47C)

This guide walks through two separately configured operators (**A** and **B**) exchanging bounded v46 execution histories (`add` / `mul` catalog) over either **local file staging** or **default-off mTLS + SPKI-pinned + bearer-authenticated HTTPS**, using an independently installed `ailee-verify 1.1.0` binary.

> **Honesty boundary**: Running Operator A and Operator B on the same machine in separate directories is a stepping stone, **not** proof of independently administered organizations or separate physical hosts. Keep `root.key` offline and run `pilots.execution_history.witness` on a separate custodian host for real custody separation. `operator-provision` below is a local convenience setup helper for synthetic data only.

---

## Prerequisites

- Python `3.11+` (with `cryptography` and `ailee_interop` via `PYTHONPATH=.:sdk/ailee-interop`)
- Node `20`, `22`, `24`, or `26`
- Rust `1.93.1` with locked dependencies cached for offline installation:
  ```sh
  VERIFY_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/ailee-verify.XXXXXXXX")
  cargo +1.93.1 install --offline --locked --path sdk/ailee-verify --root "$VERIFY_ROOT"
  export AILEE_VERIFY_BIN="$VERIFY_ROOT/bin/ailee-verify"
  export PYTHONPATH="$PWD:$PWD/sdk/ailee-interop"
  ```
- TLS material for HTTPS mode (CA cert, server cert/key with SAN matching host/IP, client cert/key, optional `0600` bearer token file). Never pass bearer tokens in command-line arguments.

---

## 1. Provision Each Operator Independently

```sh
WORK=$(mktemp -d "${TMPDIR:-/tmp}/ailee-interop-ops.XXXXXXXX")
A="$WORK/op-a"
B="$WORK/op-b"
HID_A="11111111111111111111111111111111"
HID_B="22222222222222222222222222222222"

python3 -B -m pilots.interchange operator-provision --directory "$A" --history-id "$HID_A" --profile catalog-v1 > "$WORK/a.json"
python3 -B -m pilots.interchange operator-provision --directory "$B" --history-id "$HID_B" --profile catalog-v1 > "$WORK/b.json"
```

Each operator receives its own `0700` directory with:
- `roles/` (`root.key`, `issuer.key`, `executor.key`, public `trust.cbor`)
- `local_state.db` (local execution journal; never shared)
- `witness/` (`witness.key`, `witness.db`)
- `peer_store/` (`store.key`, `peer_store.db`, pre-registered with own local trust to block key overlap)
- `outbox/` (flat `0700` content-addressed staging directory for `transport-serve`)

## 2. Exchange Public Trust Pins Out-of-Band

Transfer **only** `trust.cbor`, `trust_sha256`, and `witness_key` over your trusted onboarding channel—never private keys and never copied from an untrusted package.

```sh
PIN_A=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["trust_sha256"])' < "$WORK/a.json")
WIT_A=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["witness_key"])' < "$WORK/a.json")
PIN_B=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["trust_sha256"])' < "$WORK/b.json")
WIT_B=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["witness_key"])' < "$WORK/b.json")

# Enforce strict witness continuity (reject absent, stale, or wrong-key witnesses even when replay succeeds).
python3 -B -m pilots.interchange pin-peer --directory "$B/peer_store" \
  --trust "$A/roles/trust.cbor" --trust-sha256 "$PIN_A" \
  --peer-label "operator-a" --witness-key "$WIT_A" --require-witness

python3 -B -m pilots.interchange pin-peer --directory "$A/peer_store" \
  --trust "$B/roles/trust.cbor" --trust-sha256 "$PIN_B" \
  --peer-label "operator-b" --witness-key "$WIT_B" --require-witness
```

## 3. Execute Local Workloads, Witness, Export, and Stage

```sh
# Operator A executes add(17, 25), witnesses, exports and stages by content hash.
python3 -B -m pilots.interchange operator-run --directory "$A" --trust-sha256 "$PIN_A" \
  --nonce aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa --input-hex 1100000019000000 --module add \
  --bundle-out "$A/a1.cbor" --witness-out "$A/a1.sig"

python3 -B -m pilots.interchange export --trust "$A/roles/trust.cbor" --trust-sha256 "$PIN_A" \
  --state "$A/local_state.db" --witness "$A/a1.sig" --witness-key "$WIT_A" \
  --out "$A/pkg_a1.cbor" > "$WORK/exp_a1.json"

PKG_A1=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["package_sha256"])' < "$WORK/exp_a1.json")
python3 -B -m pilots.interchange transport-stage --outbox-dir "$A/outbox" --package "$A/pkg_a1.cbor"
```

### Recovering from output errors

Give `--bundle-out` and `--witness-out` different unused names in existing writable directories. A witness output requires a bundle output. The CLI checks these conditions before local dispatch. If publication subsequently fails with `execution_committed: true`, inspect the journal and outputs. Retry with the **same nonce, module and inputs** and fresh output names to retrieve the committed result. A new nonce requests new work.

A directory sync error means durability is uncertain even if the file is visible. Inspect and preserve any created store or output. For a staging interruption, retry the same original package as described in [transport recovery](INTERCHANGE_TRANSPORT_47C.md#23-phase-47g-recovery).

## 4. Transfer Over Local File Staging or Authenticated HTTPS

### Option A — Local File Staging

```sh
python3 -B -m pilots.interchange transport-fetch-file \
  --source-dir "$A/outbox" --package-sha256 "$PKG_A1" --out "$B/in_a1.cbor"
```

### Option B — Default-Off mTLS + SPKI + Bearer HTTPS

Start Operator A's read-only transport server (requires explicit `--enable-transport` or `AILEE_INTERCHANGE_TRANSPORT_ENABLED=1`):

```sh
python3 -B -m pilots.interchange transport-serve \
  --enable-transport --host 127.0.0.1 --port 8443 \
  --outbox-dir "$A/outbox" \
  --server-cert "$A_TLS/server.pem" --server-key "$A_TLS/server.key" \
  --client-ca "$B_TLS/ca.pem" \
  --allowed-client-spki-sha256 "$B_CLIENT_SPKI" \
  --bearer-token-file "$A_TLS/bearer.token"
```

Operator B fetches by content hash (explicit CA, mTLS client cert, server SPKI pin checked before sending bearer token, strict timeouts and retry cap):

```sh
python3 -B -m pilots.interchange transport-fetch-https \
  --endpoint https://127.0.0.1:8443 --package-sha256 "$PKG_A1" \
  --ca-cert "$A_TLS/ca.pem" --server-spki-sha256 "$A_SERVER_SPKI" \
  --client-cert "$B_TLS/client.pem" --client-key "$B_TLS/client.key" \
  --bearer-token-file "$B_TLS/bearer.token" \
  --connect-timeout 5 --read-timeout 5 --max-retries 1 --retry-backoff 0.1 \
  --out "$B/in_a1.cbor"
```

## 5. Import, Inspect, and Verify Offline

Once fetched, the peer server can be shut down completely; import verifies offline using `ailee-verify 1.1.0` and retains the checkpoint in `B/peer_store/peer_store.db`:

```sh
python3 -B -m pilots.interchange import \
  --directory "$B/peer_store" --package "$B/in_a1.cbor" \
  --peer-trust-sha256 "$PIN_A" --history-id "$HID_A" \
  --verifier-bin "$AILEE_VERIFY_BIN"

python3 -B -m pilots.interchange inspect \
  --directory "$B/peer_store" --peer-trust-sha256 "$PIN_A" --history-id "$HID_A"
```

Repeat in reverse (B → A) with B's own keys, `local_state.db`, `witness/`, `outbox/`, and TLS credentials.

Standalone `ailee-verify` offline check (against the inner canonical bundle extracted by the operator and independently retained trust/checkpoint/witness pins):

```sh
env -i PATH='' "$AILEE_VERIFY_BIN" verify-operator-history \
  --history-id "$HID_A" --trust "$A_TRUST_COPY" --trust-sha256 "$PIN_A" \
  --bundle "$BUNDLE_COPY" --witness "$WIT_COPY" --witness-key "$WIT_A"
```

## 6. Key Rotation and Revocation

See Section 4 of [INTERCHANGE_TRANSPORT_47C.md](INTERCHANGE_TRANSPORT_47C.md): rotation requires manually provisioning and out-of-band pinning a **new** trust domain (no implicit trust migration and no retroactive revocation rewriting historical verdicts). Transport cert/bearer rotation is completely decoupled from evidence trust pins.
