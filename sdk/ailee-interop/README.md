# `ailee-interop` (`1.1.0`, Wire Spec v1 + history interchange)

Standalone external interoperability SDK and conformance CLI for the **AILEE Runtime Protocol** (`spec/v1/`).

Version 1.1.0 preserves the frozen Wire Spec v1 interfaces from 1.0.0 and adds a separately versioned, bounded v47 history-interchange profile. SDK releases are independent of runtime release numbers.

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


## v47 history interchange (new in 1.1.0)

The `ailee-interop history` command exposes the qualified v47 operator CLI
from an independently installable wheel. It includes recipient provisioning,
explicit peer trust pins, export/import, checkpoint inspection, local-file and
default-off TLS 1.3 mTLS transfer. Existing six Wire Spec v1 commands are unchanged.
The embedded implementation is a namespaced snapshot of ARP v47; its source
manifest records the exact source commit and file SHA-256 values.

History commands require Linux or macOS. Offline import requires an independently
installed `ailee-verify 1.1.0` binary, specified with an absolute
`--verifier-bin` or `AILEE_VERIFY_BIN`. Local execution of the two fixed
add/multiply Wasm workloads additionally requires Node.js 24. The container
bundles Node.js and the separately built locked verifier.

```sh
cargo install ailee-verify --version 1.1.0 --locked
ailee-interop --version
ailee-interop history --help
ailee-interop history init-recipient --directory ./recipient
ailee-interop history pin-peer --help
ailee-interop history import --help
```

See the [v47 operator guide](https://github.com/dfeen87/AILEE-Runtime-Protocol/blob/v47.0.0/docs/OPERATOR_INTEROP_GUIDE.md)
for argument details. Replace `python -m pilots.interchange` with
`ailee-interop history` when using the installed SDK. The Python interface
`ailee_interop.history` provides the bounded envelope parser and recipient
store/import/export operations. Parsing is not evidence verification.

```sh
docker run --rm ghcr.io/dfeen87/ailee-interop:1.1.0 history --help
```

The image runs as UID/GID 10001 and does not expose or start a server by default.
Mount a private writable operator/recipient directory owned by that UID and
provide explicit certificates and trust pins for transport. Imported evidence
does not authorize local execution or modify local trust. Separate-host and
independent-administration qualification are future milestones; this package
does not establish global non-equivocation, arbitrary Wasm, physical execution
or live Bitcoin finality.
