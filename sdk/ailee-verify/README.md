# `ailee-verify` (`v1.2.0`)

Standalone independent Rust verifier and conformance runner for AILEE Runtime Protocol Wire Specification v1 (`spec/v1/`).

`ailee-verify` preserves frozen `spec/v1` compatibility and is versioned independently from runtime releases, contains zero Python/Node/research-directory dependencies, and independently verifies:
- Strict RFC 8949 §4.2 deterministic CBOR with pre-authentication bounds prior to crypto,
- Dual-profile Ed25519 + pure FIPS 204 ML-DSA-65 signatures (`ctx = ""` vs. `ctx = "ambient-vcp-v4-hybrid-auth"`), HashML-DSA rejection, and decoded raw public-key distinctness (`32B` / `1,952B`),
- `canonical_request_digest`, `validate_canonical_request_bytes`, `slot_key`, `idempotency_key`, and 14-key `IDEMPOTENCY_CONFLICT` reject privacy,
- RFC 9162 inclusion & consistency proofs, RFC 9942 sidecars, restricted 3-line C2SP checkpoints/cosignatures, bare continuity chains, CORC D02+D14 qualification, and fail-closed 4-axis / 5-axis admission gates,
- Salted SHA-256 commitments/openings, offline public-only evidence bundles (`private_workload_verified: false`, `independence_proven: false`) with traversal/symlink-safe `bundle_subdir` resolution (`ERR_PUBLIC_BUNDLE_PATH`), and CBOR-bound warning-only `DependencyManifest`s (`ERR_MANIFEST_BINDING`),
- Opening verdicts distinguish disclosed commitments, signed issuer consent, and a bound private record with a signed inclusion sidecar. Private record verification uses independently supplied issuer and executor node IDs and TLS SPKI pins as well as their raw keys. A single opening cannot establish private five-axis qualification, which requires the retained history and its witness evidence. The frozen G02 vector verifies disclosure and signed consent.
- Offline Bitcoin evidence (`verify-bitcoin-anchor`: header PoW/linkage, available MTP history, segment chainwork, SegWit-stripped `txid`, Merkle inclusion, canonical OP_RETURN and recomputed ARP Taproot commitment keys),
- Paper 1 Dual-Clock & `ObservationJournal` (`AILEE_OBS_V1`) + `CheckpointStateMachine` invariants (`verify-dual-clock`),
- Deterministic Federated Learning aggregation replay with clipping and explicitly limited proof claims (`verify-federated-round`).

## CLI Usage

```bash
ailee-verify conformance --conformance-dir ./conformance/v1
ailee-verify verify-wire --frame-hex-file ./frame.hex --allowlist ./allowlist.json
ailee-verify verify-public-bundle --bundle-dir ./public_evidence_bundle
ailee-verify verify-opening --public-graph ./public_graph.json --public-context ./public_context.json --opening ./opening.json
ailee-verify analyze-manifests ./operators/*/dependency_manifest.json
ailee-verify verify-bitcoin-anchor --bundle ./btc_anchor.json
ailee-verify verify-dual-clock --bundle ./dual_clock.json
ailee-verify verify-federated-round --bundle ./fl_round.json
```

### Bitcoin evidence trust boundary

Without an independently obtained trusted mainnet block hash, `verified: true` means only that the supplied evidence is internally consistent; `mainnet_anchored` is false. For conditional mainnet inclusion, obtain a recent block hash independently from a fully validating mainnet node and pass it in display byte order via `--trusted-mainnet-tip`. The final supplied header must match that pin, all supplied targets must respect the mainnet PoW limit, and `--minimum-confirmations` sets a verifier-controlled minimum. This does not independently validate Bitcoin consensus, chain selection, or pin freshness. Retarget boundary checks require a supplied start height and are not complete Bitcoin consensus validation.

For OP_RETURN, the txid-bound script must be exactly `OP_RETURN PUSH32 commitment`. For ARP's canonical single-leaf Taproot commitment, provide `taproot_internal_key_hex` (32-byte x-only internal key); optionally provide `taproot_metadata_hash_hex` for the AnchorCommitTxBuilder root/metadata leaf, otherwise the AmbientAI epoch leaf is used. The verifier recomputes the BIP341 output key and matches it to a txid-bound output. A witness item alone or a caller-asserted output key is not proof of the commitment. Witness-only evidence and arbitrary script trees are not supported by this proof format.

### Federated learning replay trust boundary

FL replay checks deterministic round arithmetic and reports signature and fixture commitment counts. Operational C++ tasks require independently configured Ed25519 worker keys. The verifier reports worker authorization, differential privacy, Byzantine guarantees, and real ZK verification as unestablished. Mock commitments require explicit qualification mode. Tasks requiring real training proofs or secure aggregation fail closed.

The supported round strategies are sample-weighted FedAvg, single-winner Krum, coordinate median, and coordinate mean with one value removed at each end when at least three workers participate. Krum uses a configured fault bound and requires at least 2f + 3 workers. Workers are sorted by ID before calculations. Model hashes are SHA-256 of consecutive IEEE-754 binary32 weights serialized little-endian. Epsilon limits account for the maximum reported worker epsilon in a round, in units of 1e-4. This accounting records worker declarations.

`verify-dual-clock` reports checkpoint consistency separately from inclusion under an independently trusted mainnet tip. Pass the tip as `--trusted-mainnet-tip`. Each settled checkpoint requires a `bitcoin_anchor_proof` bound to its transaction, block, local commitment, and confirmations to obtain the conditional mainnet verdict.

### Execution history verification and independent replay

For locally selected keys, see the [offline operator guide](https://github.com/dfeen87/AILEE-Runtime-Protocol/blob/v46.0.0/pilots/execution_history/OPERATOR.md), the [v46 bounded runtime catalog guide](https://github.com/dfeen87/AILEE-Runtime-Protocol/blob/v46.0.0/pilots/runtime_execution/README.md), and `verify-operator-history --help`. This mode requires an external trust file and independently obtained pin. Catalog verification authenticates the exact add/multiply module, input and receipt for every event, independently replays each result, and reports per-event module identity. It validates retained checkpoints and persistent witness evidence; production host activity, exact time and global non-equivocation are not established.

The two commands below use a separate public-fixture qualification format.
From the crate directory after building this checkout, run

```sh
pilot_history_id=0123456789abcdef0123456789abcdef
vectors=tests/fixtures/execution-history-v1
./target/debug/ailee-verify verify-execution-assertions --qualification \
  --history-id "$pilot_history_id" --bundle "$vectors/two-events.cbor"
./target/debug/ailee-verify verify-execution-replay --qualification \
  --history-id "$pilot_history_id" --bundle "$vectors/two-events.cbor"
```

The first command authenticates fixture signatures, policy and prefix links.
The second also interprets the exact pinned Wasm and compares every output.
Only the second can return `replay_verified: true`. The public test keys
convey no operational authority. Neither verdict establishes historical
execution, exact time, proof or completeness. Both commands run offline
without Node or Python. See the [pilot guide](https://github.com/dfeen87/AILEE-Runtime-Protocol/blob/v46.0.0/pilots/execution_history/README.md)
for the signed false output and altered module controls.


### Native v47 portable history interchange verification (1.2.0)

`verify-history-interchange` verifies the complete bounded
`ailee-history-interchange/1` envelope directly in Rust, without Python,
Node.js, network access or temporary extraction. It checks strict canonical
CBOR, manifest and attachment hashes, profile, epoch, role binding and exact
checkpoint bytes, then independently authenticates and replays the signed
history under the caller's separately obtained trust file and SHA-256 pin.

```sh
ailee-verify verify-history-interchange \
  --package history.ailee-ih1.cbor \
  --history-id "$HISTORY_ID" \
  --trust peer-trust.cbor --trust-sha256 "$TRUST_SHA256"
```

Supply `--previous` with `--previous-digest` to check retained-prefix
continuity, `--event-index` with `--event-digest` for independently pinned
inclusion, `--witness-key` to require and verify the embedded witness, or
`--trusted-mainnet-tip` to require and conditionally verify embedded Bitcoin
evidence. An attachment without an independent pin is not trusted. This
command is read-only: it neither persists checkpoints nor grants local
execution authority. Its verdict does not establish separately administered
operators, arbitrary Wasm execution, historical host/time, global
non-equivocation, completeness or live Bitcoin finality.

The crate carries an exact copy of the 31 deterministic v47 interchange
fixtures for native structural and CLI regression tests. Existing verifier
commands and frozen Wire Spec v1 conformance remain unchanged.
