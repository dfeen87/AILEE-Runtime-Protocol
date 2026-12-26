# Phase 48B operator runbook — independently installable components

Builds additively on Phase 48A commit `27f3ebb9f74dc727177fc56cf5ae236d46667121`
(`codex/v48a-network-contract`, baseline PR #279
`5bb81fa997e53ce11ec969912b7a082b14fec6de`). Runtime `47.0.0`,
`ailee-interop 1.1.0`, `ailee-verify 1.2.0`, `spec/v1`, `conformance/v1`, and
wire format `ailee-history-interchange/1` are unchanged. See the
[network contract](NETWORK_CONTRACT_V48.md) and
[qualification plan](QUALIFICATION_48A.md).

> **Honesty boundary**: Running all components on one host proves only local
> layout, custody checks, failure isolation, and handoff mechanics. It does
> **not** prove separate hosts, physical air-gap, independent administrators,
> third-party operation, or network qualification.

## Blocked capabilities (not implemented in 48B)

| Capability | Status | Reason |
| --- | --- | --- |
| External rollback protection | `blocked_48c_48d` | No independent rollback-resistant checkpoint, generation, or budget record outside the restore domain. Local config generations cannot stop an administrator from restoring an older snapshot. |
| Durable fencing | `blocked_48c_48d` | No cross-host disable fence or exclusive admission lock shared across scheduler, signer, and importer. |
| Recurring synchronization | `blocked_48c_48d` | No background poller, two-worker scheduler, durable cursor, persisted retry budget, or 128-round cap runner. |

Phase 48B adds **no** network daemon, scheduler, remote-signing endpoint,
automatic peer trust, or direct peer execution authority. Only the producer's
outbox-only v47 HTTPS server (`server` role) has an explicit `start`/`stop`
process. Producers, witnesses, and the relying store are offline
command-invoked components.

## Pinned artifacts, versions, and provenance

All installs and validations make **zero network calls**. Record the exact
distinction between a locally cached release artifact and a pinned source build:

| Component | Version | Source distinction | Observed SHA-256 (arm64 macOS host) |
| --- | --- | --- | --- |
| `ailee-verify` (cached crate install) | `1.2.0` | Installed from locally cached crates.io release crate `ailee-verify-1.2.0.crate` (SHA-256 `c966e241a39024502efa5d132ecabf5bbcd45becf1c7198694883cab6b9fa904`) with `rustc 1.93.1`. Online crates.io registry was **not** queried during 48B. | Binary `/Users/donfeeney/.cargo/bin/ailee-verify`: `53a250ddf602183319e50e1d3207408f62a7c378971db2af09ad02477d0cc1f6` |
| `ailee-verify` (pinned source release build) | `1.2.0` | Offline locked build from `5bb81fa997e53ce11ec969912b7a082b14fec6de:sdk/ailee-verify` (`cargo +1.93.1 build --release --offline --locked`). | `work/rust-target/release/ailee-verify`: `d71371cef82f71b9ea71163011dc2d07adfbf6ecb38d50a8ad70e8e9f3f0c99d` |
| `ailee-interop` | `1.1.0` | **Released PyPI wheel unavailable offline.** Built as a pinned offline non-editable wheel from `5bb81fa997e53ce11ec969912b7a082b14fec6de:sdk/ailee-interop` (`pip wheel --no-index --no-build-isolation --no-deps`), installed offline into an isolated venv outside the repo. | Wheel `ailee_interop-1.1.0-py3-none-any.whl`: `37f83a42a233d8185f77bcb66f78447dd9e53cdea24c3fef63d921fd7822695e`; scratch venv `bin/ailee-interop` (shebang-dependent): `00d7c9880cbd3e9489a395dcd61ca3c746b51a8c1c9c282d35f4e21de758ce1e`; `RECORD`: `bed5293f101eea0a79e912464e1b16e620c4d9273b40d0432c3b576340f4e2c1` |
| `node` | `24.3.0` | Resolved regular binary (avoid passing symlink `/opt/homebrew/bin/node`; `verify-artifacts` rejects symlinks). Required only for producer `operator-run` execution of fixed `add`/`mul` modules. | `/opt/homebrew/Cellar/node/24.3.0/bin/node`: `bcc119a0264ba69e95419c10187cd11ed8550de17230c4e244d88455359243b6` |

## Clean offline installation outside the repository

Do not install from or run with `PYTHONPATH` pointing at the working repo
during independent-node execution.

1. **Install `ailee-interop 1.1.0` offline into a dedicated venv**:
   Copy `sdk/ailee-interop` to a clean temp dir outside the checkout, build a
   non-editable wheel offline using pre-installed `setuptools`/`wheel`, and
   install into a fresh venv containing the required `cryptography>=48.0.0`
   wheel offline (`--no-index --no-deps`).
   ```sh
   set -eu
   unset PYTHONPATH
   # Build wheel outside the repository without network access:
   "$BUILD_PY" -m pip wheel --no-index --no-build-isolation --no-deps \
     -w "$WHEEL_DIR" "$SDK_SRC_COPY"
   # Record wheel SHA-256 and install into a clean isolated venv:
   shasum -a 256 "$WHEEL_DIR"/ailee_interop-1.1.0-*.whl
   "$VENV_PY" -m pip install --no-index --no-deps --force-reinstall \
     "$WHEEL_DIR"/ailee_interop-1.1.0-*.whl
   # Confirm installed CLI and package integrity hashes:
   shasum -a 256 "$VENV_DIR/bin/ailee-interop" \
     "$VENV_DIR"/lib/python*/site-packages/ailee_interop-1.1.0.dist-info/RECORD
   test "$("$VENV_DIR/bin/ailee-interop" --version)" = "ailee-interop 1.1.0"
   ```

2. **Install `ailee-verify 1.2.0` offline outside the repository**:
   ```sh
   set -eu
   # Using a pinned out-of-repo source copy and cached Cargo registry:
   cargo +1.93.1 install --offline --locked --path "$VERIFY_SRC_COPY" --root "$VERIFY_ROOT"
   export AILEE_VERIFY_BIN="$VERIFY_ROOT/bin/ailee-verify"
   test "$(env -i PATH='' "$AILEE_VERIFY_BIN" --version)" = "ailee-verify 1.2.0"
   shasum -a 256 "$AILEE_VERIFY_BIN"
   env -i PATH='' "$AILEE_VERIFY_BIN" conformance --conformance-dir "$CONFORMANCE_V1_COPY"
   ```

3. **Install the minimal Phase 48B operator runtime closure outside the repo**:
   Copy only the exact 22 files below (preserving relative paths under `$OP_ROOT`),
   verify their SHA-256 digests, and run outside the repository with
   `$VENV_PY -B -m pilots.network` and `cwd` outside the checkout. Note: the
   local scratch venv reused pre-installed `cryptography` 51.0.1 / `cffi`
   2.1.1 / `pycparser` 3.12 offline because no separate wheelhouse directory
   was staged; for real lab hosts, pre-stage those wheels in an offline
   wheelhouse and install with `pip install --no-index --find-links`.

   | Path | SHA-256 |
   | --- | --- |
   | `pilots/execution_history/__init__.py` | `9292ed9912221321a0e7c9701a7aaf7869271e021098af12829863dba7562a63` |
   | `pilots/execution_history/operator.py` | `e5444b9294a489d9efe80dc43049bc5333c1d370b5f12a43e835d18574d7a9a5` |
   | `pilots/execution_history/producer.py` | `8f1b253c3939aa040df801ada50ee65aa89ffc2c14e839afa47a451e1ef03d98` |
   | `pilots/execution_history/profile.py` | `bda152a974b060cae43dc982acbbd876148e48aa3f34d40cc3d9578464affeaa` |
   | `pilots/execution_history/witness.py` | `9977dfcb3cef3e60190f2305b5c6558ee6bf33d131da993f2dbdbebb1e64d99e` |
   | `pilots/execution_history/worker.cjs` | `d6ad00ce79bd40b3710e3b797da90d36f986387e6372f20f6e261001d18f05f3` |
   | `pilots/interchange/__init__.py` | `42a9d0056ae42f0581df4f79e8aa8f664ae235b6ac6c3f6b32593389abcf7a94` |
   | `pilots/interchange/contract.py` | `7a3e61f38c11a76bc7a575332916527905df6b8ff6036e0b5c2dbbe75cf86dde` |
   | `pilots/interchange/transport.py` | `d237d8a6faa016ab6ed8edd23c77d2419783cc0f98bb16e42ec0073fb0948503` |
   | `pilots/network/__init__.py` | `753ef413af6017ab4370bd886939e37919285cce07004c269d1a5247c1741c3e` |
   | `pilots/network/__main__.py` | `ca991426109f2b1880ccc8b168919d022222c33f97bba302cde8c9c32b0e607e` |
   | `pilots/network/_sdk.py` | `efa31624aa2ed023e590b0f3ee7991f3245d75d601eaa4b7fe384e1c2aa7c720` |
   | `pilots/network/_serve.py` | `854913709439bab03eba48b74d453c931ef53bbe2808de32c62856e3f3bfb988` |
   | `pilots/network/components.py` | `94da275d1049f43d61dfe36430d0fa7e2f44bcdb0c0ef2308a0312e966aac4d7` |
   | `pilots/network/handoff.py` | `2050092b4aeea9a23ce9f05acae947f77fce73a12c6cdd4299eeb8a9479890d8` |
   | `pilots/network/lifecycle.py` | `2ebf2a8ae263d1238a4e44fc8b51b92ad4ebe8083728ff676f493a0a79eb2463` |
   | `pilots/network/topology.py` | `2c73103f08fa4e282abed0a0663c2738e91e1a45da8d200dbc193802c72ed89f` |
   | `pilots/runtime_execution/auth_profile.py` | `8ead08258fb678bd24e882dada925e6f8677b4ffa1afaf4399a3e5360139271d` |
   | `pilots/runtime_execution/catalog_operator.py` | `31bf9d2e39f94a2c5c262c76060ea60f627207f0adba526634b0eec79219b553` |
   | `pilots/runtime_execution/catalog_worker.cjs` | `141c4084c4f36bcfe1644ad25ccf0ff8d4a543a1c65c267dd6e674fa3e970390` |
   | `pilots/runtime_execution/journal.py` | `d7032d2d2099f6ead794f09376d47a959465987e9cd437d652fa1e5b0d92eef4` |
   | `pilots/runtime_execution/profile.py` | `286d7f5bff18adf4b858d97db8b74d7175d925913a6dd9da02171cf45550161d` |

4. **Verify pinned binaries offline (zero network calls)**:
   ```sh
   "$VENV_PY" -B -m pilots.network verify-artifacts \
     --interop-bin "$INTEROP_BIN" --interop-sha256 "$INTEROP_SHA256" \
     --interop-record-sha256 "$INTEROP_RECORD_SHA256" \
     --verifier-bin "$VERIFY_BIN" --verifier-sha256 "$VERIFY_SHA256" \
     --node-bin "$NODE_BIN" --node-sha256 "$NODE_SHA256"
   ```

## Account layout and isolation rules

Assign separate **non-root** service accounts (`euid != 0`; root is refused
with `ERR_OP_ROOT_FORBIDDEN`). All component directories must be `0700` and all
private keys, configs, DBs, and bearer tokens must be `0600`, regular files,
non-symlink, `nlink == 1`, owned by `euid`.

| Component | Exclusive directory contents | Explicitly forbidden |
| --- | --- | --- |
| Offline root custody (per producer) | `root.key` (`0600`), public `trust.cbor`, `custody.json` — move off-host before lab qualification | Never co-locate inside live producer or server directory |
| Producer runtime (`a`, `b`) | `config.json` (default `enabled: false`, `generation: 1`), `roles/{trust.cbor,issuer.key,executor.key}`, `local_state.db`, `state/` | `root.key`, `witness/`, `peer_store/`, `outbox/`, `tls/` |
| Transport server (`a`, `b`, outbox-only) | `config.json`, `outbox/` (`0700`, max 64 `.ailee-ih1.cbor` files), `tls/{server-ca.pem,client-ca.pem,server.pem,server.key,[bearer.token]}`, `run/` | `roles/`, `root.key`, `issuer.key`, `executor.key`, `local_state.db`, `witness*`, `store*`, `peer_store*`, `client.key` |
| Witness signer (`witness-a`, `witness-b`) | `config.json`, `trust.cbor`, `signer/{witness.key,witness.db}` | Producer keys, `local_state.db`, relying store, TLS keys, `outbox/` |
| Relying party (`w`) | `config.json`, `topology.json`, `trust/<peer>.cbor`, `local_trust/<sha>.cbor` (if any), `store/{store.key,peer_store.db}`, `tls/<peer>/{server-ca.pem,client-ca.pem,client.pem,client.key,[bearer.token]}` | `root.key`, `issuer.key`, `executor.key`, `local_state.db`, `witness*`, `server.key`, `outbox/` |

Per-edge TLS rules:
- `endpoint` must be an explicit canonical private IPv4 literal in `10/8`,
  `172.16/12`, or `192.168/16` with an explicit port `1..65535` (no loopback,
  DNS, wildcards, userinfo, query, or fragment).
- `server-ca.pem` and `client-ca.pem` must each contain **exactly one** valid
  CA certificate whose raw file bytes match the independently sourced
  `server_ca_sha256` / `client_ca_sha256` pins.
- Leaf certificates must chain directly to their exact local CA (no system CA
  store fallback), be within validity, carry the matching EKU (`SERVER_AUTH` /
  `CLIENT_AUTH`), include the endpoint IPv4 in server SAN, and match both the
  pinned SPKI SHA-256 and the corresponding `0600` private key.
- All eight per-edge CA/SPKI pins across A and B must be distinct nonzero
  64-hex values; `server` always passes a single exact non-empty
  `--allowed-client-spki-sha256`.

## Repeatable setup, validation, and lifecycle commands

Run each command under its designated non-root account. Every component starts
`enabled: false` at `generation: 1`. Missing state is never auto-created.

1. **Provision producers A and B (separately, discarding convenience witness)**:
   ```sh
   "$VENV_PY" -B -m pilots.network init-producer \
     --directory "$PROD_DIR" --offline-root-dir "$OFFLINE_ROOT_DIR" \
     --node-id "$PEER_ID" --history-id "$HISTORY_ID" --profile catalog-v1 \
     --interop-bin "$INTEROP_BIN" --interop-sha256 "$INTEROP_SHA256" \
     --verifier-bin "$VERIFY_BIN" --verifier-sha256 "$VERIFY_SHA256" \
     --node-bin "$NODE_BIN" --node-sha256 "$NODE_SHA256"
   ```
   Move `$OFFLINE_ROOT_DIR` offline. Transfer only public `trust.cbor` and its
   independently verified `trust_sha256` out of band.

2. **Initialize W's two separate witness signers (once for A, once for B)**:
   ```sh
   "$VENV_PY" -B -m pilots.network init-witness \
     --directory "$WITNESS_DIR" --node-id "witness-$PEER_ID" --peer-id "$PEER_ID" \
     --trust "$TRUST_COPY" --trust-sha256 "$TRUST_SHA256" \
     --verifier-bin "$VERIFY_BIN" --verifier-sha256 "$VERIFY_SHA256"
   ```
   Confirm each `witness_key` with the witness custodian out of band.

3. **Initialize each producer's outbox-only HTTPS transport server**:
   ```sh
   "$VENV_PY" -B -m pilots.network init-server \
     --directory "$SERVER_DIR" --node-id "$PEER_ID" \
     --endpoint "https://$PRIVATE_IP:$PORT" \
     --server-ca "$SERVER_CA" --client-ca "$CLIENT_CA" \
     --server-cert "$SERVER_CERT" --server-key "$SERVER_KEY" \
     --server-ca-sha256 "$SERVER_CA_SHA256" --client-ca-sha256 "$CLIENT_CA_SHA256" \
     --server-spki-sha256 "$SERVER_SPKI_SHA256" --client-spki-sha256 "$CLIENT_SPKI_SHA256" \
     --interop-bin "$INTEROP_BIN" --interop-sha256 "$INTEROP_SHA256"
   ```
   Add `--bearer-token-file "$BEARER_FILE"` (`0600`) only when bearer auth is
   additionally required; bearer auth never replaces mTLS or evidence pins.

4. **Initialize W's separate relying-party store with `topology.json`**:
   ```sh
   "$VENV_PY" -B -m pilots.network init-relying \
     --directory "$RELYING_DIR" --topology "$TOPOLOGY_JSON" \
     --peer-trust "a=$TRUST_A" --peer-trust "b=$TRUST_B" \
     --peer-witness-key "a=$WKEY_A" --peer-witness-key "b=$WKEY_B" \
     --peer-server-ca "a=$SCA_A" --peer-server-ca "b=$SCA_B" \
     --peer-client-ca "a=$CCA_A" --peer-client-ca "b=$CCA_B" \
     --peer-client-cert "a=$CCERT_A" --peer-client-cert "b=$CCERT_B" \
     --peer-client-key "a=$CKEY_A" --peer-client-key "b=$CKEY_B" \
     --interop-bin "$INTEROP_BIN" --interop-sha256 "$INTEROP_SHA256" \
     --verifier-bin "$VERIFY_BIN" --verifier-sha256 "$VERIFY_SHA256"
   ```
   Supply `--local-trust "$LOCAL_TRUST=$LOCAL_PIN"` for every local runtime
   trust domain on W to enforce disjointness against enrolled peers.

5. **Validate offline (read-only, zero network calls)**:
   ```sh
   "$VENV_PY" -B -m pilots.network validate --directory "$COMP_DIR" --role "$ROLE"
   "$VENV_PY" -B -m pilots.network status --directory "$COMP_DIR"
   # In a local lab assembly only (does not prove separate hosts/admins):
   "$VENV_PY" -B -m pilots.network validate-lab \
     --producer-a "$PA" --server-a "$SA" --producer-b "$PB" --server-b "$SB" \
     --witness-a "$WA" --witness-b "$WB" --relying "$W_REL" \
     --offline-root-a "$ROOT_A" --offline-root-b "$ROOT_B"
   ```

6. **Explicit enable, start, stop, disable (`server` only has a listener)**:
   ```sh
   "$VENV_PY" -B -m pilots.network set-enabled \
     --directory "$COMP_DIR" --enabled true --expected-generation 1 \
     --reason "authorized qualification step"
   # Server only (requires assigned private IPv4 and explicit flag + matching generation):
   "$VENV_PY" -B -m pilots.network start \
     --directory "$SERVER_DIR" --authorize-start --expected-generation 2
   "$VENV_PY" -B -m pilots.network status --directory "$SERVER_DIR"
   "$VENV_PY" -B -m pilots.network stop --directory "$SERVER_DIR"
   "$VENV_PY" -B -m pilots.network set-enabled \
     --directory "$SERVER_DIR" --enabled false --expected-generation 2 \
     --reason "completed window"
   ```
   Calling `start` on `producer`, `witness`, or `relying` fails with
   `ERR_OP_NO_DAEMON`. Supply `--expected-config-sha256` to `set-enabled`
   for a digest comparison in addition to the mandatory generation. All
   transitions serialize on the private directory. A running server must
   stop before a generation change. Reserve the final generation for disable.

   Use a fresh supervised server directory. An old server with no
   `run/managed` marker requires a separately verified shutdown and fresh
   provisioning. Never fabricate the marker. Keep any old outbox evidence.
   Start waits for exact readiness, durable PID record and transfer of the
   lifetime lease to the listener. Before transfer, parent loss closes the
   control pipe. After transfer the child monitors the component and run
   directories, supervision marker, exact PID record and config. Stop checks the lease, startup time, nonce, full command digest,
   endpoint, generation and pins. It removes the record and waits for the
   lease to drain. It never signals a process looked up from a PID file.
   Missing or ambiguous identity with an active lease means unknown.
   Inspect and retry status after revocation. A timeout or sync error is
   never confirmation of shutdown.

## Controlled immutable signing handoff

1. **Producer commits locally (`--bundle-out` only, no convenience witness)**:
   ```sh
   "$INTEROP_BIN" history operator-run \
     --directory "$PROD_DIR" --trust-sha256 "$TRUST_SHA256" \
     --nonce "$NONCE" --input-hex "$INPUT_HEX" --module "$MODULE" \
     --bundle-out "$BUNDLE_OUT"
   ```
2. **Producer prepares immutable `0700`/`0400` request directory**:
   ```sh
   "$VENV_PY" -B -m pilots.network handoff-prepare \
     --directory "$PROD_DIR" --bundle "$BUNDLE_OUT" --out-dir "$HANDOFF_REQ_DIR"
   ```
3. **Transfer `$HANDOFF_REQ_DIR` offline to W's witness and sign**:
   At genesis omit `--previous-*`; when advancing past genesis both flags are
   mandatory (`ERR_OP_PRIOR_REQUIRED`). Re-signing the exact same head after a
   lost response is deterministic using a fresh `--out-dir`.
   ```sh
   "$VENV_PY" -B -m pilots.network handoff-sign \
     --directory "$WITNESS_DIR" --handoff-dir "$HANDOFF_REQ_DIR" \
     --out-dir "$HANDOFF_RESP_DIR" \
     --previous-checkpoint "$PREV_CP" --previous-digest "$PREV_DIGEST"
   ```
   `handoff-sign` checks immutability before and after execution, replays the
   bundle with pinned `ailee-verify 1.2.0` (`env -i PATH=''`), and refuses to
   advance `witness.db` on replay mismatch, fork, or rollback.
   Compare the independently retained prior bytes and checkpoint digest
   to the current signed journal entry inside the admission transaction.
   An older valid prefix is insufficient. For duplicate recovery at the
   current head, omit both prior arguments or supply the exact current
   pair. Do not supply the former parent of that head.

   The offline response now requires `ailee-signing-handoff-response/2`.
   The old witness envelope only signs the checkpoint. A second signature
   covers the domain (ASCII version followed by a zero byte) and canonical
   response JSON excluding `response_signature`, including SHA-256 of the
   exact request, bundle and artifacts, generations via the request and
   response, and replay claims. Reject v1 replies. The producer independently
   authenticates and replays the same immutable bundle and recomputes the
   checkpoint before returning success. This leaves all v47 bytes unchanged.
4. **Return only public `$HANDOFF_RESP_DIR` offline; producer verifies & stages**:
   ```sh
   "$VENV_PY" -B -m pilots.network handoff-verify-response \
     --directory "$PROD_DIR" --handoff-dir "$HANDOFF_REQ_DIR" \
     --response-dir "$HANDOFF_RESP_DIR" --witness-key "$PINNED_WKEY"
   "$INTEROP_BIN" history export \
     --trust "$PROD_DIR/roles/trust.cbor" --trust-sha256 "$TRUST_SHA256" \
     --bundle "$HANDOFF_REQ_DIR/bundle.cbor" \
     --witness "$HANDOFF_RESP_DIR/witness.sig" \
     --witness-key "$PINNED_WKEY" --out "$PACKAGE_OUT"
   "$INTEROP_BIN" history transport-stage \
     --outbox-dir "$SERVER_DIR/outbox" --package "$PACKAGE_OUT"
   ```
5. **Relying party pulls over the single-attempt v47 edge and imports offline**:
   Follow [QUALIFICATION_48A.md](QUALIFICATION_48A.md#repeatable-per-edge-procedure)
   step 4 using `$RELYING_DIR/tls/<peer>/`, `$RELYING_DIR/store`, and pinned
   `$VERIFY_BIN`.

## Error and recovery discipline

- Never delete or re-initialize a missing/corrupt DB, key, or config.
- After a lost `handoff-sign` response, retry with the exact same immutable
  request directory and a fresh `--out-dir`; never issue a new nonce.
- After a stage interruption, retry `transport-stage` with the exact same
  original package bytes per [47G recovery](INTERCHANGE_TRANSPORT_47C.md#23-phase-47g-recovery).
- Treat `ERR_OP_WITNESS_COMMITTED` as a retained head with uncertain
  publication. Preserve partial output for inspection. Never publish it
  on the strength of a file existing. Recover to a fresh name as above.
- A stale `server.pid.json` may be cleared only after excluding a live
  lease and ambiguous ownership. Never signal a PID by command substring.
- Do not enable recurring pulls, claim external rollback detection, or claim
  separate-host/admin independence until Phases 48C/48D implement those gates
  and independent lab evidence is countersigned.

### Operator trust boundary

The CLI snapshots the 32 SDK source and data files before its imports.
For SDK subprocesses it also compares the installed launcher and every
copied file to RECORD, and checks the release tree digest in `_sdk.py`.
A valid launcher or a rewritten RECORD alone is insufficient. Child
processes use verified private copies, isolated Python startup or the
pinned native executable. Only the files needed at server startup are
staged. No cached bytecode is loaded from the SDK installation.

Use a trusted interpreter, startup environment, operator closure,
cryptography installation, OS and private local filesystem with working
SQLite locks, flock, atomic rename and directory sync. Direct SDK shell
commands still require a protected, preverified installation throughout.
In-process callers must likewise load trusted modules. These controls
serialize cooperating local operators. They cannot exclude a privileged
writer or detect restoration of the entire host. No external signing
fence or independent rollback protection has been qualified.
