# AILEE Runtime Protocol v47 — Phase 47G local checkpoint

Worktree: `/Users/donfeeney/.gemini/antigravity/scratch/ailee-v47-interop`
Branch: `feature/v47-interoperability`
Base: `d7f03301413f471ae065f652c08ce0129e254313` (PR #276, `ailee-verify 1.1.0`, containing ARP `v46.0.0` merge commit `a359fde`)

The independent review of `49eb2eb` identified defects in 47F. Phase 47G addresses them locally. The [47G qualification record](../../docs/QUALIFICATION_47G.md) supersedes earlier readiness statements. The runtime candidate has been reconciled to `47.0.0` following the qualified 47G checkpoint; the verifier remains at `1.1.0` and the Python SDK at `1.0.0`. Historical qualification results below predate the version-only release preparation. Hosted CI and separate-host validation remain unverified.

---

## Implemented Functionality

### Phase 47A — Interchange Contract (`docs/INTEROPERABILITY_V47.md`, `pilots/interchange/contract.py`, `pilots/interchange/vectors.py`)

- Additive, explicitly versioned single-file portable envelope: `ailee-history-interchange/1`, encoded strictly in RFC 8949 §4.2 deterministic CBOR (no tag 18, no indefinite lengths, no duplicate keys, sorted map keys, no trailing bytes, exact closed field sets).
- Exact 7-key outer envelope (`version`, `manifest`, `manifest_digest`, `bundle`, `checkpoint`, `witness`, `bitcoin_anchor`) and exact 24-key canonical manifest binding `history_profile`, `trust_version`, `history_id`, `epoch`, `network`, role COSE key IDs (`operator_key_id`, `issuer_key_id`, `executor_key_id`, explicitly distinct from org/human identity), `policy_digest`, self-claimed `declared_trust_sha256` (never a trust root), `bundle_sha256`/`bundle_bytes`, `event_count`, `head`, `complete_history = true`, `checkpoint_digest`/`checkpoint_sha256`/`checkpoint_bytes`, fixed `artifact_refs` (`add`, `mul`), and optional paired `witness` and `bitcoin_anchor` hashes/lengths.
- Domain separation: `ailee-interchange-1/manifest\0`, `ailee-interchange-1/local-policy\0`, `ailee-interchange-1/verdict\0`, and recipient store domains `store-meta\0`, `peer-pin\0`, `peer-state\0`. Inner v46 `ailee-history-1/<kind>\0` bytes are preserved untouched.
- Strict resource bounds (`36,864 B` max without anchor, `307,200 B` max with anchor, `32,768 B` bundle, `1,024 B` trust, `512 B` checkpoint/witness, `262,144 B` anchor JSON, `1..=16` events, `256` enrolled peers, `16 MiB` peer store, `15 s` verifier timeout, `1` CAS retry) and strict duplicate-key-rejecting Bitcoin anchor JSON validation.
- 31 deterministic positive and adversarial test vectors checked into `pilots/interchange/fixtures/interchange-v1/` (`manifest_sha256: d501e90e05f913e91b8cf6fb8d3d523d1ac51b5cbbdc24130d609c1ee7e38da6`), using dedicated synthetic test-only keys strictly disjoint from v46 qualification identities.

### Phase 47B — Offline Export and Independently Verified Import (`pilots/interchange/store.py`, `exporter.py`, `importer.py`, `cli.py`, `__main__.py`)

- **Deterministic bounded export** (`export`): accepts `--state` (via v46 `producer._transaction` + `_load`/`journal._load`, omitting pending reservations even during `unresolved_hold`) or `--bundle`, verifies trust and history before writing, validates optional witness and Bitcoin anchor bytes, never includes secrets/keys/credentials/local paths/timestamps, and publishes atomically (`O_CREAT | O_EXCL | O_NOFOLLOW` sibling temp + `fsync` + `os.link`).
- **Recipient-owned peer store** (`init-recipient`, `register-local`, `pin-peer`, `inspect`): dedicated `0700` directory with `0600` Ed25519 `store.key` and `peer_store.db` (`journal_mode=DELETE`, `synchronous=EXTRA`, `fullfsync=ON`, `trusted_schema=OFF`, `quick_check(1)`). Every row in `store_meta`, `peer_pins`, and `peer_states` is sealed by `store.key`, and `store_meta` commits to the exact sorted `enrolled_pins` set to detect row deletion/insertion/swapping. Keyed by `trust_sha256:history_id:policy_digest`, with strict role separation, fixture-key rejection, local-key-overlap rejection, and no implicit pin replacement.
- **Independently verified offline import** (`import`): validates envelope/manifest/attachments prior to verification, loads pinned `trust.cbor` solely from the recipient's sealed `peer_pins`, invokes the separately installed `ailee-verify 1.1.0` (`verify-operator-history`, `env={"PATH": ""}`, fresh `0700` temp dir, explicit absolute non-symlink binary path), cross-checks every report field against manifest and local policy, enforces local `require_witness` / `require_bitcoin` policy before accepting duplicates, advances peer checkpoints via atomic SQLite compare-and-swap (max 1 retry), rejects rollback/forks/conflicting same-head packages, and returns the exact recorded verdict on identical duplicate delivery.
- **Explicit multi-axis verdict**: no generic `verified` key anywhere; reports separate fields for `authentication`, `authorization_scope` (`remote_peer_history_only`, `local_execution_authorized: false`, `trust_policy_modified: false`), `replay`, `retained_relation`, `witness_verification` (`pinned_signature_matched`, `unpinned_evidence_not_trusted`, `missing`), `bitcoin_inclusion` (`conditional_on_pinned_tip`, `unpinned_tip_not_verified`, `missing`), `event_inclusion`, and `relying_party_policy`, while keeping `execution_verified: false`, `historical_execution_verified: false`, `operational_authority: false`, `independence_proven: false`, `history_complete: false`, `global_non_equivocation: false`, `omitted_suffix: "unknown"`, `unresolved_reservations: "unknown"`, and `time_evidence: "missing"`.
- Zero edits to `sdk/ailee-verify`, `sdk/ailee-interop`, `pilots/execution_history`, `pilots/runtime_execution`, `api`, `spec/v1`, `conformance/v1`, `vcp`, or any version/lock file.

### Phase 47C — Default-Off Bounded Peer Transport & Operator Tooling (`docs/INTERCHANGE_TRANSPORT_47C.md`, `docs/OPERATOR_INTEROP_GUIDE.md`, `pilots/interchange/transport.py`, `cli.py`)

- **Default-off pull-only transports**:
  - **Local file staging** (`transport-stage`, `transport-fetch-file`): flat `0700` outbox holding only regular `0600` content-addressed `<package_sha256>.ailee-ih1.cbor` files (`<= 64` packages, `<= 307,200 B` each); no caller-supplied filenames or paths; symlink/permission/tamper checks on every read.
  - **Authenticated bounded HTTPS** (`transport-serve`, `transport-fetch-https`, `transport-index-https`): TLS 1.3-only **mTLS** (`CERT_REQUIRED`, explicit `--client-ca` / `--ca-cert`), optional server & client certificate **SPKI SHA-256** pins (server pin verified before transmitting any bearer token or HTTP request), optional `0600` bearer-token file (constant-time UTF-8 `surrogatepass` comparison; never in `argv` or logs), zero dependency on FastAPI or the producer's runtime, and refused unless `--enable-transport` or `AILEE_INTERCHANGE_TRANSPORT_ENABLED=1` is set.
  - **Bounds and framing**: strict `https://host:port` endpoints only (no proxies, no redirects, no userinfo/query/fragment/base path), `GET`-only content-addressed package & untrusted bounded index routes (`metadata_is_untrusted: true`), `Content-Length` required (`Transfer-Encoding` rejected), `2,048 B` request line / `8,192 B` header / `32` header caps, `0.5..=30.0 s` timeouts, sliding-window per-client rate limiter (`429`), bounded worker semaphore (`503`/drop without unbounded thread spawn), bounded retries (`0..=3`, transient errors only; never retries TLS/SPKI/auth/redirect/digest/framing errors), and zero outbound calls driven by untrusted evidence. Packages remain verifiable offline after the peer server shuts down.
- **Unified operator CLI & docs**: `operator-provision` (local convenience helper only; `local_convenience_only: true`, `independence_proven: false`), `operator-run` (with optional persistent witness signing), `transport-stage`, `transport-fetch-file`, `transport-serve`, `transport-fetch-https`, `transport-index-https`, and end-to-end [OPERATOR_INTEROP_GUIDE.md](../../docs/OPERATOR_INTEROP_GUIDE.md).
- **Manual key-rotation & revocation policy** (documented in [INTERCHANGE_TRANSPORT_47C.md](../../docs/INTERCHANGE_TRANSPORT_47C.md)): explicit new trust domain + out-of-band pin required for rotation; no implicit trust migration (`ERR_INTERCHANGE_PIN_EXISTS`); no retroactive revocation rewriting historical verdicts; transport credential rotation decoupled from evidence trust pins. Automated rotation is explicitly **not** implemented or claimed.

### Phase 47D — Adversarial Qualification & Isolated Environments (`pilots/interchange/tests/test_qualification_47d.py`, `measure_47d.py`, `.github/workflows/interchange-v47.yml`, `docs/QUALIFICATION_47D.md`)

- **Isolated two-operator runs**: separate OS processes, `HOME`, `TMPDIR`, role keys, `local_state.db`, persistent witness subprocesses, `peer_store.db`, `outbox/`, TLS 1.3 mTLS domains, and two separate offline-locked `ailee-verify 1.1.0` installations (`install-a`, `install-b`). Same host (`macOS 26.7.4 arm64`) and UID (`501`) — custody/administration overlap is explicitly disclosed.
- **Equivocation & adversarial scenarios**: retained recipient catches fork (`ERR_HISTORY_FORK`), fresh unwitnessed recipient honestly accepts unseen fork (`retained_relation: "unpinned"`, `global_non_equivocation: false`), shared persistent witness refuses fork (`WITNESS_FORK`), witness-requiring fresh recipient rejects unwitnessed/mismatched fork; truncation with corrected head (`ERR_HISTORY_INVALID` and `ERR_HISTORY_ROLLBACK`), cross-profile substitution over HTTPS (`ERR_INTERCHANGE_PROFILE_MISMATCH`), offline peer recovery with bounded retry (`ERR_TRANSPORT_UNAVAILABLE`), producer `UNRESOLVED_HOLD`, and corrupt `witness.db` all passed.
- **Bounded measurements & read-only CI**: `measure_47d.py` recorded two bounded loopback runs (16-event witnessed package `15,723 B`, mTLS fetch median `4.850–5.019 ms`, standalone Rust replay median `4.872–5.204 ms`, `-O` guard refused). Additive read-only workflow `.github/workflows/interchange-v47.yml` matches pinned action SHAs and `permissions: contents: read` (`.github/workflows/execution-history.yml` untouched; hosted CI pending push/PR).

### Phase 47E — Evidence Pack, Reproducible Demo & Local Release Readiness (`demo_47e.py`, `demo_47e.sh`, `docs/DEMO_TRANSCRIPT_47E.md`, `docs/INTEROP_EVIDENCE_PACK_47E.md`, `docs/RELEASE_READINESS_47E.md`)

- One-command reproducible two-direction demo (`sh pilots/interchange/demo_47e.sh`): **9 PASS lines**, `exit 0` (`17s`).
- Complete Acceptance Matrix traceability and **45-code error matrix** (`33` `ERR_INTERCHANGE_*` + `12` `ERR_TRANSPORT_*` + verifier passthrough codes) parity-checked against `pilots/interchange/*.py`.
- Local release-readiness checklist and draft PR summary prepared in [RELEASE_READINESS_47E.md](../../docs/RELEASE_READINESS_47E.md) without opening a PR or bumping version metadata (`46.0.0`, `ailee-verify 1.1.0`, `ailee-interop 1.0.0` unchanged).

### Phase 47F (historical) — Adversarial Hardening & Release Qualification (`abfdadf`, `9e7242e`, `5695ef7`, `docs/QUALIFICATION_47F.md`)

- **Transport hardening** (`transport.py`): absolute monotonic deadlines across TLS handshake/headers/body/writes; custom bounded raw HTTP/1.1 request/response parsers enforcing line/byte/header-count limits during ingestion and rejecting `obs-fold`, bare LF, control chars, invalid tokens, `HTTP/1.0`, missing/duplicate `Host`, duplicate framing/auth/interchange headers, `Transfer-Encoding`, and non-zero `Content-Length` on `GET`; `fcntl.flock` outbox directory locking and idempotent concurrent same-digest staging; `thread.start()` failure slot release; `ssl.SSLEOFError` before handshake completion normalized to `ERR_TRANSPORT_UNAVAILABLE`; separate `auth_fail_limiter` covering SPKI/bearer/missing/duplicate `Authorization` failures; framing checks ahead of `rate_limiter`; `math.isfinite()` config checks; strict index JSON validation; explicit TLS 1.3 check; redacted HTTP error text.
- **Persistence, verifier & CLI hardening** (`store.py`, `importer.py`, `exporter.py`, `cli.py`, `contract.py`): `O_NOFOLLOW` + inode identity check before SQLite open; sealed-row defense-in-depth (`peer_pins`, `checkpoint_cbor`, duplicate-key-rejecting `recorded_verdict_json`, local/peer disjointness); CAS `u64::MAX` & monotonic count guards; world-writable verifier refusal; bounded `Popen` verifier reader with immediate kill on overflow; strict verifier JSON & report invariants (extending `_HEX_LOWER_RE` for `8` and `16`); exporter `ERR_INTERCHANGE_STATE_MISSING` mapping and redacted CLI/atomic-write errors.
- **Regression tests & CI**: 6 new adversarial tests in `pilots/interchange/tests/test_hardening_47f.py` (`MockHandler` updated to `HTTP/1.1`); `.github/workflows/interchange-v47.yml` expanded to read-only `ubuntu-22.04` + `macos-14` matrix including `sh pilots/interchange/demo_47e.sh`.

---

## Threat Boundaries and Honest Non-Claims

- A **fresh** recipient with no prior retained checkpoint cannot detect an older valid prefix, withheld suffix, or unseen fork.
- Forks created *after* the last retained checkpoint (or presented to disjoint recipients without shared witness state) can escape detection.
- If an attacker replaces *both* the recipient's out-of-band trust pin and the delivered package, signatures validate under the attacker's trust.
- Restoring an older consistent snapshot of *both* `peer_store.db` and `store.key` (whole-host rollback) is outside local defense.
- Separate directories, keys, and local loopback processes on one machine are a qualification stepping stone, **not** evidence of independently administered organizations or separate physical hosts.
- Independent replay covers only the two fixed 41-byte `i32` Wasm modules (`add`, `mul`), not arbitrary Wasm or native WasmEdge execution.
- No claims of physical/historical execution proof, ZK proofs, exact wall-clock time, global non-equivocation, live Bitcoin finality, TLS/peer transport security, discovery, gossip, consensus, or peer-authorized execution.

---

## Test Evidence (macOS arm64, Python 3.13.13 & isolated Python 3.11.14, Node v24.3.0, Rust 1.93.1, CMake 4.2.3)

### 1. Offline Qualification Run (`python3` 3.13.13 + disposable offline-installed `ailee-verify 1.1.0`)

- `cargo +1.93.1 install --offline --locked --path sdk/ailee-verify --root "$RUN_ROOT/verify"`: exit 0 (`ailee-verify v1.1.0`).
- `AILEE_VERIFY_BIN="$RUN_ROOT/verify/bin/ailee-verify" PYTHONPATH="$PWD:$PWD/sdk/ailee-interop" python3 -B -m pytest -o addopts='' -q -rs pilots/interchange/tests`: **34 passed, 1 skipped** (live ARP API test skipped due to missing `fastapi`/`uvicorn` in system Python 3.13; run in isolated venv below).
- `PYTHONPATH="$PWD:$PWD/sdk/ailee-interop" python3 -B -m pilots.interchange.vectors`: exit 0 (`31` vectors, `manifest_sha256: d501e90e05f913e91b8cf6fb8d3d523d1ac51b5cbbdc24130d609c1ee7e38da6`).
- `PYTHONPATH="$PWD:$PWD/sdk/ailee-interop" python3 -B -O -m pilots.interchange init-recipient --directory "$RUN_ROOT/opt-rec"`: exit 0.
- `pilots/execution_history/tests`: **121 passed** (`18.76s`).
- Non-API `pilots/runtime_execution/tests` (`test_auth_profile.py`, `test_catalog_journal.py`, `test_catalog_operator.py`, `test_profile.py`, `test_worker_input_privacy.py`): **24 passed** (`1.13s`).
- `sdk/ailee-interop/tests`: **16 passed** (`1.64s`).
- `cargo +1.93.1 test --offline --locked --manifest-path sdk/ailee-verify/Cargo.toml`: **46 passed** (7 lib, 0 bin, 27 adversarial, 10 `execution_history`, 2 `history_matrix`, 0 doc).
- `cargo +1.93.1 test --offline --locked --release --manifest-path sdk/ailee-verify/Cargo.toml`: **46 passed** (same breakdown).
- `env -i PATH='' "$AILEE_VERIFY_BIN" conformance --conformance-dir conformance/v1`: **43 passed, 0 failed**.
- `python3 -B -c 'from ailee_interop.cli import main; import sys; sys.exit(main())' conformance --conformance-dir conformance/v1`: **43 passed, 0 failed**.
- `sh pilots/execution_history/demo.sh`: **4 PASS lines**, exit 0.
- `bash scripts/check-metadata.sh`: exit 0 (`All version numbers match: 46.0.0`).
- `git diff --exit-code d7f0330 -- spec/v1 conformance/v1 vcp ':(glob)**/*v45*' sdk/ailee-verify sdk/ailee-interop pilots/execution_history pilots/runtime_execution api CMakeLists.txt pyproject.toml package.json package-lock.json`: exit 0 (empty).
- Offline CMake + CTest (`CARGO_NET_OFFLINE=true cmake -S . -B "$RUN_ROOT/cmake" -DBUILD_TESTS=ON`): **19/19 passed** (`3.19s`; compatibility FFI, libp2p stub, real ZK unavailable).

### 2. Full Isolated Python 3.11.14 Qualification Run (temp venv with `pyproject.toml` + `sdk/ailee-interop` deps + `pyyaml`, temporary `build/` aliases removed on EXIT)

- `pilots/interchange/tests` (including live loopback A↔B ARP API exchange & no-authority-escalation test): **35 passed, 0 skipped** (`26.37s`).
- `pilots/execution_history/tests pilots/runtime_execution/tests`: **192 passed, 0 skipped** (`68.79s`).
- CMake + CTest: **19/19 passed** (`2.84s`).
- Full repository `pytest -o addopts='' -q -ra -p no:cacheprovider`: **171 passed, 13 subtests passed, 2 warnings, 0 skipped** (`26.80s`; warnings: Starlette `httpx` deprecation and Pydantic class-based `config` deprecation).
- `sdk/ailee-interop/tests`: **16 passed** (`1.61s`).
- Offline wheel build/install (`pip wheel --no-index --no-deps --no-build-isolation` + `--ignore-installed`, run out-of-checkout with `PYTHONPATH` unset): `ailee-interop conformance --conformance-dir conformance/v1`: **43 passed, 0 failed**.

---

## Earlier Test Failures Fixed Before Passing Runs

1. `test_interchange_offline.py` initially snapshotted `a_local_before` before A executed its own workloads (fixed to snapshot immediately prior to importing B's history).
2. `test_adversarial_authority_profile_epoch_witness_anchor_and_conflicts` initially passed `--witness-key` when building the adversarial wrong-witness package (the exporter rightly refused it; updated to verify both exporter refusal and relay-injected wrong-witness rejection at import).
3. `test_interrupted_persistence_before_and_after_commit` initially asserted `InterchangeError` on a monkeypatched `OSError` before commit (propagates `OSError` after rolling back cleanly).
4. `test_adversarial_authority_profile_epoch_witness_anchor_and_conflicts` initially expected `ERR_BTC_POW` where `ailee-verify` emits `ERR_BTC_TRUST: header target exceeds mainnet pow limit`.
5. Running `pytest tests/test_metadata_check.py` under system Python 3.13 without `psutil`/`fastapi` failed in `tests/conftest.py` autouse lifespan setup (13 errors); passed inside the isolated Python 3.11 venv as part of `171/171`.

### 3. Phase 47C Full Isolated Python 3.11.14 Qualification Run (temp venv + offline-installed `ailee-verify v1.1.0` + temporary `build/` aliases removed on EXIT)

- `pilots/interchange/tests` (47A + 47B + 47C, including live loopback A↔B ARP API exchange, separate-process TLS 1.3 mTLS/SPKI/bearer HTTPS exchange with offline verification after server shutdown, TLS 1.2 rejection, rate limiting, framing/redirect/retry/tampering/unsafe-cred/log-privacy checks, and manual rotation): **41 passed, 0 skipped** (`54.87s`).
- `python3 -B -m pilots.interchange.vectors`: exit 0 (`31` vectors, `manifest_sha256: d501e90e05f913e91b8cf6fb8d3d523d1ac51b5cbbdc24130d609c1ee7e38da6`).
- `python3 -B -O -m pilots.interchange operator-provision`: exit 0.
- `pilots/execution_history/tests pilots/runtime_execution/tests`: **192 passed, 0 skipped** (`68.73s`).
- `cargo +1.93.1 test --offline --locked --manifest-path sdk/ailee-verify/Cargo.toml` (debug & release): **46 passed each** (7 lib, 0 bin, 27 adversarial, 10 `execution_history`, 2 `history_matrix`, 0 doc).
- `conformance/v1`: **43/43 Rust** (`env -i PATH=''`), **43/43 Python**.
- `sh pilots/execution_history/demo.sh`: **4 PASS lines**, exit 0.
- `bash scripts/check-metadata.sh`: exit 0 (`46.0.0`).
- `git diff --exit-code d7f0330 -- spec/v1 conformance/v1 vcp ':(glob)**/*v45*' sdk/ailee-verify sdk/ailee-interop pilots/execution_history pilots/runtime_execution api CMakeLists.txt pyproject.toml package.json package-lock.json`: exit 0 (empty).
- Offline CMake + CTest: **19/19 passed** (`3.11s`; compatibility FFI, libp2p stub, real ZK unavailable).
- Full repository `pytest -o addopts='' -q -ra -p no:cacheprovider`: **171 passed, 13 subtests passed, 2 warnings, 0 skipped** (`27.19s`; existing Starlette `httpx` and Pydantic class-based `config` deprecation warnings).
- `sdk/ailee-interop/tests`: **16 passed** (`1.55s`).

### 4. Phase 47D Full Isolated Qualification Run (see [QUALIFICATION_47D.md](../../docs/QUALIFICATION_47D.md) for exact commands and measurements)

- Air-gapped wheelhouse install of `ailee-interop` (`pip wheel` then fresh venv `--no-index --find-links`): **43/43 conformance** out-of-checkout with `PYTHONPATH` unset.
- Two separate offline-locked `ailee-verify v1.1.0` installs (`install-a`, `install-b`): **43/43 conformance** each (`env -i PATH=''`).
- `.github/workflows/interchange-v47.yml`: YAML parsed cleanly, `permissions: contents: read` verified (hosted run pending).
- `pilots/interchange/tests`: **45 passed, 0 skipped** (`87.48s`); `vectors.py`: **31 vectors verified**.
- `measure_47d.py`: 2 runs completed (`-O` guard exited 1 as expected).
- `pilots/execution_history/tests pilots/runtime_execution/tests`: **192 passed, 0 skipped** (`68.70s`).
- `cargo +1.93.1 test --offline --locked` (debug & release): **46 passed each** (7/0/27/10/2/0).
- `sh pilots/execution_history/demo.sh`: **4 PASS lines**, exit 0; `bash scripts/check-metadata.sh`: exit 0 (`46.0.0`).
- Frozen/unchanged diff vs `d7f0330` (including `.github/workflows/execution-history.yml`): **empty** (`exit 0`).
- Offline CMake + CTest: **19/19 passed** (`3.13s`); full repository `pytest`: **171 passed, 13 subtests passed, 2 existing warnings, 0 skipped** (`26.87s`); `sdk/ailee-interop/tests`: **16 passed** (`1.56s`).

### 5. Phase 47E Verification

- `sh pilots/interchange/demo_47e.sh`: **9 PASS lines**, `exit 0` (`17s`); verbatim transcript in [DEMO_TRANSCRIPT_47E.md](../../docs/DEMO_TRANSCRIPT_47E.md).
- Error-matrix parity check (`ERR_INTERCHANGE_*` / `ERR_TRANSPORT_*` in `pilots/interchange/*.py` vs. `docs/INTEROP_EVIDENCE_PACK_47E.md`): **45/45 matched, 0 missing**.
- `python3 -B -m pilots.interchange.vectors`: **31 vectors verified**.
- `bash scripts/check-metadata.sh`: PASSED (`46.0.0`).
- Frozen/unchanged diff vs `d7f0330`: **empty** (`exit 0`).

### 6. Phase 47F Full Qualification Run (see [QUALIFICATION_47F.md](../../docs/QUALIFICATION_47F.md))

- Dual separate offline-locked `ailee-verify 1.1.0` installs (`env -i PATH=''`): **43/43 each**; non-editable out-of-checkout wheelhouse `ailee-interop` (`PYTHONPATH` unset): **43/43**.
- `pilots.interchange.vectors`: **31 verified** (`manifest_sha256: d501e90e05f913e91b8cf6fb8d3d523d1ac51b5cbbdc24130d609c1ee7e38da6`).
- `pilots/interchange/tests` (47A–47F): **51 passed, 0 skipped** (`51.53s`).
- Optimized mode (`python -B -O`): `operator-provision` OK; `measure_47d` refused as expected.
- `pilots/execution_history/tests pilots/runtime_execution/tests`: **192 passed, 0 skipped** (`86.67s`).
- Rust `ailee-verify 1.1.0` debug & release (`--offline --locked`): **46 passed each** (7/0/27/10/2/0).
- `sh pilots/execution_history/demo.sh`: **4 PASS**; `sh pilots/interchange/demo_47e.sh`: **9 PASS** (disposable dir cleaned).
- `bash scripts/check-metadata.sh`: PASSED (`46.0.0`); `sdk/ailee-interop/tests`: **16 passed** (`1.42s`).
- Offline CMake + CTest (`-DBUILD_TESTS=ON`): **19/19 passed** (`4.95s`); full repo `pytest`: **171 passed, 13 subtests passed, 1 warning** (`24.68s`, Pydantic deprecation).
- Error-matrix parity: **45/45 exact match**; `.github/workflows/interchange-v47.yml` YAML OK (`ubuntu-22.04`, `macos-14`, `contents: read`); the frozen diff was empty. The range check `git diff --check d7f0330 49eb2eb` exited 2 for a blank line at EOF in `tests/test_transport.py:940`. Phase 47G removes it.

---

### 7. Phase 47G review corrections

- SQLite owns its descriptors throughout `BEGIN IMMEDIATE`. Metadata checks use `lstat` without opening the database separately.
- Request deadlines cover outbox lock acquisition and listing. Staging the identical source again can recover a complete interrupted publication under an exclusive lock.
- The verifier cleans up after reader startup failure and rejects failed pipe reads. Operator output validation precedes dispatch.
- See [47G qualification](../../docs/QUALIFICATION_47G.md) for exact test results, recovery boundaries and CI changes.

## Remaining Gates Before Release

- **Don's personal repeat run**: execute `sh pilots/interchange/demo_47e.sh` with DOT/Astra reviewing.
- Review the 47G corrections before publication. Push and PR require separate authorization.
- **Hosted CI** remains pending. The v47 workflow runs v46 pilots and the v46 demo on interchange changes. The frozen execution-history workflow has its own path filters and requires a separately authorized manual run on an interchange-only revision.
- **Version metadata**: the local release candidate is `47.0.0`. Require metadata checks and hosted CI on the exact versioned head before release; preserve `ailee-verify 1.1.0` and `ailee-interop 1.0.0`.
- **Independent environments / external operator**: both operators ran on one macOS host under UID `501`; separate-host and authorized external third-party operator runs remain separate open milestones.
