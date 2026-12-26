# Bounded i32 runtime execution pilot

This directory contains two distinct components:

1. **Standalone experimental scaffold** (`profile.py`, `runner.py`, `worker.cjs`) — caller-supplied allowlist and raw `run_uncommitted` bytes only.
2. **Opt-in authenticated ARP runtime path** (`api_service.py`, `auth_profile.py`, `catalog_operator.py`, `journal.py`, `catalog_worker.cjs`, wired through `api/routers/runtime_execution.py` and `api/main.py`) — default-off loopback execution for two fixed operator profiles, paired with persistent checkpoint witnessing (`pilots/execution_history/witness.py`) and independent Rust replay/verification (`sdk/ailee-verify`).

This pilot is a loopback-only bounded qualification fixture. It does not enable production execution, arbitrary Wasm, native WasmEdge execution (which remains fail-closed), or live Bitcoin/mainnet proof claims. Frozen `spec/v1`, `conformance/v1`, and the legacy `pilots/execution_history` contracts remain unchanged.

---

## Standalone experimental scaffold (not an ARP path)

The standalone `run_uncommitted` / `select` scaffold (`profile.py`, `runner.py`, `worker.cjs`) is **not** an ARP execution path and must not be used to issue evidence. Its caller-supplied allowlist is not an authorization decision, and it provides no durable reservation, receipt, history binding, or verifier verdict.

Profile `ailee-bounded-i32/1-experimental` recognizes only two exact 41-byte Wasm binaries: `add` (`f61fd62f57c41269c3c23f360eeaf1090b1db9c38651106674d48bc65dba88ba`) and `mul` (`887740eb3ee4bdebda9e3c13e06046464ae634f6e66cb537acb5fd2131ed2cf0`). Neither module imports anything, accesses guest memory, loops, calls another function, or uses WASI; each executes two `local.get` instructions, one `i32` operation, and `end` on an exact 8-byte little-endian input (`i32le,i32le->i32le`) modulo 2^32.

In `sdk/ailee-verify/src/history/experimental_wasm.rs`, the underlying bounded evaluator (`experimental_wasm::replay`) is standalone raw reproduction when called directly in unit tests (`cargo test --offline --manifest-path sdk/ailee-verify/Cargo.toml experimental_wasm`). When invoked through `ailee-verify verify-operator-history`, it runs only after authenticating the pinned operator trust, signed catalog policy, exact artifacts, issuer-signed grants, executor-signed receipts, and contiguous chain from genesis.

---

## Opt-in authenticated ARP runtime route (`POST /runtime/execution`)

`api/routers/runtime_execution.py` exposes `POST /runtime/execution` through `api/main.py`. It is **default-off** (`AILEE_RUNTIME_EXECUTION_ENABLED=0` returns `404`; any value other than `"0"` or `"1"` fails startup).

### Server configuration and trust inputs

All authority, profile, and state inputs come strictly from server configuration at startup (`api_service.from_config`), never from callers:

| Variable | Requirement |
| --- | --- |
| `AILEE_RUNTIME_EXECUTION_ENABLED` | `"0"` (default, returns `404`) or `"1"` (required to enable) |
| `AILEE_API_KEY` | Shared bearer token checked in `api/auth.py` via constant-time UTF-8 (`surrogatepass`) comparison; key fragments are omitted from logs. Use high-entropy ASCII tokens. |
| `AILEE_RUNTIME_PROFILE` | `"single-add"` (default, legacy `ailee-operator-trust/1`) or `"catalog-v1"` (`ailee-runtime-operator-trust/1`) |
| `AILEE_RUNTIME_TRUST` | Absolute path to `trust.cbor` |
| `AILEE_RUNTIME_TRUST_SHA256` | Lowercase 64-hex SHA-256 pin of `trust.cbor` obtained out-of-band |
| `AILEE_RUNTIME_EXECUTOR_KEY` | Absolute path to 32-byte `0600` regular Ed25519 key matching `scope.executor` |
| `AILEE_RUNTIME_STATE` | Absolute path to a pre-initialized regular `0600` SQLite journal in a `0700` directory owned by `euid` (symlinks rejected; never auto-initialized on startup) |

### Request contract and fixed catalog

- Requires `Authorization: Bearer <token>` (`401`/`403` on missing/invalid bearer) and `Content-Type: application/cbor` (`415` otherwise).
- Accumulates at most `32,768` canonical CBOR grant bytes; streams exceeding that limit fail with `413` before dispatch.
- Grant errors (`INVALID_CBOR`, `INVALID_GRANT`, `INVALID_REQUEST`, `INVALID_SIGNATURE`, `INVALID_INPUT`, `INVALID_ID`, `HISTORY_MISMATCH`, `UNAUTHORIZED_MODULE`) return `403`.
- `IDEMPOTENCY_CONFLICT`, `UNRESOLVED_HOLD`, and `HISTORY_FULL` return `409`.
- Post-boundary journal or dispatch failures (including corrupt state snapshots) return `503`.
- Successful responses return `application/cbor` with `Cache-Control: no-store`.

Under `AILEE_RUNTIME_PROFILE=catalog-v1`:

- Policy profile is `ailee-runtime-execution/operator-v1` with `catalog_version = ailee-bounded-i32/catalog-v1`, `network = synthetic-offline`, `epoch = 1`, `max_events = 16`, `max_bytes = 32768`, and fixed catalog entries for `add` (`f61fd62f57c41269c3c23f360eeaf1090b1db9c38651106674d48bc65dba88ba`, export `"add"`) and `mul` (`887740eb3ee4bdebda9e3c13e06046464ae634f6e66cb537acb5fd2131ed2cf0`, export `"mul"`).
- `catalog_worker.cjs` (Node majors 20, 22, 24, 26) reads the 8-byte input from `stdin` (never `argv`), enforces a 3-second parent deadline, and requires a bounded 10–14 byte response with visible EOF.
- `journal.py` seals a pending reservation in SQLite (`DELETE` journal, `EXTRA` sync, `fullfsync=ON`, `BEGIN IMMEDIATE`) before worker dispatch. Ambiguous failures after reservation remain held (`UNRESOLVED_HOLD`); identical retries return the original deterministic prefix; conflicting same-nonce grants (across inputs or modules) return `409`.

---

## Provisioning, witnessing, and verification usage

From the repository root with Python 3.11+, `requirements.txt`, `sdk/ailee-interop[dev]`, Node 20/22/24/26, and Rust 1.93.1:

```sh
# 1. Provision role keys + trust.cbor and initialize the state DB offline
PYTHONPATH=.:sdk/ailee-interop python3 - <<'PY'
from pathlib import Path
import tempfile
from pilots.execution_history import operator, producer
from pilots.runtime_execution import catalog_operator, journal, profile

work = Path(tempfile.mkdtemp(prefix="ailee-catalog-"))
roles = work / "roles"
info = catalog_operator.provision(roles, "0123456789abcdef0123456789abcdef")
scope, policy_sig = catalog_operator.load_trust(roles / "trust.cbor", info["trust_sha256"])
executor = producer.Executor(scope, operator.load_key(roles / "executor.key", scope.executor))
journal.initialize(work / "state.db", scope, executor, policy_sig)
grant = catalog_operator.issue(scope, roles / "issuer.key", "11" * 16, bytes.fromhex("1100000019000000"), profile.MUL.digest)
(work / "grant.cbor").write_bytes(grant)
print(work, info["trust_sha256"])
PY
```

With the server enabled on loopback (`uvicorn api.main:app --host 127.0.0.1 --port <port>`) and the environment variables above set, `POST /runtime/execution` commits the grant and returns the canonical history bundle (`bundle.cbor`).

Witness the checkpoint with `pilots.execution_history.witness` (supports both `ailee-operator-trust/1` and `ailee-runtime-operator-trust/1` using the pinned trust and exact policy digest) and verify with the independently installed Rust CLI:

```sh
PYTHONPATH=.:sdk/ailee-interop python3 -B -m pilots.execution_history.witness init \
  --directory "$WORK/witness" --trust "$WORK/roles/trust.cbor" --trust-sha256 "$PIN"
PYTHONPATH=.:sdk/ailee-interop python3 -B -m pilots.execution_history.witness sign \
  --directory "$WORK/witness" --trust "$WORK/roles/trust.cbor" --trust-sha256 "$PIN" \
  --witness-key "$WITNESS_KEY" --bundle "$WORK/bundle.cbor" --out "$WORK/bundle.sig"
env -i PATH='' "$AILEE_VERIFY_BIN" verify-operator-history \
  --history-id 0123456789abcdef0123456789abcdef \
  --trust "$WORK/roles/trust.cbor" --trust-sha256 "$PIN" \
  --bundle "$WORK/bundle.cbor" --witness "$WORK/bundle.sig" --witness-key "$WITNESS_KEY" \
  --checkpoint-out "$WORK/retained.checkpoint"
```

For `catalog-v1` histories, `ailee-verify verify-operator-history` emits top-level `operation: "catalog"`, `artifact_sha256: null`, `replay_engine: "ailee-catalog-i32/1"`, and per-event `module_sha256` and `operation` (`"add"` or `"mul"`) inside each item of `assertions`. Retained `--previous`/`--previous-digest`, `--event-index`/`--event-digest`, and offline `--bitcoin-bundle`/`--trusted-mainnet-tip` checks apply to the verified checkpoint identically to the legacy operator flow.

---

## Qualification evidence and limits

- See [QUALIFICATION_PHASE6.md](QUALIFICATION_PHASE6.md), [STATUS.md](STATUS.md), and [DOT_SECURITY_REVIEW.md](DOT_SECURITY_REVIEW.md) for exact commands, observed timings, and review status.
- `.github/workflows/execution-history.yml` runs read-only PR CI checks covering `sdk/ailee-verify` (debug & release), frozen `conformance/v1` (Python & Rust), `sdk/ailee-interop/tests`, the full `pilots/execution_history/tests` and `pilots/runtime_execution/tests` suites against a separately installed locked `ailee-verify` binary, and `pilots/execution_history/demo.sh`. Local runs do not substitute for hosted CI.
- **Admission and resource limits**: the 32,768-byte grant cap and 3-second worker timeout are narrow application bounds, not general admission control or denial-of-service protection. Deployment requires external transport, TLS, buffering, slow-client timeouts, concurrency/rate controls, and host/OS isolation.
- **Trust and custody boundaries**: integrity relies on loopback-only qualification, protected local host/state (`0700`/`0600`), SQLite locking/durability, protected role keys, and independently retained trust and checkpoint pins. Signed snapshots alone do not prevent filesystem rollback or colluding local keys, and separate local witness directories/keys do not establish independent administration or global non-equivocation.
