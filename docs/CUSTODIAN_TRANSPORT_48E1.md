# Phase 48E.1 — Private mTLS Continuity Custodian Transport

Builds additively on Phase 48D commit `e25006001e1097c5a3fd8e6ff4b26b0ea3ad4e07`
(`codex/v48d-remediation`). Implementation was qualified against runtime
`47.0.0` before the repository candidate advanced to `48.0.0`; independently
versioned artifacts remain unchanged: SDK `ailee-interop 1.1.0`, verifier
`ailee-verify 1.2.0`,
interchange wire format `ailee-history-interchange/1`, handoff response
`ailee-signing-handoff-response/2`, and custody protocol
`ailee-continuity-custodian/1` (`record/1`, `receipt/1`, `read/1`, `read/2`,
`lookup/1`, `client-state/1`, `pin/1`).

> **Honesty boundary**: Phase 48E.1 implements and qualifies the private mTLS
> transport mechanics on a **single host** using disposable credentials and
> loopback TLS under the explicit `allow_loopback_test=True` test gate.
> **Phase 48E.2 remains BLOCKED** pending genuinely separate hosts,
> administrators, credential and restore domains, countersigned 48A matrix
> evidence, and real hardware power-loss testing. Authentication establishes
> who is communicating; signed ancestry establishes which history is
> continuous. Neither substitutes for the other.

## Architecture (shared 48D core, no duplication)

- `CustodianBackend` (`Protocol`) and `LocalCustodianBackend` live in
  [custodian.py](../pilots/network/custodian.py).
- `_CustodianClientCore` holds the sole implementation of durable client pin
  state (`state_dir/client-state.json`), OS directory locking, bounded
  `pending` CAS preconditions, `/2` contiguous extension proof traversal,
  challenge-authenticated `lookup_request` recovery, receipt verification, and
  raw-state snapshot matching (`_check_slot_snapshot`).
- `LocalCustodianClient` subclasses `_CustodianClientCore` using
  `LocalCustodianBackend` and remains explicitly single-host (`mode =
  "local_custodian_single_host"`, `cross_host_custody = "blocked_48e"`).
- `RemoteCustodianConfig`, `RemoteCustodianBackend`, `RemoteCustodianClient`,
  `ClientRoleBinding`, `CustodianRpcConfig`, and `CustodianRpcServer` live in
  [custodian_transport.py](../pilots/network/custodian_transport.py).
  `RemoteCustodianClient` subclasses `_CustodianClientCore` using
  `RemoteCustodianBackend` (`mode = "remote_custodian_mtls_48e1"`,
  `cross_host_custody = "blocked_48e2"`, `custody_independence_proven = False`).
  It has no `root` or `_custodian` attribute, never instantiates `Custodian`,
  never reads `custodian.key`, and never accesses C's filesystem.
- `RemoteCustodianSpec` in `custodian.py` is retained only as a
  backward-compatible 48D stub whose unconfigured `open_client()` continues to
  raise `ERR_CUSTODY_UNIMPLEMENTED_TRANSPORT`, pointing callers to
  `RemoteCustodianConfig` and `RemoteCustodianClient`.
- [sync.py](../pilots/network/sync.py) (`open_run`) and
  [handoff.py](../pilots/network/handoff.py) (`sign_handoff`) gate strictly on
  exact concrete types: `type(x) is LocalCustodianClient or type(x) is
  RemoteCustodianClient` and `type(custodian_pin) is CustodianPin`. Subclasses
  and duck-typed objects are refused. Disjoint path checks adapt to the
  boundary: `[dir, ref.root, ref.state_dir]` for local, `[dir, ref.state_dir]`
  for remote.
- Raw slot state returned by `get_slot_state` is checked by
  `_check_slot_snapshot` on `signed()`, `compare()`, and `replace()` against
  the `/2`-authenticated `(seq, record_digest)`, `new_witness_head`
  (`envelope_sha256`, `checkpoint_digest`, `count`, `head`), and
  `new_state_sha256`. Any mixed snapshot is rejected.

## Wire protocol (`ailee-custodian-rpc/2`)

Transport: HTTP/1.1 `POST /custodian/v2/rpc/<op>` over TLS 1.3 mTLS, exact
single `Host: <ip>:<port>` header, `Content-Type: application/json`, exact
decimal `Content-Length`, `Connection: close`. No DNS (`AF_INET` literal
connect/bind only), no system CA fallback, no proxies, no redirects, no
`Transfer-Encoding`, no connection pooling, and zero internal retries.

Request envelope (canonical JSON: `sort_keys=True`, `separators=(",",":")`,
`ensure_ascii=True`, `allow_nan=False`, exact byte round-trip checked):

```json
{"op":"<op>","params":{...},"version":"ailee-custodian-rpc/2"}
```

Mutating routes additionally require the opaque, one-use server-issued
`permit_id` in the top-level envelope:

```json
{"op":"record_witness_signed","params":{...},"permit_id":"<64 hex>","version":"ailee-custodian-rpc/2"}
```

RPC/1 mutation requests and paths are not supported; there is no unpermitted
fallback. The versioned continuity records, signatures, lookup and /2 ancestry
proofs themselves are unchanged. Client-role configuration files must explicitly
use RPC/2.

Response envelopes (closed canonical JSON):

```json
{"ok":true,"op":"<op>","result":{...},"version":"ailee-custodian-rpc/2"}
{"error":"ERR_...","ok":false,"op":"<op|null>","version":"ailee-custodian-rpc/2"}
```

Binary fields use strict canonical padded RFC 4648 base64 (`validate=True` plus
exact `b64encode` round-trip check; expansion `((n + 2) // 3) * 4`).

Fixed `ROUTES` dispatch and explicit permit issuance (never `getattr(Custodian, user_input)`):

| Route `<op>` | Request cap (B) | Response cap (B) | Underlying constants reused |
| --- | ---: | ---: | --- |
| `issue_permit` | `2,048` | `2,048` | bounded ephemeral capability; 20–5,000 ms |
| `read_extended` | `2,048` | `MAX_EXTENDED_READ_BYTES + 1,024` (`1,344,512`) | `MAX_EXTENDED_READ_BYTES`, `MAX_PROOF_STEP = 64` |
| `lookup_request` | `2,048` | `MAX_LOOKUP_BYTES + 1,024` (`29,696`) | `MAX_LOOKUP_BYTES` |
| `check_enrollment` | `MAX_ENROLLMENT_BYTES + 2,048` (`34,816`) | `2,048` | `MAX_ENROLLMENT_BYTES` |
| `get_slot_state` | `1,024` | `b64(MAX_WITNESS_BYTES) + b64(MAX_STATE_BYTES) + 2,048` (`352,260`) | `contract.MAX_WITNESS_BYTES`, `MAX_STATE_BYTES` |
| `record_witness_signed` | `b64(MAX_WITNESS_BYTES) + b64(MAX_BUNDLE_BYTES) + 2,048` (`46,424`) | `MAX_RECEIPT_BYTES + 1,024` (`21,504`) | `contract.MAX_WITNESS_BYTES`, `contract.MAX_BUNDLE_BYTES`, `MAX_RECEIPT_BYTES` |
| `commit_state_transition` | `2 * b64(MAX_STATE_BYTES) + 4,096` (`703,152`) | `MAX_RECEIPT_BYTES + 1,024` (`21,504`) | `MAX_STATE_BYTES`, `MAX_RECEIPT_BYTES` |

Forbidden surfaces: arbitrary file paths, key export, arbitrary signing, remote
enrollment, admin enable/disable toggles, command execution, SQL, or blanket
method dispatch.

## Role authorization matrix

Client certificates are validated directly against the pinned dedicated
`client_ca`, `BasicConstraints(ca=False)`, `CLIENT_AUTH` EKU, validity window,
and exact leaf SPKI SHA-256 bound to a single `ClientRoleBinding` before even
reading the HTTP request line.

| Route `<op>` | `witness` (exactly 1 `peer_id`) | `relying` (1..2 enrolled `peer_ids`) | Unlisted / wrong CA / wrong SPKI / wrong EKU |
| --- | --- | --- | --- |
| `read_extended` | Allowed if `run_id` & `peer_id` match | Allowed if `run_id` & `peer_id` match | Rejected before request read (`403` / TLS abort) |
| `lookup_request` | Allowed if `run_id` & `peer_id` match | Allowed if `run_id` & `peer_id` match | Rejected before request read |
| `check_enrollment` | Denied (`403 ERR_CUSTODY_AUTH`) | Allowed if `run_id` matches | Rejected before request read |
| `get_slot_state` | Denied (`403 ERR_CUSTODY_AUTH`) | Allowed if `run_id` & `peer_id` match | Rejected before request read |
| `issue_permit` | Only for own authorized witness mutation | Only for own authorized state mutation | Rejected before request read |
| `record_witness_signed` | Allowed if `run_id` & `peer_id` match | Denied (`403 ERR_CUSTODY_AUTH`) | Rejected before request read |
| `commit_state_transition` | Denied (`403 ERR_CUSTODY_AUTH`) | Allowed if `run_id` & `peer_id` match | Rejected before request read |

## RPC/2 prospective admission and commit uncertainty

A valid TLS connection, an older receipt, or a caller-side socket timeout is not
live mutation authority. Before either mutation RPC, the client obtains
`issue_permit` over the pinned mutually authenticated transport. The closed
request binds mutation operation, enrolled run/peer, request ID, exact expected
sequence/digest, a domain-separated SHA-256 digest of all canonical mutation
parameters, fresh random challenge and requested integer lifetime in
milliseconds. The response echoes the bindings, challenge and actual capped
lifetime, plus random 256-bit permit ID and current positive listener owner epoch.

C issues the permit only after checking current custodian configuration,
listener ownership and role authorization under its directory lock. There is no
journal write for issuance. C holds the only live authority in its bounded
volatile registry (64 total; eight per client SPKI); expiry pruning, shutdown
and invalidation retire it. Claim binds the exact same mTLS leaf SPKI and request
bytes and removes the permit before the mutation handler, even on subsequent
failure. An expired, foreign, absent, spent or restarted permit is refused.
The claim returns a stricter server-local deadline; the custodian's existing
under-lock transaction-admission gate rechecks the deadline and owner epoch
before allowing durable commit. A claimed permit cannot be reused for another
attempt; a new permit for the exact same logical request does not replace the
original idempotency/lookup rules.

**Clock assumption and budget:** no absolute monotonic readings cross hosts.
The client uses one absolute local deadline for both RPCs and asks for at most
half its remaining budget, bounded to 20–5,000 ms. Before transmitting the
mutation it verifies the echoed permit and requires that the full returned
lifetime times the declared maximum 1.01 relative monotonic clock-rate factor,
plus 25 ms margin, fits within its remaining deadline. Since the permit was
minted before the authenticated response arrived, that is a conservative bound
on server expiry *under the stated relative-rate assumption*. C independently
uses its own monotonic clock, limits the TTL to the issue RPC's remaining
deadline, and caps mutation admission by its expiry. Host suspend, a clock
that stops/changes rate outside this assumption, or arbitrary physical time
synchronization are not qualified. TCP disconnect does not atomically revoke
already admitted execution; no promise of exact physical cross-host timing is
made.

No implicit retries, no speculative refunds, no replacement of logical request
IDs. If expiry occurs before commit admission the mutation must not advance the
journal. An outcome lost after durable admission is uncertain until
authenticated lookup reconciles it; the client must not claim rollback or
send a fresh logical write. Permit data is not an execution-history receipt,
not an externally verifiable checkpoint, and not a new source of trust.

## Endpoint, TLS, resource bounds, and lifecycle

- Production default (`allow_loopback_test=False`): accepts **only** canonical
  RFC1918 IPv4 literals (`10/8`, `172.16/12`, `192.168/16`), port `1..65535`.
  Rejects `127.0.0.1`, `0.0.0.0`, DNS names, public IPs, plaintext `http://`,
  userinfo, paths, queries, and fragments.
- Disposable test mode (`allow_loopback_test=True` / `--allow-loopback-test`):
  additionally allows only exact canonical `127.0.0.1` (port `0` permitted only
  for server test bind, never client). Never falls back to loopback.
- TLS 1.3 only (`minimum_version = maximum_version = TLSVersion.TLSv1_3`),
  `CERT_REQUIRED`, single-cert dedicated `server_ca` and `client_ca` pinned by
  file SHA-256, distinct CA and leaf SPKIs, `BasicConstraints`, EKU
  (`SERVER_AUTH` / `CLIENT_AUTH`), validity window, IPv4 SAN matching endpoint
  on server, and leaf-key SPKI matching leaf cert.
- Resource bounds: per-op `Content-Length` enforced before body allocation on
  both server and client; `BoundedSemaphore(max_concurrent)` (`1..32`, drops
  excess connections immediately without unbounded thread pools); sliding-window
  request and auth-failure rate limiters; absolute monotonic deadlines across
  TLS handshake, read, config check, native verifier subprocess (clamped to
  remaining deadline), and response write; `request_timeout_s` bounded in
  `[0.5, 30.0]`, preserving the 48C 150-second round deadline and retry budget.
- Lifecycle: default disabled (`enabled=False`, CLI requires `--enable-rpc`).
  Non-root (`euid != 0`), foreground only. Before binding, validates endpoint,
  TLS pins/certs, `custodian_dir` config/enabled/generation/verifier SHA-256/key/DB,
  and acquires an exclusive `directory_lock` + `managed` marker
  (`ailee-custodian-rpc-lease/1\n`) on disjoint `--listener-state-dir`.
- Disable/generation race: every RPC call passes `_rpc_guard =
  (expected_generation, config_sha256)` into `Custodian` and checks
  `enabled is True`, `generation == expected_generation`, and
  `cfg_sha == expected_config_sha256` atomically under `Custodian`'s
  `directory_lock`.

Foreground CLI (requires an initialized, enabled Custodian at exact generation):

```sh
python3 -B -m pilots.network.custodian_transport serve \
  --custodian-dir "$C_DIR" \
  --endpoint "https://10.48.0.50:8443" \
  --expected-generation 2 \
  --server-ca "$TLS/server-ca.pem" \
  --client-ca "$TLS/client-ca.pem" \
  --server-cert "$TLS/server.pem" \
  --server-key "$TLS/server.key" \
  --server-ca-sha256 "$SERVER_CA_SHA" \
  --client-ca-sha256 "$CLIENT_CA_SHA" \
  --server-spki-sha256 "$SERVER_SPKI_SHA" \
  --clients-file "$TLS/clients.json" \
  --listener-state-dir "$LEASE_DIR" \
  --enable-rpc
```

`clients.json` (`0600`) format:

```json
{
  "version": "ailee-custodian-rpc/2",
  "clients": [
    {"client_id": "witness-a", "role": "witness", "spki_sha256": "<64-hex>", "run_id": "<64-hex>", "peer_ids": ["a"]},
    {"client_id": "witness-b", "role": "witness", "spki_sha256": "<64-hex>", "run_id": "<64-hex>", "peer_ids": ["b"]},
    {"client_id": "relying-w", "role": "relying", "spki_sha256": "<64-hex>", "run_id": "<64-hex>", "peer_ids": ["a", "b"]}
  ]
}
```

## Rejection codes

| Code | HTTP | Meaning |
| --- | ---: | --- |
| `ERR_CUSTODY_RPC_DISABLED` | 503 | Listener disabled by default (`enabled=False` / missing `--enable-rpc`) |
| `ERR_CUSTODY_RPC_VERSION` | 400 | Unsupported RPC envelope version |
| `ERR_CUSTODY_RPC_ROUTE` | 404/405 | Unknown route, disallowed method, or unsafe path token |
| `ERR_CUSTODY_RPC_SCHEMA` | 400 | Non-canonical JSON, duplicate key, closed-schema violation, bad type, or bad base64/hex |
| `ERR_CUSTODY_RPC_SIZE` | 413 | Request or response exceeded per-operation byte cap before allocation |
| `ERR_CUSTODY_RPC_PROTOCOL` | 400 | Invalid HTTP framing, redirect, `Transfer-Encoding`, wrong `Host`/`Content-Type`, truncated body, or bad response envelope |
| `ERR_CUSTODY_RPC_TIMEOUT` | 408 | Absolute monotonic deadline or permit lifetime exceeded |
| `ERR_CUSTODY_RPC_PERMIT` | 400 | Missing, spent, foreign or mismatched live admission permit |
| `ERR_CUSTODY_RPC_UNAVAILABLE` | 503/429 | Connection failure, drop, saturation, or rate limit |
| `ERR_CUSTODY_TRANSPORT_TLS` | TLS | TLS != 1.3, bad CA/SPKI/SAN/EKU/validity, or handshake failure |
| `ERR_CUSTODY_AUTH` | 403 | Unlisted client SPKI, unauthorized role/op, wrong `run_id`/`peer_id`, or signature mismatch |
| `ERR_CUSTODY_CAS_CONFLICT` | 409 | Expected-head CAS conflict or custodian generation/config change |
| `ERR_CUSTODY_CONFLICT` | 409 | Idempotent `request_id` reused with conflicting bytes |
| `ERR_CUSTODY_DISABLED` | 503 | Custodian `config.json` disabled |
| `ERR_CUSTODY_CHAIN` | 422 | Broken, gapped, reordered, substituted, or divergent higher-seq extension proof |
| `ERR_CUSTODY_STALE_READ` | 422 | Challenge mismatch or head behind retained anchor |
| `ERR_CUSTODY_SPLIT_WRITE` | 422 | Raw `state_blob` disagrees with authenticated record |
| `ERR_CUSTODY_CLIENT_STATE_MISSING` / `_CORRUPT` | client | Missing or damaged `state_dir/client-state.json` (never resets to genesis) |
| `ERR_OP_ENDPOINT` | startup | Non-RFC1918 endpoint without explicit loopback test gate, DNS, wildcard, or plaintext |
| `ERR_OP_BUSY` | startup | `listener_state_dir` lease already held by another listener |

## Recovery procedures

- **Uncertain write after disconnect/timeout**: `RemoteCustodianClient` persists
  the exact original `(transition, expected_seq, expected_record_digest,
  request_digest)` in `state_dir/client-state.json` before sending the RPC and
  never retries internally. After restart with the same `state_dir` and
  `request_id`, `_CustodianClientCore` runs challenge-authenticated
  `lookup_request` first, verifies scope/CAS/payload/ancestry without moving
  `retained` backward, clears `pending`, and returns the identical receipt.
- **Interrupted handoff (`ERR_OP_WITNESS_COMMITTED`)**: Reconcile C, then
  replay the exact immutable `handoff_dir` with a restarted
  `RemoteCustodianClient` and a fresh `out_dir`; the deterministic handoff
  `request_id` recovers the committed receipt without advancing C twice.
- **Disable or generation change**: Server refuses both reads and writes
  atomically (`ERR_CUSTODY_DISABLED` / `ERR_CUSTODY_CAS_CONFLICT`). Stop,
  verify the new config/generation, and explicitly restart with the matching
  `--expected-generation`.
- **Divergent higher-seq custodian (`ERR_CUSTODY_CHAIN`)**: Valid TLS 1.3 mTLS
  does not override signed ancestry. HOLD, preserve `state_dir`, quarantine the
  divergent C copy, and verify against C's independent backup before resuming.
- **Missing/corrupt `client-state.json`**: HOLD. Never reinitialize at genesis.
  Restore from a verified surviving backup or formally re-enroll a new `run_id`.
- **Phase 48E.2 status**: BLOCKED pending separate physical/VM hosts, separate
  administrators, disjoint PKI/keystores/restore domains, countersigned 48A
  matrix (rows 01–14), and real power-loss durability testing.
