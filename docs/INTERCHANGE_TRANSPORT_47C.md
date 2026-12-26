# AILEE Runtime Protocol v47C — Bounded Peer Transport & Key-Rotation Policy

Status: **Phase 47C local implementation checkpoint (default-off; not a release, not deployed, not production authority).**

Builds additively on Phase 47A/47B (`docs/INTEROPERABILITY_V47.md`, `pilots/interchange/`, commits `b887166` and `20ed271`). Frozen `spec/v1`, `conformance/v1`, `sdk/ailee-verify` (`1.1.0`), `sdk/ailee-interop` (`1.0.0`), `pilots/execution_history`, `pilots/runtime_execution`, `api`, and runtime version `46.0.0` remain unchanged.

Phase 47D (separate-host qualification / external third-party run) and Phase 47E (release packaging / version bump to `47.0.0`) remain **out of scope**.

---

## 1. Design Principles

1. **Default-off**: the HTTPS exchange server refuses to start unless explicitly enabled (`enabled=True` / `--enable-transport` or `AILEE_INTERCHANGE_TRANSPORT_ENABLED=1`; any value other than `"0"` or `"1"` fails closed). No daemon starts automatically, and no privileged port is required.
2. **Pull-only, content-addressed, no discovery/consensus/execution**:
   - Exposes only read-only `GET` retrieval of pre-staged `ailee-history-interchange/1` packages keyed strictly by lowercase 64-hex `package_sha256`.
   - No peer discovery, gossip, consensus, push uploads, caller-supplied file paths, or peer-authorized execution.
   - The transport server never loads role keys, witness keys, or runtime `state.db`, and has zero dependency on FastAPI or the producer's runtime process.
3. **Strict separation of transport auth and evidence auth**:
   - **Transport authentication**: TLS 1.3 **mutual TLS (mTLS)** with explicit pinned CA certificate, optional server and client certificate **SPKI SHA-256** pins (checked on the peer certificate before sending any bearer token or request), and optional bearer-token file (constant-time UTF-8 `surrogatepass` comparison; never passed in `argv` or logged).
   - **Evidence authentication**: unchanged Phase 47A/47B verification via independently installed `ailee-verify 1.1.0` against recipient-owned out-of-band trust pins and retained checkpoints. Valid transport auth never authenticates evidence; an invalid, forged, substituted, false-output, rollback, or forked package fails closed at import even over valid mTLS + SPKI + bearer auth.
4. **Offline verifiability and zero evidence-driven outbound calls**:
   - Fetched packages are validated (`sha256` + `parse_package`) and persisted locally via atomic `O_CREAT | O_EXCL | O_NOFOLLOW` temp + `fsync` + `os.link`.
   - Once fetched, a package remains fully verifiable and importable offline with the peer server shut down.
   - `parse_package`, `import_package`, `export_package`, and `store` perform zero network calls; clients connect only to the caller's explicit `https://host:port` endpoint and never follow redirects, proxies, or URLs inside untrusted packages or indexes.

---

## 2. Supported Transports

### 2.1 Local File Staging Transport

- Flat `0700` staging/outbox directory (`euid`-owned, non-symlink) holding only regular `0600` files (`nlink=1`) named `<package_sha256>.ailee-ih1.cbor`.
- `stage_package`: reads package (`<= 307,200 B`), runs `parse_package`, computes `package_sha256`, and atomically publishes `<sha256>.ailee-ih1.cbor` (an identical file returns `already_staged` after byte verification and directory sync).
- `fetch_file_package`: accepts only a 64-char lowercase hex `package_sha256` (never a caller-supplied path or filename), opens `outbox_dir / f"{sha256}.ailee-ih1.cbor"` with `O_NOFOLLOW`, validates `S_ISREG`, `nlink=1`, `0600`, `<= 307,200 B`, `sha256(bytes) == requested`, and `parse_package`, then atomically writes `--out`.

### 2.2 Authenticated Bounded HTTPS Transport

Endpoint constraint: strict `https://host:port` only (`http://`, `file://`, userinfo, query strings, fragments, and non-root base paths are rejected). No HTTP proxies are used; `3xx` redirects fail closed (`ERR_TRANSPORT_REDIRECT`).

Server routes (all other methods/paths return `404` or `405`; `GET` requests with `Transfer-Encoding` or non-zero `Content-Length` return `400`):

| Method & Path | Response `Content-Type` | Semantics |
| --- | --- | --- |
| `GET /interchange/v1/packages/<64-lower-hex>` | `application/cbor` | Exact raw bytes of `<sha256>.ailee-ih1.cbor`, with `Content-Length`, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `X-AILEE-Interchange-Format: ailee-history-interchange/1`, `X-AILEE-Package-SHA256: <sha256>`. |
| `GET /interchange/v1/index` | `application/json` | Bounded outbox listing (`<= 64` entries, `<= 65,536 B`) explicitly marked `"metadata_is_untrusted": true`. Informational only; never authorizes trust or replaces pins. |

Security & resource bounds:

| Control | Default | Hard Bound |
| --- | --- | --- |
| TLS version | TLS 1.3 only | TLS 1.2 and below rejected |
| Client auth | mTLS `CERT_REQUIRED` | Explicit `--client-ca` required |
| Client/server SPKI pins | Optional | 64 lowercase hex SHA-256 of DER `SubjectPublicKeyInfo` |
| Bearer token | Optional file (`0600`) | 32–256 printable non-whitespace ASCII bytes; never in `argv` or logs |
| Outbox capacity | `64` packages | `1..=64` |
| Package payload | `307,200` bytes max | `36,864 B` without anchor; exact `Content-Length` required |
| Index payload | `65,536` bytes max | Exact `Content-Length` required |
| Request line / status / headers | `2,048 B` / `1,024 B` / `8,192 B` / `32` headers | Bounded raw HTTP/1.1 parser enforced during ingestion; rejects `obs-fold`, bare LF, control chars, invalid tokens, duplicate framing headers, missing/duplicate `Host` (`400`/`431`/`ERR_TRANSPORT_RESPONSE`) |
| Connect / read / request timeout | `5.0 s` | `0.5..=30.0 s` absolute monotonic deadline across server TLS handshake, headers, outbox lock acquisition, listing and server writes. Clients have separate connect and request budgets |
| Rate limit (per client SPKI) | `20` req / `10.0 s` | `<= 1,024` tracked clients; exceeded -> `429` + `Retry-After`. Separate `auth_fail_limiter` (`max(rate_limit, 10)`) throttles repeated SPKI/bearer failures (including missing/duplicate `Authorization`) without consuming a valid client's quota |
| Concurrent requests | `8` workers | `1..=32` bounded semaphore; saturated -> immediate socket drop (normalized to `ERR_TRANSPORT_UNAVAILABLE` on client, including `SSLEOFError` before handshake completes; no unbounded thread spawning) |
| Client retries | `0` retries | `0..=3` retries; `0.0..=2.0 s` backoff; retries **only** transient connection failures, `429`, or `503` (never TLS, SPKI, auth, redirect, framing, digest, or malformed-package errors) |

---

### 2.3 Phase 47G recovery

Server requests share a single monotonic deadline with the outbox. Standalone readers and writers get five seconds to acquire the directory lock. Each attempt uses nonblocking flock and a sleep capped by the remaining time. An expired server request can close without writing a response. A blocked filesystem syscall itself cannot be preempted by a userspace timer.

Read operations never remove temporary files. If staging stops before or after the publish link, retry `transport-stage` with the same original package. Under the exclusive lock, the writer checks the exact temporary name, owner, mode, bytes, file type and link relationship. It removes only a matching temporary name, publishes again if necessary, and syncs the directory. Unknown, partial or ambiguous files require operator inspection. Preserve the source package and any existing published copy.

## 3. Transport Error Codes

All transport errors fail closed with empty stdout and JSON `{"error": CODE, "detail": ..., "local_execution_authorized": false}` on stderr:

- `ERR_TRANSPORT_DISABLED` — server not explicitly enabled, or invalid enable flag value.
- `ERR_TRANSPORT_CONFIG` — invalid endpoint, port, timeout, retry, rate limit, concurrency, or file path/permission.
- `ERR_TRANSPORT_TLS` — TLS handshake failure, certificate verification failure, or server SPKI pin mismatch.
- `ERR_TRANSPORT_AUTH` — missing/invalid bearer token (`401`), disallowed client cert SPKI (`403`), or client cert missing.
- `ERR_TRANSPORT_NOT_FOUND` — requested `package_sha256` not present in outbox (`404`).
- `ERR_TRANSPORT_EXISTS` — fetch output already exists. Other output failures use `ERR_INTERCHANGE_FILE`.
- `ERR_TRANSPORT_RATE_LIMITED` — server rate limit exceeded (`429`).
- `ERR_TRANSPORT_UNAVAILABLE` — server saturated (`503`), connection error, or timeout.
- `ERR_TRANSPORT_REDIRECT` — server responded with `3xx` redirect (never followed).
- `ERR_TRANSPORT_RESPONSE` — unexpected HTTP status, `Content-Type`, missing/ambiguous `Content-Length`, `Transfer-Encoding`, header mismatch, or oversized body.
- `ERR_TRANSPORT_DIGEST_MISMATCH` — returned bytes do not hash to requested `package_sha256`.
- `ERR_TRANSPORT_OUTBOX` — unsafe outbox directory/file, symlink, non-regular file, wrong permissions, unexpected/temp file, outbox full, or tampered file (HTTP responses redact local filesystem paths).

---

## 4. Key-Rotation and Revocation Policy (Manual Only)

Automated in-protocol key rotation and automated revocation propagation are **not** implemented and **not** claimed in v47C. The operational policy is intentionally narrow and fail-closed:

1. **No implicit trust migration**: an existing `(trust_sha256, history_id)` entry in `peer_store.db` cannot be overwritten or replaced (`ERR_INTERCHANGE_PIN_EXISTS`). Events from different trust domains, profiles, or epochs cannot be spliced into an existing history.
2. **Evidence key rotation (`root`, `issuer`, `executor`, `witness`) or new epoch**:
   - Provision a **new** trust file (`trust_new.cbor`) with distinct fresh keys (and a new `history_id` or distinct trust domain), distribute `(trust_new.cbor, trust_new_sha256)` out-of-band, and explicitly enroll it via `pin-peer`.
   - Retain the prior `peer_store.db` read-only for audit continuity of prior verified checkpoints.
3. **Revocation (no retroactive proof rewriting)**:
   - Revoking a compromised role key or peer stops accepting **new** imports under that pin (stop fetching from that peer and preserve the existing `peer_store.db` snapshot as historical audit evidence).
   - A later revocation notice is **never** accepted as proof that previously accepted checkpoints were forged or never signed; historical verdicts remain tied strictly to the trust pin, `policy_digest`, and retained checkpoint active at verification time.
   - If a compromised key may have signed equivocating histories prior to detection, treat **all** histories signed under that key as suspect outside independently witnessed/anchored checkpoints.
4. **Transport credential rotation (decoupled)**:
   - Rotating TLS CA/server/client certificates, SPKI pins, or bearer token files affects **only** transport authentication. It never modifies evidence `trust_sha256` pins, `policy_digest`, or retained checkpoints in `peer_store.db`.
   - Rotate SPKI pins and bearer files atomically on disk (`0600`) and restart `transport-serve` explicitly.
5. **Witness policy enforcement**:
   - Operators needing witness continuity must enroll `--witness-key` and `--require-witness` in `pin-peer`. Under that policy, absent witnesses fail with `ERR_INTERCHANGE_WITNESS_REQUIRED`, stale witnesses fail with `ERR_INTERCHANGE_WITNESS_INVALID` or `ERR_HISTORY_ROLLBACK`, and wrong-key witnesses fail with `ERR_SIGNATURE_INVALID`—even when execution signatures and Rust replay are valid.
