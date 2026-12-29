> Historical research architecture and qualification context. Use CONTROL_CENTER.md for the current beta launcher and scope.

# AILEE Verify 2.6 • Streamlined Service Architecture, Cost Analysis & Production Gates

**Status:** Private local regtest qualification preview. **HOLD** publication, public execution endpoints, real-money / mainnet settlement, and access to real wallet credentials.

Built directly on the qualified **AILEE Verify 2.5.0-rc.1** binary (`e4ed6f745ec20c9165a1eda5063e0df839de0811893603f09f2202e291d135a2`, engine commit `420980f6b090f27fea2d58ecd04f649b57b184b6`) and the refined **Calintio navigation** (`intake/` is byte-identical to `Navigation-review/Calintio/intake`). No Rust protocol rule, driver predicate, receipt semantic, dual clock, or free Explorer asset was modified.

---

## 1. What changed from 2.5.0-rc.1 to 2.6

| Pilot friction (Mac-to-Linux 2.5) | 2.6 Streamlined Solution | Protocol / trust preservation |
|---|---|---|
| Two 64-char service keys pasted manually + separate order pin copy-paste | One-time `calintio-pair1:` pairing invite (out-of-band) + mutual 16-char Crockford Base32 **SAS** verification code | Never trusts relay-supplied keys; operator and customer both explicitly compare SAS and confirm pairing before writing `trust.json` |
| Separate builder download & re-upload of `unsigned-request.json` | In-case **5-service selector** + direct **Request a quote** form (`request_draft_and_sign`) | Produces and validates the exact same `draft.json`, `request.json`, and `01-request.zip` via `ailee-verify`; standalone builder + upload preserved in Offline drawer |
| 9 manual inter-host ZIP transfers (`01`–`08`, `10`) | Automatic E2E-encrypted, authenticated, bounded **blind relay** (`relay.py` + `transport.py`) with durable WAL-mode SQLite outbox/inbox | Receiving an envelope **never** auto-executes, auto-signs, auto-releases evidence, or auto-pays; every step requires explicit consent and runs exact native `ailee-verify` checks |
| Terminal `wallet_review.py` + `walletprocesspsbt` pipeline + `Cmd-Shift-G` upload of `signed.hex` | Separate-origin **External Signer companion** (`external_signer.py`, own port & token) + customer-local `0700` handoff folder | `09-wallet.zip` and `signed.hex` are **hard-blocked** from the relay; Calintio never accesses wallet RPC creds or signing keys; External Signer never broadcasts |
| Terminal `mine` and `tip` commands | Disposable regtest lab block button in External Signer (lab-only) + read-only **`/observer-tip`** querying each role's **own** wallet-disabled observer | Tip is never read from the incoming receipt, peer, or relay; dual-clock verification remains intact |
| Cloud operator restart risked lost progress or duplicate dispatch | Durable WAL-mode SQLite (`synchronous=FULL`) for both relay DB and per-case `relay-state.sqlite3` | Restarted operator flushes queued outbox envelopes with the **same `msg_id` and `seq`**; relay returns `200 {"duplicate": true}`; `ailee-verify` never re-executes |
| Offline audit / fallback | **Offline ZIP audit & recovery** collapsible drawer | All canonical `01-request.zip`–`10-receipt.zip` + `verified-result.zip` remain exportable/importable identically |

---

## 2. Architecture & Security Boundaries

```mermaid
flowchart LR
  subgraph CustomerDevice["Customer Device (isolated)"]
    CU["Calintio Customer UI\npreview.py (port A, token A)"]
    CUOBS["customer-obs\nbitcoind -disablewallet -txindex"]
    CUDB["buyer/\nidentity/, trust.json,\nrelay-state.sqlite3 (WAL)"]
    WH["wallet-handoff/ (0700)\n09-wallet.zip, signed.hex"]
    SG["External Signer UI\nexternal_signer.py (port S, token S)"]
    CUWAL["customer-wallet\nbitcoind (disposable)"]
  end

  subgraph BlindRelay["Blind Relay (zero knowledge)"]
    REL["relay.py\nSQLite WAL + Ed25519 HTTP auth\nBounds, TTL, Idempotency"]
  end

  subgraph OperatorDevice["Operator Device (isolated)"]
    OP["Calintio Operator UI\npreview.py (port B, token B)"]
    OPOBS["operator-obs\nbitcoind -disablewallet -txindex"]
    OPDB["operator/\nidentity/, trust.json, costs.json,\nrelay-state.sqlite3 (WAL)"]
    OPWAL["operator-wallet\nbitcoind (disposable)"]
  end

  CU --> CUOBS
  CU --> CUDB
  CU <-->|"09-wallet.zip / signed.hex ONLY"| WH
  WH <--> SG
  SG --> CUWAL
  CU <-->|"E2E encrypted\n01–08, 10 (no 09/signed)"| REL
  REL <-->|"E2E encrypted\n01–08, 10 (no 09/signed)"| OP
  OP --> OPOBS
  OP --> OPDB
  CUOBS <-->|"Bitcoin P2P (regtest)"| OPOBS
  CUWAL <-->|"Bitcoin P2P (regtest)"| CUOBS
  OPOBS <-->|"Bitcoin P2P (regtest)"| OPWAL
```

### Cryptographic & Privacy Guarantees
- **Separate transport keys** (`transport-keys.json`, mode `0600`): Ed25519 signing + X25519 encryption keypairs strictly disjoint from `AILEE_HOME/identity` and Bitcoin wallets. We never read private key material from `ailee-verify`'s identity directory.
- **Per-envelope E2E encryption (`ailee-relay-env/1`)**: fresh ephemeral X25519 key → HKDF-SHA256 (salt = `sha256(session_id)`, info includes domain, sender, recipient, `seq`) → AES-256-GCM with AAD binding `(domain, session_id, msg_id, seq, sender_tk, recipient_tk, eph_pub, expires_at)` → Ed25519 signature over `sha256(aad) || nonce || sha256(ct)`.
- **Metadata minimization & padding**: message `kind`, driver, quote, pin, evidence bytes, review, invoice, and receipt are inside the ciphertext; small inner payloads are padded to 4,096-byte boundaries (`16,384`-byte blocks above 64 KiB).
- **Relay HTTP authentication**: every non-`/health` request requires `X-Relay-Key` (Ed25519), `X-Relay-Timestamp` (±120 s skew), `X-Relay-Nonce` (300 s replay cache in SQLite), and `X-Relay-Signature` over method, path+query, timestamp, nonce, and body SHA-256.
- **Join gating & anti-hijack**: optional operator allowlist (`--allow-operator`), customer join requires out-of-band `join_token` (relay stores SHA-256 only), and session binds atomically to the first valid customer key (`403` to any third party).
- **Strict artifact allowlist / denylist**: `09-wallet.zip`, `signed.hex`, `unsigned-request.json`, `verified-result.zip`, `trust.json`, `costs.json`, `case.json`, and `draft.json` are explicitly rejected both when sealing and when opening.
- **Bounded DoS protection**: defaults cap envelopes at **2.5 MiB** (handles full 1 MiB evidence + ZIP + base64 headroom), **64 messages/session**, **6 MiB/session**, **100 active sessions**, **64 MiB global ciphertext**, **max 7-day TTL** (24 h default), **180 req/min/key**, strict duplicate-key JSON rejection, and no chunked `Transfer-Encoding`.
- **Transport security**: `validate_relay_url()` refuses plain `http://` for any non-loopback host; remote pilots **must** use `https://` (TLS termination via reverse proxy) or an encrypted private overlay (WireGuard/Tailscale).
- **Private cost policy**: `costs.json` stays strictly on the operator host; `private_cost_floor_sat` is computed locally for operator display only and is never returned to the customer or relay.
- **Honest limit — forward secrecy**: ephemeral X25519 provides sender-side forward secrecy against later compromise of the sender's static key; compromise of a recipient's static `enc_priv` before session key rotation can decrypt past envelopes captured from the relay. Acceptable for short-lived pinned pilot sessions, flagged as a production gate if long-term session secrecy is required.

---

## 3. Economics & Cost Analysis (Pilot vs. Scale)

**Design constraint met:** zero operator deposits, zero new token, zero required platform fee, and zero paid SaaS dependencies. The entire relay (`relay.py`) is ~550 lines of Python stdlib + SQLite (+ `cryptography`, Apache-2.0/BSD-3 open-source).

| Deployment option | Pilot cost (bounded, ≤ 100 orders/mo) | Actual limits / disclosures (late 2026) | Scales automatically? |
|---|---|---|---|
| **Existing Linux host + Caddy HTTPS (recommended zero-marginal-cost pilot)** | **\$0 marginal** if reusing an already-paid server (actual standalone VPS cost: **~€4.99–€5.49/mo** + ~€0.50/mo IPv4 on Hetzner, ex-VAT) | Full control of SQLite WAL disk, no daily request hard-stop; 100 orders × ~200 KiB encrypted ≈ 20 MiB/mo storage & < 50 MiB egress | Requires backups, TLS renewal, monitoring, and disk alerts |
| **Private mesh overlay (Tailscale / WireGuard)** | **\$0** (WireGuard OSS; or Tailscale Personal: \$0 non-commercial, ≤ 6 users, ≤ 50 tagged devices) | Commercial use on Tailscale requires Standard (**\$8/user/mo**). Customers must install a VPN client — fine for paired pilot operators, unsuitable for general web customers | No — not zero-install for public customers |
| **Cloudflare Workers + SQLite Durable Objects / D1 (optional port)** | **\$0** on Free tier for light testing | Free caps: **100k req/day**, **10 ms CPU/invocation**, **13k GB-s/day DO duration**, **5 GB D1/DO storage** (500 MB max per D1 DB), zero egress. **Hard-stops until 00:00 UTC reset** when exceeded. Note: requires porting `relay.py` to JS/TS Worker | No — Paid starts at **\$5/mo** (+ \$0.30/M Worker req, \$0.15/M DO req, \$12.50/M GB-s, \$1/M D1 writes, \$0.75/GB-mo storage) |
| **Fly.io small VM** | **~\$2.19/mo** (`shared-cpu-1x`, 256 MB RAM always-on in cheapest region) | Per-second billing; persistent volume storage and IPv4 add extra if needed; free/sandbox credits are capped, not guaranteed for 24/7 production | Needs paid scaling & managed backups |
| **Bitcoin network fees** | **\$0 on regtest** | On **mainnet**, single-order tx is **153 vB** (no change) to **184 vB** (with change) ≈ **306–368 sats at 2 sat/vB**, or **3,060–3,680 sats at 20 sat/vB**. At high mempool fee rates, small per-order payments (< 10,000 sats) lose > 10–30% to chain fees; L2/batching would be needed for micropayments | No — on-chain fees scale with mempool congestion |
| **Operator compute + storage + support** | Absorbed by opting-in pilot operator | Disclosed privately via `costs.json` floor; never subsidized by a platform fee | Real operators need positive margin above infra + fee/dispute overhead |
| **Firebase static hosting (existing Calintio site)** | **\$0** existing free static site (no runtime relay) | Hosts static Explorer/intake only; **cannot** run `relay.py`, `ailee-verify`, or any execution endpoint | Static only — keep isolated from private cases |

**Bottom line:** An effectively **\$0 marginal-cost private pilot** is genuinely viable by running `relay.py` on an existing operator/project Linux host behind HTTPS (or WireGuard for paired hosts), using zero-cost open-source components and bounded SQLite storage (< 64 MiB cap). Do **not** assume free tiers scale for public traffic: a production-grade public relay has real monthly hosting, backup, TLS/DDoS, moderation/abuse-prevention, and on-call costs — plus Bitcoin L1 fees dominate tiny order values on mainnet.

---

## 4. Reproducing the Local Preview

Requirements: Apple Silicon macOS (bundled `bin/ailee-verify` 2.5.0-rc.1) or platform-matched build at `bin/ailee-verify`, Python 3.11+ with `cryptography`, wallet-enabled Bitcoin Core (`bitcoind`, `bitcoin-cli` v30.2 tested).

```sh
cd /absolute/path/to/AILEE-Control-Center
python3 -B rehearsal_26.py
```

Or persist across restarts (to test stopping/restarting the stack and resuming durably):

```sh
python3 -B rehearsal_26.py --persist /private/path/ailee-26-run
```

Three private browser tabs open: **Operator**, **Customer**, and **External Signer** (separate origin). Follow the UI steps — zero manual ZIP uploads and zero terminal commands are required after launch. To use the preserved offline ZIP audit flow at any time, expand **Offline ZIP audit & recovery** inside either Calintio tab.

---

## 5. Remaining Gates Before Production

1. **Cross-machine & independent human qualification**: This 2.6 qualification ran on one Mac with loopback P2P nodes and automated Chrome contexts. Repeat on two separate physical machines (Mac + Linux) over real HTTPS (`relay.py` behind Caddy/nginx with valid TLS certs) with two distinct human administrators, disjoint wallets, and real out-of-band SAS comparison.
2. **Real OS/browser & wallet diversity**: Qualify hardware wallets (Coldcard/Ledger/Trezor PSBT v0 or Sparrow/Core GUI watch-only flows), additional OSes (Linux/Windows verifier builds), and real screen-reader audits beyond automated `axe-core` WCAG 2.1 AA scans.
3. **Relay hardening for public exposure**: Add reverse-proxy TLS + HSTS, automated encrypted off-host backups of SQLite WAL, monitoring/alerting for disk/capacity/507/429 spikes, abuse-resistant operator enrollment (allowlist or invite MACs), strict CSP/SRI review, and consider **Double Ratchet / periodic X25519 key rotation** if sessions ever live longer than hours.
4. **Mainnet & economic viability**: Retain **regtest-only** enforcement until a separate review approves mainnet enablement, stuck-tx/RBF/CPFP handling, competing spends, deep reorgs (> 2,016-header native window), privacy/chain-analysis exposure of on-chain `OP_RETURN` receipts, and minimum economic order sizing vs. L1 fee regimes.
5. **Legal, privacy & operational support**: Define terms of service, nonpayment/dispute/refund policy (the operator still executes before payment with no escrow guarantee), evidence retention & deletion SLAs (including encrypted relay TTL purging and backups), and customer support.
6. **Public-to-private handoff & signed distribution**: Keep the free Explorer, public intake, and signed directory completely isolated from private relays and cases. Reproducible signed binary builds and hosted CI remain open before any public release.
7. **Python `cryptography` dependency disclosure**: `relay.py` and `transport.py` use the free, open-source `cryptography` package (Apache-2.0 / BSD-3) for Ed25519, X25519, HKDF-SHA256, and AES-256-GCM. Confirm packaged distribution or pin version hashes (`pip install --require-hashes`) before operator deployment.
