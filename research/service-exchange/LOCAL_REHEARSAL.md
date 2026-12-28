# Private local standing agreement · research only

The existing signed catalog advertises capabilities at zero Bitcoin cost. A separate agreement scopes which proposals an operator will consider. The selector runs once, reads local files, and produces metadata only. It needs no identity directory, wallet, web server, node or Bitcoin access. The demo uses an offline file channel, never Bitcoin P2P or a public feed.

## Run the exercise

From the root of the supplied kit, with a cached locked Rust toolchain and dependencies, a native build toolchain and Python 3.11+ on Unix, use a fresh private directory. The kit includes the four archived files under `web/`. In a development checkout substitute the retained archive's `evidence/inputs` directory. Only the four pinned files are read.

```sh
set -eu
umask 077
d=$(mktemp -d)
d=$(cd "$d" && pwd -P)
export RUSTUP_TOOLCHAIN=1.93.1 CARGO_NET_OFFLINE=true CARGO_TARGET_DIR="$d/target"
cargo build --manifest-path sdk/ailee-verify/Cargo.toml --release --locked --offline
v="$CARGO_TARGET_DIR/release/ailee-verify"
python3 -B research/service-exchange/rehearse.py "$v" web "$d/demo"
cat "$d/demo/result.json"
```

Use only the trusted verifier built here. The harness provisions fresh regtest service identities, simulates separate local approvals and signs sample listings. It assembles one feed and copies it to three private inboxes. It invokes a single fixed offline Web replay after an eligible selection, checks the existing receipt and comparison report byte for byte and removes temporary identities. Fresh keys, slot IDs, signatures, journal heads and timings vary. The advertised services cover the five existing drivers. Only Web has a rehearsal runner.

## Read the selector

```sh
# Test-only pin from this kit's retained run
pin=61408484e92767984d0bf522c13a42d2d14db5b0141853da22a4a9505a9660a6
"$v" service select-local --agreement measured/agreement.json --operator-pin "$pin" \
  --feed measured/feed.json --trust measured/trust.json --at 110
```

For the stored run, compare parsed JSON with `measured/selection.json`. Replace the feed with `measured/ads-only.json` at 110 for zero demand. Use the full feed at 169 to see why one remaining second cannot fit two seconds of replay. Times are synthetic. A feed, a package and the pin distributed with them cannot establish real consent.

1. The operator approves the exact agreement bytes locally and retains their SHA-256 outside the feed. This is local policy input, not a secret or remotely verifiable operator signature. The operator also signs the existing capability listing. The requester approves the same terms before signing each request. No new signing operation exists. The operator should never take an approval pin from the requesting party.
2. For zero-based slot i, the signed request ID is the lowercase hex SHA-256 of the ASCII string `ailee-local-slot/1\n<PIN>\n<i>\n`, using actual line feeds and decimal i. The signature thus covers a commitment to the agreement and slot. The agreement identifies both service keys, driver and approved manifest digests. Its SHA-256 covers exact file bytes, including the final newline. The fixture manifest binds the four named file hashes, graph commitment and Web driver. The harness encodes JSON as compact sorted ASCII plus LF.
3. The old verifier checks all listings against the recipient trust roles, network, issuance and signatures. Selection filters by approved requester, provider, request ID, driver, evidence commitment, declared size, agreement dates and a complete timeout window before the existing deterministic matcher consumes capacity. The native matcher still applies opt-in, expiry, quote ceiling, deadline ordering and listing capacity. For a positive price the cap is the smallest of capacity, max jobs and floor of budget divided by quote. A zero quote still consumes a slot. The agreement sets a floor and ceiling. All quotes here are hypothetical.
4. The typed profile accepts only `regtest`, `unpaid-offline-rehearsal`, zero operator spend, at most 120 days, 1–16 slots, at most 1 MiB per job and 1–10,000 ms per replay. Each signed listing still lasts at most seven days. Slot manifests must be known before approval. New evidence outside the list requires a new local approval. The feed limit is 1 MiB and the agreement limit is 16 KiB. This is one agreement and one snapshot, without cumulative budget enforcement, durable reservations, revocation or exclusive assignment across runs. Overlapping agreements can oversubscribe capacity.
5. The output always denies operational authority, paid work authorization, verified funding and earnings. The selector never opens evidence. The explicit harness checks byte count and exact manifest before staging the four files. It uses a one-shot marker in a fresh directory, a subprocess wall timeout and an exact expected report digest. These controls do not meter CPU or memory or enforce a production deadline. No participant supplies a command, path, download or executable.

## Evidence boundary

The local service journal records initialization and two ticks. It carries no Bitcoin observations and the ticks do not sign the job or prove computation. The harness links the report digest and request ID in a separate unsigned summary. An accepted graph confirms comparison under supplied pins. Historical capture, independent administration, physical execution and publisher authority remain unverified.

A genuine order would need independently authenticated parties, explicit evidence rights, separate commercial consent and budget accounting, a durable assignment and a genuinely funded purchase. Native funding requires a customer-controlled confirmed output and reservation, with independent chain validation, review and acceptance under the existing service rules. It does not assure escrow. One Web replay cannot fill the native mixed-driver batch. Only independently reconciled accepted work and confirmed payment can establish earned compensation. Mainnet submission stays disabled. No unattended execution, public service, operator spending or live payment is qualified.
