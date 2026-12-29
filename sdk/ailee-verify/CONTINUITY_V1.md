# Interconnected evidence continuity · research profile 1

## Run offline

Start in the 2.3.0 verifier crate on Unix with native build tools and a
populated locked dependency cache. The verifier workflow uses Rust 1.93.1.
Select this installed toolchain explicitly with rustup. The repository-wide
1.85.0 toolchain cannot build the existing lockfile. Keep recipient
approvals separate from evidence outside this fixture.

```sh
export RUSTUP_TOOLCHAIN=1.93.1
cargo build --release --frozen
v="${CARGO_TARGET_DIR:-target}/release/ailee-verify"
"$v" --version
f=tests/fixtures/continuity-v1
"$v" service verify-continuity --evidence "$f/evidence.json" --policy "$f/policy.json" --at 1798503900
python3 -IB qualification/continuity.py --native "$v"
cargo test --frozen --test continuity --test bridge_regtest
```

The example instant is 2026-12-29 00:25:00 UTC. The 8-hour status window and
10-minute capture window are explicit **fixture choices**. A two-hour
status policy holds the same evidence. Run the Python check without options
for an independent fixed-fixture calculation using Python 3.11+ and OpenSSL
3+ on PATH. Add `--published PATH` to replay the original components with
a separately built 2.2.0 CLI. Add `--archive PATH` to reconstruct the exact
envelope from the retained ASTRA ZIP and frozen signed test beacons.
The oracle verifies component digests, three Ed25519 signatures, header work,
links, complete median windows, the transaction ID, Merkle path and OP_RETURN.
It assumes these exact pinned bytes and does not reimplement all native
schemas or Ignite qualification rules. It never fetches a URL.

## What a result means

* **Exit 0** means eligible for this offline comparison at the requested
  instant under the supplied pins. It gives no live or operational approval.
* **Exit 3** returns a complete historical report with `eligible=false` and
  explicit holds. Check `directory.fresh`, `heartbeat.predecessor_verified`
  and `bitcoin.qualifies_at_selected_tip` independently. The last field
  concerns only the historical transaction. A stale directory cannot erase
  a valid predecessor. A valid predecessor cannot refresh anything.
* **Exit 1** rejects absent, interrupted, malformed, contradictory, untrusted
  or mismatched evidence or policy without printing a partial report. A CLI
  syntax error exits 2. Never reuse a cached positive after any failure.

The site, feed, status and two explorer responses are five separately timed
claims. The reported span excludes Ignite and block timestamps. It expresses
only the range of the five recorded wall-clock values. The two Ignite
statements cover finite simulated runs. Their signed predecessor establishes
logical sequence only. The comparison author links them to other inputs.
Neither signer asserts observing the site, directory or transaction. The
comparison ID is a content commitment, without any new signature or anchor.

## Closed formats and limits

The executable examples are [evidence](tests/fixtures/continuity-v1/evidence.json)
and [policy](tests/fixtures/continuity-v1/policy.json). The authoritative field
sets are `Evidence`, `Policy` and `Status` in `src/continuity.rs` and `Proof`
and `Tip` in `src/continuity/chain.rs`. All fields are required. The new
envelope (524,288 bytes maximum) and policy (16,384) are compact UTF-8 JSON
objects with recursively sorted keys and one final LF, using the existing
`crypto::raw_json` serialization. Reject duplicates, positional structures,
extra keys, alternate whitespace and versions. Times are positive unsigned
Unix seconds. Durations are whole seconds. Heights and indexes are unsigned
32-bit integers. Hashes and keys use lowercase hex. Standard padded base64
retains the exact signed beacon and snapshot body bytes. Existing component
encodings and signatures remain unchanged.

1. `ailee-continuity/1` binds the entire canonical file, including its LF.
   `evidence_id` is SHA-256 over ASCII `ailee-continuity/1`, one NUL, then
   those bytes. The separate `ailee-continuity-policy/1` pins this ID, the
   homepage body digest, 40-hex directory revision, sole allowed provider,
   two full ordered Ignite pins, earlier checkpoint, observed and selected
   tip pairs, transaction ID, exact commitment and confirmation minimum
   (1–512). It supplies capture age (1–3,600) and status age (1–86,400).
   Threshold equality passes. Expiry equality excludes the listing. Lower
   and upper limits are profile bounds, not recommendations.
2. `site` is one existing Web observation for exactly `https://calintio.com/`
   with status 200, nonempty declared length and pinned content digest.
   Recompute its original observation hash. The body is absent. No TLS,
   publisher identity, capture history or local clock is authenticated here.
3. `feed` and `status` are Web snapshots of the fixed public directory
   endpoints (65,536 and 8,192 canonical bytes respectively). Rehash both
   exact bodies. Require HTTP 200 JSON, matching status feed hash, source
   commit, one active provider, zero requests and all authority flags false.
   Generation cannot postdate either capture. Verify the single signed
   mainnet-labelled opted-in Web offer at generation under the recipient's
   provider key. Require capacity, valid interval and separate evaluation at
   the requested time. Status is unsigned. Omitted listings and source
   provenance cannot be proved. A per-issuer subset is unsuitable as a
   substitute for the full feed hash. Existing discovery remains available
   for wider catalogs and separately authorized issuer feeds.
4. `beacons` contains two exact Ignite v1 envelopes (131,072 decoded bytes
   each). Replay both with the two retained job pins (4,096 canonical bytes
   each). Check repository, distinct runs, distinct keys across all three
   roles, consecutive run numbers, unlinked first record and signed direct
   successor. Embedded heartbeat and qualification bytes retain their native
   bounds. The example uses synthetic ephemeral job keys generated once by
   the published CLI. Re-signing produces different bytes.
5. `tips` holds two Web snapshots (4,096 canonical bytes each), Blockstream
   then mempool.space, with exact matching display hashes. `proof` is the
   finite OP_RETURN subset of the existing Bitcoin proof, including 2–512
   80-byte headers within one difficulty period, positive start height,
   anchor index zero, retarget enforcement, up to 32 internal-order Merkle
   siblings and at most 32,768 raw transaction bytes. Verify the earlier
   checkpoint inside this segment and the final hash and height. Require
   the transaction ID, exact associated commitment and depth. No digest
   substitution is permitted. The segment checks proof of work, the mainnet
   limit, links, constant bits, work sum and complete 11-block median
   windows. It assumes correct starting difficulty, height and external pin
   provenance. It does not verify full consensus, the best chain, explorer
   independence, earlier median windows, physical time or finality.

## Failure and recovery

Keep the last complete envelope, policy, evaluation instant and report
separately. The CLI only reads the two explicitly named regular files. It
does not update a head, start a job, dispatch service work or read an
operator home. Replaying identical bytes and time reproduces the report.
Restore missing files from a retained copy and recheck all pins. A changed
tip, conflicting hash, rollback, contradictory height or insufficient depth
holds qualification. Retain the old record. Independently reapprove a new
complete segment, observations, evidence ID and selected tip before using
a new comparison. A higher height alone proves no ancestry. An attacker
who can roll back both the policy and the caller's time can replay history.
A future integration must retain its own approved latest state.

The existing bridge regtest test exercises selective survival, invalidation
and requalification using archived disposable fixtures. For an interrupted
exchange follow [the 2.2 recovery instructions](SERVICE_EXCHANGE.md).
Export a committed receipt once. An indeterminate attempt stays quarantined.
No part of this profile modifies exchange, fees or collective anchoring.
Neither linking nor reducing verification overhead generates revenue.
Paid operation requires verified funding, consent, accepted delivery, vetted
settlement and independent administration.
