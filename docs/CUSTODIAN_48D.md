# Phase 48D — authenticated external continuity custody & recovery runbook

Builds additively on Phase 48C commit `20a95209bd50889db8b646b84765149798a5168c`
(`codex/v48b-fixes-and-48c`), 48B review `e512ccb734b464e4be1b9c0ca7cc6307ec5991df` /
`25c386ce9c08d5e9d669a32aadd91b9f444e5ac3`, 48B `b534e7b166593145f96b123dde0c2abfd097a9bd`,
48A `27f3ebb9f74dc727177fc56cf5ae236d46667121`, and PR #279
`5bb81fa997e53ce11ec969912b7a082b14fec6de`. Runtime remains `47.0.0`,
SDK `ailee-interop 1.1.0`, verifier `ailee-verify 1.2.0`, wire format
`ailee-history-interchange/1`, and handoff response
`ailee-signing-handoff-response/2` unchanged.

> **Honesty boundary**: Single-host `LocalCustodianClient` tests prove only the
> signed hash-chain, CAS, idempotency, fresh-read, and cooperating-fence
> mechanism. They do **not** prove independent administration, separate hosts,
> rollback resistance against joint compromise, physical execution, exact time,
> global non-equivocation, or Bitcoin finality. **Phase 48E remains blocked.**

## Gate 0 remediation

`executable_snapshot` in [components.py](../pilots/network/components.py) now
rejects absolute binary paths containing `..` (and requires `startswith("/")`
and length `1..4096`) **before** opening files or creating component state,
matching `_check_config_common`. Safe symlink rejection (`O_NOFOLLOW`) and
pinned SHA-256 verification are unchanged.

## Protocol summary (`ailee-continuity-custodian/1`)

Implemented in [custodian.py](../pilots/network/custodian.py) with no network
listener, daemon, remote-signing endpoint, or Bitcoin operation:

| Artifact | Version / Domain | Bounds & invariants |
| --- | --- | --- |
| Record | `ailee-continuity-record/1` (`ailee-continuity-1/record\0`) | Closed 29-field canonical JSON, `<= 16,384 B`. Binds `custodian_id`, `custodian_pub_hex`, `run_id`, `peer_id`, `history_id`, `trust_sha256`, `policy_digest`, `enrollment_digest`, `config_sha256`, `config_generation`, `peer_generation`, monotonic `seq` (`1..10,000`), `predecessor_digest`, `transition`, `request_id`, `request_digest`, prior/new `state_sha256`, separate prior/new `witness_head` and `accepted_head`, monotonic `round` (`0..128`), `attempts_consumed` (`0..1024`), `pending_intent_digest`, `package_sha256`, `decision_sha256`, `reason_sha256`. |
| Signed receipt | `ailee-continuity-receipt/1` (`ailee-continuity-1/receipt\0`) | Closed 4-field object, `<= 20,480 B`, Ed25519 signature over domain + canonical `{version, record_digest, record}`. Committed durably (`synchronous=EXTRA`, `fullfsync=ON`, `journal_mode=delete`) **before** release. |
| Fresh read (`/1`) | `ailee-continuity-read/1` (`ailee-continuity-1/read\0`) | Closed 11-field object, `<= 32,768 B`, binds exact caller 64-hex `challenge`, `head_seq`, `head_record_digest`, and embedded `head_receipt`. A signed `/1` response alone proves response freshness, **not** ancestry; `verify_fresh_read` fails closed with `ERR_CUSTODY_PROOF_REQUIRED` when `head_seq > retained_seq` (unless a caller explicitly opts out; `LocalCustodianClient` never opts out). |
| Extended read (`/2`) | `ailee-continuity-read/2` (`ailee-continuity-1/read-v2\0`) | Closed 14-field object, `<= 1,343,488 B` (`64 * 20,480 + 32,768`), binds `from_seq`, `from_record_digest`, `challenge`, `head_seq`, `head_record_digest`, `head_receipt`, and contiguous `extension_receipts` (`MAX_PROOF_STEP = 64` per page). Verifies every signature, `predecessor_digest`, scope binding, and monotonic continuity link from anchor to tip. Lower-seq rollback returns `ERR_CUSTODY_STALE_READ`; equal-seq conflict or higher-seq divergence returns `ERR_CUSTODY_CHAIN`. |
| Idempotent lookup (`/1`) | `ailee-continuity-lookup/1` (`ailee-continuity-1/lookup\0`) | Closed 11-field object, `<= 28,672 B`, binds caller `challenge`, `request_id`, `found` boolean, and optional embedded `receipt`. Used for bounded authenticated recovery of committed receipts on exact retries and lost responses. |
| Client pin state (`/1`) | `ailee-custodian-client-state/1` | Protected W-side `state_dir/client-state.json` (`0700`/`0600`, `<= 128 KiB`), OS-locked across concurrent readers and process restarts. Durably retains per-peer verified `(seq, record_digest)` anchors and bounded `pending` CAS preconditions (`<= 64` per peer). Never resets to enrollment genesis on ordinary restart; fails closed with `ERR_CUSTODY_CLIENT_STATE_MISSING` / `ERR_CUSTODY_CLIENT_STATE_CORRUPT` if missing or damaged. |
| Enrollment pin | `ailee-custodian-pin/1` | Held independently by W (`0600`). No TOFU or peer-supplied trust. Embeds custodian public key, enrollment digest, config/approval digests, both peer pins, and verified `enroll` genesis receipts. |
| Custodian DB | `custodian.db` | `<= 16 MiB`, exact 4-table schema (`custodian_meta`, `enrollments`, `slot_heads`, `journal_records`). Exclusive `custodian.key` (`0600`) excluded from fixture, producer, witness, and W `store.key` keys. |

Transitions & closed state invariants:
- Transitions: `enroll` (`seq=1` only), `witness_signed` (requires native
  `ailee-verify 1.2.0` replay + prefix extension from C's retained signed
  checkpoint when advancing), `reserve_attempt`, `intent`, `commit_complete`,
  `state_sync`, `disable`, `reenable`.
- Closed 48C state schema (27 base fields, optional `errors` field = 28) bound
  to `ailee-local-pull-state/1`, `approval_sha256`, `config_sha256`,
  `config_generation`, `run_id`, and `peer`.
- Strict transition rules: `revision` increments by `+1`; `round` advances by
  at most `+1` (only from `idle` to `poll`/`recover` via `state_sync`); only
  `reserve_attempt` increments `attempts` (`+1` inside `poll`, decrementing
  `remaining` by `1`); `state_sync` cannot advance `accepted_head`, refund
  `remaining` within a round, rewrite an `idle` slot, alter `attempts`, or
  clear an unresolved `intent` (except the explicit `ERR_INTERCHANGE_CONFLICT`
  hold back to `idle`); `intent` requires no prior unresolved `intent` and
  `phase == "poll"`; `commit_complete` must match the exact reserved `intent`
  package digest, decision digest, and accepted target; `disable` and
  `reenable` preserve `accepted_head`, `round`, and `attempts`, and `reenable`
  forbids unresolved `intent` or non-transient holds.

Idempotency, exact retries, & CAS:
- Every write checks `(run_id, peer_id, request_id)`: exact same
  `request_digest` returns the original committed signed receipt without
  advancing `seq`; changed bytes fail closed with `ERR_CUSTODY_CONFLICT`.
- `LocalCustodianClient` persists the exact original `(expected_seq,
  expected_record_digest, request_digest)` inside `state_dir/client-state.json`
  **before** sending writes. On retry (including after process restart or lost
  response), it performs a challenge-authenticated `lookup_request` first and
  verifies complete scope, transition, payload/envelope/state digests, original
  `request_id`, predecessor, and ancestry against the retained anchor **without
  ever moving `retained` backward**. Pending entries are never silently
  discarded; hitting the 64-entry per-peer cap fails closed (`ERR_CUSTODY_QUOTA`).
- Every write requires exact `(expected_seq, expected_record_digest)`;
  concurrent contenders yield exactly one winner and `ERR_CUSTODY_CAS_CONFLICT`
  for losers.
- `LocalCustodianClient` requires explicit keyword-only `state_dir` (and
  `create_state=True` only on initial setup; `create_state=False` on every
  reopen/restart). Path disjointness enforces `W`, `custodian.root`, and
  `state_dir` are separate; lock ordering is `worker.slot < W < state_dir <
  custodian_dir` (and `witness_dir < state_dir < custodian_dir` for handoff).
- `sync.open_run(..., disposable_test=False)` refuses missing custody or
  `DisposableReference` (`ERR_SYNC_CUSTODY_REQUIRED`). It never falls back.
- `handoff.sign_handoff(..., custodian=..., custodian_pin=...)` checks C's
  fresh `/2`-verified head before committing `witness.db` (catching witness
  rollback via `ERR_CUSTODY_ROLLBACK`) and durably records the signed head in C
  using a deterministic `request_id` **before** releasing `witness.sig` or
  `handoff-response.json`. Replaying the exact immutable `handoff_dir` after a
  lost response recovers the original committed receipt without advancing C
  twice.

## Cross-host adapter interface (spec-only, unimplemented)

`RemoteCustodianSpec` defines the future private-host transport requirements
(NOT implemented or qualified in 48D; `open_client()` raises
`ERR_CUSTODY_UNIMPLEMENTED_TRANSPORT`):
- Canonical private IPv4 `https://<ip>:<port>` (`10/8`, `172.16/12`, `192.168/16`).
- TLS 1.3 mTLS with four distinct single-cert pins (`server_ca_sha256`,
  `client_ca_sha256`, `server_spki_sha256`, `client_spki_sha256`), no system CA
  fallback, `max_retries=0` (caller owns retry budget).
- Fresh random 64-hex caller challenge on every read; full receipt/chain
  verification against W's enrolled `CustodianPin` on every response.

## Separate-host operator runbook (for 48E preparation)

Host & account isolation (required to prevent bypass):
- Assign **separate physical/VM hosts, OS accounts (`euid != 0`), keystores,
  and backup/restore domains** for: Producer A, Server A (outbox-only),
  Producer B, Server B (outbox-only), W Witness-A, W Witness-B, W Relying,
  Offline Root A, Offline Root B, and **Custodian C**.
- Restrict filesystem ACLs and sudoers so **no** producer or W account can
  read `custodian.key` or write `custodian.db`, and restrict direct
  `ailee-interop history import` / raw SQLite access on W so cooperating fences
  cannot be bypassed locally.
- Keep honest limitations explicit: cooperating fences **cannot** defeat a
  hostile administrator holding root on both W and C, a remote equivocating
  host with no surviving witness record, or a joint rollback of W and C with no
  surviving retained pin outside the restore domain.

Local custodian CLI (`python3 -B -m pilots.network.custodian`):
```sh
# 1. Initialize C (starts disabled at generation 1, no listener):
python3 -B -m pilots.network.custodian init \
  --directory "$C_DIR" --custodian-id cust-c \
  --verifier-bin "$VERIFY_BIN" --verifier-sha256 "$VERIFY_SHA256"

# 2. Explicitly enable C:
python3 -B -m pilots.network.custodian set-enabled \
  --directory "$C_DIR" --enabled true --expected-generation 1 \
  --reason "authorized 48E lab run"

# 3. Inspect / verify hash chain / challenge-read / verify receipt:
python3 -B -m pilots.network.custodian status --directory "$C_DIR"
python3 -B -m pilots.network.custodian verify-chain \
  --directory "$C_DIR" --run-id "$RUN_ID" --peer-id a
python3 -B -m pilots.network.custodian read \
  --directory "$C_DIR" --run-id "$RUN_ID" --peer-id a --challenge "$CHALLENGE"
python3 -B -m pilots.network.custodian verify-receipt \
  --receipt "$RECEIPT_JSON" --custodian-pub-hex "$CUSTODIAN_PUB_HEX"
```

Recovery procedures & surviving-pin assumption:
- **Surviving-pin assumption**: Detecting rollback or divergent higher-sequence
  rewriting of C (even when C retains its signing key) requires at least one
  surviving copy of W's protected `state_dir/client-state.json` (or an
  externally preserved verified `(seq, record_digest)` anchor) outside C's
  restore domain. If W, C, and every copy of `state_dir` are jointly rolled
  back or compromised together, nothing local can detect that rollback.
- **Missing/corrupt client pin state (`ERR_CUSTODY_CLIENT_STATE_MISSING` /
  `ERR_CUSTODY_CLIENT_STATE_CORRUPT`)**: HOLD. Never recreate `state_dir` at
  enrollment genesis to bypass an error. Restore `client-state.json` only from
  a verified protected backup whose anchors match C's contiguous extension
  chain, or formally re-enroll a new `run_id`.
- **Divergent custodian history (`ERR_CUSTODY_CHAIN`)**: HOLD. C returned a
  chain (possibly at a higher `seq`) that does not extend W's retained
  `(seq, record_digest)` anchor. W's retained anchor is not mutated on failed
  reads. Quarantine the divergent C copy and verify against C's independent
  protected backup before resuming.
- **Split write (`ERR_CUSTODY_SPLIT_WRITE`)**: HOLD. Inspect `custodian verify-chain`,
  W's `sync/<peer>/state.json`, W's `store/peer_store.db`, `state_dir/client-state.json`,
  and the immutable retained package. Never auto-overwrite or delete state.
- **Interrupted handoff (`ERR_OP_WITNESS_COMMITTED`)**: `witness.db` committed
  locally while C recording or response publication was uncertain. Reconcile
  C first, then retry the exact same immutable `handoff_dir` with a fresh
  `out_dir`. The deterministic handoff `request_id` recovers an already
  committed receipt without advancing C twice. Never issue a fresh nonce.
- **Whole-W rollback**: Restore W only from a protected backup whose sealed
  rows, `sync/` state, config, and generation match C's latest verified head;
  confirm duplicate replay before re-enabling.
- **Missing/damaged C**: Stay in explicit HOLD (`ERR_CUSTODY_STATE_MISSING` /
  `ERR_CUSTODY_STATE_CORRUPT`). Never fall back to `DisposableReference`.

## Phase 48E qualification matrix (all rows BLOCKED)

| Gate | Requirement for 48E PASS | Status |
| --- | --- | --- |
| E1 Separate hosts | Distinct physical/VM hosts and failure domains for A, B, W, and C | BLOCKED |
| E2 Separate admins | Evidenced non-overlapping privileged identities, root, hypervisor, and backup operators | BLOCKED |
| E3 Disjoint credentials & PKI | Separate CAs, SPKIs, role keys, witness keys, `store.key`, and `custodian.key`; no direct CLI bypass | BLOCKED |
| E4 Private mTLS custodian transport | Implemented and qualified `RemoteCustodianSpec` on private IPv4 routes | BLOCKED |
| E5 Separate restore domains | Verified independent C backup surviving whole-W, signer, and producer rollback drills | BLOCKED |
| E6 Countersigned 48A matrix (01–14) | All 14 mandatory rows PASS on clean candidate with redacted countersigned inventory | BLOCKED |
| E7 Real power-loss durability | Hardware power-cut testing (distinct from local `os._exit` / injected I/O errors) | BLOCKED |
