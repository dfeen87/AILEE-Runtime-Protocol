# Verifiable service exchange · local research candidate

This guide applies to the research source and its unpacked crate. The manifest
still says **2.1.0**. The published 2.1.0 binary does not include the exchange.
Keep the research binary and all rehearsal identities in a new private directory.

The exercise transfers signed messages between two disposable Ed25519 service
identities. The recipient verifies a delivery without a private identity. All
files are local. Prices are illustrative, the network field is regtest and the
only scope is `unpaid-offline-rehearsal`. No wallet, node, address, registration,
deposit, remote endpoint or Bitcoin fee is needed.

## First run

Use Unix, Python 3.11+, Rust 1.93.1, native build tools and cached locked
dependencies. Start beside Cargo.toml. The absolute binary path prevents
accidental use of the published CLI. Use a clean shell or the subshell below.

```sh
(
  set -eu
  umask 077
  run=$(mktemp -d)
  run=$(cd "$run" && pwd -P)
  export RUSTUP_TOOLCHAIN=1.93.1 CARGO_TARGET_DIR="$run/target"
  unset AILEE_HOME AILEE_CORE_CLI AILEE_CORE_DIR AILEE_CORE_PORT
  cargo build --offline --locked --release
  v="$run/target/release/ailee-verify"
  "$v" service exchange --help
  python3 -I -B qualification/exchange.py "$v" "$run/sample" --all
  w="$run/sample/web"
  "$v" service exchange verify "$w/delivery.json" \
    --pin "$(cat "$w/retained/order.pin")" --trust "$w/retained/trust.json" \
    --evidence "$w/evidence" --at 200
  printf 'Keep this exercise directory for review  %s\n' "$run"
)
```

Omit `--all` for Web only. Each row should show recipient replay and recovery
after lost output, with zero earnings. The script discards the original
delivery response and recovers it in a new process. It verifies both signed
journals against their local heads. The Web fixture separately runs
`verify-web-graph` against the graph pin in [WEB_GRAPH_V1.md](WEB_GRAPH_V1.md)
and compares the full native report commitment.
The provider stages a separate copy. The original Web package pins depend
on the exact bytes of the bundled receipt, including its whitespace.

A run creates one folder per driver with a signed feed, proposal, agreement,
authorization, delivery, exact evidence, verified result, local review and
both public test journals. Temporary private identities are removed on normal
exit. Fresh keys, order pins, journal links and timings vary. The script
simulates consent and separate pin retention on one machine. Its bundled
trust file and pins are test expectations only. An actual recipient must
source commitments separately and check the authority and evidence rights
of both parties. Never distribute private state or real journals.

To inspect a sample without a home, set `w` to the Web directory printed
above and run `"$v" dashboard --trust "$w/retained/trust.json"` using
the same private binary. Choose **I**, then **1**. Enter the absolute
delivery path and reference time 200. The message is historical. Choose
**I**, then **5** to perform independent replay with the retained order pin
and evidence directory. Type `replay` to proceed.

## Requester and provider journey

For a manual rehearsal, use separate fresh role directories with private
parents and the same trusted binary. Use the native `service init buyer
--network regtest` and `service init worker --network regtest` commands with
different absolute AILEE_HOME values. Exchange public keys by an authenticated
channel. Each side builds a separate [role trust file](SERVICE_DISCOVERY.md)
with disjoint requester and provider sets. Share only agreed artifacts.

1. The requester prepares the exact input files, policies and pins. Create
   `manifest.json` using the table below. The provider reviews the inputs and
   consent separately. Compare `service exchange manifest manifest.json`
   with the intended contract. This checks structure, without opening evidence.
2. Sign one opt-in request and one provider ad with the existing
   `service sign-listing FILE --issued-at 95` in their own homes. The request
   uses the manifest commitment as `evidence_sha256`, a fresh 64-character
   lowercase hex request ID, driver, ceiling and expiry. The ad offers a
   price and capacity. Put the two signed envelopes in an array in `feed.json`.
   See the generated feed and [discovery guide](SERVICE_DISCOVERY.md).
   The deterministic matcher checks both signatures, opt-in, driver, price,
   capacity and expiry. This single snapshot reserves no capacity.
3. The requester signs a proposal. Both parties inspect its exact contents.
   Compare both keys, file hashes, pins, acceptance field, price, expiry and
   scope. Retain the **order pin** independently before proceeding. Never
   substitute a pin received with a delivery. A listing signature or local
   standing selector alone grants no authority. The old standing selector
   continues to use its own slot and manifest convention. It cannot silently
   promote an old slot to a new order.
4. The provider explicitly imports one approved proposal under a local
   minimum quote and actual aggregate byte limit. Signing an agreement,
   authorizing a rehearsal and accepting it are three more separate decisions.
5. The provider explicitly dispatches the accepted job once. The recipient
   checks the receipt, replays independent evidence and compares the report.
   The original requester may then record a signed local review.
   A completed provider job does not imply requester review.

The following transcript uses synthetic seconds, a 120 sat quote and two
independently retained copies of the same pin. Run each line in the indicated
role's environment. Here `x` is a shorthand function for the private binary.
Use fresh output filenames and protect them from overwrites. Only copy the
named messages across roles. The verifier never moves them automatically.

```sh
x() { "$v" service exchange "$@"; }
# Requester
x propose --feed feed.json --manifest manifest.json --trust buyer-trust.json --at 100 > proposal.json
# Provider, after reviewing the request and the exact order pin
x inspect proposal.json --trust worker-trust.json --at 101
x import proposal.json --trust worker-trust.json --pin "$worker_pin" --at 101 \
  --min-quote-sat 100 --max-input-bytes 1048576
x agree --pin "$worker_pin" --trust worker-trust.json --at 102 > agreement.json
# Requester
x authorize agreement.json --pin "$buyer_pin" --trust buyer-trust.json --at 103 > authorization.json
# Provider
x accept authorization.json --pin "$worker_pin" --trust worker-trust.json --at 104
x deliver --pin "$worker_pin" --trust worker-trust.json --at 105 --evidence provider-input > delivery.json
# Independent recipient, no AILEE_HOME needed
x verify delivery.json --pin "$buyer_pin" --trust buyer-trust.json --at 200 --evidence retained-input
# Requester
x review delivery.json --pin "$buyer_pin" --trust buyer-trust.json --at 201 --evidence retained-input
```

The local dashboard **I** shows the last authenticated catalog preview in
this session, signed journal states and separate native settlement history.
Choose **1** to inspect, **2** to import, **3** to review, **4** to export or
**5** to replay without recording a review. Each returns to the main menu.
Input paths are literal. Blank input cancels. Signing, authorization,
acceptance and dispatch stay explicit CLI commands. Only the existing
dashboard option 3 can make a confirmed HTTPS directory request.
An empty verified book, missing identity and unverified incoming file have
distinct messages. Old positions are observations, and a claim is no payment.

## Evidence and signatures

The manifest has exactly `driver`, `files` and `pins`. Files map fixed names
to lowercase SHA-256 of the exact bytes. Pins map fixed names to strings,
including canonical decimal integers. No sender path or executable is accepted.
These are the native drivers in [work.rs](src/economy/work.rs).

| Driver | Exact files | Retained pins | Native replay and required true field |
| --- | --- | --- | --- |
| web | graph, policies, origin, mirror | graph | verify-web-graph · graph_verified |
| history | history, trust | history_id, trust_sha256, witness_key | verify-history-interchange · replay_verified |
| custody | chain | custodian_key, custodian_id, run_id, peer_id, enrollment_digest, retained_digest, retained_seq, expected_head_seq, expected_head_digest | verify-custody-chain · custody_chain_verified |
| reuse | snapshot, receipt | body, chunk | verify-web-computation · local_deterministic_output_matched |
| collective | plan, package, inclusion | policy, commitment, review, tip | verify-collective-package · bitcoin_inclusion_verified |

Web requires two complete packages and the exact node policies. History checks
the trust bytes, witness and bounded replay. Custody verifies the retained
prefix through the exact terminal head. Reuse recomputes the byte profile.
Collective replays a historical signed package and supplied regtest inclusion
against a chosen tip. It creates no new checkpoint or payment.

Portable messages, manifests and each two-listing feed are limited to 16 KiB.
Each evidence file is capped at 16 MiB, with a provider-selected total of
1 to 67,108,864 bytes. Native driver limits also apply. No CPU deadline is
enforced by the exchange. The harness uses a 30-second subprocess timeout.
A research book admits up to 64 distinct local orders including closed ones.
Reference times cannot decrease within a job. The dispatch window includes
issuance and excludes expiry, for at most seven days. Earlier listing expiry
wins. Dispatch time is the operator-supplied decision time, not a guarantee
of completion before a wall-clock deadline. Historical review remains possible.

The manifest digest hashes compact recursively sorted JSON plus LF.
Other commitments and signatures use the existing [service encoding](SERVICE.md),
the JSON array `["ailee-service/2",label,body]` with the same canonicalization.
The order pin hashes the typed order with label `exchange-order/1`. The requester
signs that pin with `exchange-proposal/1`. The provider signs the pin, proposal
signature and decision time with `exchange-agree/1`. The requester signs the pin,
agreement seal and decision time with `exchange-authorize/1`. The provider signs
the pin, authorization seal and delivery claim with `exchange-delivery/1`.
Each multi-field body is an ordered array. A seal contains at and signature.
The claim binds dispatch time, attempt tick, signed attempt link and the
`native-report` digest of the entire native JSON verdict. Inspection checks
the message chain. Only independent replay checks the evidence and result.
Checking an attempt link against a full provider journal additionally requires
a separately authenticated journal head.

## Recovery and limits

Use `x inbox`, `service graph` and independently retained signed heads. Each
transaction appends to the existing FULL-synchronous SQLite service journal.
Sequence and predecessor hashes establish local continuity. Jobs use the
requester key and request ID to reject duplicate and conflicting proposals.
Order pins scope every later transition. A `service tick` needs no Bitcoin
connection. Only native chain observations populate the separate clock.
Ticks prove neither time nor work.

| Observation after restart | Next decision |
| --- | --- |
| Proposed, admitted, agreed, authorized or accepted | Check the retained decision and peer message. Only accepted permits one explicit provider dispatch. |
| Cancelled or expired | Terminal here. Use `x cancel --pin PIN --at TIME` or `x expire --pin PIN --at TIME` on an open proposal or pre-dispatch provider job. No remote recall is implied. |
| Indeterminate | Stop. An attempt committed before evidence opened. A crash, verification failure or lost result may leave this state. Preserve evidence. No retry, reset, cancellation or assumed success. |
| Completed or reviewed | Recover the committed packet via `x export --pin PIN`. Use a new file. Never redispatch to recover stdout. |
| Damaged or unavailable journal | Preserve the original and compare trusted backups against a retained head. Do not initialize over it. |

On a disposable Unix debug build, `python3 -I -B qualification/exchange.py
"$CARGO_TARGET_DIR/debug/ailee-verify" "$run/stop" --interrupt` watches only its
own worker's SQLite commit, sends SIGKILL to that child and verifies refusal
of a duplicate dispatch. Run `cargo build --offline --locked` first.
The test fails if it misses the interval between commits. It never kills a
pre-existing service.

These checks assume one retained book per identity, trusted local keys, files
and operator input. They do not address rollback of all copies, cloned signers,
global revocation, a distributed queue, physical independence, live freshness
or power loss. No verification result alone establishes an earning.
Real work requires consensual customer funding and independent settlement
checks under [the separate native batch contract](SERVICE.md). An exchange
receipt cannot reserve funds, issue a grant, settle a batch or spend Bitcoin.

## Customer files

Start with the [guided customer exercise](README.md#try-a-web-publication-integrity-comparison).
For this one template the dashboard creates the request listing, manifest,
graph and signed proposal using the same Web driver as the generic exchange.

**Prepare.** In a disposable regtest requester home, use dashboard **C** then
**1**. Choose a separate role trust file, a signed provider listing with
available Web capacity, a quote ceiling in whole sat and a dispatch deadline
in whole minutes. The deadline is computed from the local reference time at
offer inspection, bounded by the offer and seven days. It is checked again
when signing. The clock does not confer authority. Confirm you have permission
to process and share both archives. Supply two distinct local `.aweb` packages
for origin and mirror plus your independently retained graph policy file
using those exact aliases. Paths are local. No live site is contacted.

The practice example creates `provider.json`, `retained/trust.json` and
`retained/evidence/{origin,mirror,policies}` for its own identities.
The policy contains each approved package and body commitment, workload,
chunk size and any required anchor policy. Use [Web graph inputs](WEB_GRAPH_V1.md)
for the file contract. Never import trust from incoming evidence.

**Acceptance.** The optional signed Web order field `publication` chooses
`compare_bodies` or `require_equal_bodies`. Both require complete native replay
of origin, mirror and their one verified link. The first permits a verified
difference. The second also requires the native `same_body` result. The
customer preview refuses incomplete or incompatible evidence before signing.
The provider and recipient repeat the same checks. Orders without this
field keep their earlier encoding, signatures and predicates.

**Review and transfer.** Type `prepare` only after reviewing the terms. Choose
a fresh private output folder outside the identity directory. The wizard
stages verified copies, signs the request and commits the proposal. It never
accepts or dispatches work. The folder contains the signed request listing
`request.json`, its two-listing `feed.json`, `manifest.json`, the signed
`proposal.json`, `order.pin` and the four files under `evidence/`. Retain your
original inputs, independent role file and order pin separately. Transfer
only consented files such as the proposal and exact evidence to the intended
provider. The provider must independently approve that pin. Continue with
import, agree, authorize, accept and deliver in the manual transcript, using
current reference seconds instead of the synthetic times. A lost folder
export does not undo a committed proposal. Recover the message from the
inbox and compare the retained archives before proceeding.

**Read.** Dashboard **C** then **2** replays a delivery against the original
order pin file, role approvals and retained evidence folder. No identity
home is needed. The `service exchange verify` and `review` commands include
`publication_summary` and `native_report` for this template. The tutorial
saves the former as `summary.txt` and the complete result as `verified.json`.
The text is a readable rendering. Recreate it from the signed receipt and
your own approvals whenever authenticity matters. Review records remain
local. Public availability, capture history, control of a website and
payment all require separate evidence.

## Bitcoin and local continuity

The signed order pins the exact manifest. Local admission and decisions live
in the service book, whose sequence advances per committed event. A delivery
binds its authorization, attempt tick and signed link, and full report digest.
The completion event and recipient review are separate later records. A tick,
a signed link and a checkpoint root are not Bitcoin inclusion proofs.

The graph preserves the original observation bundle if its chainwork check
fails. The clock then reports verified=false and the error code. The local
tick still commits. Use verify-dual-clock for strict historical replay. A
positive inclusion claim needs a matching proof and independently retained
mainnet tip for an overall verified verdict. The caller's confirmation floor
also applies to inclusion claims before settlement qualification.

The legacy graph field earned_sat now reports only last-observed confirmed
native positions, excluding claimable, pending and quarantined entries. It
returns zero without a consistent observation clock. A zero is no assurance
of absence. The balance field net_sat still includes pending amounts. Neither
is a fresh payment check. Recheck the exact grant, anchor and payout against
an independently selected active tip after outages or reorganizations.

The exchange does not anchor its own orders. A Web package may carry a
separately checked historical proof. Collective replay checks the ordered
manifest and one historical regtest carrier under the supplied pins. Neither
anchors this delivery. Only the separate funded batch flow constructs an
anchor for an accepted grant. No per-tick or per-order transaction is needed.
