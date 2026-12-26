# Phase 48A network contract and threat model

Design baseline [PR #279](https://github.com/dfeen87/AILEE-Runtime-Protocol/pull/279), main
`5bb81fa997e53ce11ec969912b7a082b14fec6de`. Runtime 47.0.0, Python SDK
1.1.0 and Rust verifier 1.2.0 stay fixed. This is an opt-in qualification
profile for synthetic histories. Only the [offline topology check](../pilots/network/topology.py)
and local tests are added in 48A. Requirements for operators, polling,
durability and recovery below are **proposed gates**. See the
[qualification plan](QUALIFICATION_48A.md) for what can be exercised today.

## Inventory and gaps at the merge

| Reuse unchanged | What still needs a network decision or evidence |
| --- | --- |
| [46 history](../pilots/execution_history/) and [catalog](../pilots/runtime_execution/) provide signed policy, distinct roles, bounded linked events, local nonce journal and deterministic checkpoints. [Witness](../pilots/execution_history/witness.py) persists a signed head per history before returning a signature and checks prefix continuity. | The witness does no replay. A convenience operator provision also creates a same-host witness. Independent custody, prior-state preservation and a signing handoff require explicit arrangements. |
| [47 envelope](INTEROPERABILITY_V47.md) and [pilot](../pilots/interchange/) supply strict parse, deterministic export, trust validation, local role registration, sealed recipient pins, offline import, inspection and compare-and-swap (CAS). | No topology, cross-producer key inventory, disable fence, durable poll budget or external rollback reference. A sealed older store can be internally consistent. |
| [47C transport](INTERCHANGE_TRANSPORT_47C.md), [operator guide](OPERATOR_INTEROP_GUIDE.md) and [47G corrections](QUALIFICATION_47G.md) provide atomic staging, bounded index and digest GETs, TLS 1.3 mutual authentication, optional SPKI and bearer checks, lock deadlines, same-source restaging and crash tests. | Transport does not select evidence policy. Optional pins need a mandatory profile. Per-call limits do not bound recurring work or survive process restarts. Local tests establish no separate administration. |
| Installed [SDK 1.1.0](SDK_INTEROP_1_1_RELEASE.md) exposes `ailee-interop history` for provisioning, run, recipient setup, pinning, export/import, inspection, staging, file/HTTPS fetch, index and serving. Public `ailee_interop.history` exports `FORMAT_VERSION`, `InterchangeError`, `parse_package`, `export_package`, `init_recipient`, `register_local_trust`, `pin_peer`, `import_package`, `inspect_peer`. | SDK 1.0.0 lacks this surface. No public standalone witness command, poller or revocation API in 1.1.0. Use the pinned source witness for the exercise. Avoid coupling to private wheel modules. |
| [Verifier 1.2.0](VERIFIER_1_2_RELEASE.md) verifies whole packages with `verify-history-interchange`. It accepts independent trust, history, previous checkpoint/digest, event, witness and tip pins. The existing importer invokes `verify-operator-history` on the parsed bundle with sealed pins, checks its report and owns persistence. | Native package verification is stateless. A standalone success cannot commit a head, detect every equal-head byte conflict or replace import. Older guide examples name earlier versions. |

## Three nodes and two pull edges

| Node | Exclusive material and duties |
| --- | --- |
| A and B, separate producers | Each owns a distinct history, offline root, issuer, executor, execution journal, staging source, outbox, HTTPS server key and client allowlist. Limit the read-only server to its outbox and transport credentials. |
| W, independently operated witness and relying party | W holds two distinct witness keys and durable witness journals, one per producer. A separate relying process owns its private sealed peer store, enrollment records, verifier and per-edge client credentials. It has no signing access. W has no executor or producer credentials. |

W initiates GETs to A and B. There is no W listener, A–B dependency, push,
discovery, consensus, remote signing or execution route. These are the only
network edges. Scope private lab routes and interfaces explicitly and deny
public ingress and egress. No listener or polling on install, import,
validation, startup without explicit authorization, or missing configuration.

1. A or B commits locally. Preserve the exact signed bundle. Give the W
   signer only this bounded bundle by controlled offline handoff. Validate
   it against W's pre-enrolled public trust and last independently retained
   checkpoint using `verify-operator-history` before signing. Keep the
   original immutable through verification and signing. Never use a
   producer's convenience witness or transfer a private key.
2. W signs with the matching persistent witness. Retain the signed checkpoint
   outside the restoration domain before returning only the public signature
   envelope offline. At most one outstanding signed head per producer.
   Reissuing the same head after a lost response is allowed. Withhold the
   next advance until the relying side reconciles the current one.
3. The producer exports the exact bundle with that witness and public key,
   then stages immutable bytes by digest. W pulls, validates and imports
   offline. Keep witness progress and accepted recipient progress separate.
   A witness ahead of import means delivery is pending.
4. Each peer result belongs only to that pin. No aggregate quorum, peer
   ranking or promotion. W's two functions share a host failure domain.
   Independence here concerns W versus the producers. The functions do
   not establish independent organizations or two independent witnesses.

## Trust boundary

**Evidence.** Each recipient obtains the exact public `trust.cbor` and an
independently authenticated SHA-256, history ID, profile, epoch, signed policy
digest and witness public key out of band. Confirm the key with the witness
custodian directly. Record who checked each fingerprint, channel, scope and
generation. Use the validated trust version and the root/issuer/executor
keys bound by that file. Require disjoint raw keys across producers, roles,
witnesses, store seal and any local authorities. Exclude public test keys.
Register all local runtime trust with `register-local` before enrollment if
present. Check inter-peer separation separately. Use `pin-peer` with
`--witness-key` and `--require-witness`. Match the returned pin and local
policy digest and recheck them on every open. Never infer pins from a
manifest, index, certificate, key ID, label or first successful delivery.

Keep the v47 key `trust_sha256:history_id:policy_digest` and sealed state,
including its local policy hash. No Bitcoin requirement or tip in this
profile. Validate attachment structure and report unpinned anchors as such.
No live lookup. Keep the absolute verifier path, version and independently
checked binary digest under local control. Never accept executable paths or
arguments from evidence. Preserve offline verification and the 15-second,
131072-byte stdout and 16384-byte stderr verifier limits per invocation.

**Transport.** On each edge use separately provisioned server and client
trust anchors, TLS 1.3 mTLS, endpoint IP SAN verification and explicit
leaf SPKI SHA-256 pins both ways. Bind each CA digest to the exact single
local CA file before use. Check the server pin before HTTP bytes, and
allowlist only the expected client SPKI on that server. Match both sides'
local files and actual key ownership during enrollment. No system CA
fallback, redirects, proxies or evidence-selected destinations. The lab
profile needs no bearer. A separately required 47C bearer stays in a
private file and cannot replace mTLS or an evidence pin. Keep private
directories 0700 and secrets 0600. Use a dedicated transport account,
separate keys and restricted access to staged public evidence only.

**Wire.** Preserve `ailee-history-interchange/1` unchanged, including
`synthetic-offline`, epoch 1, complete bounded prefixes from genesis
(1–16 events), single-add or catalog-v1, and exact v47 CBOR, manifest,
checkpoint, signature, artifact and attachment checks. Only the fixed
add/multiply modules are replayable. GET `/interchange/v1/index` returns
untrusted `ailee-history-interchange-index/1` hints. GET
`/interchange/v1/packages/<lowercase SHA-256>` returns the exact CBOR.
Retain 47C framing, content length/type, digest headers, hash, parser,
outbox and server limits. No wire changes, new evidence schema, receipt
message or remote acknowledgement.

## Local topology model

`ailee-network-topology/1` is the only new schema. A v47 pin cannot
express a pull edge, scheduling limits, disabled generation or TLS
allowlist. These belong to W, change independently of signed evidence
and must never be accepted over the network or added to a v47 digest.
The version fixes W's role, two producer roles and direction. A different
graph needs explicit review. IDs describe slots, never identity evidence.

Use `pilots.network.topology.validate_topology(raw, trust_files=..., witness_keys=...)`
with bounded UTF-8 JSON bytes and two independent dictionaries keyed by
producer ID containing public trust bytes (1–1024) and witness key hex,
respectively. See the [disabled example fixture](../pilots/network/tests/test_topology.py).
Success returns `None`, refusal raises `ValueError`. Read at most 8193
bytes to detect oversize. Reject duplicate, missing and extra fields at
every level, including on disabled entries. No secrets, paths or extension
maps. All integers below exclude booleans and floats.

| Object | Exact fields and constraints |
| --- | --- |
| Top (1–8192 bytes) | `version` exactly as above, `recipient_id`, `poll_interval_s` integer 30–3600, `max_retries` integer 0–3 and `peers` array of exactly two records below |
| Peer identity | `peer_id`, `generation` integer 1–2147483647, `enabled` boolean. All three IDs distinct and matching `[a-z][a-z0-9-]{0,31}` in full |
| Peer route | `endpoint` exactly `https://<canonical IPv4>:<decimal port>` in 10/8, 172.16/12 or 192.168/16, port 1–65535 without leading zeros. Distinct producer IPs. No DNS or URL suffix |
| Peer TLS | `server_ca_sha256`, `client_ca_sha256` over exact single-cert file bytes, `server_spki_sha256`, `client_spki_sha256` over DER SubjectPublicKeyInfo. Eight distinct nonzero fingerprints for the exercise |
| Peer evidence | `trust_sha256`, `history_id` (32 lowercase hex, unique), `history_profile` (v47 operator string), `epoch` (integer 1), `policy_digest` must match validated public trust and policy. `witness_key` is the independently pinned raw Ed25519 public key, `require_witness` exactly true. All hashes and public keys use 64 lowercase hex characters |

The validator checks structure, v46 signed trust and key separation across
the supplied histories. It cannot inspect an installed seal, operating
system, routes, certificate files, enrolled generation or administrators.
Check the deployment inventory separately, including that W is a different
host, destinations are assigned unicast addresses, real credentials match
the pins and authorities have no common secret. Protect the configuration,
its approved digest and generation outside peer control. No activation
from a valid file alone. Start disabled and use an explicit local run permit.

## Bounded pull and persistence requirements

These are limits for a future runner. The 47C client alone does not
implement this schedule.

* Give each enabled peer one worker and one in-flight operation, two
  workers total. Cap a manually authorized run at 128 rounds per peer.
  Wait at least `poll_interval_s` after completion, skip missed ticks and
  never queue catch-up work. Stop that peer after three consecutive
  rounds exhausting transient retries. No automatic new run.
* One round selects at most one index (65536 bytes, 64 entries) and one
  package (307200 bytes, 36864 without anchor). Collapse repeated hashes
  and select the next lowercase digest in sorted order after a durable
  per-peer cursor, starting at the smallest digest and wrapping once.
  Advance on a completed decision, including a stale refusal or 404.
  A static set is visited in at most 64 completed selections. Churn can
  starve an entry. Empty or missing entries never
  indicate completeness, revocation, or permission to lower a checkpoint.
  Never select a trust pin or advance state by index count, order or ID.
* For each GET allow one initial attempt plus `max_retries`, only on
  `ERR_TRANSPORT_UNAVAILABLE` or `ERR_TRANSPORT_RATE_LIMITED`. Use one
  retry owner with the underlying client set to zero retries. Budget 5 s
  connect including TLS, 5 s request, and wait 1, 2, 3 s before the
  respective retries. Stop at 8 attempts per peer per round, 16 aggregate.
  The implementation maps server 5xx responses to unavailable. A 404
  ends that selection as unavailable evidence without immediate retry.
  No retries on certificate, pin, authorization, redirect, framing, digest,
  parse, verification or local integrity failures. Preserve original errors.
* Use a monotonic 150 s round deadline including backoff and verification.
  Never start another operation beyond the budget. One import per round,
  including at most two internal verifier/CAS attempts. Fence and reconcile
  any in-progress commit on timeout. Do not assume a timer can interrupt
  kernel I/O, reverse a commit or prove elapsed time after reboot.
* Persist run ID, approved configuration hash, peer and generation, round,
  cursor, selected digest, remaining attempts, next eligibility, pending
  operation and prior decision reference **before** consuming work. Reserve
  each attempt durably before sending. Use private durable atomic writes and
  one exclusive local owner per peer. A failed sync means uncertain state.
  No unbounded backlog. Limit scratch to one index and one package per
  peer, v47 store to 16 MiB and outbox to 64 packages each. Set a 32 MiB
  local audit and retained-package quota per run. Stop before overflow,
  preserve accepted history and require reviewed archival before resuming.

### Decision and recovery

Check enrollment before each request. Fetch to a fresh private file,
check returned bytes against the requested digest and parse. Use one
exclusive lock per peer for signing, import, disable and rotation.
Recheck current generation, enabled status, policy and external continuity
under that lock. Preflight the immutable candidate once with
`verify-history-interchange` using the pinned witness and, after genesis,
the retained checkpoint and digest. Propagate refusals without committing.
Require each proposed advance to match the exact outstanding
signed checkpoint in the external record. Block unexplained advances
even with a valid witness signature. During a signer outage only already
signed, independently recorded heads remain eligible. A missing reference
blocks all affected progress. Call the unchanged importer with locally
selected pins on the same immutable bytes. It verifies and replays
even for duplicates. Keep failure at the first rejecting layer, including
missing witness before retained-history comparison.

| Authenticated candidate relative to recipient | Required effect on sealed state |
| --- | --- |
| First accepted prefix, then strict extension through retained head | `delivery=new`, relation `unpinned` then `extension`. One CAS increment each, even for a multi-event advance |
| Equal count/head, identical package SHA-256 and local policy hash | Recheck evidence. Return `duplicate`, observed `equal`, exact recorded verdict and decision hash. Zero updates |
| Equal count/head, otherwise valid changed bytes or local policy | `ERR_INTERCHANGE_CONFLICT`. Preserve both digests, hold for review, no overwrite |
| Shorter valid prefix | `ERR_HISTORY_ROLLBACK`. Record stale, no update. A stale listing alone cannot prove a malicious producer |
| Same or longer, divergent at retained count | `ERR_HISTORY_FORK`. Isolate peer, preserve evidence and compare W's journal. No longest-chain choice |
| Second lost CAS race | `ERR_INTERCHANGE_CONCURRENT_CONFLICT`. No blind retry or assumed victory. Inspect the winner |
| Invalid trust/signature, required witness absent, replay mismatch or damaged state | Reject without advancing. Hold the affected peer for review. Halt all users of an untrustworthy shared store |

Retain v47's separate authentication, replay, witness, anchor, continuity
and local-policy verdicts. Only remote history is in scope. No imported
authority, local dispatch, API grant, private-key access, trust rewrite or
write to a local execution journal. Keep `local_execution_authorized`,
`operational_authority`, `trust_policy_modified`, `independence_proven`,
`execution_verified`, `historical_execution_verified`, `history_complete`
and `global_non_equivocation` false. Omitted suffix and pending reservations
remain unknown.

**External reference.** Before first use record the approved genesis,
key fingerprints, local policy, enabled generation and run limits outside
the participating hosts' restore domain. Maintain separate ordered records
of W's last signed checkpoint and the recipient's last accepted checkpoint
(bytes and domain-separated digest, count and head), package, decision
hash, row version and any pending intent. Retain the original package.
Require an independently controlled, authenticated, rollback-resistant
record of these values, disable decisions and consumed budgets. Record
intent before a transition and completion after durable local commit,
before releasing a signature or reporting acceptance. This qualification
dependency is unimplemented. A copy beside the database is insufficient.

**Restart.** Start stopped. Compare the complete pin set, seal identity,
policy, generations, budgets and heads against the external record on
open and before advancing. Missing, older, divergent or unexplained newer
state blocks the affected operation. Never auto-initialize, lower a
reference, silently skip an unresolved intent or trust a restored timer.
Count interrupted attempts as spent, close the interrupted round and wait
a full interval on a new monotonic clock. Keep outstanding work charged to
the original run. Missing budget history blocks resumption.

* An acknowledgement is a local observation of a committed decision.
  A lost GET response says nothing about import. Re-fetch the same digest
  within the remaining allowance. After a lost import result inspect the
  sealed row and external intent first. If still at the exact prior head,
  repeat the original import. If exactly one matching commit ahead, reverify
  the same bytes as a duplicate, compare decision hashes, then finish the
  external record. Charge either reconciliation to the next available
  round, once only. Ambiguity or another interruption requires manual review.
* Preserve the producer journal, original nonce, module and inputs after
  uncertain dispatch. Never issue a fresh nonce to retrieve prior output
  or clear an unresolved hold. For a lost witness response use the same
  bundle and journal and a fresh output name. For an interrupted publish,
  only the exclusive writer retries `transport-stage` with the same source.
  Follow [47G recovery](INTERCHANGE_TRANSPORT_47C.md#23-phase-47g-recovery).
  Partial or ambiguous residue requires investigation.
* Whole-store recovery is a separate operator action. Quarantine the old
  snapshot, compare a known durable backup to external pins and checkpoints
  and revalidate retained packages in order to the recorded head in isolation.
  Reconcile decisions, witness state, generations and budgets before enabling.
  If continuity cannot be established, remain blocked. No reset to genesis.

## Disable, re-enrollment and manual rotation

1. **Disable locally.** Stop scheduling, cancel queued work and prevent new
   signing, import and publication for that relationship. Serialize with
   any already committing operation, record its actual result, then durably
   mark disabled with a higher generation and reason inside the same fence.
   Confirm disable only after prior work drains. Discard late fetch results.
   Keep a durable retirement record across restarts. Preserve the old
   pin, packages and decisions. Local disable cannot compel a remote peer.
   For coordinated withdrawal stop the dedicated server or deny access
   at the lab boundary. Never clear the 47C allowlist to revoke the last
   client. An empty list skips its extra SPKI check.
   Restrict access to direct v47 CLI and store files to prevent bypass.
2. **Re-enroll manually.** Require a fresh out-of-band inventory, incident
   review and explicit higher-generation approval for the same slot.
   For an unchanged evidence identity and policy resume the existing sealed
   row and external references. Reconcile old intents first. Never re-pin
   over an existing row or accept queued work from a prior generation.
   At generation exhaustion force a stop and keep the slot retired
   until reviewed migration.
3. **Transport-only change.** While disabled, rotate both endpoints' local
   certificate/CA files, key material, SPKI allowlists and any bearer
   atomically per host. Coordinate restart, test old denial and new mutual
   authentication, then enable. Evidence pin, policy and checkpoint remain
   identical. A partial rollout stays disabled.
4. **Evidence or witness change.** Retire that domain, preserve its sealed
   history for read-only audit and use fresh independent roles, witness,
   trust, history ID and a new pin and journal at epoch 1. Retain unrelated
   peer progress. Review changed policy like a new enrollment. No history
   splice, automated rollover, retroactive verdict change or implicit trust
   migration. Flag prior decisions under a suspected key for investigation.
   No epoch upgrade or store-cap eviction under this profile.

## Threats and limits

| Adversary or failure | Boundary and residual risk |
| --- | --- |
| Network observer, malicious index, compromised server or substituted public keys | mTLS and pins constrain delivery. Bounded digest fetch and recipient verification reject mismatched evidence. Withholding, traffic analysis and denial remain possible. Replacing the independent onboarding records as well can defeat attribution. |
| Authorized producer signs a fork, a false result or omits work | Retained prefixes and a common persistent witness constrain divergence. Independent replay rejects signed false add/mul outputs. A fresh observer or disjoint or rolled-back witness can miss a fork. Unseen suffixes, physical execution, arbitrary Wasm, global agreement, exact time and live Bitcoin finality remain outside scope. |
| Shared administrator, compromised signer or local host | Separation requires actual access controls and custody records. A signature does not prove independent control. Compromised administrators, verifier replacement or collusion across all references can defeat the checks. |
| Valid old snapshot, crash, partition or unavailable witness | Local seals detect many edits but cannot establish freshness. Compare external records, stop on uncertainty and keep enrollment unchanged. Without an intact independent reference a consistent rollback can be undetectable. An outage cannot justify weakening witness policy. |

Assume trustworthy local software, locking and durable filesystems. Use
synthetic public workloads only. Bundles and detailed verdicts can disclose
inputs. Keep them access-controlled and publish nothing during qualification.
Open choices include the external record medium and custody, implementation
of the per-peer lock and scheduler, offline handoff tooling, and whether
a later profile needs more edges, a separate relying host or other address
families. None is selected by a peer.
