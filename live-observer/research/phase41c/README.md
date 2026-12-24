# Phase 41C — Loopback Wire-Protocol Transparency and Witnessing

**Scope: real HTTP transport between separately spawned local processes.**
One Transparency Service and seven witnesses bind exclusively to ephemeral
127.0.0.1 ports; the client accepts only fixed same-origin resource locators,
bounded messages and measured deadlines. No network listener is exposed on
public interfaces. These are public fixture keys and one physical/administrative
host, not independently operated public infrastructure. TLS and full protocol
conformance are outside the qualification.

## Wire profiles

- Restricted SCRAPI-style registration and receipt resolution based on the
  pinned [draft-ietf-scitt-scrapi-11](https://datatracker.ietf.org/doc/html/draft-ietf-scitt-scrapi-11),
  Sections 2.3–2.4: `POST /entries` accepts a bare COSE_Sign1 signed statement,
  returns `202` and a service-provided entry locator; `GET` returns `204` while
  pending and `200` with a detached signed RFC 9942/RFC 9162 SHA-256 inclusion
  receipt. A duplicate POST returns the same locator without adding a leaf.
  Invalid registration, unknown receipt and unavailable service exercise
  bounded Concise Problem Details error responses. The bounded single-entry
  proof profile waits until two leaves exist. Pending-state polling is
  controlled by the lab service; no claim of full production SCRAPI conformance.
- Restricted Ed25519 checkpoint and cosignature wire encoding from
  [C2SP tlog-witness v1.1.0](https://c2sp.org/tlog-witness@v1.1.0),
  [tlog-cosignature v1.0.1](https://c2sp.org/tlog-cosignature@v1.0.1) and
  [signed-note](https://c2sp.org/signed-note). `POST /add-checkpoint` transmits
  the previous size, proof lines and actual log-signed checkpoint; a successful
  response contains a timestamped Ed25519 note cosignature. Each witness checks
  the trusted origin, key, checkpoint signature, retained size and Merkle
  consistency before atomically persisting the newer view. Persist conflicting
  signed checkpoints and inconsistent requests without cosigning them. The
  monitoring prefix can return the last signed checkpoint after restart.
- An explicitly separate **AILEE lab extension**, `POST /ailee/vote`, signs the
  exact retained checkpoint digest under the existing paired Ed25519/ML-DSA-65
  40K vote profile and fixture config. A client counts only verified timely
  network responses from eligible witnesses; it invokes the unchanged 40K
  structural and diversity primitives using a new derived-checkpoint adapter.
  A C2SP Ed25519 cosignature is not itself an AILEE hybrid vote or authorization.

## Executed local campaign

1. Start a separate real HTTP Transparency Service in unavailable mode. Observe
   HTTP 503 while the unchanged 40L local publisher performs an actual corrupt
   post-switch candidate rollback, independently verify the resulting two-entry
   signed chain and on-disk restored package, then stop the service and observe
   an actual TCP connection refusal. Start the available service and register
   both original bare entries without rewriting them.
2. Poll both registrations; observe actual 204 pending and 200 receipts.
   Restart the service, verify identical two-leaf checkpoint, and register a
   third correctly signed but semantically false external-authority claim.
   Its transparency receipt is valid; local evidence admission still grants no
   external authority. The independent auditor verifies five inclusion receipts
   across the two- and three-leaf trees and both exact log-signed notes.
3. Spawn seven actual witness child processes. Six return valid cosignatures
   within the deadline; the seventh takes longer, times out at the client, then
   durably records a late valid cosignature which remains explicitly excluded.
   Deliver the real nonempty consistency proof for the new three-leaf checkpoint;
   all six timely witnesses verify it and append their signed view. Exercise
   wrong proof (422), validly signed same-size conflicting root (422), old-size
   mismatch (409), unknown origin (404), invalid log signature (403), a repeated
   same checkpoint, and retrieval after an actual witness restart. The two
   conflicting/inconsistent signed requests remain persisted in the fixture.
4. Over actual sockets, obtain and independently verify paired hybrid votes
   bound to the witnessed checkpoint. Reuse the already qualified 40K declared
   clean and shared-administrator topology fixtures. The clean six-vote round
   admits only checkpoint **evidence**; the shared-root six-vote round holds.
   A third round deliberately stalls two eligible witness votes, resulting in
   four timely votes and an insufficient-count hold. A request for the wrong
   retained checkpoint is refused. No late response is counted or policy
   inferred from successful transport.

| Wire qualification | Observed result |
| --- | ---: |
| Concurrent services / witnesses | 1 / 7 |
| Genuine service 503 / actual connection refusal | 1 / 1 |
| Signed statements registered | 3 |
| Pending 204 responses / verified inclusion receipts | 3 / 5 |
| Timely cosignatures, size 2 and size 3 | 6 / 6 |
| Late valid cosignature retained but not counted | 1 |
| Inconsistent or conflicting signed witness requests preserved | 2 |
| Clean topology, timely hybrid votes | 6; evidence-only qualified |
| Shared-root topology, timely hybrid votes | 6; structural hold |
| Deadline round, timely hybrid votes / timeouts | 4 / 2; count hold |
| Independent archived-wire mutations rejected | 10 |

The archived local execution observed timely initial witness responses at
26–37 ms, and the clean hybrid vote round at 21–31 ms. The injected stalled
witness exceeded the 1,500 ms client deadline; two stalled vote responses also
expired. Actual measured durations and timestamps are retained in the raw wire
archive, not interpreted as portable performance benchmarks or regenerated
byte-for-byte. The independent audit verifies the signed wire bytes, note
identities/timestamps, Merkle proofs, request/response correspondence, counts,
retained signed evidence and structural outcomes. Normalized outcomes replay
identically; wall-clock timings, ports, process identifiers and cosignature
timestamps naturally vary. The archive verifies the retained evidence and
actual local disk observation reported by the driver, not present filesystem
truth or a remote service. Each executable campaign repeats the underlying
actual disk and network checks.

## Reproduction

Use the existing locked Phase 40J Rust signer and Python cryptography environment:

```sh
export AILEE_MLDSA_BIN=/absolute/path/to/ailee-phase40j-pq-lab
/path/to/40j-venv/bin/python audit.py --mutations > /tmp/41c-independent.json
cmp /tmp/41c-independent.json independent-replay.json
/path/to/40j-venv/bin/python campaign.py --check
```

The checked-in `qualification.json` is one captured actual run. `--check`
executes a new campaign and compares only its independently reconstructed
normalized outcomes against `independent-replay.json`; no raw timestamped
archive is overwritten in CI. Historical 40H/J/K/L files are unchanged and
pinned by the auditor. Temporary processes are stopped by the harness.

## Boundaries and subsequent phases

Local plain HTTP, restricted signed-note and SCRAPI-style profile, no public
service, independent physical/operator identity, production log/witness keys,
TLS configuration, hostile filesystem or distributed durability guarantee.
Declared strata are fixture assumptions. Candidate checkpoint evidence never
licenses external execution or Bitcoin settlement; 41D's actual sandboxed VCP
execution is a separate research gate. The 41B.2 final data replay and 40A
live collection remain separate. The retained v40 source and deployment are
untouched.

For 41E, keep the uniform threshold theorem and pending-journal safety as a
first mechanized track. A second track will map Chapter 6.3 of *Mathematical
Foundations of Information Containment and Continuity* (Definition 6.2,
Theorem 6.7 and Corollary 6.8) into the quarantine-exit/rotation model: certified
handoff readiness, uniquely determined successor representation, viability and
causal accessibility, then preparation-rank progress only under declared
availability/interruption assumptions. No finite rank is asserted for repeated
adversarial failures; receipt backfill remains independent of local recovery.

## Phase 41C.1 — Wire concurrency, absolute deadline and quorum hardening

The original 41C archive and normalized replay are retained unchanged. New
`hardening-qualification.json` captures a separate real loopback campaign;
`hardening-independent.json` is its independently reconstructed normalized
result. The campaign consumes the three original leaves and appends two
clearly synthetic test leaves to exercise witness growth (not new SCRAPI
registrations or inclusion receipts).

- Seven separate witness processes cosign size 3, then size 5. An explicitly
  opt-in test barrier pauses a valid size-4 request **after** consistency
  verification, while a valid size-5 request commits to disk. On release the
  older request loses the commit-time predecessor compare-and-swap, returning
  exactly HTTP 409, `text/x.tlog.size`, `5\n`, with no cosignature. No sleep
  ordering assumption is used. The synchronous check/sign/durable write is
  scoped to one writer process per state file; independent writers sharing a
  file are not qualified. A durability error terminates the daemon rather than
  continuing to sign with uncertain memory/disk state.
- Actual restart retains the exact signed size-5 checkpoint; stale old size
  returns 409, same-size signed fork and invalid proof return 422 without
  cosignatures. Two separate mutated-state startups (forged unsigned size and
  invalid retained cosignature) refuse readiness. This does not prove
  resistance to replacement by an older valid signed storage snapshot.
- Five real HTTP framing/extension mutations reject, including an extension
  signed by the trusted fixture log key (extensions are deliberately outside
  the restricted three-line profile). Five additional independent raw
  cosignature checks reject a same-witness cross-checkpoint splice, CRLF,
  trailing whitespace, a valid signature over noncanonical timestamp framing,
  and a valid signature with a timestamp exceeding the signed-note bound.
- New loopback-only hybrid votes bind the canonical round ID, budget,
  checkpoint, scenario and exact 40K configuration to both signatures. A
  common 1,500 ms monotonic deadline freezes the response set; separate
  bounded observers retain authenticated complete late replies. Delayed
  workers wait on explicit test barriers, released only after the decision
  is sealed. This is a laboratory timing trace, not trustworthy external
  time attestation or a network SLA. Socket observation continues after the
  cutoff solely for evidence, never to reopen admission.
- Count case: 4 timely, 2 late, q=5, HOLD_INSUFFICIENT_DISTINCT_VOTES. Targeted
  case: all seven configured available, a pair shares an eligible
  administrator root, C=2 and L=2 so C+2L=6<7. Five timely replies meet q=5,
  but their eligible blast-overlap independent set has size 4 rather than
  the required 5, yielding HOLD_INSUFFICIENT_DIVERSE_VOTES. Both complete
  late-arrival sets would qualify local evidence; neither changes the frozen
  HOLD. The independent auditor reconstructs both threshold and diversity
  calculations, validates all late signatures, rejects cross-round replay
  and eleven distinct archive mutations.

```sh
export AILEE_MLDSA_BIN=/absolute/path/to/ailee-phase40j-pq-lab
/path/to/40j-venv/bin/python hardening_audit.py --mutations > /tmp/41c1-independent.json
cmp /tmp/41c1-independent.json hardening-independent.json
/path/to/40j-venv/bin/python hardening_campaign.py --check
```

41D remains a separately authorized, supervised cross-repo experiment:
no receipt or witness qualification alone permits execution. Its native
WasmEdge worker must be reaped before success, preserve uncertain terminated
grants as terminal HOLD, and escalate unestablished containment or structural
integrity failures to governed quarantine. Carry append-only spent-grant
membership and terminal-HOLD finality into 41E, even across epoch rotation
and governed recovery. The present tests establish neither VCP execution
nor a general filesystem, multi-host or physical termination guarantee.
