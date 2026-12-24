# Phase 40G — Optional Ambient AI VCP interoperability laboratory

**Scope: OFFLINE_VCP_PROPOSAL_AND_LOCAL_DIGEST_REPLAY_ONLY.** No VCP
worker, API, API key, account, blockchain transaction, Internet task,
production configuration, or cloud write is involved.

## Source contracts and boundaries

The code review pins Ambient AI VCP main at
[3a194bb34ab5f3aa2e2a36e6d30b1ff919594047](https://github.com/dfeen87/Ambient-AI-VCP-System/tree/3a194bb34ab5f3aa2e2a36e6d30b1ff919594047).
The six source files and SHA-256 digests are in `upstream-source.json`.
The reviewed API's `TaskSubmission` supports `computation`; its
`TaskRequirements` includes node count, execution time, GPU and proof
requirements. The protected API path creates its own task UUID and reads
its own governance epoch before establishing the canonical task context;
it requires an explicitly trusted circuit verification key. Native
`MeshCoordinator::authorize_protected_task` additionally checks a hybrid
authorization against its TrustRegistry. The worker receipt and proof
verification are distinct operations.

40G maps a bounded receipt to **a candidate envelope**, not a valid API
submission. It intentionally lacks the independently established VCP
authorization context, trusted circuit/key, registered executable
workload and authenticated submitter. There is no HTTP client or
dispatcher. A target profile of `protected_hybrid_pq` is a required
future constraint, not an assertion of achieved PQ protection. The
local epoch is a separately supplied lab policy value, **not** a Bitcoin
height/epoch or the VCP coordinator's authorization epoch. The reference
work is a local hash recomputation only, never a worker result or proof.

The projection implements the restricted ASCII/integer subset of
VCP's `canonical_json_digest` (sorted compact UTF-8 JSON, no final LF,
SHA3-256). It is intentionally separate from 40F's SHA-256 over JSON
with final LF. Node.js independently reconstructs both digests and
the exact proposal/result bytes from the pinned 40F source inventory.
No actual Rust/API/worker execution is claimed; a future isolated
end-to-end qualification must exercise those components.

## Admission and failure behavior

- The local consumer supplies an independently selected trusted journal
  root and current local epoch/clock out of band. The full source snapshot
  is re-executed in a disposable 40F journal and compared byte-for-byte;
  the latest entry must be a local admitted receipt and the state not held.
- Proposal scope, policy and source receipt/root are bound to a fixed
  60-second half-open virtual time window. A new source root, source hold,
  changed epoch or expired proposal prevents admission.
- A separate local operator grant uses HMAC-SHA256 over explicit proposal,
  epoch, expiration, nonce and local-only operation. The published
  qualification key is a **public deterministic fixture**, not a real
  secret, signature, or identity proof. A new operator grant cannot override
  source or policy validation. No grant is suitable for VCP.
- The local SQLite admission transaction records a receipt at most once,
  even after reopening or changing the local epoch, and rejects reuse of
  the grant nonce across receipts. It verifies HMACs of retained rows
  before insertion. Trust the local database and operator context; a
  deleted/rolled-back database, compromised key, adversarial clock or
  anchor substitution is **not** prevented. This is a bounded single-host
  lab, not distributed exactly-once execution or a secure deployment.
- No fallback to classical, no arbitrary module, no connectivity task,
  no GPU, no dispatch, no settlement.

## Executed qualification

Frozen 40F genuine third-party report replay, evaluated historically at
each source receipt's original local completion instant:

| Observation | Outcome |
|---|---|
| Reported height 981454 | Local proposal and exact receipt recomputation |
| Reported height 981455 | Local proposal and exact receipt recomputation |
| Later unknown reported ancestry | Source hold; rejects new admission |
| Positive controls | 2 accepted |
| Negative admission mutations | 30 rejected, no admission count change |
| Independent evidence mutations | 10 rejected |
| Python socket creation attempts in qualification | 0 |
| Actual VCP tasks | None |

The 30 executed negative attempts include coherently rehashed payloads
with fresh fixture grants, profile downgrade, proof removal, fake authority,
incorrect digest, root and epoch, wrong key, exact expiration boundary,
source hold and semantic mutations, duplicate receipt after restart and
epoch rotation, nonce replay and persisted result mutation. The independent
Node oracle reconciles the mutation inventory and separately rejects
10 modified evidence records; these are distinct experiments, not pooled
success statistics. Exact evidence is in `qualification.json` and
`independent-replay.json`.

```sh
python3 qualify.py --check
node verify.mjs > /tmp/ailee-40g-independent.json
cmp /tmp/ailee-40g-independent.json independent-replay.json
```

40A's fixed observation campaign is untouched. A finite local pass
cannot establish Internet-scale distribution, producer authenticity,
mainnet validation, authenticated VCP execution or computational proof.
