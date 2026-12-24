# Phase 41D — Restricted native cross-repository VCP execution

**Scope: RESTRICTED_LOCAL_PINNED_VCP_EXECUTION_ONLY.** The actual native
Ambient AI VCP v4 Rust/WasmEdge execution engine and its native
trust-governance library are compiled from the immutable upstream commit
[3a194bb34ab5f3aa2e2a36e6d30b1ff919594047](https://github.com/dfeen87/Ambient-AI-VCP-System/tree/3a194bb34ab5f3aa2e2a36e6d30b1ff919594047).
The two local Rust example overlays call real upstream library functions;
upstream tracked files and Cargo.lock are not changed. A separate local
Python adapter listens on an ephemeral loopback socket; an AILEE client
submits signed grants and independently verifies outcomes. This is **not**
the production database-backed VCP API, multi-host scheduler, Groth16
verification pipeline or arbitrary third-party workload sandbox.

## Authority and dual cryptographic profiles

The independent 41B.1 historical source gate re-verifies all twelve rows
and the exact frozen bundle. Its local eligible row 10 is a prerequisite
for a **new explicit public-fixture authorization** scoped solely to these
pinned local test modules. Rows 11 (structural HOLD) and 12 (upstream HOLD)
remain held even with syntactically valid dual-profile signed grants.
41C.1's normalized evidence is pinned separately; none of its receipts or
votes conveys authority. No current live Bitcoin observation or public
infrastructure participates, and all external execution, public service,
settlement and production-identity flags remain false.

The bounded JSON payload is canonical sorted compact UTF-8 with final LF,
as in the existing 40J profile. The adapter hashes its exact received bytes,
not a reserialized substitute:

- grant digest = SHA-256(ASCII `ailee-vcp-grant-v1` || NUL || raw grant bytes).
- ordered paired COSE digest = SHA-256(ASCII `ailee-vcp-cose-pair-v1` || NUL ||
  u32be(Ed envelope length) || Ed envelope || u32be(PQ envelope length) || PQ envelope).
- AILEE signs the exact body under two COSE_Sign1 envelopes, Ed25519 and
  pure ML-DSA-65, empty FIPS 204 context. VCP's native operator confirms both
  digests in its native length-prefixed envelope using `ambient-vcp-v4-hybrid-auth`.
  VCP's native executor signs the distinct outcome receipt in that native
  profile; key material for issuer, continuity signer, operator and executor
  is independently decoded and pairwise disjoint in both algorithms.
- The VCP JSON enum value `hybrid_ed25519_ml_dsa65` maps to the exact native
  signed tag `hybrid_ed25519_mldsa65`; the independent verifier implements this
  explicit distinction. Native framing is little-endian u32 length prefixes
  and little-endian u64 scalar metadata, not COSE.
- AILEE records the exact issued grant and pending state before dispatch,
  then verifies the VCP receipt against that record and signs a linked
  external-execution-evidence event. This is a separate **typed continuity
  extension** rooted at the frozen 40L publication head; old immutable 40L
  records are not rewritten. Independent archive replay checks both profiles,
  raw-role distinctness, shared context and outcome semantics separately.
  Authenticated receipts do not constitute physical execution attestation.

## Supervised native worker

Only three pinned, import-free integer WASM fixtures are allowed: add,
unreachable trap, and spin. There are no WASI preopens, host imports, floating
point, files or networking in the guest. The worker uses upstream WasmEdge
0.13.5 with a 1 MiB memory limit and explicit cost ceilings. A private per-grant
scratch directory retains read-only input bytes; this is not a general OS
sandbox for arbitrary malicious native code. The executable hash, upstream
commit and binary identity are recorded per run, not asserted to be equal
across platforms. The supervisor scrubs ambient environment except the
explicit verified runtime-library path and fixed allowed-root setting.

The durable spent intent precedes spawn. The owned child has its own process
session/group and blocks on a stdin GO byte. The supervisor records the
kernel process identity (Darwin start timestamp or Linux kernel start ticks
and boot ID) and the exact intent digest, fsyncs, then sends GO. A dedicated
child watchdog invokes the immediate OS exit path on EOF, error or unwanted
bytes. The real Rust worker writes a bounded atomic result file; stdout/stderr
remain diagnostic only. A distinct owned supervisor thread monitors the
absolute monotonic deadline regardless of HTTP disconnection. A success
requires clean exit, reaping, absent process group and validated complete
output. A confirmed SIGKILL/reap records failure without trusting partial
bytes or claiming exact gas cost. The fixture's stdout/stderr are not a
general untrusted-output quota guarantee.

An observed supervisor death cannot yield a new success or a second run.
Recovery uses recorded identity exclusively as a read-only probe. A missing
armed record means no GO; a matching/inconclusive process escalates to
quarantine (never signal a recovered PID). An original process confirmed gone
yields signed indeterminate termination, without fabricating the child's
wait status. Both confirmed contained crashes consume their grant permanently;
another independent grant can execute. A matching-live-process control is
explicitly a synthetic armed-journal injection using an actual harmless
owned process, not a claim that the liveness watcher failed. Corrupt journal
bytes trigger a separate quarantine control. Runtime recovery-authority exit
and rotation across the combined 41A/41D stores, arbitrary storage rollback,
physical power loss, and arbitrary native process-tree or host filesystem
containment remain unqualified.

## Actual macOS campaign

- Eight distinct spent grants: four verified successes, two verified
  execution failures (native trap and confirmed hard-deadline SIGKILL),
  two indeterminate terminal HOLDs (supervisor SIGKILL before arm/GO and
  during an observed active native execution). Three independent add
  runs including after crash return 42 as identical four bytes with observed
  WasmEdge cost 4; the response-loss add is another success.
- Seven pre-dispatch denials: module mutation, stripped COSE PQ,
  stripped native PQ, native length-prefix-field shift, expired grant,
  structural HOLD and upstream HOLD. Replay after restart and a newly
  signed different grant reusing a spent ID also deny.
- Real socket drop **after** receipt durability; lookup retrieves the
  original exact signed bytes with no new worker. Actual supervisor kill
  tests retain both original process identities and read-only gone probes;
  the new supervisor cannot reap a reparented process and reports uncertainty.
- Eleven signed AILEE continuity events including three rejected receipt
  controls (valid-signatures broken binding, wrong native role and fully
  signed dishonest success timing). The independent split-verdict for the
  valid-signatures broken-binding splice is [true, true, true, false].
- Both FIPS 204 wrong-context probes and native length-prefix framing
  verification fail closed. Actual matching process remains alive and
  untouched while recovery quarantines; corrupt journal quarantine also holds.
- The archive is one actual capture, not deterministic timestamps, PIDs,
  executable hashes or elapsed times. Normalized outcomes are replayed.

`macos-native-preflight.json` and
`macos-upstream-native-timeout-excerpt.txt` document the initial observed
upstream limitation separately: the native suite's async timeout returned
while one worker remained active; the direct rerun required an external
SIGKILL, and no assertion of successful upstream macOS runtime qualification
is made. The subsequent isolated supervised process preflight recovered
deterministically. Native trust-governance tests passed 11/11. The hosted
Linux campaign must qualify its own actual signals/process behavior;
macOS records are not substituted for Linux observations.

## Reproduce

Use the locked Phase 40J helper and Python environment. Check out the pinned
upstream VCP separately; install verified WasmEdge 0.13.5 SDK for the host
and set its include/library paths. With absolute paths:

```sh
bash build_native.sh /path/to/pinned-vcp /path/to/native-target
export AILEE_MLDSA_BIN=/path/to/ailee-phase40j-pq-lab
export AILEE_41D_WORKER=/path/to/native-target/debug/examples/ailee_phase41d_worker
export AILEE_41D_AUTH=/path/to/native-target/debug/examples/ailee_phase41d_auth
export AILEE_41D_WASMEDGE_LIB=/path/to/verified/wasmedge/lib
/path/to/40j-venv/bin/python audit.py --mutations > /tmp/41d-independent.json
cmp /tmp/41d-independent.json independent-replay.json
/path/to/40j-venv/bin/python campaign.py --check
```

The output's external-execution-authorized flag refers to production/external
authority and stays false. The deliberately authorized bounded local executions
are separately counted, and nothing connects to public services or brokerage,
wallets, live 40A data collection, or deployed observatories. No production
coordinator modification, new external node or deploy is performed.
