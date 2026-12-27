# V51A operator-authorized handoff

**Live operation is blocked.** The only networked entry point creates a disposable,
loopback-only Core 30.2 regtest. It has no endpoint, wallet, destination, key,
pin, or transaction arguments. Existing observers retain read-only behavior.
No consensus, node settings, mining policy or published version changes.

## Review map

* `pilots/operations/authority.py` defines the operator trust boundary, one-shot
  permit, strict transaction profile, local fencing, submission and recovery.
* `pilots/operations/qualify_authority.py` is the opt-in lab and synthetic signer.
  Only the lab provisions a temporary wallet. Its narrow submission port uses
  getblockchaininfo, getblockhash, gettxout, getrawmempool, getrawtransaction,
  testmempoolaccept and sendrawtransaction through the existing scrubbed,
  pinned regtest harness. No caller chooses an RPC method.
* `pilots/operations/tests/test_authority.py` exercises adversarial requests and
  the actual command including an abrupt child process exit.

## Evidence and authority

1. V50D replays both pinned signed histories, custody chains, heartbeat and
   prior historical view. V50G saves and selects the exact simulated prefix
   using native snapshot CAS. The lab exercises V50I with a **synthetic** quote
   before explicit selection. Risk cannot lift either fee cap.
2. V50J binds that selection and signed V50F peer journals. The journals
   must reconcile without ambiguity or proof asymmetry. V50J's historical
   mainnet context is evidence inside the payload. Only the carrier targets
   regtest, bound separately by genesis, header window and active Core tip.
   The historical conflicting V50F fixture is a refusal case.
3. An operator provisions `Retained` and the node port outside the request
   boundary. The two request inputs to `Handoff.submit` are exact signed
   transaction hex and a closed canonical permit. The latter requires a
   domain-separated P-256 signature from a distinct operator key. No
   publisher pin, model, quote or observation authenticates a permit.
   The signed body binds the commitment, selection, scope, inventory pin,
   owner directories, role IDs, prevout and return script, txid, fee ceiling,
   policy and quote hashes, chain view, nonce, expiry and replacement terms.
4. V50E verifies canonical txid serialization and the zero-value commitment.
   The extra profile requires version 2, one confirmed legacy input, exactly
   one P2PKH change output returning to that input's script, fixed sequence,
   output order and zero locktime. No SegWit or arbitrary destinations.
   The adapter checks the actual Core prevout, script, sats and mempool
   acceptance, including actual vsize and fee. An authorized replacement
   needs the original in the mempool, its explicit opt-in, the identical
   funding context and commitment, a new nonce and signature, and higher
   absolute fee and rate. At most one replacement.
5. Local directory locks serialize native publication and handoff. Immutable
   exclusive files hold an independent attempt digest then the full signed
   request, intent and candidate **before** submission. A partial publication
   blocks further sends. A matching, timely response under the same tip and
   snapshot appends an acknowledgement. A missing response stays ambiguous.
   `reconcile()` may append an exact raw transaction sighting under a stable
   regtest tip. It never retries, retroactively acknowledges a late send, or
   enables replacement. Absence, including a missing transaction index, proves
   nothing. V50E inclusion/reorg evidence is replayed separately.

## Reproduce

Use the v50 workflow's Python 3.11 environment, Release clock build with
`-DAILEE_USE_RUST_PROVER=OFF -DBUILD_TESTS=ON`, offline verifier 1.3.0,
and independently checked Core 30.2 binaries on PATH. Export absolute paths
`BRIDGE_CLOCK`, `V50_CONTINUITY_CLOCK` (same binary), `BRIDGE_VERIFY` and the
independently retained hashes `BRIDGE_CLOCK_SHA256`, `BRIDGE_VERIFY_SHA256`,
`CORE_DAEMON_SHA256`, `CORE_CLI_SHA256`. Use private temporary directories.

```sh
umask 077
python -B -m pilots.operations.qualify_authority
python -B -m pilots.operations.qualify_authority --isolated-regtest
python -B -m pytest -o addopts='' -q -p no:cacheprovider pilots/operations/tests/test_authority.py
```

The initial 30 cases failed against the missing implementation. Extra red
tests caught truncated-journal replay, a late tip change and an initial
mempool conflict check. All 37 passed after fixes. A fresh run must reject
a damaged signature via Core, accept the original and a separately permitted
replacement, recover after process death, and independently replay qualified
commitment counts 0, 1, 1, 1. A separate v50E synthetic carrier is introduced
solely to test selective orphaning while the replacement remains qualified.
The lab removes local state on exit. Transaction IDs vary per run.

## Remaining trust assumptions

The lab controls both synthetic observer credentials on one node and models
operator separation locally. The wallet and operator use different keys.
There is no independent human approval ceremony, hardware key service, second
validating host, or server-enforced RPC credential separation here. Native
selection is simulated. Caller code in the operator process, the host clock,
binary pin provisioning and local storage are trusted. Directory locking and
the separate attempt digest cannot defeat joint rollback or malicious OS
access. RPC checks and a send cannot be atomic with chain changes. A timeout
can mean Core accepted a transaction. There is no power-loss qualification,
automatic retry, ledger rotation or selection retirement. These constraints
preclude live use. A separately authorized production design and independent
qualification are required before any actual mainnet operation.
