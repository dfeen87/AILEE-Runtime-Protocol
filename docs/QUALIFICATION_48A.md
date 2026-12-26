# Phase 48A qualification plan

The [network contract](NETWORK_CONTRACT_V48.md) defines the gates.
**Three-host qualification is blocked.** This phase supplies local checks
and a procedure for later private-lab execution. It authorizes no deployment.
The topology checker neither starts services nor enforces the future runner's
policy. A result for a component applies only to that component.

## Evidence rules

Assign a run ID. For each case, edge, attempt and fault boundary keep a
private, ordered record with the following evidence.

* Record the full clean source SHA, SDK wheel and verifier versions and
  SHA-256s, OS, Python, Node, SQLite, filesystem and sync settings, configuration
  digest, approved generation, case ID, operator and scope (unit, simulated
  fault, real loopback, private hosts). Use only disposable synthetic data.
* Preserve redacted commands, return codes, stderr codes, monotonic durations,
  request counts, budgets before and after restart, fault trigger and proof
  it fired. Collect endpoint-side counts too. Distinguish response loss from
  absence of a request.
* Before and after each step retain package digest, pin and local policy hash,
  count, head, checkpoint bytes/digest, row version, decision hash, delivery,
  verdict axes and witness checkpoint. Record the external reference and
  intent, along with hashes of unchanged local trust and execution state
  where present. Inspect again after a clean process restart. Keep originals
  protected, index artifacts by SHA-256 and have the observing operator
  countersign the inventory outside the restore domain.
* Omit secrets, credential contents, raw inputs, bearer values, private
  paths and personal identifiers from reports. Store necessary raw evidence
  separately under access control. A digest of a key file is not proof of
  who can use it.

| Result | Rule |
| --- | --- |
| PASS | Preconditions and controls confirmed, intended fault observed, exact expected result and durable state demonstrated with linked evidence. Expected negative cases must fail at the intended layer |
| FAIL | Any violated invariant, including an unexpected accept, wrong rejection, silent skip of work, leaked secret, authority change, budget overrun, lost accepted state or false independence claim. Preserve failures even after reruns |
| BLOCKED | Missing prerequisite, skipped test, unimplemented control, inconclusive fault injection, unavailable independent reference or inadequate evidence. Record the missing item and rerun condition |

Report results per scope and edge. A failed mandatory case fails the run.
Otherwise any blocked mandatory case blocks the run. Pass only when all
mandatory cases pass on the same candidate with complete custody evidence.
Never count tests on a shared machine as a pass for independent hosts.

## Executable local controls

Run from the repository root in a dedicated Python 3.11 environment with
the repository test prerequisites, a non-editable SDK 1.1.0 wheel, Node
24 and the absolute installed 1.2.0 verifier. Use a fresh directory for
test outputs. Keep the wheel first on PATH. The v47 tests may open
temporary loopback listeners. The new tests need no listeners.

```sh
set -eu
unset PYTHONPATH
export AILEE_VERIFY_BIN="$(command -v ailee-verify)"
export AILEE_INTEROP_REQUIRE_HISTORY_TESTS=1
test "$("$AILEE_VERIFY_BIN" --version)" = "ailee-verify 1.2.0"
test "$(ailee-interop --version)" = "ailee-interop 1.1.0"
ailee-interop history --help
env -i PATH='' "$AILEE_VERIFY_BIN" conformance --conformance-dir conformance/v1
ailee-interop conformance --conformance-dir conformance/v1
python -B -m pilots.interchange.vectors
run_cases() {
    python -B -m pytest -o addopts='' -p no:cacheprovider -vv -ra --tb=short "$@"
}
run_cases pilots/network/tests
run_cases sdk/ailee-interop/tests
run_cases pilots/interchange/tests
run_cases pilots/execution_history/tests pilots/runtime_execution/tests
run_cases tests/test_metadata_check.py
cargo +1.93.1 test --locked --offline --manifest-path sdk/ailee-verify/Cargo.toml
bash scripts/check-metadata.sh
git diff --check 5bb81fa997e53ce11ec969912b7a082b14fec6de HEAD
```

The following selectors isolate local controls for the lab matrix. Run
each as `run_cases <path> -k '<expression>'` using the function above.
For the short filenames use the prefix `pilots/interchange/tests/`.

| Control | Path | Expression |
| --- | --- | --- |
| C1 | `pilots/network/tests` | `topology or continuity` |
| C2 | `test_interchange_offline.py` | `adversarial_authority or concurrent_imports or no_authority_escalation` |
| C3 | `test_qualification_47d.py` | `equivocating_peer or offline_recovery or two_isolated` |
| C4 | `test_vectors.py` | `semantic_and_positive` |
| C5 | `pilots/execution_history/tests/test_witness.py` | `witness` |
| C6 | `test_transport.py` | `auth_failures or framing_retries or bidirectional` |
| C7 | `test_storage_47g.py` | `commit_boundary or interrupted_stage or ambiguous_files or directory_sync or no_local_changes` |
| C8 | `test_lifecycle_47g.py` | `deadline or budget or cleanup` |
| C9 | `test_operations_47g.py` | `post_dispatch or registration_symmetry` |

## Private-lab prerequisites for a later phase

Fill this worksheet with independently checked references before testing.
Attach original attestations privately and use pseudonymous IDs in summaries.

| Node | Host evidence | Credential evidence | Control and recovery |
| --- | --- | --- | --- |
| A | Host/asset, physical parent, OS instance, private IP and failure domain | A role public keys, trust and policy hashes, history ID, server SPKI, both CA hashes, W client allowlist | A admin, privileged groups, key custodian, backup and restore operators |
| B | Same fields, checked against A and W | Independently generated B set, disjoint from A | B admin and control paths checked against A and W |
| W | Same fields, two separated service accounts and access checks | Two witness public keys and journal IDs, seal public ID, W client SPKIs and server pins | Witness and relying custodians, administration and restore rights, external reference custodian |

Verify actual placement using infrastructure inventory plus operator
attestations. Compare physical machines, VM or container parents, storage,
CA issuance, secret-manager access, privileged identities, shared root,
hypervisor/cloud control and backup access. Confirm possession through
observed authorized signing and mTLS exchanges. Record who approved pins
and who can replace them. Report distinct processes, OS instances, physical
hosts, keys, administrators and organizations as separate findings. Mark
each as evidenced, shared or unknown. Distinct IPs, names, UIDs or public
keys alone cannot establish separate control. Require three distinct hosts,
disjoint credentials and separate administrators for the independent lab
gate. Disclose W's combined duties and any common authority. Shared or
unknown effective control blocks the affected independence claim. External
third-party operation requires separate evidence.

Use two new catalog histories and independent signer directories at W.
Keep an unrelated local journal and registered local public trust as
isolation controls where applicable. Prepare two signed, witnessed prefixes
per producer, first add(17,25), then append mul(2,3) with distinct nonces.
Generate the second only after accepting the first. Label the resulting
packages A1, A2, B1, B2. Keep previous checkpoints before advancing.
Use fresh disposable domains per destructive scenario. Never modify a live
store or export a signing key to construct a negative case.

### Repeatable per-edge procedure

Run steps separately on their designated nodes/accounts. Use fresh private
paths and the local copies of public files. Substitute the approved scope
and pin values for each edge. Check each exit and returned digest before
continuing. Archive before/after observations per the evidence rules.
Use the [operator guide](OPERATOR_INTEROP_GUIDE.md) for producer setup with
`ailee-interop history`, moving the root offline. Do not use the generated
producer witness. Provision W's recipient store once with `init-recipient`,
then use `register-local` for every local trust domain, if any.

1. On W initialize each signer once with the producer's independently
   checked trust. Confirm its public key by a separate custody check.
   Run topology validation with both sets. The relying account pins each
   history once, separately from the signer.

```sh
python -B -m pilots.execution_history.witness init --directory "$SIGNER" \
  --trust "$TRUST" --trust-sha256 "$PIN"
ailee-interop history pin-peer --directory "$STORE" --trust "$TRUST" \
  --trust-sha256 "$PIN" --witness-key "$WKEY" --require-witness
```

2. On the producer run `operator-run` with `--bundle-out` only, using
   input hex `1100000019000000` for add and `0200000003000000` for mul.
   Move the bundle offline to W. On W set Bash array `prior=()` only at
   confirmed genesis. Thereafter use
   `prior=(--previous "$PREVIOUS" --previous-digest "$DIGEST")` against
   the corresponding external reference. Use the signing reference for
   preflight and the accepted reference for recipient checks. Use the
   domain-separated v46 checkpoint digest reported by the verifier.

```bash
env -i PATH='' "$AILEE_VERIFY_BIN" verify-operator-history --bundle "$BUNDLE" \
  --history-id "$HID" --trust "$TRUST" --trust-sha256 "$PIN" "${prior[@]}" \
  --checkpoint-out "$CHECKPOINT"
python -B -m pilots.execution_history.witness sign --directory "$SIGNER" \
  --trust "$TRUST" --trust-sha256 "$PIN" --witness-key "$WKEY" \
  --bundle "$BUNDLE" --out "$SIG"
```

3. Check the signing digest against the verified checkpoint, preserve the
   signed reference and return only the signature envelope offline. Export
   on the producer and hand only public package bytes to its staging account.

```sh
ailee-interop history export --trust "$TRUST" --trust-sha256 "$PIN" \
  --bundle "$BUNDLE" --witness "$SIG" --witness-key "$WKEY" --out "$PACKAGE"
ailee-interop history transport-stage --outbox-dir "$OUTBOX" --package "$PACKAGE"
```

4. For the later lab only, configure each private read-only 47C server
   per the [transport contract](INTERCHANGE_TRANSPORT_47C.md) with the
   exact private bind address, CA and client SPKI. Check CA file hashes
   locally. From W use the following single-attempt primitives within
   the approved schedule. Select `SHA` by the contract cursor. Check the
   received digest and preflight the pending head before import.

```bash
edge=(--endpoint "$ENDPOINT" --ca-cert "$CA" --server-spki-sha256 "$SPKI"
      --client-cert "$CERT" --client-key "$KEY_FILE"
      --connect-timeout 5 --read-timeout 5 --max-retries 0)
ailee-interop history transport-index-https "${edge[@]}"
ailee-interop history transport-fetch-https "${edge[@]}" --package-sha256 "$SHA" --out "$IN"
env -i PATH='' "$AILEE_VERIFY_BIN" verify-history-interchange --package "$IN" \
  --history-id "$HID" --trust "$TRUST" --trust-sha256 "$PIN" \
  --witness-key "$WKEY" "${prior[@]}"
peer=(--directory "$STORE" --history-id "$HID" --peer-trust-sha256 "$PIN")
ailee-interop history inspect "${peer[@]}"
ailee-interop history import "${peer[@]}" --package "$IN" --verifier-bin "$AILEE_VERIFY_BIN"
ailee-interop history inspect "${peer[@]}"
```

Native preflight is stateless. Only successful import plus external
reconciliation completes acceptance. Run each negative probe
in isolation and capture its expected nonzero exit. Never treat a failure
of a setup command as the expected refusal.

## Mandatory private-lab matrix

Repeat with producer roles reversed. Collect the common evidence above
for **every** row. On any refusal expect no new accepted state, no success
acknowledgement and no local execution or trust change. Record legitimate
concurrent winners separately. Controls C1–C9 exercise components only.
All rows remain BLOCKED for the independent run pending the custody gate.
Rows depending on fencing, scheduling or external recovery also require
those implementations and fault controls.

| Case and local control | Action and required observations for PASS |
| --- | --- |
| 01 Enrollment and isolation (C1, C2, C9) | Validate a disabled pair. Try duplicate identities, overlapping local roles in both registration orders, an unpinned peer and missing witness policy. Require configuration refusal or the specific pin/unknown-peer error. Show zero GETs while disabled, then authorize both. Verify A1 and B1 advance only their own rows from 0 to 1, replay 42, no change to execution, API authority or registered trust. |
| 02 Continuity and conflict (C1, C2) | Import A1 twice, then A2, then A1. Require new, duplicate with identical decision and verdict, extension with replay 6, then `ERR_HISTORY_ROLLBACK`. Versions 1, 1, 2, 2. Re-export A2 with the same witness and a structurally valid extra synthetic unpinned anchor as in C1. Require `ERR_INTERCHANGE_CONFLICT` and hold. Removing the required witness instead must fail earlier with `ERR_INTERCHANGE_WITNESS_REQUIRED`. |
| 03 Public-key substitution (C1, C2, C6) | Keep the same history ID and substitute a second producer public trust file under the original digest, then serve its separately valid package over valid TLS. Require trust mismatch. Separately sign the original bundle with a different test witness. Require `ERR_SIGNATURE_INVALID`. Substitute a CA-valid wrong server SPKI, then a non-allowlisted client. Require TLS refusal before HTTP on the first, authorization denial on the second, no import or retry. Record original fingerprints and first valid controls. |
| 04 Valid malicious fork (C2, C3) | At A1 use a second disposable producer journal under the same roles to issue the same nonce with different operands and valid output. Prove standalone success on a fresh unwitnessed control and `ERR_HISTORY_FORK` with retained A1. Persistent signer must refuse with `WITNESS_FORK` and no output. For a separately simulated compromised witness use C2's fully signed alternate branch. Require retained rejection even with matching witness. Distinguish this from a missing-witness rejection. |
| 05 Signed false output (C4, C5, C6) | Use the isolated `signed-false-witnessed` vector and its own public test pins, or reproduce C5's re-signed bad result under disposable keys. Demonstrate valid signatures and the raw witness's lack of replay. Require `ERR_REPLAY_OUTPUT_MISMATCH` in native verification and import on a fresh test store. The normal pre-sign replay must refuse before W advances. |
| 06 Whole-store rollback (C1, C5) | Save a quiescent copy of the entire recipient directory at A1. Advance to A2, preserve the external reference and reopen the A1 copy including seal. Observe the v47 duplicate negative control and native rollback against external A2. In the guarded run restore scheduler and enrollment too, then repeat with witness key and journal also rolled back. Require a stop before any GET, signature or accept. Restore verified state through A2 and show only A2 duplicates. Withhold the external record and require a continued stop. |
| 07 Witness outage (C3, C5) | After A1 stop the A signer, present unsigned A2 and an A2 carrying A1's signature separately. No advance or local replacement witness. Expect missing or mismatched witness. Continue B independently. Restore the original signer and journal, sign the exact pending A2 and advance once. Repeat with a damaged witness DB and require a hold until verified recovery. |
| 08 Partition (C3, C6) | Disconnect only W's A lab route after staging A2. Verify counts, deadlines, pending digest if known and unchanged A1 checkpoint while B2 succeeds. Heal first before exhaustion and then in a separate run after suspension. Require bounded catch-up to A2 and explicit operator resumption after suspension. No inferred suffix or reset. |
| 09 Lost acknowledgement (C5, C7) | Drop a GET response, then separately interrupt witness output after commit and recipient reporting immediately after CAS. Show bounded same-digest retrieval, deterministic same-head witness retry and one accepted decision. Reconcile the external intent, exact duplicate and unchanged row version after restart. No acknowledgement endpoint. |
| 10 Interrupted publication (C7, C9) | Interrupt after dispatch, then independently before and after the staging link using C7 exit points 73/74. Retry identical nonce and inputs with fresh outputs. Readers must leave residue untouched. Same-source writer recovery must leave one correct singly linked file. Partial or unknown files and injected directory I/O failures must never report durable success. |
| 11 Retry limits (C6, C8) | At `max_retries=3` inject three 503s then success per GET. Count four attempts each, waits 1/2/3 s, at most eight total per peer. Repeat with 429, dropped connections, zero retries and a forced 150 s cutoff. Restart after a reserved attempt and during backoff. Require no refunded attempts or catch-up burst. Three exhausted rounds suspend. TLS, redirect, bad hash and malformed body get one attempt only. |
| 12 Durable recovery and races (C2, C7, C8) | Exit before and after SQLite commit (C7 exits 71/72). Reopen and inspect before retry. Require old/new state respectively and one final version advance. Race two imports and verify bounded CAS, no conflicting winners. Interrupt before and after external completion, test missing/corrupt files, sync failure and exhausted quota. Require reconciliation or explicit hold, never fresh initialization. |
| 13 Disable and rotation (C1, C6, C9) | Pause a fetched package before admission, disable, restart and release the old work. Require zero late commits or further polls. Replay an old enabled configuration and require refusal. Reauthorize at a higher generation. Rotate transport only, test old denial and identical evidence state. Rotate witness/evidence to a fresh history and pin. Require no cross-domain continuation or erased prior decision. |
| 14 Index and run bounds (C6, C8) | Offer 64 entries including stale packages, repeat hashes and reorder hints. Verify one selection per round and eventual static coverage. Try 65 entries, overlong payloads and a digest mismatch. Require bounded refusal. Record worker high-water marks, no discovery or redirects, no extra polls after 128 rounds per peer including across restarts. |

A local process exit or injected I/O error cannot establish real power-loss
durability. Report hardware failure tests separately. Do not extrapolate
these results to public operation, throughput, global history completeness,
production authority or independent third-party adoption.
