# Phase 48F — integrated single-host smoke qualification

This smoke test combines the existing 48A–E.1 mechanisms without changing the
runtime. It is additional local evidence, **not** independent adversarial review
or the 48E.2 qualification matrix. The test uses generated disposable keys,
separate directories, and three in-process listeners bound to ephemeral loopback
ports. It never binds to a public or private-network interface. Producer-route
TCP destinations are explicitly mapped to loopback; original private IP SANs,
CA/SPKI and role pins are still verified on the real TLS streams. The first two local runs accelerated only scheduler waits. The current smoke
honors actual 30-second poll intervals to keep the custodian rate window and
scheduler on the same timebase on fast or noisy CI runners. No fake package
fetch, receipt, custodian, native replay or journal state is used.

## Reproduce

From the v48 checkout root, use the pinned SDK 1.1.0 and verifier 1.2.0 in
the locally provisioned environment; ensure the artifact paths are canonical
absolute paths. For the isolated qualification layout:

```sh
VENV="$(cd ../venv && pwd -P)"
export PATH="$VENV/bin:$HOME/.cargo/bin:$PATH"
export PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1
export AILEE_INTEROP_REQUIRE_HISTORY_TESTS=1
unset PYTHONPATH
export AILEE_VERIFY_BIN="$(command -v ailee-verify)"
python -B -m pytest -o addopts='' -q -s -p no:cacheprovider \
  pilots/network/tests/test_network_48f_smoke.py
```

The test generates all identities and ports and closes all listeners on exit.
It requires no real credentials, application account, public listener, Bitcoin
transaction, or externally reachable host.

## Integrated evidence

| Stage | Producer A | Producer B |
| --- | --- | --- |
| Execute, guarded witness signing, verify handoff, export, stage, mTLS pull, native replay | New, accepted event 1 | New, accepted event 1 |
| Same package delivered again | Duplicate, version remains 1 | Duplicate, version remains 1 |
| Publish extension, stop B's actual outbox listener | New, accepted event 2 | Refused, version remains 1 |
| Disable A; restart C listener (owner epoch increases); restart B outbox; reopen W's persisted client and scheduler | Disabled, stays at event 2 | New, accepted event 2 |
| Final custody-chain verification against W retained pin | Valid, signed and accepted 2 | Valid, signed and accepted 2 |

Two original accelerated-clock runs on the owner's Mac on 2026-12-26 passed
in 34.47s and 34.90s. A real-clock rerun passed in 124.87s after hosted Ubuntu
reported a blocked A extension with a truncated error. These wall-clock waits
remove an artificial scheduler/rate-window mismatch; they do not establish
the specific prior refusal code. The real-clock run recorded A custody
sequence 20, B sequence 23, new C owner epoch
2, and six/eight outbox connection attempts (the B count includes failed
connections during refusal). Fresh synthetic keys mean record digests differ
between valid runs. The prior 158-case network suite passed in one combined run;
this new case adds one separately run integrated smoke. Hosted Ubuntu passed
158/159 with the accelerated-clock smoke failing; hosted macOS passed 158/159
with the concurrent shutdown stress fixture returning fail-closed ERR_OP_BUSY.
The stress regression now explicitly checks lease retention and then complete
bounded drainage. No claim that a clean combined 159-test sweep has run yet.

## Native regression qualification

The v48 network workflow includes a separate Ubuntu native-regression job.
It builds the node and recovery probe, selects the exact two native-dependent
test IDs (including the integration-marked mempool test), and rejects missing,
duplicate, skipped, failed or errored JUnit cases. Dependency-light historical
jobs can still report missing-binary skips; the native job must actually pass
both tests. The original protected CI workflow and Phase 43 immutability gate
remain byte-identical to the base. Hosted results are pending.

## Nonclaims

A and B are independently *scoped* histories with independent cryptographic
pins, not independently administered real-world hosts. This test does not
demonstrate separate administrative/failure/restore domains, power-cut
durability, exact physical execution time, global non-equivocation or Bitcoin
settlement. 48E.2 remains blocked and an independent review of the local
candidate is still required.
