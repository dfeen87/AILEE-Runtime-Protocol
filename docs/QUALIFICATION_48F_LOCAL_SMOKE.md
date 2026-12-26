# Phase 48F — integrated single-host smoke qualification

This smoke test combines the existing 48A–E.1 mechanisms without changing the
runtime. It is additional local evidence, **not** independent adversarial review
or the 48E.2 qualification matrix. The test uses generated disposable keys,
separate directories, and three in-process listeners bound to ephemeral loopback
ports. It never binds to a public or private-network interface. Producer-route
TCP destinations are explicitly mapped to loopback; original private IP SANs,
CA/SPKI and role pins are still verified on the real TLS streams. Scheduler wait
intervals alone are accelerated with the existing test clock; no fake package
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

Two runs on the owner's Mac on 2026-12-26 passed in 34.47s and 34.90s.
The second run recorded A custody sequence 20, B sequence 23, new C owner epoch
2, and six/eight outbox connection attempts (the B count includes failed
connections during refusal). Fresh synthetic keys mean record digests differ
between valid runs. The prior 158-case network suite passed in one combined run;
this new case adds one separately run integrated smoke. No claim that a clean
combined 159-test sweep has run yet.

## Nonclaims

A and B are independently *scoped* histories with independent cryptographic
pins, not independently administered real-world hosts. This test does not
demonstrate separate administrative/failure/restore domains, power-cut
durability, exact physical execution time, global non-equivocation or Bitcoin
settlement. 48E.2 remains blocked and an independent review of the local
candidate is still required.
