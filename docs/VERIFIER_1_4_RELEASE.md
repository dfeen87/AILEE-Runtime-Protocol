# ailee-verify 1.4.0 — native offline v49 Bitcoin checkpoint evidence

## Scope

This additive standalone Rust verifier release extends the existing wire,
execution history, portable interchange, custody continuity, and Bitcoin
evidence capabilities with two closed-profile v49 regtest proof commands.
It does not upgrade deployed verifier binaries, change runtime 49.0.0,
alter its 1.2.0 live v48 or 1.3.0 offline v49 executable pins, modify frozen
specification or conformance vectors, or add dependencies.

### New commands

- `verify-bridge-anchor`: authenticate the legacy transaction ID, one-sibling
  Merkle proof, exact OP_RETURN PUSH32 commitment, regtest proof-of-work and
  linked headers, anchor height/hash and final header against an independent
  commitment and canonical tip digest. A caller-controlled confirmation floor
  of 3–16 determines whether inclusion is confirmation-qualified.
- `verify-bridge-pair-anchors`: verify both distinct commitments and
  transactions at the same independently pinned tip. Report conditional
  block inclusion order only when both satisfy the confirmation floor.

Bounded (24,576-byte attachment, 512-byte tip, 1–16 headers), closed canonical
JSON schemas reject mutations, duplicate/unknown keys, alternate networks
and publisher-selected policy. No network or persistent state writes occur.

The commands do not independently authenticate a bridge stage or paired
manifest, replay the heartbeat, or reconstruct/reconcile the observation
journal. Independent commitment pins must come from separately authenticated
bridge evidence. A stale attachment against a newly selected tip is rejected;
that rejection alone does not prove orphaning. Block order is not execution
order. Neither mainnet anchoring, finality, live freshness, independence,
physical execution time nor operational authority is established.

## Local qualification (2026-12-26)

| Gate | Result |
| --- | --- |
| Rust 1.93.1 locked debug tests | 63 passed |
| Rust 1.93.1 locked release tests | 63 passed |
| Frozen spec/v1 conformance, empty PATH | 43/43 |
| Native pair on retained actual Core regtest evidence | Original and replacement pair accepted; A survives, old B rejected |
| RustSec dependency audit | Passed (100 locked dependencies) |
| Runtime version metadata | 49.0.0 unchanged; YAML/TOML validated |
| Clean locked crate package and build | Passed (102 files) |
| Packaged-source native anchor CLI tests | 5/5 passed |

Five new CLI test groups cover valid pair and reversed labels, shallow
confirmation refusal of order, retained A and stale B at replacement tip,
same B transaction requalified, malformed independent pins, canonical
schema, and cryptographic mutations. Only public inclusion proofs and tips
from the disposable v49 lab are packaged. Hosted CI separately exercises
the candidate binary against a fresh actual Core pair while the released
v49 runtime remains pinned to its independently built 1.3.0 verifier.

## Installation

```sh
cargo install ailee-verify --version 1.4.0 --locked
ailee-verify --help
```

See [crate README](../sdk/ailee-verify/README.md) for all fifteen commands,
copy-ready public fixture examples, expected results, and trust boundaries.

## Hosted macOS network drain remediation

The first hosted candidate passed the fresh Core native anchor gate and all
six non-network workflows. macOS network qualification exposed a TLS listener
drain timeout (`ERR_OP_BUSY`), although the Ubuntu network gate passed.
Two deterministic regressions showed that the original shutdown thread
closed a socket and cleared its SSL state while a worker still owned I/O,
both during handshake and during a partial request body.

Shutdown now fences admission, interrupts the underlying TCP sockets
without changing their SSL state, and lets the I/O owner close its descriptor
under the lifecycle lock. Listener ownership, durable revocation, one-shot
permit expiry and existing drain/transaction deadlines remain unchanged.
The original failing test and both deterministic regressions passed locally.
Full network and hosted qualification remain required on the corrected head.
