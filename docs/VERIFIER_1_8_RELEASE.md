# ailee-verify 1.8.0 — Interconnected web evidence and Ignite Beacon

This standalone Rust verifier release expands the evidence boundary to bounded
web observation, deterministic byte-profile replay, portable interchange,
pinned comparison graphs and signed CI report evidence. The runtime remains
51.0.0. Frozen Wire Spec v1, frozen conformance vectors, prior runtime
executables, custody operator pins and Bitcoin bridge pins are unchanged.
No mainnet spend, public graph deployment or modified Bitcoin consensus is
introduced by this release.

## Review and qualification map

| Phase | Source / evidence | Review focus |
| --- | --- | --- |
| A | `sdk/ailee-verify/src/evidence_query.rs` | SQL authorization, exact types and bounded output |
| B–C | `web_observation.rs`, `explorer.rs` | HTTPS bounds, immutable capture, independent pins, terminal safety |
| D–E | `web_compute.rs`, `web_compute/efficiency.rs` | Independent receipt replay, exact cache keys, synthetic paired work, meter arithmetic |
| F | `web_package.rs`, [wire profile](../sdk/ailee-verify/WEB_PACKAGE_V1.md) | Closed framing, independent package/body pins, optional exact Bitcoin proof |
| G | `web_graph.rs`, [graph profile](../sdk/ailee-verify/WEB_GRAPH_V1.md) | Independent endpoint replay, typed comparisons, dependency-local diagnostics |
| H | `ignite.rs`, `ignite_graph.rs`, [Beacon profile](../sdk/ailee-verify/IGNITE_V1.md) | Pinned ephemeral publisher, exact run context, immutable staging and finite predecessor link |

Baseline `6f8913a`; original A–E `bb2aa66`; pre-fix regressions
`b4117e3`, `f46eb2e`; corrective hardening `49e2a71`; portable package
`6241031`; graph `6f14dda`; Beacon `51d72af`; two-run connection
`2e5ce8b`. See the [adversarial review](VERIFIER_1_8_REVIEW.md) and
[research qualification](VERIFIER_1_8_RESEARCH.md) for underlying work.
The 17 reproduced A–E failures were corrected before F.

The new Ignite staging job is restricted to the intended repository, owner,
trusted main ref, matching workflow revision, successful prerequisite gates
and explicit push/schedule/manual events. It produces one attempt-specific
artifact and separate recipient pin; it does not publish a global graph.
The recipient must independently acquire that pin from the successful
workflow job and retain its context. A locally simulated publisher cannot
prove GitHub identity, historical physical execution, actual gate truth,
recency or administrative independence.

### Historical CI protection

The exact prior CI workflow Git blob
`013457914905a9e378daa7c2a38bd9112c48df5a` (also verified at v42.0.0)
may transition only to the additive Ignite blob
`466dec9ee382ec99d847ff73ee6991a05a4bd4fc`, both with regular-file mode
100644. Phase 44 additionally permits the exact Phase 43 gate update
`d36dbb61d1f7aab23e3fb77d656162138c1c0558` →
`07e479fd8645b87f333a22320667aa954d42721f`. No path-level exception
exists. All original protected paths remain subject to the same rejection
rules; rename detection is disabled so deleting or renaming a protected
path cannot hide its removal. Phase 44 now triggers on these workflow paths.

The actual Bash gate fragments were checked in an isolated disposable Git
repository: 18 cases passed. The exact additions passed both gates, while
altered Ignite/Phase 43 workflows, frozen paths, historical workflows, and
CI mode changes, deletions and renames were rejected as applicable.
CI publisher behavior on GitHub remains to be qualified by hosted runs;
the main-only job intentionally does not stage on PR refs.

## Local qualification

At `2e5ce8b`, independent local reruns passed all 179 tests in debug,
release and unpacked source crate, all 43 frozen conformance vectors,
package verification and runtime metadata consistency. The pinned
Rust 1.93.1 toolchain also passed all 179 debug tests before versioning.
Standalone offline graph/Beacon test processes clear PATH and use no
Python, Node, Bitcoin node, external database or network.

Reproduce from the root:

```sh
cd sdk/ailee-verify
cargo +1.93.1 test --locked
cargo +1.93.1 test --release --locked
cargo +1.93.1 run --release --locked -- conformance --conformance-dir ../../conformance/v1
cargo +1.93.1 package --locked
```

The synthetic D/E benchmark records are retained independently of the
release and show that duplicate-heavy or mixed workloads can reduce
recomputation, while unique requests do not benefit. Fixed FIFO can
outperform adaptive admission on repeated work. Adaptive selection remains
experimental; no calibrated physical power or node-latency improvement is
established. The optional energy assessor validates arithmetic on supplied
meter records and does not certify measurement provenance.

The web observation authenticates one live TLS peer within a restricted
profile; snapshot replay establishes exact content consistency, not
historical capture, truth, authorship or chronology. Graph edges report
specific endpoint comparisons and author-selected associations, not causal,
authority, transitive or publisher relationships. Bitcoin inclusion is
conditional on independent chain-view pins, not irreversible finality.
