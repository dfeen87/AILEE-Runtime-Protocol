# AILEE Verify 2.9.1 — Reproducible source packaging

- Declare the qualified Rust 1.93.1 compiler as the conservative support floor for the standalone crate; existing publishing CI already selects 1.93.1. Preserve the independently versioned Runtime toolchain and historical CI pins. A lower practical minimum remains untested.
- Include the MIT license in the source crate and correct the repository's Python license classifier.
- Clarify source installation, rustup PATH precedence, companion requirements and rollback. Add a linked README table of contents.
- Preserve verifier Rust sources, dependency selection, the five native verification drivers, Wire Spec v1, historical reports, the 2.9.0 Ready kits and their paired 2.6.0 engine.

**Prior private qualification:** 363 native and 62 companion tests per tested platform, 43 frozen conformance decisions, 140 distinct synthetic signed receipt replays and 72 archived exports with the pinned generator. A separate Mac rerun reproduced the staged source crate byte-for-byte and repeated all native and companion tests, offline replay and five-driver checks. These were one physical Apple Silicon Mac and a local Ubuntu ARM64 VM, not separately administered systems. The exact release package incorporates version metadata and documentation after those tests and is qualified through hosted CI.

**Scope:** source crate only; no new downloadable binary, independent operator qualification, public dispatch, live Bitcoin synchronization, actual Bitcoin payments or new governance enforcement. Runtime 51.0.0 and MIT licensing are retained.
