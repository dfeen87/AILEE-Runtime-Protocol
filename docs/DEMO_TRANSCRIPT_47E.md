# AILEE Runtime Protocol v47E — Verified Two-Direction Demo Transcript

This transcript records a local execution of `sh pilots/interchange/demo_47e.sh` on `macOS 26.7.4` (`arm64`), Python `3.13.13`, Node `v24.3.0`, and Rust `1.93.1` with an offline-locked installation of `ailee-verify 1.1.0`.

> **Don and DOT personal repeat**: run `sh pilots/interchange/demo_47e.sh` from the repository root (`feature/v47-interoperability`). It creates fresh ephemeral synthetic keys in a disposable temp directory, exercises both directions over TLS 1.3 mTLS + SPKI + bearer HTTPS with offline verification after each server shuts down, prints the scratch directory for inspection (discard afterward), and cleans up its temporary verifier install root on exit. Do not run with `python3 -O`.

## Verbatim Output (`exit 0`, duration `17s`)

```text
  Installing ailee-verify v1.1.0 (/Users/donfeeney/.gemini/antigravity/scratch/ailee-v47-interop/sdk/ailee-verify)
    Finished `release` profile [optimized] target(s) in 0.08s
  Installing /var/folders/kv/0t0sccnx5ld__qgcssnk9nxm0000gn/T/ailee-v47-verify.DEHPmRTK/bin/ailee-verify
   Installed package `ailee-verify v1.1.0 (/Users/donfeeney/.gemini/antigravity/scratch/ailee-v47-interop/sdk/ailee-verify)` (executable `ailee-verify`)
warning: be sure to add `/var/folders/kv/0t0sccnx5ld__qgcssnk9nxm0000gn/T/ailee-v47-verify.DEHPmRTK/bin` to your PATH to be able to run the installed binaries
Disposable synthetic demo directory: /var/folders/kv/0t0sccnx5ld__qgcssnk9nxm0000gn/T/ailee-v47-demo-17phaeu_
PASS: A -> B TLS 1.3 mTLS fetch and offline Rust replay (add/mul, 4103 B, local_execution_authorized=false)
PASS: duplicate delivery returned identical recorded verdict
PASS: B -> A TLS 1.3 mTLS fetch and offline Rust replay (mul/add, 4103 B, local_execution_authorized=false)
PASS: fork refused by retained peer (ERR_HISTORY_FORK) and witness (WITNESS_FORK); fresh peer reported unpinned
PASS: older valid prefix refused (ERR_HISTORY_ROLLBACK)
PASS: absent witness refused under local policy (ERR_INTERCHANGE_WITNESS_REQUIRED)
PASS: signed false mul output over valid mTLS refused by Rust replay (ERR_REPLAY_OUTPUT_MISMATCH)
PASS: substituted trust authority refused (ERR_INTERCHANGE_TRUST_MISMATCH)
PASS: cross-profile substitution refused (ERR_INTERCHANGE_PROFILE_MISMATCH)
Qualification boundary: synthetic single-host two-process demo only; no administrative independence, arbitrary Wasm, physical execution proof, exact time, global non-equivocation, or live Bitcoin finality claimed.
```

*(Earlier draft runs during script authoring failed on `WITNESS_ROLLBACK` because the fork had 1 event vs. Witness A's retained count 2, on `ERR_INTERCHANGE_WITNESS_REQUIRED` because `op_b` enforces `--require-witness` before fork checking, and on missing parent directories for `op_e`/`op_s`. All three were script bugs, fixed in `pilots/interchange/demo_47e.py` before the passing run above. The disposable synthetic demo directories were removed after inspection.)*

## What This Transcript Does and Does Not Establish

- **Establishes**: reproducible two-operator exchange (A → B and B → A) of bounded `add`/`mul` execution histories using separate `HOME`, `TMPDIR`, role keys, SQLite journals, persistent witnesses, peer stores, TLS 1.3 mTLS domains, and separately copied `ailee-verify 1.1.0` binaries, failing closed on fork, rollback, absent witness, signed false output, substituted trust, and cross-profile substitution.
- **Does not establish**: independently administered organizations, separate physical hosts, Don's personal repeat run (still required before release), hosted GitHub Actions CI, arbitrary Wasm, physical/historical execution proof, ZK proofs, exact wall-clock time, global non-equivocation, or live Bitcoin finality.
