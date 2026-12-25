# Phase 42E — Public Evidence Graph (Opt-In Commitments, Coarse Windows & Warning-Only Dependency Analysis)

Phase 42E adds a default-closed, privacy-preserving **public evidence graph** exporter, a **dual-mode verifier** (`verify_public_graph` vs. `verify_authorized_opening`), and a **warning-only dependency overlap analyzer** on top of the Phase 42A–42D stack.

## Quick Reproduction

Prerequisites:
- Built `ailee-phase40j-pq-lab` (`AILEE_MLDSA_BIN`)
- Built `ailee_phase41d_worker` & `ailee_phase41d_auth` (`AILEE_41D_WORKER`, `AILEE_41D_AUTH`) from pinned `Ambient-AI-VCP-System` commit `3a194bb34ab5f3aa2e2a36e6d30b1ff919594047`
- Verified WasmEdge `0.13.5` library path (`AILEE_41D_WASMEDGE_LIB`)
- Python `cryptography==48.0.0` (`PYTHON_BIN`) and Node.js `>=20`

```bash
cd live-observer/research/phase42e
bash reproduce.sh
```

`reproduce.sh` verifies:
1. Standalone zero-import offline auditor (`verify_phase42e_archive.py --mutations`) rejecting **13 archive mutations**.
2. Public-only mode vs. selective & full authorized-opening modes via `dual_verifier.py` CLI.
3. Live 12-scenario deterministic fixture replay (`campaign.py --check`) matching `independent-replay.json`.
4. Live 12-scenario fresh-key + CSPRNG-salt campaign (`campaign.py --fresh`) audited cleanly by `verify_phase42e_archive.py --mutations`.

## Explicit Scope & Non-Claims

- **Randomized commitments hide private content in the public graph, but full verification of private workload content still requires authorized openings.** Public-only verification always emits `private_workload_verified: false`.
- **Coarse time windows and digest-ordered batching reduce—but do not eliminate—all traffic analysis or global-adversary correlation** (such as cross-window volume/timing patterns).
- **Signed dependency manifests and observable overlap signals support warnings only and NEVER prove operational, administrative, or physical independence** (`independence_proven: false` is enforced unconditionally across every code path).
- **Laboratory research artifact only:** No public internet deployment, no zero-knowledge SNARK/STARK proof system claimed, no Phase 42F pilot or Phase 43 SDK, and no changes to the live Cloudflare 40A Worker/D1 deployment.
