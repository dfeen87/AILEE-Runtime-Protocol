# Phase 42F — Bounded Multi-Host Operational Pilot & Reproducible Evidence Pack

Phase 42F is the final qualification gate of the V42 federation arc prior to Phase 43 external adoption. It integrates Phases **41F** and **42A–42E** into a single low-cost, fixed-ceiling, three-window, two-epoch multi-host operational campaign producing a self-contained, content-addressed `pilot_bundle/`.

## Quick Reproduction

```bash
cd live-observer/research/phase42f
bash reproduce.sh
```

- `PHASE42F_TOPOLOGY=ci_isolated_netns` runs over two isolated Linux network namespaces (`ailee_host_a` `10.201.0.10/32` <-> `ailee_host_b` `10.202.0.20/32`) with kernel `nftables` silent `DROP` and `tc netem` (or in-netns L4 fallback).
- `PHASE42F_TOPOLOGY=local_unprivileged_wire_proxy` runs locally on macOS/Linux over a non-loopback NIC + external L4 proxy.
- Window 3 sends the ninth grant through the real issuer/executor path; the executor's durable admission transaction returns a signed `PILOT_CEILING_EXCEEDED` and records `spawn_count: 0` before worker spawn.
- `verify_phase42f_pilot.py --public-only` verifies a copy containing only `PILOT_MANIFEST.json` and `public_evidence_bundle/`, without reading the private audit bundle.

## Explicit Scope & Non-Claims

- **Two statically allowlisted hosts only (`$0.00` incremental cloud spend).**
- **Epistemic limits preserved:** RFC 9942 inclusion receipts prove inclusion under the stated log root only; signed dependency manifests and observable overlap signals support warnings only (`independence_proven: false` always).
- **Honest topology labeling:** `local_unprivileged_wire_proxy` and `ci_isolated_netns` never masquerade as `two_actual_hosts`.
- **No Phase 43 SDK, tag, release, or live 40A Worker/D1 changes.**
