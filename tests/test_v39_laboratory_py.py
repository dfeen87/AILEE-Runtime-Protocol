"""Phase 39F Cryptographic Failure & Resilience Laboratory Verification Tests."""

from __future__ import annotations

import json
from pathlib import Path

from scripts.run_phase39f_laboratory import LAB_BIN, run_all


def test_phase39f_laboratory_campaign_and_invariants(tmp_path: Path):
    assert LAB_BIN.exists(), f"Expected C++ lab binary at {LAB_BIN}"
    out_path = tmp_path / "phase39f_test_report.json"
    report = run_all(out_path)
    assert out_path.exists()

    # 1. Distinguish reset snapshots (Track A) from multi-epoch trajectories (Track B)
    snap_models = {m["model"]: m for m in report["track_a_reset_snapshots"]["models"]}
    traj_models = {m["model"]: m for m in report["track_b_multi_epoch_trajectories"]["models"]}
    assert report["track_a_reset_snapshots"]["evaluation_mode"] == "INDEPENDENT_RESET_SNAPSHOTS"
    assert report["track_b_multi_epoch_trajectories"]["evaluation_mode"] == "MULTI_EPOCH_SEEDED_TRAJECTORIES"

    # Real denominators verified
    for m in snap_models.values():
        assert m["adversarial_attempts"] == 12
        assert m["valid_attempts"] == 10
    for m in traj_models.values():
        assert m["adversarial_attempts"] > 0
        assert m["valid_attempts"] > 0

    # Strict security ordering & zero unmitigated bypass on context-bound structural regime
    assert snap_models["LEGACY_BOOLEAN"]["unauthorized_acceptances"] == 12
    assert snap_models["NOMINAL_DIVERSE_SHARED_DEP"]["unauthorized_acceptances"] >= 2
    assert snap_models["CONTEXT_BOUND_STRUCTURAL"]["unauthorized_acceptances"] == 0
    assert snap_models["NOMINAL_DIVERSE_SHARED_DEP"]["modeled_effective_cut"] == 1
    assert snap_models["CONTEXT_BOUND_STRUCTURAL"]["modeled_effective_cut"] >= 2

    # Preserved counterexamples & adverse findings must never be empty
    assert len(snap_models["LEGACY_BOOLEAN"]["preserved_counterexamples"]) > 0
    assert len(snap_models["NOMINAL_DIVERSE_SHARED_DEP"]["preserved_counterexamples"]) > 0
    assert len(snap_models["CONTEXT_BOUND_STRUCTURAL"]["preserved_counterexamples"]) > 0

    # Trajectory replay consistency & checkpoint reconciliation
    ctx_traj = traj_models["CONTEXT_BOUND_STRUCTURAL"]
    assert ctx_traj["unauthorized_acceptances"] == 0
    assert ctx_traj["replay_checks"] == 24
    assert ctx_traj["replay_matches"] == 24
    assert ctx_traj["reorg_events"] == 24
    assert ctx_traj["reorg_reconciled"] == 24

    # Track C bounded exhaustive verification: 0 mismatches
    oracle = report["track_c_bounded_exhaustive_oracle"]
    assert oracle["theorem_t3_exhaustive_grid_cases"] > 0
    assert oracle["theorem_t3_mismatches"] == 0
    assert oracle["hypergraph_oracle_instances"] == 120
    assert oracle["forward_vs_dual_disagreements"] == 0

    # Track D real hardware/software provenance & non-extrapolated regtest timing
    assert report["environment"]["cpu_model"]
    assert report["track_d_local_cpp_benchmarks"]["heartbeat_500_ticks"]["sample_count"] == 10
    regtest = report["track_d_isolated_regtest_campaign"]
    if regtest.get("executed"):
        assert regtest["mainnet_inference_permitted"] is False
        assert regtest["rpc_dual_clock_reconcile_latency"]["sample_count"] == 8
        assert regtest["controlled_reorg_reconcile_ms"] > 0
