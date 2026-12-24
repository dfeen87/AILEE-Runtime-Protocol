"""Phase 39D Structural Independence & Cross-Language Oracle Verification Tests."""

from __future__ import annotations

import itertools
import json
import subprocess
from pathlib import Path

from fastapi.testclient import TestClient

from api.main import app
from api.routers.v39_independence import (
    DependentComponentModel,
    IndependenceAnalyzeRequest,
    MathReductionModel,
    TrustRootModel,
    TrustStratumEnum,
    evaluate_request,
)

client = TestClient(app)


def test_theorems_and_conditions_endpoint():
    resp = client.get("/v39/independence/theorems")
    assert resp.status_code == 200
    body = resp.json()
    ids = {item["id"] for item in body["derived_conditions"]}
    assert {"AILEE-IND-T1", "AILEE-IND-T2", "AILEE-IND-T3", "AILEE-IND-T7", "AILEE-IND-C10"} <= ids


def test_shared_host_vs_independent_domains_and_recovery_collapse():
    # 1. Shared host collapse despite 5 distinct algorithms
    roots = [
        TrustRootModel(root_id="infra_shared_cloud", stratum=TrustStratumEnum.INFRASTRUCTURE),
        TrustRootModel(root_id="rec_admin_solo", stratum=TrustStratumEnum.RECOVERY_AUTHORITY),
    ] + [TrustRootModel(root_id=f"key_{i}", stratum=TrustStratumEnum.KEY_STORE) for i in range(5)]
    algs = ["ED25519", "SECP256K1", "ML-DSA-65", "BLS12-381", "RSA-PSS"]
    comps = [
        DependentComponentModel(
            component_id=f"signer_{i}",
            role="VALIDATOR",
            declared_algorithm=algs[i],
            direct_roots=[f"key_{i}", "infra_shared_cloud"],
        )
        for i in range(5)
    ] + [
        DependentComponentModel(
            component_id="rec_gate",
            role="RECOVERY_AUTHORITY",
            declared_algorithm="ED25519",
            direct_roots=["rec_admin_solo"],
        )
    ]
    signers = [f"signer_{i}" for i in range(5)]
    q3_targets = [list(c) for c in itertools.combinations(signers, 3)]

    resp = client.post(
        "/v39/independence/analyze",
        json=IndependenceAnalyzeRequest(
            scenario_name="shared_host_despite_5_algorithms",
            roots=roots,
            components=comps,
            normal_targets=q3_targets,
            recovery_targets=[["rec_gate"]],
            quorum_signers=signers,
            configured_quorum_q=3,
            adversary_root_budget=1,
        ).model_dump(),
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["oracles_agree"] is True
    assert body["distinct_algorithms"] == 5
    assert body["normal_min_cut"] == 1
    assert body["quorum_audit"]["algorithm_diversity_illusion"] is True
    assert body["independent_domains_verified"] is False


def test_cross_check_python_oracle_with_cpp_cli():
    repo_root = Path(__file__).resolve().parents[1]
    cli = repo_root / "build" / "ailee_independence_audit"
    if not cli.exists():
        raise AssertionError(f"Expected C++ independence CLI binary at {cli}")

    proc = subprocess.run([str(cli)], capture_output=True, text=True, check=True)
    cpp_report = json.loads(proc.stdout)
    scenarios = {s["scenario_name"]: s for s in cpp_report["scenarios"]}

    assert scenarios["shared_host_despite_5_algorithms"]["normal_min_cut"] == 1
    assert scenarios["shared_host_despite_5_algorithms"]["oracles_agree"] is True
    assert scenarios["common_recovery_authority_collapse"]["normal_min_cut"] == 3
    assert scenarios["common_recovery_authority_collapse"]["recovery_min_cut"] == 1
    assert scenarios["common_recovery_authority_collapse"]["effective_min_cut"] == 1
    assert scenarios["independent_domains_6node_q4_no_shared_roots"]["independent_domains_verified"] is True
    assert scenarios["independent_domains_6node_q4_no_shared_roots"]["effective_min_cut"] == 4
    assert scenarios["unknown_dependency_open_world"]["classification"] == "UNKNOWN_OR_NOT_ESTABLISHED"
    assert scenarios["unknown_dependency_open_world"]["unknown_augmented_lower_cut"] == 1

    # Also verify Python solver directly on unknown dependency open-world scenario matches C++ exactly.
    u_roots = [TrustRootModel(root_id=f"u_key_{i}", stratum=TrustStratumEnum.KEY_STORE) for i in range(5)]
    u_signers = [f"u_signer_{i}" for i in range(5)]
    u_comps = [
        DependentComponentModel(
            component_id=f"u_signer_{i}",
            direct_roots=[f"u_key_{i}"],
            has_unknown_dependencies=(i < 3),
        )
        for i in range(5)
    ]
    py_res = evaluate_request(
        IndependenceAnalyzeRequest(
            scenario_name="unknown_dependency_open_world",
            roots=u_roots,
            components=u_comps,
            normal_targets=[list(c) for c in itertools.combinations(u_signers, 3)],
            quorum_signers=u_signers,
            configured_quorum_q=3,
            adversary_root_budget=1,
        )
    )
    assert py_res["classification"] == scenarios["unknown_dependency_open_world"]["classification"]
    assert py_res["normal_min_cut"] == scenarios["unknown_dependency_open_world"]["normal_min_cut"]
    assert (
        py_res["unknown_augmented_lower_cut"]
        == scenarios["unknown_dependency_open_world"]["unknown_augmented_lower_cut"]
    )


def test_intransitive_math_reduction_and_honest_quorum_boundary_in_python():
    roots = [
        TrustRootModel(root_id="shor_break", stratum=TrustStratumEnum.CRYPTO_MATH),
        TrustRootModel(root_id="ec_secp256k1", stratum=TrustStratumEnum.CRYPTO_MATH),
        TrustRootModel(root_id="ed25519_curve", stratum=TrustStratumEnum.CRYPTO_MATH),
        TrustRootModel(root_id="r1", stratum=TrustStratumEnum.KEY_STORE),
        TrustRootModel(root_id="r2", stratum=TrustStratumEnum.INFRASTRUCTURE),
        TrustRootModel(root_id="r3", stratum=TrustStratumEnum.ADMINISTRATOR),
        TrustRootModel(root_id="r4", stratum=TrustStratumEnum.POLICY_CONTROL),
    ]
    comps = [
        DependentComponentModel(component_id="s0", declared_algorithm="SECP256K1", direct_roots=["r1", "r2", "ec_secp256k1"]),
        DependentComponentModel(component_id="s1", declared_algorithm="ED25519", direct_roots=["r2", "r3", "ed25519_curve"]),
        DependentComponentModel(component_id="s2", declared_algorithm="SECP256K1", direct_roots=["r3", "r4", "ec_secp256k1"]),
        DependentComponentModel(component_id="s3", declared_algorithm="ED25519", direct_roots=["ed25519_curve"], available=False),
    ]
    reds = [
        MathReductionModel(from_math_root="shor_break", to_math_root="ec_secp256k1"),
        MathReductionModel(from_math_root="shor_break", to_math_root="ed25519_curve"),
    ]
    signers = ["s0", "s1", "s2", "s3"]
    res = evaluate_request(
        IndependenceAnalyzeRequest(
            scenario_name="intransitive_math_collapse",
            roots=roots,
            components=comps,
            math_reductions=reds,
            normal_targets=[list(c) for c in itertools.combinations(signers, 3)],
            quorum_signers=signers,
            configured_quorum_q=3,
            adversary_root_budget=1,
        )
    )
    assert res["shared_dependency_intransitive"] is True
    assert res["normal_min_cut"] == 1
    assert res["min_witnesses"] == [["shor_break"]]
    assert res["quorum_audit"]["structural_satisfies_3c2f_lt_n"] is False

