#include "ailee/independence/IndependenceOracle.hpp"
#include "ailee/independence/TrustGraph.hpp"
#include <gtest/gtest.h>
#include <string>
#include <vector>

using namespace ailee::independence;

TEST(V39IndependenceTest, SharedDependencyIsExplicitlyIntransitiveAndNotEquivalenceClass) {
    TrustDependencyHypergraph g;
    ASSERT_TRUE(g.add_root({"r1", TrustStratum::KEY_STORE}));
    ASSERT_TRUE(g.add_root({"r2", TrustStratum::INFRASTRUCTURE}));
    ASSERT_TRUE(g.add_root({"r3", TrustStratum::ADMINISTRATOR}));
    ASSERT_TRUE(g.add_root({"r4", TrustStratum::POLICY_CONTROL}));

    ASSERT_TRUE(g.add_component({"c1", "VALIDATOR", "ED25519", {"r1", "r2"}}));
    ASSERT_TRUE(g.add_component({"c2", "VALIDATOR", "ED25519", {"r2", "r3"}}));
    ASSERT_TRUE(g.add_component({"c3", "VALIDATOR", "ED25519", {"r3", "r4"}}));

    EXPECT_TRUE(g.shared_dependency_is_intransitive());
    // Blast radius of r2 hits {c1, c2} but NOT c3; blast radius of r1 hits only {c1}.
    EXPECT_EQ(g.blast_radius("r2").size(), 2u);
    EXPECT_EQ(g.blast_radius("r2").count("c3"), 0u);
}

TEST(V39IndependenceTest, NominalCryptoDiversityCollapsesUnderSharedHostKeyCustodyOrAdmin) {
    // 5 signers with 5 distinct signature algorithms yet sharing 1 infrastructure cloud control plane.
    TrustDependencyHypergraph g;
    ASSERT_TRUE(g.add_root({"infra_shared_cloud", TrustStratum::INFRASTRUCTURE}));
    ASSERT_TRUE(g.add_root({"custody_shared_hsm", TrustStratum::KEY_STORE}));

    const std::vector<std::string> algs = {"ED25519", "SECP256K1", "ML-DSA-65", "BLS12-381", "SLH-DSA"};
    std::vector<std::string> signers;
    for (int i = 0; i < 5; ++i) {
        const auto kid = "k" + std::to_string(i);
        ASSERT_TRUE(g.add_root({kid, TrustStratum::SIGNING_SYSTEM}));
        const auto sid = "s" + std::to_string(i);
        std::set<std::string> deps = {kid, "infra_shared_cloud"};
        if (i < 3) deps.insert("custody_shared_hsm");
        ASSERT_TRUE(g.add_component({sid, "VALIDATOR", algs[i], deps}));
        signers.push_back(sid);
    }

    auto res = IndependenceOracle::evaluate_architecture(
        "diverse_crypto_shared_infra",
        g,
        IndependenceOracle::build_threshold_target_family("q3_of_5", signers, 3),
        TargetFamily{},
        signers,
        3,
        1
    );

    EXPECT_TRUE(res.oracles_agree);
    EXPECT_EQ(res.nominal_signers, 5u);
    EXPECT_EQ(res.distinct_algorithms, 5u);
    EXPECT_EQ(res.normal_min_cut, 1u);
    EXPECT_TRUE(res.quorum_audit.algorithm_diversity_illusion);
    EXPECT_FALSE(res.independent_domains_verified);
}

TEST(V39IndependenceTest, CommonRecoveryAuthorityCollapsesEffectiveCutEvenWithIndependentSigners) {
    TrustDependencyHypergraph g;
    std::vector<std::string> signers;
    for (int i = 0; i < 5; ++i) {
        const auto key = "iso_k" + std::to_string(i);
        const auto host = "iso_h" + std::to_string(i);
        ASSERT_TRUE(g.add_root({key, TrustStratum::KEY_STORE}));
        ASSERT_TRUE(g.add_root({host, TrustStratum::INFRASTRUCTURE}));
        const auto sid = "s" + std::to_string(i);
        ASSERT_TRUE(g.add_component({sid, "VALIDATOR", "ED25519", {key, host}}));
        signers.push_back(sid);
    }
    ASSERT_TRUE(g.add_root({"common_recovery_admin", TrustStratum::RECOVERY_AUTHORITY}));
    ASSERT_TRUE(g.add_component({"rec_bypass", "RECOVERY_AUTHORITY", "ED25519", {"common_recovery_admin"}}));

    auto res = IndependenceOracle::evaluate_architecture(
        "common_recovery_cut_collapse",
        g,
        IndependenceOracle::build_threshold_target_family("norm_3_of_5", signers, 3),
        TargetFamily{"recovery_route", {{"rec_bypass"}}},
        signers,
        3,
        1
    );

    EXPECT_TRUE(res.oracles_agree);
    EXPECT_EQ(res.normal_min_cut, 3u);
    EXPECT_EQ(res.recovery_min_cut, 1u);
    EXPECT_EQ(res.effective_min_cut, 1u);
    EXPECT_FALSE(res.independent_domains_verified);
}

TEST(V39IndependenceTest, IndependentDomainsAndTheoremT3HonestQuorumIntersection) {
    // n=6, c_struct=1, f=1 -> 3(1)+2(1)=5 < 6, optimal q* = 6-1-1 = 4 satisfies exclusion, liveness, intersection.
    TrustDependencyHypergraph g;
    std::vector<std::string> signers;
    std::vector<std::string> rec_signers;
    for (int i = 0; i < 6; ++i) {
        const auto adm = "adm" + std::to_string(i);
        const auto key = "key" + std::to_string(i);
        const auto host = "host" + std::to_string(i);
        ASSERT_TRUE(g.add_root({adm, TrustStratum::ADMINISTRATOR}));
        ASSERT_TRUE(g.add_root({key, TrustStratum::KEY_STORE}));
        ASSERT_TRUE(g.add_root({host, TrustStratum::INFRASTRUCTURE}));
        const auto sid = "v" + std::to_string(i);
        DependentComponent comp{sid, "VALIDATOR", (i % 2 == 0) ? "ED25519" : "SECP256K1", {adm, key, host}};
        comp.available = (i != 5); // v5 unavailable => f = 1
        ASSERT_TRUE(g.add_component(comp));
        signers.push_back(sid);
    }
    for (int i = 0; i < 4; ++i) {
        const auto rk = "rk" + std::to_string(i);
        ASSERT_TRUE(g.add_root({rk, TrustStratum::RECOVERY_AUTHORITY}));
        const auto rc = "r" + std::to_string(i);
        ASSERT_TRUE(g.add_component({rc, "RECOVERY_AUTHORITY", "ED25519", {rk}}));
        rec_signers.push_back(rc);
    }

    auto res = IndependenceOracle::evaluate_architecture(
        "independent_6node_q4_f1",
        g,
        IndependenceOracle::build_threshold_target_family("q4_of_6", signers, 4),
        IndependenceOracle::build_threshold_target_family("rec4_of_4", rec_signers, 4),
        signers,
        4,
        1
    );

    EXPECT_TRUE(res.oracles_agree);
    EXPECT_EQ(res.normal_min_cut, 4u);
    EXPECT_EQ(res.recovery_min_cut, 4u);
    EXPECT_EQ(res.effective_min_cut, 4u);
    EXPECT_TRUE(res.quorum_audit.structural_satisfies_3c2f_lt_n);
    EXPECT_TRUE(res.quorum_audit.structural_exclusion_ok);
    EXPECT_TRUE(res.quorum_audit.structural_liveness_ok);
    EXPECT_TRUE(res.quorum_audit.structural_honest_intersection_ok);
    EXPECT_EQ(res.quorum_audit.recommended_q_star, 4u);
    EXPECT_TRUE(res.independent_domains_verified);

    // Boundary counterexample: n=5, c=1, f=1 => 3c+2f = 5 (NOT < 5). Neither q=3 nor q=4 satisfies both safety and liveness.
    TrustDependencyHypergraph g5;
    std::vector<std::string> s5;
    for (int i = 0; i < 5; ++i) {
        const auto r = "r5_" + std::to_string(i);
        ASSERT_TRUE(g5.add_root({r, TrustStratum::KEY_STORE}));
        const auto sid = "s5_" + std::to_string(i);
        ASSERT_TRUE(g5.add_component({sid, "VALIDATOR", "ED25519", {r}, (i != 4)}));
        s5.push_back(sid);
    }
    auto audit_q4 = IndependenceOracle::audit_quorum_intersection(g5, s5, 4, 1);
    EXPECT_FALSE(audit_q4.structural_satisfies_3c2f_lt_n);
    EXPECT_FALSE(audit_q4.structural_liveness_ok); // q=4, c=1, f=1 => 6 > 5 deadlock!

    auto audit_q3 = IndependenceOracle::audit_quorum_intersection(g5, s5, 3, 1);
    EXPECT_FALSE(audit_q3.structural_honest_intersection_ok); // 5 + 1 < 6 false => intersection not honest!
}

TEST(V39IndependenceTest, PersistentCompromiseAndMathReductionCollapseResidualCut) {
    TrustDependencyHypergraph g;
    ASSERT_TRUE(g.add_root({"shor_quantum_break", TrustStratum::CRYPTO_MATH}));
    ASSERT_TRUE(g.add_root({"ecdsa_secp256k1", TrustStratum::CRYPTO_MATH}));
    ASSERT_TRUE(g.add_root({"ed25519_curve", TrustStratum::CRYPTO_MATH}));
    ASSERT_TRUE(g.add_math_reduction({"shor_quantum_break", "ecdsa_secp256k1", "Discrete log on secp256k1"}));
    ASSERT_TRUE(g.add_math_reduction({"shor_quantum_break", "ed25519_curve", "Discrete log on Curve25519"}));

    std::vector<std::string> signers;
    for (int i = 0; i < 4; ++i) {
        const auto host = "h" + std::to_string(i);
        ASSERT_TRUE(g.add_root({host, TrustStratum::INFRASTRUCTURE}));
        const auto sid = "sig" + std::to_string(i);
        const auto math_root = (i % 2 == 0) ? "ecdsa_secp256k1" : "ed25519_curve";
        ASSERT_TRUE(g.add_component({sid, "VALIDATOR", math_root, {host, math_root}}));
        signers.push_back(sid);
    }

    auto tf = IndependenceOracle::build_threshold_target_family("q3_of_4", signers, 3);

    // Restrict admissible roots to infra only -> cut is 3, persistent compromise on h0 drops residual cut to 2.
    const std::set<std::string> infra_only = {"h0", "h1", "h2", "h3"};
    auto res_clean = IndependenceOracle::solve_and_cross_check(g, tf, {}, infra_only);
    EXPECT_TRUE(res_clean.oracle_agreement);
    EXPECT_EQ(res_clean.min_cut, 3u);

    auto res_persistent = IndependenceOracle::solve_and_cross_check(g, tf, {"h0"}, infra_only);
    EXPECT_TRUE(res_persistent.oracle_agreement);
    EXPECT_EQ(res_persistent.min_cut, 2u);

    // Include MATH roots (classical break adversary assumption): cut collapses to 1 (shor_quantum_break)!
    auto res_math = IndependenceOracle::solve_and_cross_check(g, tf);
    EXPECT_TRUE(res_math.oracle_agreement);
    EXPECT_EQ(res_math.min_cut, 1u);
    ASSERT_TRUE(!res_math.min_witnesses.empty());
    EXPECT_EQ(res_math.min_witnesses.front().count("shor_quantum_break"), 1u);
}

TEST(V39IndependenceTest, UnknownDependenciesTriggerUnknownNotEstablishedAndFinalVerifierBypass) {
    TrustDependencyHypergraph g;
    std::vector<std::string> signers;
    for (int i = 0; i < 4; ++i) {
        const auto r = "k" + std::to_string(i);
        ASSERT_TRUE(g.add_root({r, TrustStratum::KEY_STORE}));
        const auto sid = "c" + std::to_string(i);
        DependentComponent comp{sid, "VALIDATOR", "ED25519", {r}};
        comp.has_unknown_dependencies = (i < 3);
        ASSERT_TRUE(g.add_component(comp));
        signers.push_back(sid);
    }

    auto res = IndependenceOracle::evaluate_architecture(
        "open_world_unknown",
        g,
        IndependenceOracle::build_threshold_target_family("q3_of_4", signers, 3),
        TargetFamily{},
        signers,
        3,
        1
    );
    EXPECT_EQ(res.classification, CutStatus::UNKNOWN_OR_NOT_ESTABLISHED);
    EXPECT_FALSE(res.independent_domains_verified);
    EXPECT_EQ(res.normal_min_cut, 3u);
    EXPECT_EQ(res.unknown_augmented_lower_cut, 1u);

    // Explicit Final-Verifier / Classical Fallback Bypass (Two-Strand Theorem T1 counterexample):
    // Target family includes single bypass route `l1_classical_fallback`, even if `signers` require 3 roots.
    TrustDependencyHypergraph gb;
    std::vector<std::string> gs;
    for (int i = 0; i < 4; ++i) {
        const auto r = "gr" + std::to_string(i);
        ASSERT_TRUE(gb.add_root({r, TrustStratum::KEY_STORE}));
        const auto sid = "gs" + std::to_string(i);
        ASSERT_TRUE(gb.add_component({sid, "VALIDATOR", "ML-DSA-65", {r}}));
        gs.push_back(sid);
    }
    ASSERT_TRUE(gb.add_root({"l1_classical_fallback_key", TrustStratum::CRYPTO_MATH}));
    ASSERT_TRUE(gb.add_component({"unmodified_l1_taproot_path", "POLICY_CONTROL", "SECP256K1", {"l1_classical_fallback_key"}}));

    auto tf_bypass = IndependenceOracle::build_threshold_target_family("gov_3_of_4", gs, 3);
    tf_bypass.targets.push_back({"unmodified_l1_taproot_path"});

    auto res_bypass = IndependenceOracle::evaluate_architecture(
        "final_verifier_classical_bypass",
        gb,
        tf_bypass,
        TargetFamily{},
        gs,
        3,
        1
    );
    EXPECT_TRUE(res_bypass.oracles_agree);
    EXPECT_EQ(res_bypass.normal_min_cut, 1u);
    EXPECT_FALSE(res_bypass.independent_domains_verified);
}
