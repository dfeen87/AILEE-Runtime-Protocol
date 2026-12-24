#include "ailee/independence/IndependenceOracle.hpp"
#include "ailee/independence/TrustGraph.hpp"

#include <iostream>
#include <json/json.h>
#include <string>
#include <vector>

using namespace ailee::independence;

namespace {

Json::Value assess_to_json(const IndependenceAssessment& a) {
    Json::Value root;
    root["scenario_name"] = a.scenario_name;
    root["classification"] = cut_status_to_string(a.classification);
    root["nominal_signers"] = static_cast<Json::UInt64>(a.nominal_signers);
    root["distinct_algorithms"] = static_cast<Json::UInt64>(a.distinct_algorithms);
    root["normal_min_cut"] = static_cast<Json::UInt64>(a.normal_min_cut);
    root["recovery_min_cut"] = static_cast<Json::UInt64>(a.recovery_min_cut);
    root["effective_min_cut"] = static_cast<Json::UInt64>(a.effective_min_cut);
    root["unknown_augmented_lower_cut"] = static_cast<Json::UInt64>(a.unknown_augmented_lower_cut);
    root["unknown_component_count"] = static_cast<Json::UInt64>(a.unknown_component_count);
    root["oracles_agree"] = a.oracles_agree;
    root["shared_dependency_intransitive"] = a.shared_dependency_intransitive;
    root["independent_domains_verified"] = a.independent_domains_verified;

    Json::Value qa;
    qa["n"] = static_cast<Json::UInt64>(a.quorum_audit.total_signers_n);
    qa["q"] = static_cast<Json::UInt64>(a.quorum_audit.configured_quorum_q);
    qa["f_honest_unavail"] = static_cast<Json::UInt64>(a.quorum_audit.unavailable_signers_f);
    qa["nominal_compromised_c"] = static_cast<Json::UInt64>(a.quorum_audit.nominal_compromised_c);
    qa["structural_compromised_c"] = static_cast<Json::UInt64>(a.quorum_audit.structural_compromised_c);
    qa["nominal_satisfies_3c2f_lt_n"] = a.quorum_audit.nominal_satisfies_3c2f_lt_n;
    qa["structural_satisfies_3c2f_lt_n"] = a.quorum_audit.structural_satisfies_3c2f_lt_n;
    qa["structural_honest_intersection_ok"] = a.quorum_audit.structural_honest_intersection_ok;
    qa["structural_liveness_ok"] = a.quorum_audit.structural_liveness_ok;
    qa["recommended_q_star"] = static_cast<Json::UInt64>(a.quorum_audit.recommended_q_star);
    qa["algorithm_diversity_illusion"] = a.quorum_audit.algorithm_diversity_illusion;
    root["quorum_audit"] = qa;

    Json::Value witnesses(Json::arrayValue);
    for (const auto& w : a.min_witnesses) {
        Json::Value arr(Json::arrayValue);
        for (const auto& r : w) arr.append(r);
        witnesses.append(arr);
    }
    root["min_witnesses"] = witnesses;

    Json::Value findings(Json::arrayValue);
    for (const auto& f : a.counterexample_findings) findings.append(f);
    root["counterexample_findings"] = findings;
    return root;
}

IndependenceAssessment run_shared_host_scenario() {
    TrustDependencyHypergraph g;
    g.add_root({"infra_shared_cloud", TrustStratum::INFRASTRUCTURE});
    g.add_root({"rec_admin_solo", TrustStratum::RECOVERY_AUTHORITY});
    const std::vector<std::string> algs = {"ED25519", "SECP256K1", "ML-DSA-65", "BLS12-381", "RSA-PSS"};
    std::vector<std::string> signers;
    for (int i = 0; i < 5; ++i) {
        const auto kid = "key_" + std::to_string(i);
        const auto sid = "signer_" + std::to_string(i);
        g.add_root({kid, TrustStratum::KEY_STORE});
        g.add_component({sid, "VALIDATOR", algs[i], {kid, "infra_shared_cloud"}});
        signers.push_back(sid);
    }
    g.add_component({"rec_gate", "RECOVERY_AUTHORITY", "ED25519", {"rec_admin_solo"}});
    return IndependenceOracle::evaluate_architecture(
        "shared_host_despite_5_algorithms",
        g,
        IndependenceOracle::build_threshold_target_family("quorum_3_of_5", signers, 3),
        TargetFamily{"recovery_gate", {{"rec_gate"}}},
        signers,
        3,
        1
    );
}

IndependenceAssessment run_independent_domains_scenario() {
    TrustDependencyHypergraph g;
    std::vector<std::string> signers;
    std::vector<std::string> rec_nodes;
    for (int i = 0; i < 6; ++i) {
        const auto admin = "admin_" + std::to_string(i);
        const auto key = "key_" + std::to_string(i);
        const auto host = "host_" + std::to_string(i);
        const auto pol = "policy_" + std::to_string(i);
        g.add_root({admin, TrustStratum::ADMINISTRATOR});
        g.add_root({key, TrustStratum::KEY_STORE});
        g.add_root({host, TrustStratum::INFRASTRUCTURE});
        g.add_root({pol, TrustStratum::POLICY_CONTROL});
        const auto sid = "signer_" + std::to_string(i);
        g.add_component({sid, "VALIDATOR", i % 2 == 0 ? "ED25519" : "SECP256K1", {admin, key, host, pol}});
        signers.push_back(sid);
    }
    for (int i = 0; i < 4; ++i) {
        const auto rk = "rec_root_" + std::to_string(i);
        g.add_root({rk, TrustStratum::RECOVERY_AUTHORITY});
        const auto rcomp = "rec_auth_" + std::to_string(i);
        g.add_component({rcomp, "RECOVERY_AUTHORITY", "ED25519", {rk}});
        rec_nodes.push_back(rcomp);
    }
    return IndependenceOracle::evaluate_architecture(
        "independent_domains_6node_q4_no_shared_roots",
        g,
        IndependenceOracle::build_threshold_target_family("quorum_4_of_6", signers, 4),
        IndependenceOracle::build_threshold_target_family("rec_4_of_4", rec_nodes, 4),
        signers,
        4,
        1
    );
}

IndependenceAssessment run_common_recovery_collapse() {
    TrustDependencyHypergraph g;
    std::vector<std::string> signers;
    for (int i = 0; i < 5; ++i) {
        const auto key = "iso_key_" + std::to_string(i);
        const auto host = "iso_host_" + std::to_string(i);
        g.add_root({key, TrustStratum::KEY_STORE});
        g.add_root({host, TrustStratum::INFRASTRUCTURE});
        const auto sid = "signer_" + std::to_string(i);
        g.add_component({sid, "VALIDATOR", "ED25519", {key, host}});
        signers.push_back(sid);
    }
    g.add_root({"common_recovery_master", TrustStratum::RECOVERY_AUTHORITY});
    g.add_component({"recovery_vault_ctrl", "RECOVERY_AUTHORITY", "ED25519", {"common_recovery_master"}});
    return IndependenceOracle::evaluate_architecture(
        "common_recovery_authority_collapse",
        g,
        IndependenceOracle::build_threshold_target_family("quorum_3_of_5", signers, 3),
        TargetFamily{"recovery_route", {{"recovery_vault_ctrl"}}},
        signers,
        3,
        1
    );
}

IndependenceAssessment run_unknown_dependency_scenario() {
    TrustDependencyHypergraph g;
    std::vector<std::string> signers;
    for (int i = 0; i < 5; ++i) {
        const auto key = "u_key_" + std::to_string(i);
        g.add_root({key, TrustStratum::KEY_STORE});
        const auto sid = "u_signer_" + std::to_string(i);
        DependentComponent comp{sid, "VALIDATOR", "ED25519", {key}};
        comp.has_unknown_dependencies = (i < 3);
        comp.unknown_dependency_note = (i < 3) ? "Unverified cloud firmware provenance" : "";
        g.add_component(comp);
        signers.push_back(sid);
    }
    return IndependenceOracle::evaluate_architecture(
        "unknown_dependency_open_world",
        g,
        IndependenceOracle::build_threshold_target_family("quorum_3_of_5", signers, 3),
        TargetFamily{},
        signers,
        3,
        1
    );
}

} // namespace

int main() {
    Json::Value report;
    report["phase"] = "39D";
    report["engine"] = "AILEE Structural Independence C++ Dual Oracle";

    Json::Value scenarios(Json::arrayValue);
    scenarios.append(assess_to_json(run_shared_host_scenario()));
    scenarios.append(assess_to_json(run_common_recovery_collapse()));
    scenarios.append(assess_to_json(run_independent_domains_scenario()));
    scenarios.append(assess_to_json(run_unknown_dependency_scenario()));
    report["scenarios"] = scenarios;

    Json::StreamWriterBuilder wb;
    wb["indentation"] = "  ";
    std::cout << Json::writeString(wb, report) << std::endl;
    return 0;
}
