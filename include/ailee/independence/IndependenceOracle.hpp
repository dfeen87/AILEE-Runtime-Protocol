#pragma once

#include "ailee/independence/TrustGraph.hpp"
#include <cstddef>
#include <cstdint>
#include <set>
#include <string>
#include <vector>

namespace ailee::independence {

enum class CutStatus {
    EXACT,
    BOUNDED_INTERVAL,
    UNREACHABLE,
    UNKNOWN_OR_NOT_ESTABLISHED
};

std::string cut_status_to_string(CutStatus status);

struct TargetFamily {
    std::string family_name;
    /// Each inner vector/set is one disjunctive target T ⊆ C (all components in T compromised breaks boundary).
    std::vector<std::set<std::string>> targets;
};

struct CutSolveResult {
    CutStatus status{CutStatus::EXACT};
    bool oracle_agreement{false};
    bool already_compromised{false};
    std::size_t min_cut{0};          // Exact minimum or upper witness size
    std::size_t lower_bound{0};      // Equal to min_cut when EXACT
    std::vector<std::set<std::string>> min_witnesses;
    std::set<std::string> compromised_at_best_witness;
    std::string detail;
};

struct QuorumIntersectionAudit {
    std::size_t total_signers_n{0};
    std::size_t configured_quorum_q{0};
    std::size_t unavailable_signers_f{0};
    std::size_t adversary_root_budget{0};
    std::size_t nominal_compromised_c{0};
    std::size_t structural_compromised_c{0};
    std::set<std::string> worst_case_root_set;
    std::set<std::string> worst_case_compromised_signers;

    bool nominal_satisfies_3c2f_lt_n{false};
    bool structural_satisfies_3c2f_lt_n{false};
    bool structural_exclusion_ok{false};          // c_struct < q
    bool structural_liveness_ok{false};           // q + c_struct + f <= n
    bool structural_honest_intersection_ok{false}; // n + c_struct < 2q
    std::size_t recommended_q_star{0};            // n - c_struct - f when admissible
    bool algorithm_diversity_illusion{false};     // distinct algorithms >= q yet structural cut < q
    std::string summary;
};

struct IndependenceAssessment {
    std::string scenario_name;
    CutStatus classification{CutStatus::EXACT};
    std::size_t nominal_signers{0};
    std::size_t distinct_algorithms{0};
    std::size_t normal_min_cut{0};
    std::size_t recovery_min_cut{0};
    std::size_t effective_min_cut{0}; // min(normal, recovery)
    std::size_t unknown_augmented_lower_cut{0};
    std::size_t unknown_component_count{0};
    bool oracles_agree{false};
    bool shared_dependency_intransitive{false};
    bool independent_domains_verified{false};
    std::vector<std::set<std::string>> min_witnesses;
    QuorumIntersectionAudit quorum_audit;
    std::vector<std::string> conditional_assumptions;
    std::vector<std::string> counterexample_findings;
};

class IndependenceOracle {
public:
    /// Forward iterative-deepening exact solver using closure cl_D(F ∪ X) and B(F ∪ X).
    static CutSolveResult solve_forward_exact(
        const TrustDependencyHypergraph& graph,
        const TargetFamily& target_family,
        const std::set<std::string>& prior_compromised_roots = {},
        const std::set<std::string>& admissible_roots = {},
        std::size_t max_exact_k = 12,
        std::size_t max_witnesses = 32
    );

    /// Independently formulated Dual Minimal Hitting Set (MHS) branch-and-bound solver.
    static CutSolveResult solve_dual_hitting_set(
        const TrustDependencyHypergraph& graph,
        const TargetFamily& target_family,
        const std::set<std::string>& prior_compromised_roots = {},
        const std::set<std::string>& admissible_roots = {},
        std::size_t max_exact_k = 12,
        std::size_t max_witnesses = 32
    );

    /// Cross-verify Forward and Dual solvers and return unified CutSolveResult.
    static CutSolveResult solve_and_cross_check(
        const TrustDependencyHypergraph& graph,
        const TargetFamily& target_family,
        const std::set<std::string>& prior_compromised_roots = {},
        const std::set<std::string>& admissible_roots = {},
        std::size_t max_exact_k = 12
    );

    /// Helper: construct all size-k threshold subsets from eligible component IDs.
    static TargetFamily build_threshold_target_family(
        const std::string& name,
        const std::vector<std::string>& component_ids,
        std::size_t threshold
    );

    /// Re-derive and audit Theorem T3 (3c + 2f < n, q* = n - c - f) under graph-induced c_struct(budget).
    static QuorumIntersectionAudit audit_quorum_intersection(
        const TrustDependencyHypergraph& graph,
        const std::vector<std::string>& signer_component_ids,
        std::size_t configured_quorum_q,
        std::size_t adversary_root_budget,
        const std::set<std::string>& prior_compromised_roots = {}
    );

    /// Complete conditional assessment combining normal route, recovery route, quorum intersection, and open-world check.
    static IndependenceAssessment evaluate_architecture(
        const std::string& scenario_name,
        const TrustDependencyHypergraph& graph,
        const TargetFamily& normal_targets,
        const TargetFamily& recovery_targets,
        const std::vector<std::string>& quorum_signers,
        std::size_t configured_quorum_q,
        std::size_t adversary_root_budget,
        const std::set<std::string>& prior_compromised_roots = {},
        const std::set<std::string>& admissible_roots = {},
        std::size_t max_exact_k = 12
    );
};

} // namespace ailee::independence
