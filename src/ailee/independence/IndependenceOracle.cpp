#include "ailee/independence/IndependenceOracle.hpp"

#include <algorithm>
#include <limits>
#include <map>

namespace ailee::independence {

namespace {

std::set<std::string> effective_prior(
    const TrustDependencyHypergraph& graph,
    const std::set<std::string>& prior_roots
) {
    std::set<std::string> F = prior_roots;
    for (const auto& [rid, r] : graph.roots()) {
        if (r.assumed_always_compromised) {
            F.insert(rid);
        }
    }
    return F;
}

std::vector<std::string> ordered_admissible_candidates(
    const TrustDependencyHypergraph& graph,
    const std::set<std::string>& F,
    const std::set<std::string>& admissible_roots
) {
    std::vector<std::string> out;
    if (admissible_roots.empty()) {
        for (const auto& [rid, _] : graph.roots()) {
            if (F.count(rid) == 0) out.push_back(rid);
        }
    } else {
        for (const auto& rid : admissible_roots) {
            if (graph.has_root(rid) && F.count(rid) == 0) out.push_back(rid);
        }
    }
    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}

void enumerate_threshold_subsets(
    const std::vector<std::string>& items,
    std::size_t k,
    std::size_t start,
    std::set<std::string>& cur,
    std::vector<std::set<std::string>>& out,
    std::size_t cap = 4096
) {
    if (out.size() >= cap) return;
    if (cur.size() == k) {
        out.push_back(cur);
        return;
    }
    for (std::size_t i = start; i + (k - cur.size()) <= items.size(); ++i) {
        cur.insert(items[i]);
        enumerate_threshold_subsets(items, k, i + 1, cur, out, cap);
        cur.erase(items[i]);
        if (out.size() >= cap) return;
    }
}

void forward_combinations(
    const TrustDependencyHypergraph& graph,
    const std::set<std::string>& F,
    const std::vector<std::set<std::string>>& targets,
    const std::vector<std::string>& candidates,
    std::size_t k,
    std::size_t start,
    std::vector<std::string>& picked,
    std::vector<std::set<std::string>>& witnesses,
    std::size_t max_witnesses
) {
    if (witnesses.size() >= max_witnesses) return;
    if (picked.size() == k) {
        std::set<std::string> union_roots = F;
        union_roots.insert(picked.begin(), picked.end());
        const auto blast = graph.compromised_components(union_roots);
        for (const auto& tgt : targets) {
            bool all_hit = true;
            for (const auto& c : tgt) {
                if (blast.count(c) == 0) {
                    all_hit = false;
                    break;
                }
            }
            if (all_hit) {
                witnesses.emplace_back(picked.begin(), picked.end());
                return;
            }
        }
        return;
    }
    const std::size_t need = k - picked.size();
    for (std::size_t i = start; i + need <= candidates.size(); ++i) {
        picked.push_back(candidates[i]);
        forward_combinations(graph, F, targets, candidates, k, i + 1, picked, witnesses, max_witnesses);
        picked.pop_back();
        if (witnesses.size() >= max_witnesses) return;
    }
}

// Hitting-set recursive B&B for one family of non-empty hit-sets H = { H_0, H_1, ... }.
void mhs_search(
    const std::vector<std::set<std::string>>& hit_sets,
    std::size_t target_size,
    std::size_t max_witnesses,
    std::set<std::string>& chosen,
    std::vector<std::set<std::string>>& witnesses
) {
    if (witnesses.size() >= max_witnesses) return;

    // Collect uncovered hit-sets and find smallest uncovered clause for most-constrained-first branching.
    const std::set<std::string>* smallest_clause = nullptr;
    for (const auto& hs : hit_sets) {
        bool covered = false;
        for (const auto& r : chosen) {
            if (hs.count(r) > 0) {
                covered = true;
                break;
            }
        }
        if (!covered) {
            if (!smallest_clause || hs.size() < smallest_clause->size()) {
                smallest_clause = &hs;
            }
        }
    }

    if (!smallest_clause) {
        if (chosen.size() == target_size) {
            if (std::find(witnesses.begin(), witnesses.end(), chosen) == witnesses.end()) {
                witnesses.push_back(chosen);
            }
        }
        return;
    }

    if (chosen.size() >= target_size) {
        return;
    }

    for (const auto& r : *smallest_clause) {
        if (chosen.count(r) > 0) continue;
        chosen.insert(r);
        mhs_search(hit_sets, target_size, max_witnesses, chosen, witnesses);
        chosen.erase(r);
        if (witnesses.size() >= max_witnesses) return;
    }
}

} // namespace

std::string cut_status_to_string(CutStatus status) {
    switch (status) {
        case CutStatus::EXACT: return "EXACT";
        case CutStatus::BOUNDED_INTERVAL: return "BOUNDED_INTERVAL";
        case CutStatus::UNREACHABLE: return "UNREACHABLE";
        case CutStatus::UNKNOWN_OR_NOT_ESTABLISHED: return "UNKNOWN_OR_NOT_ESTABLISHED";
    }
    return "UNKNOWN_OR_NOT_ESTABLISHED";
}

TargetFamily IndependenceOracle::build_threshold_target_family(
    const std::string& name,
    const std::vector<std::string>& component_ids,
    std::size_t threshold
) {
    TargetFamily tf;
    tf.family_name = name;
    if (threshold == 0 || threshold > component_ids.size()) {
        return tf;
    }
    std::set<std::string> cur;
    enumerate_threshold_subsets(component_ids, threshold, 0, cur, tf.targets);
    return tf;
}

CutSolveResult IndependenceOracle::solve_forward_exact(
    const TrustDependencyHypergraph& graph,
    const TargetFamily& target_family,
    const std::set<std::string>& prior_compromised_roots,
    const std::set<std::string>& admissible_roots,
    std::size_t max_exact_k,
    std::size_t max_witnesses
) {
    CutSolveResult res;
    if (target_family.targets.empty()) {
        res.status = CutStatus::UNREACHABLE;
        res.detail = "Empty target family";
        return res;
    }

    const auto F = effective_prior(graph, prior_compromised_roots);
    const auto prior_blast = graph.compromised_components(F);
    for (const auto& tgt : target_family.targets) {
        bool already = !tgt.empty();
        for (const auto& c : tgt) {
            if (prior_blast.count(c) == 0) {
                already = false;
                break;
            }
        }
        if (already) {
            res.status = CutStatus::EXACT;
            res.already_compromised = true;
            res.min_cut = 0;
            res.lower_bound = 0;
            res.compromised_at_best_witness = prior_blast;
            res.detail = "Target already satisfied by prior compromised roots";
            return res;
        }
    }

    const auto candidates = ordered_admissible_candidates(graph, F, admissible_roots);
    const std::size_t limit_k = std::min(max_exact_k, candidates.size());
    for (std::size_t k = 1; k <= limit_k; ++k) {
        std::vector<std::string> picked;
        std::vector<std::set<std::string>> witnesses;
        forward_combinations(graph, F, target_family.targets, candidates, k, 0, picked, witnesses, max_witnesses);
        if (!witnesses.empty()) {
            std::set<std::string> best_union = F;
            best_union.insert(witnesses.front().begin(), witnesses.front().end());
            res.status = CutStatus::EXACT;
            res.min_cut = k;
            res.lower_bound = k;
            res.min_witnesses = std::move(witnesses);
            res.compromised_at_best_witness = graph.compromised_components(best_union);
            res.detail = "Exact forward cut found";
            return res;
        }
    }

    if (limit_k < candidates.size()) {
        res.status = CutStatus::BOUNDED_INTERVAL;
        res.lower_bound = limit_k + 1;
        res.min_cut = candidates.size();
        res.detail = "Exact depth cap reached without cut";
    } else {
        res.status = CutStatus::UNREACHABLE;
        res.detail = "No admissible root subset satisfies any target";
    }
    return res;
}

CutSolveResult IndependenceOracle::solve_dual_hitting_set(
    const TrustDependencyHypergraph& graph,
    const TargetFamily& target_family,
    const std::set<std::string>& prior_compromised_roots,
    const std::set<std::string>& admissible_roots,
    std::size_t max_exact_k,
    std::size_t max_witnesses
) {
    CutSolveResult res;
    if (target_family.targets.empty()) {
        res.status = CutStatus::UNREACHABLE;
        res.detail = "Empty target family";
        return res;
    }

    const auto F = effective_prior(graph, prior_compromised_roots);
    const auto prior_blast = graph.compromised_components(F);
    const auto candidates = ordered_admissible_candidates(graph, F, admissible_roots);
    const std::set<std::string> cand_set(candidates.begin(), candidates.end());

    // Precompute H_F(c; A) for every declared component.
    std::map<std::string, std::set<std::string>> hit_map;
    for (const auto& [cid, comp] : graph.components()) {
        if (prior_blast.count(cid) > 0) continue;
        std::set<std::string> hs;
        for (const auto& r : cand_set) {
            const auto br = graph.blast_radius(r);
            if (br.count(cid) > 0) {
                hs.insert(r);
            }
        }
        hit_map[cid] = std::move(hs);
    }

    std::size_t global_best_k = std::numeric_limits<std::size_t>::max();
    std::vector<std::set<std::string>> global_witnesses;
    bool any_reachable = false;

    for (const auto& tgt : target_family.targets) {
        std::vector<std::set<std::string>> clauses;
        bool tgt_impossible = false;
        for (const auto& c : tgt) {
            if (prior_blast.count(c) > 0) continue;
            auto it = hit_map.find(c);
            if (it == hit_map.end() || it->second.empty()) {
                tgt_impossible = true;
                break;
            }
            clauses.push_back(it->second);
        }
        if (tgt_impossible) continue;
        any_reachable = true;

        if (clauses.empty()) {
            res.status = CutStatus::EXACT;
            res.already_compromised = true;
            res.min_cut = 0;
            res.lower_bound = 0;
            res.compromised_at_best_witness = prior_blast;
            res.detail = "Dual hitting-set cut is 0 (prior compromised)";
            return res;
        }

        // Subsumption elimination: drop superset clauses (keeping minimal clauses first).
        std::sort(clauses.begin(), clauses.end(), [](const auto& a, const auto& b) {
            return a.size() < b.size();
        });
        std::vector<std::set<std::string>> reduced;
        for (const auto& cl : clauses) {
            bool subsumed = false;
            for (const auto& kept : reduced) {
                if (std::includes(cl.begin(), cl.end(), kept.begin(), kept.end())) {
                    subsumed = true;
                    break;
                }
            }
            if (!subsumed) reduced.push_back(cl);
        }

        const std::size_t cap_k = std::min({max_exact_k, candidates.size(), global_best_k});
        for (std::size_t k = 1; k <= cap_k; ++k) {
            std::set<std::string> chosen;
            std::vector<std::set<std::string>> local_witnesses;
            mhs_search(reduced, k, max_witnesses, chosen, local_witnesses);
            if (!local_witnesses.empty()) {
                if (k < global_best_k) {
                    global_best_k = k;
                    global_witnesses = std::move(local_witnesses);
                } else if (k == global_best_k) {
                    for (const auto& w : local_witnesses) {
                        if (global_witnesses.size() >= max_witnesses) break;
                        if (std::find(global_witnesses.begin(), global_witnesses.end(), w) == global_witnesses.end()) {
                            global_witnesses.push_back(w);
                        }
                    }
                }
                break;
            }
        }
    }

    if (global_best_k != std::numeric_limits<std::size_t>::max()) {
        std::set<std::string> best_union = F;
        best_union.insert(global_witnesses.front().begin(), global_witnesses.front().end());
        res.status = CutStatus::EXACT;
        res.min_cut = global_best_k;
        res.lower_bound = global_best_k;
        res.min_witnesses = std::move(global_witnesses);
        res.compromised_at_best_witness = graph.compromised_components(best_union);
        res.detail = "Exact dual MHS cut found";
        return res;
    }

    if (!any_reachable) {
        res.status = CutStatus::UNREACHABLE;
        res.detail = "All targets unreachable under admissible roots";
    } else if (std::min(max_exact_k, candidates.size()) < candidates.size()) {
        res.status = CutStatus::BOUNDED_INTERVAL;
        res.lower_bound = max_exact_k + 1;
        res.min_cut = candidates.size();
        res.detail = "Dual MHS exact depth cap reached";
    } else {
        res.status = CutStatus::UNREACHABLE;
        res.detail = "No hitting set found";
    }
    return res;
}

CutSolveResult IndependenceOracle::solve_and_cross_check(
    const TrustDependencyHypergraph& graph,
    const TargetFamily& target_family,
    const std::set<std::string>& prior_compromised_roots,
    const std::set<std::string>& admissible_roots,
    std::size_t max_exact_k
) {
    auto fwd = solve_forward_exact(graph, target_family, prior_compromised_roots, admissible_roots, max_exact_k);
    auto dual = solve_dual_hitting_set(graph, target_family, prior_compromised_roots, admissible_roots, max_exact_k);

    fwd.oracle_agreement = (fwd.status == dual.status &&
                            fwd.min_cut == dual.min_cut &&
                            fwd.lower_bound == dual.lower_bound &&
                            fwd.already_compromised == dual.already_compromised);
    if (!fwd.oracle_agreement) {
        fwd.status = CutStatus::UNKNOWN_OR_NOT_ESTABLISHED;
        fwd.detail = "CRITICAL: Forward and Dual exact oracles disagreed (" +
                     std::to_string(fwd.min_cut) + " vs " + std::to_string(dual.min_cut) + ")";
    }
    return fwd;
}

QuorumIntersectionAudit IndependenceOracle::audit_quorum_intersection(
    const TrustDependencyHypergraph& graph,
    const std::vector<std::string>& signer_component_ids,
    std::size_t configured_quorum_q,
    std::size_t adversary_root_budget,
    const std::set<std::string>& prior_compromised_roots
) {
    QuorumIntersectionAudit audit;
    audit.total_signers_n = signer_component_ids.size();
    audit.configured_quorum_q = configured_quorum_q;
    audit.adversary_root_budget = adversary_root_budget;

    const std::set<std::string> signer_set(signer_component_ids.begin(), signer_component_ids.end());
    std::set<std::string> unavail_signers;
    for (const auto& sid : signer_component_ids) {
        auto it = graph.components().find(sid);
        if (it != graph.components().end() && !it->second.available) {
            unavail_signers.insert(sid);
        }
    }

    const auto F = effective_prior(graph, prior_compromised_roots);
    const auto candidates = ordered_admissible_candidates(graph, F, {});

    auto score_partition = [&](const std::set<std::string>& blast, std::size_t& out_c, std::size_t& out_f_rem, std::set<std::string>& out_hit) {
        out_hit.clear();
        for (const auto& c : blast) {
            if (signer_set.count(c) > 0) out_hit.insert(c);
        }
        out_c = out_hit.size();
        out_f_rem = 0;
        for (const auto& u : unavail_signers) {
            if (out_hit.count(u) == 0) ++out_f_rem;
        }
        return 3 * out_c + 2 * out_f_rem;
    };

    std::size_t max_comp = 0;
    std::size_t best_f_rem = unavail_signers.size();
    std::set<std::string> best_roots = F;
    std::set<std::string> best_signers;
    std::size_t best_score = score_partition(graph.compromised_components(F), max_comp, best_f_rem, best_signers);

    if (adversary_root_budget > 0 && !candidates.empty()) {
        const std::size_t k = std::min(adversary_root_budget, candidates.size());
        std::vector<std::size_t> idx(k);
        for (std::size_t i = 0; i < k; ++i) idx[i] = i;
        std::size_t evaluated = 0;
        const std::size_t cap = 16384;
        while (evaluated < cap) {
            std::set<std::string> u = F;
            for (auto i : idx) u.insert(candidates[i]);
            const auto blast = graph.compromised_components(u);
            std::size_t c_hit = 0;
            std::size_t f_rem = 0;
            std::set<std::string> hit_signers;
            const std::size_t sc = score_partition(blast, c_hit, f_rem, hit_signers);
            if (sc > best_score || (sc == best_score && c_hit > max_comp)) {
                best_score = sc;
                max_comp = c_hit;
                best_f_rem = f_rem;
                best_roots = std::move(u);
                best_signers = std::move(hit_signers);
            }
            ++evaluated;
            std::ptrdiff_t pos = static_cast<std::ptrdiff_t>(k) - 1;
            while (pos >= 0 && idx[pos] == candidates.size() - k + pos) --pos;
            if (pos < 0) break;
            ++idx[pos];
            for (std::size_t j = static_cast<std::size_t>(pos) + 1; j < k; ++j) {
                idx[j] = idx[j - 1] + 1;
            }
        }
    }

    audit.unavailable_signers_f = best_f_rem;
    audit.nominal_compromised_c = adversary_root_budget + (F.empty() ? 0 : 1);
    audit.structural_compromised_c = max_comp;
    audit.worst_case_root_set = std::move(best_roots);
    audit.worst_case_compromised_signers = std::move(best_signers);

    const std::size_t n = audit.total_signers_n;
    const std::size_t q = configured_quorum_q;
    const std::size_t f = unavail_signers.size();
    const std::size_t f_disjoint = audit.unavailable_signers_f;
    const std::size_t c_nom = audit.nominal_compromised_c;
    const std::size_t c_str = audit.structural_compromised_c;

    audit.nominal_satisfies_3c2f_lt_n = (3 * c_nom + 2 * f < n);
    audit.structural_satisfies_3c2f_lt_n = (3 * c_str + 2 * f_disjoint < n);
    audit.structural_exclusion_ok = (c_str < q);
    audit.structural_liveness_ok = (q + c_str + f_disjoint <= n);
    audit.structural_honest_intersection_ok = (n + c_str < 2 * q);
    if (audit.structural_satisfies_3c2f_lt_n && n >= c_str + f_disjoint) {
        audit.recommended_q_star = n - c_str - f_disjoint;
    }

    std::set<std::string> distinct_algs;
    for (const auto& sid : signer_component_ids) {
        auto it = graph.components().find(sid);
        if (it != graph.components().end()) {
            distinct_algs.insert(it->second.declared_algorithm);
        }
    }
    audit.algorithm_diversity_illusion =
        (distinct_algs.size() >= q && max_comp >= q && adversary_root_budget < q);

    if (audit.structural_satisfies_3c2f_lt_n && audit.structural_exclusion_ok &&
        audit.structural_liveness_ok && audit.structural_honest_intersection_ok) {
        audit.summary = "Structural quorum satisfies 3c_struct+2f<n exclusion, liveness, and honest intersection";
    } else {
        audit.summary = "Quorum safety or liveness violated under dependency-induced compromise c_struct=" +
                        std::to_string(c_str) + ", f_honest_unavail=" + std::to_string(f_disjoint) +
                        ", n=" + std::to_string(n) + ", q=" + std::to_string(q);
    }
    return audit;
}

IndependenceAssessment IndependenceOracle::evaluate_architecture(
    const std::string& scenario_name,
    const TrustDependencyHypergraph& graph,
    const TargetFamily& normal_targets,
    const TargetFamily& recovery_targets,
    const std::vector<std::string>& quorum_signers,
    std::size_t configured_quorum_q,
    std::size_t adversary_root_budget,
    const std::set<std::string>& prior_compromised_roots,
    const std::set<std::string>& admissible_roots,
    std::size_t max_exact_k
) {
    IndependenceAssessment out;
    out.scenario_name = scenario_name;
    out.nominal_signers = quorum_signers.size();
    out.shared_dependency_intransitive = graph.shared_dependency_is_intransitive();
    out.unknown_component_count = graph.unknown_dependency_component_count();

    std::set<std::string> algs;
    for (const auto& sid : quorum_signers) {
        auto it = graph.components().find(sid);
        if (it != graph.components().end()) algs.insert(it->second.declared_algorithm);
    }
    out.distinct_algorithms = algs.size();

    const auto norm = solve_and_cross_check(graph, normal_targets, prior_compromised_roots, admissible_roots, max_exact_k);
    const auto rec = recovery_targets.targets.empty()
        ? CutSolveResult{CutStatus::UNREACHABLE, true, false, std::numeric_limits<std::size_t>::max(), std::numeric_limits<std::size_t>::max(), {}, {}, "No recovery path modeled"}
        : solve_and_cross_check(graph, recovery_targets, prior_compromised_roots, admissible_roots, max_exact_k);

    out.oracles_agree = norm.oracle_agreement && rec.oracle_agreement;
    out.normal_min_cut = norm.min_cut;
    out.recovery_min_cut = rec.min_cut;

    if (rec.status == CutStatus::EXACT && norm.status == CutStatus::EXACT) {
        out.effective_min_cut = std::min(norm.min_cut, rec.min_cut);
        out.min_witnesses = (rec.min_cut < norm.min_cut) ? rec.min_witnesses : norm.min_witnesses;
    } else if (norm.status == CutStatus::EXACT) {
        out.effective_min_cut = norm.min_cut;
        out.min_witnesses = norm.min_witnesses;
    } else if (rec.status == CutStatus::EXACT) {
        out.effective_min_cut = rec.min_cut;
        out.min_witnesses = rec.min_witnesses;
    }

    out.quorum_audit = audit_quorum_intersection(
        graph, quorum_signers, configured_quorum_q, adversary_root_budget, prior_compromised_roots
    );

    if (out.unknown_component_count > 0) {
        // Open-world bounded completion (cf. CSTRAT Eq. C.10a): a single hidden shared root d_unk
        // could hit unknown components simultaneously, reducing effective cut toward 1 if sufficient
        // unknown components participate in a target.
        TrustDependencyHypergraph aug;
        for (const auto& [_, r] : graph.roots()) aug.add_root(r);
        aug.add_root({"d_unknown_shared", TrustStratum::INFRASTRUCTURE, "Open-world hidden root"});
        for (const auto& [_, c] : graph.components()) {
            auto c_mod = c;
            if (c_mod.has_unknown_dependencies) c_mod.direct_roots.insert("d_unknown_shared");
            aug.add_component(c_mod);
        }
        for (const auto& e : graph.math_reductions()) aug.add_math_reduction(e);

        const auto aug_norm = solve_and_cross_check(aug, normal_targets, prior_compromised_roots, admissible_roots, max_exact_k);
        out.unknown_augmented_lower_cut = aug_norm.min_cut;
        if (rec.status == CutStatus::EXACT) {
            const auto aug_rec = solve_and_cross_check(aug, recovery_targets, prior_compromised_roots, admissible_roots, max_exact_k);
            out.unknown_augmented_lower_cut = std::min(out.unknown_augmented_lower_cut, aug_rec.min_cut);
        }
        out.classification = CutStatus::UNKNOWN_OR_NOT_ESTABLISHED;
        out.independent_domains_verified = false;
        out.counterexample_findings.push_back(
            "Open-world unknown dependencies present (" + std::to_string(out.unknown_component_count) +
            " components): structural independence cannot be established (kappa_under=" +
            std::to_string(out.unknown_augmented_lower_cut) + ")"
        );
    } else if (!out.oracles_agree || norm.status == CutStatus::BOUNDED_INTERVAL) {
        out.classification = CutStatus::BOUNDED_INTERVAL;
        out.independent_domains_verified = false;
    } else {
        out.classification = CutStatus::EXACT;
        out.unknown_augmented_lower_cut = out.effective_min_cut;
        out.independent_domains_verified =
            (out.effective_min_cut >= configured_quorum_q &&
             out.quorum_audit.structural_satisfies_3c2f_lt_n &&
             out.quorum_audit.structural_honest_intersection_ok);
    }

    if (out.distinct_algorithms >= configured_quorum_q && out.normal_min_cut < configured_quorum_q) {
        out.counterexample_findings.push_back(
            "Algorithmic diversity illusion: " + std::to_string(out.distinct_algorithms) +
            " distinct algorithms declared, yet structural cut is " + std::to_string(out.normal_min_cut)
        );
    }
    if (rec.status == CutStatus::EXACT && rec.min_cut < norm.min_cut) {
        out.counterexample_findings.push_back(
            "Recovery-path cut collapse (K_eff = min(K_norm=" + std::to_string(norm.min_cut) +
            ", K_rec=" + std::to_string(rec.min_cut) + ") = " + std::to_string(out.effective_min_cut) + ")"
        );
    }
    if (out.quorum_audit.nominal_satisfies_3c2f_lt_n && !out.quorum_audit.structural_satisfies_3c2f_lt_n) {
        out.counterexample_findings.push_back(
            "Nominal 3c+2f<n check falsely passes, but structural dependency amplification collapses honest quorum intersection"
        );
    }
    if (out.shared_dependency_intransitive) {
        out.conditional_assumptions.push_back(
            "Shared-dependency graph is explicitly non-transitive (union-find equivalence clustering would falsify structure)"
        );
    }

    out.conditional_assumptions.push_back("Static OR-incidence fault model over declared roots R");
    out.conditional_assumptions.push_back("Structural independence holds only conditional on unmodeled side-channels being absent");
    return out;
}

} // namespace ailee::independence
