#include "ailee/independence/TrustGraph.hpp"

#include <algorithm>
#include <queue>

namespace ailee::independence {

std::string stratum_to_string(TrustStratum s) {
    switch (s) {
        case TrustStratum::ADMINISTRATOR: return "ADMINISTRATOR";
        case TrustStratum::SIGNING_SYSTEM: return "SIGNING_SYSTEM";
        case TrustStratum::KEY_STORE: return "KEY_STORE";
        case TrustStratum::INFRASTRUCTURE: return "INFRASTRUCTURE";
        case TrustStratum::RECOVERY_AUTHORITY: return "RECOVERY_AUTHORITY";
        case TrustStratum::POLICY_CONTROL: return "POLICY_CONTROL";
        case TrustStratum::CRYPTO_MATH: return "CRYPTO_MATH";
    }
    return "INFRASTRUCTURE";
}

bool TrustDependencyHypergraph::add_root(const TrustRoot& root, std::string* err) {
    if (root.root_id.empty()) {
        if (err) *err = "root_id cannot be empty";
        return false;
    }
    if (roots_.count(root.root_id) > 0) {
        if (err) *err = "duplicate root_id: " + root.root_id;
        return false;
    }
    roots_[root.root_id] = root;
    return true;
}

bool TrustDependencyHypergraph::add_component(const DependentComponent& comp, std::string* err) {
    if (comp.component_id.empty()) {
        if (err) *err = "component_id cannot be empty";
        return false;
    }
    if (components_.count(comp.component_id) > 0) {
        if (err) *err = "duplicate component_id: " + comp.component_id;
        return false;
    }
    if (comp.direct_roots.empty()) {
        if (err) *err = "component " + comp.component_id + " must declare at least one dependency root";
        return false;
    }
    for (const auto& r : comp.direct_roots) {
        if (roots_.count(r) == 0) {
            if (err) *err = "component " + comp.component_id + " references unknown root: " + r;
            return false;
        }
    }
    components_[comp.component_id] = comp;
    return true;
}

bool TrustDependencyHypergraph::add_math_reduction(const MathReductionEdge& edge, std::string* err) {
    auto it_from = roots_.find(edge.from_math_root);
    auto it_to = roots_.find(edge.to_math_root);
    if (it_from == roots_.end() || it_to == roots_.end()) {
        if (err) *err = "math reduction references unknown root";
        return false;
    }
    if (it_from->second.stratum != TrustStratum::CRYPTO_MATH ||
        it_to->second.stratum != TrustStratum::CRYPTO_MATH) {
        if (err) *err = "math reduction edges must connect CRYPTO_MATH stratum roots only";
        return false;
    }
    reductions_.push_back(edge);
    return true;
}

bool TrustDependencyHypergraph::set_component_availability(
    const std::string& component_id,
    bool available,
    std::string* err
) {
    auto it = components_.find(component_id);
    if (it == components_.end()) {
        if (err) *err = "unknown component: " + component_id;
        return false;
    }
    it->second.available = available;
    return true;
}

bool TrustDependencyHypergraph::has_root(const std::string& root_id) const {
    return roots_.count(root_id) > 0;
}

bool TrustDependencyHypergraph::has_component(const std::string& component_id) const {
    return components_.count(component_id) > 0;
}

std::set<std::string> TrustDependencyHypergraph::closure(const std::set<std::string>& initiating_roots) const {
    std::set<std::string> visited;
    std::queue<std::string> q;
    for (const auto& r : initiating_roots) {
        if (roots_.count(r) > 0 && visited.insert(r).second) {
            q.push(r);
        }
    }
    while (!q.empty()) {
        const std::string cur = q.front();
        q.pop();
        for (const auto& edge : reductions_) {
            if (edge.from_math_root == cur && visited.insert(edge.to_math_root).second) {
                q.push(edge.to_math_root);
            }
        }
    }
    return visited;
}

std::set<std::string> TrustDependencyHypergraph::compromised_components(
    const std::set<std::string>& initiating_roots
) const {
    const auto closed = closure(initiating_roots);
    std::set<std::string> compromised;
    for (const auto& [cid, comp] : components_) {
        for (const auto& dep : comp.direct_roots) {
            if (closed.count(dep) > 0) {
                compromised.insert(cid);
                break;
            }
        }
    }
    return compromised;
}

std::set<std::string> TrustDependencyHypergraph::blast_radius(const std::string& root_id) const {
    if (roots_.count(root_id) == 0) {
        return {};
    }
    return compromised_components({root_id});
}

bool TrustDependencyHypergraph::shared_dependency_is_intransitive() const {
    auto shares_root = [&](const DependentComponent& a, const DependentComponent& b) -> bool {
        for (const auto& r : a.direct_roots) {
            if (b.direct_roots.count(r) > 0) return true;
        }
        return false;
    };

    for (const auto& [id_a, ca] : components_) {
        for (const auto& [id_b, cb] : components_) {
            if (id_a == id_b || !shares_root(ca, cb)) continue;
            for (const auto& [id_c, cc] : components_) {
                if (id_c == id_a || id_c == id_b) continue;
                if (shares_root(cb, cc) && !shares_root(ca, cc)) {
                    return true;
                }
            }
        }
    }
    return false;
}

std::size_t TrustDependencyHypergraph::unknown_dependency_component_count() const {
    std::size_t count = 0;
    for (const auto& [_, comp] : components_) {
        if (comp.has_unknown_dependencies) {
            ++count;
        }
    }
    return count;
}

std::vector<std::string> TrustDependencyHypergraph::validate_graph() const {
    std::vector<std::string> issues;
    if (roots_.empty()) {
        issues.push_back("Hypergraph has zero declared roots");
    }
    if (components_.empty()) {
        issues.push_back("Hypergraph has zero declared components");
    }
    for (const auto& [cid, comp] : components_) {
        if (comp.direct_roots.empty()) {
            issues.push_back("Component " + cid + " has empty dependency set");
        }
        for (const auto& r : comp.direct_roots) {
            if (roots_.count(r) == 0) {
                issues.push_back("Component " + cid + " references undeclared root " + r);
            }
        }
    }
    return issues;
}

} // namespace ailee::independence
