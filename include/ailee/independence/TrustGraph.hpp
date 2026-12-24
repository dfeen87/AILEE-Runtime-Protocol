#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace ailee::independence {

enum class TrustStratum {
    ADMINISTRATOR,
    SIGNING_SYSTEM,
    KEY_STORE,
    INFRASTRUCTURE,
    RECOVERY_AUTHORITY,
    POLICY_CONTROL,
    CRYPTO_MATH
};

std::string stratum_to_string(TrustStratum s);

struct TrustRoot {
    std::string root_id;
    TrustStratum stratum{TrustStratum::INFRASTRUCTURE};
    std::string description;
    bool assumed_always_compromised{false};
};

struct DependentComponent {
    std::string component_id;
    std::string role;
    std::string declared_algorithm{"ED25519"};
    std::set<std::string> direct_roots;
    bool available{true};
    bool has_unknown_dependencies{false};
    std::string unknown_dependency_note;
};

struct MathReductionEdge {
    std::string from_math_root;
    std::string to_math_root;
    std::string justification;
};

/**
 * Bipartite Trust-Dependency Hypergraph H = (C, R, I, D).
 *
 * Unlike naive clustering or union-find approaches, shared dependency is NOT
 * treated as a transitive equivalence relation: components share specific roots
 * in I(c) ⊆ R, while optional directed reduction edges D ⊆ R_math × R_math
 * model cryptographic reduction implications via cl_D(F).
 */
class TrustDependencyHypergraph {
public:
    bool add_root(const TrustRoot& root, std::string* err = nullptr);
    bool add_component(const DependentComponent& comp, std::string* err = nullptr);
    bool add_math_reduction(const MathReductionEdge& edge, std::string* err = nullptr);
    bool set_component_availability(const std::string& component_id, bool available, std::string* err = nullptr);

    bool has_root(const std::string& root_id) const;
    bool has_component(const std::string& component_id) const;

    const std::map<std::string, TrustRoot>& roots() const { return roots_; }
    const std::map<std::string, DependentComponent>& components() const { return components_; }
    const std::vector<MathReductionEdge>& math_reductions() const { return reductions_; }

    /// Reflexive-transitive closure cl_D(F) over CRYPTO_MATH reduction edges (OR-incidence).
    std::set<std::string> closure(const std::set<std::string>& initiating_roots) const;

    /// Set of components whose dependency set intersects cl_D(initiating_roots).
    std::set<std::string> compromised_components(const std::set<std::string>& initiating_roots) const;

    /// Effective blast radius of a single initiating root.
    std::set<std::string> blast_radius(const std::string& root_id) const;

    /// Explicit counterexample check: proves whether shared-dependency relation on C is non-transitive.
    bool shared_dependency_is_intransitive() const;

    /// Count components with declared unverified/unknown dependency surfaces.
    std::size_t unknown_dependency_component_count() const;

    std::vector<std::string> validate_graph() const;

private:
    std::map<std::string, TrustRoot> roots_;
    std::map<std::string, DependentComponent> components_;
    std::vector<MathReductionEdge> reductions_;
};

} // namespace ailee::independence
