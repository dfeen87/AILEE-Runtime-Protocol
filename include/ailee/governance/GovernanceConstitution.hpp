#pragma once

#include "ailee/auth/AuthorizationEnvelope.hpp"
#include <cmath>
#include <cstdint>
#include <iomanip>
#include <limits>
#include <locale>
#include <sstream>
#include <string>
#include <vector>

namespace ailee::governance {

struct ConstitutionRules {
    uint32_t min_quorum_threshold{3};
    uint32_t min_recovery_quorum{2};
    uint64_t min_epoch_duration_ticks{1};
    uint64_t max_epoch_duration_ticks{10000};
    double max_allowable_posture_score{2.5}; // Upper bound on acceptable posture risk score
    double min_posture_score{2.5};           // Kept for backward compatibility
    double min_temporal_coherence{0.70};
    bool require_operator_signature{true};
    bool require_system_signature{true};
    bool require_post_quantum_approval{false};
    bool require_verified_zk_proof{false};
    std::string policy_version{"v39.0.0"};
    std::string runtime_network_id{"ailee-v39-sim"};
    std::string constitution_id{"v39.0.0-canonical-constitution"};
};

class GovernanceConstitution {
public:
    GovernanceConstitution() : rules_() {}
    explicit GovernanceConstitution(ConstitutionRules rules) : rules_(rules) {
        if (rules_.max_allowable_posture_score != rules_.min_posture_score) {
            rules_.min_posture_score = rules_.max_allowable_posture_score;
        }
    }

    const ConstitutionRules& rules() const { return rules_; }
    void update_rules(const ConstitutionRules& new_rules) {
        rules_ = new_rules;
        rules_.min_posture_score = rules_.max_allowable_posture_score;
    }

    bool validate_rules() const {
        return rules_.min_quorum_threshold > 0 &&
               rules_.min_recovery_quorum > 0 &&
               rules_.min_epoch_duration_ticks >= 1 &&
               rules_.max_epoch_duration_ticks >= rules_.min_epoch_duration_ticks &&
               std::isfinite(rules_.max_allowable_posture_score) &&
               rules_.max_allowable_posture_score >= 0.0 &&
               rules_.max_allowable_posture_score <= 10.0 &&
               std::isfinite(rules_.min_temporal_coherence) &&
               rules_.min_temporal_coherence >= 0.0 &&
               rules_.min_temporal_coherence <= 1.0 &&
               !rules_.policy_version.empty() &&
               !rules_.runtime_network_id.empty() &&
               !rules_.constitution_id.empty();
    }

    std::string policy_digest() const {
        std::ostringstream oss;
        oss.imbue(std::locale::classic());
        oss << std::setprecision(std::numeric_limits<double>::max_digits10);
        oss << "AILEE_POLICY_V2|"
            << rules_.constitution_id << "|"
            << rules_.policy_version << "|"
            << rules_.runtime_network_id << "|"
            << rules_.min_quorum_threshold << "|"
            << rules_.min_recovery_quorum << "|"
            << rules_.min_epoch_duration_ticks << "|"
            << rules_.max_epoch_duration_ticks << "|"
            << rules_.max_allowable_posture_score << "|"
            << rules_.min_temporal_coherence << "|"
            << (rules_.require_operator_signature ? 1 : 0) << "|"
            << (rules_.require_system_signature ? 1 : 0) << "|"
            << (rules_.require_post_quantum_approval ? 1 : 0) << "|"
            << (rules_.require_verified_zk_proof ? 1 : 0);
        return ailee::auth::sha256_prefixed(oss.str());
    }

private:
    ConstitutionRules rules_;
};

} // namespace ailee::governance
