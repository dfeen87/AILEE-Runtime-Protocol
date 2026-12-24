#pragma once

#include "ailee/auth/AuthorizationEnvelope.hpp"
#include "ailee/auth/CryptoVerifier.hpp"
#include "ailee/governance/GovernanceConstitution.hpp"
#include <cstdint>
#include <string>
#include <vector>

namespace ailee::approval {

// Legacy advisory-only factor struct (preserved for backward-compatibility tests only;
// NEVER confers qualified authorization).
struct ApprovalFactors {
    uint32_t quorum_count{0};
    uint32_t total_validators{0};
    bool operator_signature_valid{false};
    bool system_signature_valid{false};
    bool zk_state_consistent{false};
    double posture_score{0.0};
    double temporal_coherence_index{0.0};
    std::string zk_recursion_root;
};

struct AuthorizationContext {
    uint64_t current_tick{0};
    uint64_t current_epoch{1};
    std::string runtime_network_id{"ailee-v39-sim"};
    double authoritative_posture_score{10.0};
    double authoritative_temporal_coherence{0.0};
    std::string zk_recursion_root;
    bool zk_state_consistent{false}; // Ignored for authoritative decisions (caller proof assertions forbidden)
    bool require_post_quantum{false};
    bool require_verified_zk_proof{false};
};

struct GateDecision {
    bool approved{false};
    bool qualified_authorization{false};
    bool advisory_only{false};
    bool quorum_passed{false};
    bool signatures_valid{false};
    bool context_valid{false};
    bool replay_checked{false};
    bool zk_valid{false};
    bool proof_verified{false};
    bool caller_proof_assertion_ignored{true};
    bool posture_passed{false};
    bool coherence_passed{false};
    bool capability_supported{true};
    uint32_t distinct_verified_signers{0};
    std::string envelope_digest;
    std::string rejection_reason;
    std::vector<std::string> evaluated_factors;
};

class ApprovalGate {
public:
    ApprovalGate() : constitution_() {}
    explicit ApprovalGate(governance::GovernanceConstitution constitution)
        : constitution_(constitution) {}

    // Legacy compatibility evaluator. Always sets advisory_only=true and qualified_authorization=false.
    GateDecision evaluate_factors(const ApprovalFactors& factors) const;

    // Context-bound cryptographic authorization gate (Phase 39C/39I).
    // Evaluates distinct eligible signers over canonical AuthorizationEnvelope,
    // enforces policy/epoch/network/expiry/replay protection, ignores caller proof booleans,
    // and checks authoritative posture. Optionally defers nonce consumption until WAL fsync.
    GateDecision evaluate_context_bound(
        const auth::AuthorizationEnvelope& envelope,
        const std::vector<auth::SignedApproval>& approvals,
        const AuthorizationContext& context,
        const auth::TrustedKeyRegistry& registry,
        auth::ReplayNonceRegistry& replay_cache,
        bool consume_replay_nonce = true
    ) const;

    void set_constitution(const governance::GovernanceConstitution& constitution) { constitution_ = constitution; }
    const governance::GovernanceConstitution& constitution() const { return constitution_; }

private:
    governance::GovernanceConstitution constitution_;
};

} // namespace ailee::approval
