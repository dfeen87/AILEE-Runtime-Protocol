#include "ailee/approval/ApprovalGate.hpp"
#include <algorithm>
#include <cctype>
#include <cmath>
#include <set>

namespace {

bool is_sha256_hex(const std::string& value) {
    if (value.size() != 66 || value[0] != '0' || value[1] != 'x') {
        return false;
    }
    return std::all_of(value.begin() + 2, value.end(), [](unsigned char ch) {
        return std::isxdigit(ch) != 0;
    });
}

} // namespace

namespace ailee::approval {

GateDecision ApprovalGate::evaluate_factors(const ApprovalFactors& factors) const {
    const auto& rules = constitution_.rules();
    GateDecision decision;
    decision.advisory_only = true;
    decision.qualified_authorization = false;

    if (!constitution_.validate_rules()) {
        decision.rejection_reason = "Invalid governance constitution";
        decision.evaluated_factors.push_back("Governance constitution -> FAIL");
        return decision;
    }

    // Factor 1: Threshold quorum
    bool quorum_count_ok = (factors.quorum_count >= rules.min_quorum_threshold);
    bool total_validators_ok = (factors.total_validators >= rules.min_quorum_threshold);
    bool bounds_ok = (factors.quorum_count <= factors.total_validators);
    decision.quorum_passed = quorum_count_ok && total_validators_ok && bounds_ok;

    decision.evaluated_factors.push_back(
        "Factor 1 Quorum (advisory): " + std::to_string(factors.quorum_count) + "/" +
        std::to_string(factors.total_validators) + " (min threshold: " +
        std::to_string(rules.min_quorum_threshold) + ") -> " +
        (decision.quorum_passed ? "PASS" : "FAIL")
    );

    // Factor 2: Caller-reported signatures (advisory only)
    bool op_ok = (!rules.require_operator_signature || factors.operator_signature_valid);
    bool sys_ok = (!rules.require_system_signature || factors.system_signature_valid);
    decision.signatures_valid = op_ok && sys_ok;
    decision.evaluated_factors.push_back(
        "Factor 2 Signatures (advisory): operator=" + std::string(op_ok ? "OK" : "INVALID") +
        ", system=" + std::string(sys_ok ? "OK" : "INVALID") + " -> " +
        (decision.signatures_valid ? "PASS" : "FAIL")
    );

    // Factor 3: ZK Proof state & Recursion Root consistency
    bool root_non_empty = !factors.zk_recursion_root.empty();
    bool root_non_zero = (factors.zk_recursion_root != "0x0000000000000000000000000000000000000000000000000000000000000000" &&
                          factors.zk_recursion_root != "0x0");
    bool root_well_formed = is_sha256_hex(factors.zk_recursion_root);
    decision.zk_valid = factors.zk_state_consistent && root_non_empty && root_non_zero && root_well_formed;

    decision.evaluated_factors.push_back(
        "Factor 3 ZK State: " + std::string(decision.zk_valid ? "CONSISTENT" : "INCONSISTENT") +
        " (root: " + (root_non_empty ? (root_non_zero ? "VALID" : "ZERO_STALE") : "EMPTY") + ")"
    );

    // Factor 4: Posture score threshold enforcement
    double max_allowed = rules.max_allowable_posture_score;
    decision.posture_passed = std::isfinite(factors.posture_score) && factors.posture_score >= 0.0 &&
                              factors.posture_score <= 10.0 && factors.posture_score <= max_allowed;
    decision.evaluated_factors.push_back(
        "Factor 4 Posture Score: " + std::to_string(factors.posture_score) +
        " <= " + std::to_string(max_allowed) + " -> " +
        (decision.posture_passed ? "PASS" : "FAIL")
    );

    // Factor 5: Temporal coherence index
    decision.coherence_passed = std::isfinite(factors.temporal_coherence_index) &&
                                factors.temporal_coherence_index >= 0.0 &&
                                factors.temporal_coherence_index <= 1.0 &&
                                factors.temporal_coherence_index >= rules.min_temporal_coherence;
    decision.evaluated_factors.push_back(
        "Factor 5 Temporal Coherence: " + std::to_string(factors.temporal_coherence_index) +
        " >= " + std::to_string(rules.min_temporal_coherence) + " -> " +
        (decision.coherence_passed ? "PASS" : "FAIL")
    );

    decision.approved = decision.quorum_passed &&
                        decision.signatures_valid &&
                        decision.zk_valid &&
                        decision.posture_passed &&
                        decision.coherence_passed;

    if (!decision.approved) {
        if (!decision.quorum_passed) decision.rejection_reason = "Quorum threshold not met";
        else if (!decision.signatures_valid) decision.rejection_reason = "Invalid operator or system signatures";
        else if (!decision.zk_valid) decision.rejection_reason = "ZK proof state inconsistent or stale recursion root";
        else if (!decision.posture_passed) decision.rejection_reason = "Posture risk score exceeds safety thresholds";
        else if (!decision.coherence_passed) decision.rejection_reason = "Temporal coherence index below threshold";
    }

    return decision;
}

GateDecision ApprovalGate::evaluate_context_bound(
    const auth::AuthorizationEnvelope& envelope,
    const std::vector<auth::SignedApproval>& approvals,
    const AuthorizationContext& context,
    const auth::TrustedKeyRegistry& registry,
    auth::ReplayNonceRegistry& replay_cache,
    bool consume_replay_nonce
) const {
    const auto& rules = constitution_.rules();
    GateDecision decision;
    decision.advisory_only = false;
    decision.qualified_authorization = false;
    decision.caller_proof_assertion_ignored = true;
    decision.proof_verified = false;
    decision.zk_valid = false;

    if (!constitution_.validate_rules()) {
        decision.rejection_reason = "Invalid governance constitution";
        return decision;
    }

    std::string env_err;
    if (!envelope.validate(&env_err)) {
        decision.rejection_reason = "Malformed authorization envelope: " + env_err;
        return decision;
    }

    const std::string expected_digest = envelope.envelope_digest();
    decision.envelope_digest = expected_digest;

    // 1. Context Binding: network, key epoch, policy version/digest, expiry
    if (envelope.runtime_network_id != context.runtime_network_id ||
        envelope.runtime_network_id != rules.runtime_network_id) {
        decision.rejection_reason = "Runtime network identity mismatch";
        return decision;
    }
    if (envelope.key_epoch != context.current_epoch) {
        decision.rejection_reason = "Wrong key epoch: envelope bound to epoch " +
                                    std::to_string(envelope.key_epoch) +
                                    ", active epoch is " + std::to_string(context.current_epoch);
        return decision;
    }
    if (envelope.policy_version != rules.policy_version ||
        envelope.policy_digest != constitution_.policy_digest()) {
        decision.rejection_reason = "Stale or mismatched policy version/digest";
        return decision;
    }
    if (envelope.expiry_tick < context.current_tick) {
        decision.rejection_reason = "Authorization envelope expired";
        return decision;
    }
    decision.context_valid = true;

    // 2. Replay protection check before accepting approvals
    if (replay_cache.has_seen(
            envelope.runtime_network_id, envelope.key_epoch, envelope.principal_id, envelope.replay_nonce)) {
        decision.rejection_reason = "Replayed authorization nonce rejected";
        return decision;
    }
    decision.replay_checked = true;

    // 3. No reliance on caller-asserted proof booleans; fail closed if policy mandates verified ZK SNARK backend.
    const bool zk_required = rules.require_verified_zk_proof || context.require_verified_zk_proof;
    if (zk_required) {
        decision.capability_supported = false;
        decision.rejection_reason =
            "UNSUPPORTED_CAPABILITY: Verified ZK SNARK backend unavailable; caller-asserted proof validity forbidden";
        return decision;
    }

    decision.posture_passed = std::isfinite(context.authoritative_posture_score) &&
                              context.authoritative_posture_score >= 0.0 &&
                              context.authoritative_posture_score <= 10.0 &&
                              context.authoritative_posture_score <= rules.max_allowable_posture_score;
    decision.coherence_passed = std::isfinite(context.authoritative_temporal_coherence) &&
                                context.authoritative_temporal_coherence >= 0.0 &&
                                context.authoritative_temporal_coherence <= 1.0 &&
                                context.authoritative_temporal_coherence >= rules.min_temporal_coherence;

    // 4. Cryptographically verify distinct eligible signers bound to exact envelope
    const std::string canonical_msg = envelope.canonical_signing_bytes();
    const bool pq_required = rules.require_post_quantum_approval || context.require_post_quantum;
    if (pq_required && !auth::CryptographicVerifier::query_capability(auth::SignatureAlgorithm::ML_DSA_65).supported) {
        decision.capability_supported = false;
        decision.rejection_reason = "UNSUPPORTED_CAPABILITY: Post-quantum verifier backend unavailable; downgrade forbidden";
        return decision;
    }

    std::set<std::string> distinct_signers;
    bool operator_verified = false;
    bool system_verified = false;
    bool pq_verified = false;
    std::string sig_failure_detail;

    for (const auto& approval : approvals) {
        if (approval.bound_envelope_digest != expected_digest) {
            sig_failure_detail = "Mixed-context approval digest mismatch";
            continue;
        }
        std::string reg_reason;
        auto key_opt = registry.lookup_eligible_key(
            approval.key_id,
            approval.signer_id,
            envelope.runtime_network_id,
            envelope.key_epoch,
            envelope.operation,
            &reg_reason
        );
        if (!key_opt.has_value()) {
            sig_failure_detail = reg_reason;
            continue;
        }
        const auto& key = key_opt.value();
        if (key.role == auth::KeyRole::RECOVERY_AUTHORITY &&
            envelope.operation != "GOVERNED_EPOCH_RECOVERY") {
            sig_failure_detail = "RECOVERY_AUTHORITY key cannot authorize operational transitions";
            continue;
        }
        if (key.algorithm != approval.algorithm) {
            sig_failure_detail = "Algorithm mismatch against trusted key registry";
            continue;
        }

        const auto ver = auth::CryptographicVerifier::verify_signature(key, canonical_msg, approval.signature_hex);
        if (ver.status == auth::VerificationStatus::UNSUPPORTED_CAPABILITY) {
            decision.capability_supported = false;
            decision.rejection_reason = ver.detail;
            return decision;
        }
        if (!ver.verified) {
            sig_failure_detail = ver.detail;
            continue;
        }

        distinct_signers.insert(key.signer_id);
        if (key.role == auth::KeyRole::OPERATOR) operator_verified = true;
        if (key.role == auth::KeyRole::SYSTEM) system_verified = true;
        if (auth::is_post_quantum(key.algorithm)) pq_verified = true;
    }

    decision.distinct_verified_signers = static_cast<uint32_t>(distinct_signers.size());
    decision.quorum_passed = (decision.distinct_verified_signers >= rules.min_quorum_threshold);
    const bool op_ok = (!rules.require_operator_signature || operator_verified);
    const bool sys_ok = (!rules.require_system_signature || system_verified);
    const bool pq_ok = (!pq_required || pq_verified);
    decision.signatures_valid = op_ok && sys_ok && pq_ok;

    decision.evaluated_factors.push_back(
        "Distinct Verified Signers: " + std::to_string(decision.distinct_verified_signers) +
        " >= " + std::to_string(rules.min_quorum_threshold) +
        " -> " + (decision.quorum_passed ? "PASS" : "FAIL")
    );
    decision.evaluated_factors.push_back(
        "Roles & PQ: operator=" + std::string(op_ok ? "OK" : "MISSING") +
        ", system=" + std::string(sys_ok ? "OK" : "MISSING") +
        ", pq=" + std::string(pq_ok ? "OK" : "MISSING")
    );

    decision.approved = decision.context_valid &&
                        decision.replay_checked &&
                        decision.capability_supported &&
                        decision.quorum_passed &&
                        decision.signatures_valid &&
                        decision.posture_passed &&
                        decision.coherence_passed;

    if (!decision.approved) {
        if (!decision.quorum_passed) {
            decision.rejection_reason = sig_failure_detail.empty()
                ? "Insufficient distinct verified signers"
                : "Insufficient distinct verified signers (" + sig_failure_detail + ")";
        } else if (!decision.signatures_valid) {
            decision.rejection_reason = !pq_ok
                ? "Required post-quantum approval missing"
                : "Required operator or system cryptographic signature missing";
        } else if (!decision.posture_passed) {
            decision.rejection_reason = "Authoritative posture risk score exceeds threshold";
        } else if (!decision.coherence_passed) {
            decision.rejection_reason = "Authoritative temporal coherence below threshold";
        }
        return decision;
    }

    if (consume_replay_nonce) {
        replay_cache.record_nonce(
            envelope.runtime_network_id, envelope.key_epoch, envelope.principal_id, envelope.replay_nonce
        );
    }
    decision.qualified_authorization = true;
    return decision;
}

} // namespace ailee::approval
