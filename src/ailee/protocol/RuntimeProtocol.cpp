#include "ailee/protocol/RuntimeProtocol.hpp"

namespace ailee::protocol {

RuntimeProtocol::RuntimeProtocol()
    : approval_gate_(constitution_),
      active_epoch_id_(1),
      active_epoch_hash_(auth::sha256_prefixed("AILEE_EPOCH_1")) {}

RuntimeProtocol::RuntimeProtocol(governance::GovernanceConstitution constitution)
    : constitution_(std::move(constitution)),
      approval_gate_(constitution_),
      active_epoch_id_(1),
      active_epoch_hash_(auth::sha256_prefixed("AILEE_EPOCH_1")) {}

void RuntimeProtocol::set_active_epoch(uint64_t epoch_id, const std::string& epoch_hash) {
    active_epoch_id_ = epoch_id;
    active_epoch_hash_ = epoch_hash.empty()
        ? auth::sha256_prefixed("AILEE_EPOCH_" + std::to_string(epoch_id))
        : epoch_hash;
}

RuntimeState RuntimeProtocol::evaluate_and_record(const posture::PostureEvaluationInput& posture_input,
                                                  const approval::ApprovalFactors& approval_factors,
                                                  const std::string& operator_id,
                                                  const std::string& operator_sig) {
    RuntimeState state;
    state.version = "45.0.0";
    state.active_epoch_id = active_epoch_id_;

    // 1. Operational compartment gate: fail closed if core/governance/ledger is quarantined or isolated
    for (const char* comp_id : {"core-execution", "alcoa-ledger"}) {
        const auto comp = compartment_sm_.get_compartment(comp_id);
        if (comp.state != compartments::CompartmentState::ACTIVE) {
            state.last_gate_decision.approved = false;
            state.last_gate_decision.qualified_authorization = false;
            state.last_gate_decision.rejection_reason =
                std::string("Compartment not ACTIVE: ") + comp_id + " (" +
                compartments::CompartmentStateMachine::state_to_string(comp.state) + ")";
            state.healthy = false;
            return state;
        }
    }

    // 2. Posture Evaluation
    state.posture = posture_engine_.evaluate(posture_input);

    // 2. Interpretation
    interpretation::InterpretationInput interp_input;
    interp_input.volatility = posture_input.recent_volatility;
    interp_input.fee_rate = state.posture.canonical_signal_energy.value_or(posture_input.current_fee_rate);
    interp_input.high_fee_band = posture_input.high_fee_band;
    interp_input.block_lag_seconds = posture_input.time_since_last_block;
    interp_input.coherence_score = state.posture.temporal_coherence_index;

    state.interpretation = interpretation_engine_.interpret(interp_input);

    // 3. Legacy Advisory Approval Gate Evaluation (never confers qualified authorization)
    auto bound_factors = approval_factors;
    bound_factors.posture_score = state.posture.risk_score;
    bound_factors.temporal_coherence_index = state.posture.temporal_coherence_index;
    state.last_gate_decision = approval_gate_.evaluate_factors(bound_factors);
    state.last_gate_decision.advisory_only = true;
    state.last_gate_decision.qualified_authorization = false;

    // 4. Reject non-finite telemetry before ledger append
    if (!state.posture.canonical_signal_energy.has_value()) {
        state.healthy = false;
        return state;
    }

    ledger::AlcoaEntry entry;
    entry.operator_id = operator_id;
    entry.system_id = "ailee-v37-core";
    entry.operator_signature = operator_sig;
    entry.human_readable_summary = state.posture.summary;
    entry.regime_label = state.posture.regime_id;
    entry.compartment_label = "core-execution";
    entry.epoch_id = active_epoch_id_;
    entry.epoch_hash = active_epoch_hash_;
    entry.source_system = "AILEE-Trust-Layer-39.0.0-advisory";
    entry.posture_regime_id = state.posture.regime_id;
    entry.posture_score = state.posture.risk_score;
    entry.zk_recursion_root = approval_factors.zk_recursion_root.empty()
        ? "0x0000000000000000000000000000000000000000"
        : approval_factors.zk_recursion_root;
    entry.temporal_coherence_index = state.posture.temporal_coherence_index;
    entry.signal_energy = *state.posture.canonical_signal_energy;
    entry.coherence_score = state.posture.temporal_coherence_index;
    entry.policy_version = constitution_.rules().policy_version;
    entry.policy_digest = constitution_.policy_digest();
    entry.runtime_network_id = constitution_.rules().runtime_network_id;
    entry.transition_context = "legacy-advisory-compatibility";
    entry.qualified_authorization = false;

    ledger_.record_entry(entry);
    state.last_ledger_entry = ledger_.get_latest_entry();

    state.healthy = state.last_gate_decision.approved &&
                    (state.interpretation.regime == interpretation::InterpretationRegime::NOMINAL);

    return state;
}

RuntimeState RuntimeProtocol::authorize_and_record(
    const posture::PostureEvaluationInput& posture_input,
    const auth::AuthorizationEnvelope& envelope,
    const std::vector<auth::SignedApproval>& approvals,
    const auth::TrustedKeyRegistry& registry,
    auth::ReplayNonceRegistry& replay_cache,
    uint64_t current_tick,
    const std::string& zk_recursion_root,
    bool zk_state_consistent,
    const std::string& transition_context
) {
    RuntimeState state;
    state.version = "45.0.0";
    state.active_epoch_id = active_epoch_id_;

    // 0. Compartment state machine gate: refuse governed transitions if required compartments are isolated/quarantined
    for (const char* comp_id : {"core-execution", "governance-gate", "alcoa-ledger"}) {
        const auto comp = compartment_sm_.get_compartment(comp_id);
        if (comp.state != compartments::CompartmentState::ACTIVE) {
            state.last_gate_decision.approved = false;
            state.last_gate_decision.qualified_authorization = false;
            state.last_gate_decision.rejection_reason =
                std::string("Compartment not ACTIVE: ") + comp_id + " (" +
                compartments::CompartmentStateMachine::state_to_string(comp.state) + ")";
            state.healthy = false;
            return state;
        }
    }

    // 1. Authoritative Posture & Interpretation from telemetry
    state.posture = posture_engine_.evaluate(posture_input);

    interpretation::InterpretationInput interp_input;
    interp_input.volatility = posture_input.recent_volatility;
    interp_input.fee_rate = state.posture.canonical_signal_energy.value_or(posture_input.current_fee_rate);
    interp_input.high_fee_band = posture_input.high_fee_band;
    interp_input.block_lag_seconds = posture_input.time_since_last_block;
    interp_input.coherence_score = state.posture.temporal_coherence_index;
    state.interpretation = interpretation_engine_.interpret(interp_input);

    if (!state.posture.canonical_signal_energy.has_value()) {
        state.last_gate_decision.approved = false;
        state.last_gate_decision.qualified_authorization = false;
        state.last_gate_decision.rejection_reason = "Malformed non-finite telemetry rejected";
        state.healthy = false;
        return state;
    }

    // 2. Context-bound cryptographic authorization
    approval::AuthorizationContext auth_ctx;
    auth_ctx.current_tick = current_tick;
    auth_ctx.current_epoch = active_epoch_id_;
    auth_ctx.runtime_network_id = constitution_.rules().runtime_network_id;
    auth_ctx.authoritative_posture_score = state.posture.risk_score;
    auth_ctx.authoritative_temporal_coherence = state.posture.temporal_coherence_index;
    auth_ctx.zk_recursion_root = zk_recursion_root;
    auth_ctx.zk_state_consistent = zk_state_consistent;
    auth_ctx.require_post_quantum = constitution_.rules().require_post_quantum_approval;
    auth_ctx.require_verified_zk_proof = constitution_.rules().require_verified_zk_proof;

    state.last_gate_decision = approval_gate_.evaluate_context_bound(
        envelope, approvals, auth_ctx, registry, replay_cache
    );

    // Non-mutating rejection: do NOT append failed authorization to canonical ALCOA state.
    if (!state.last_gate_decision.approved || !state.last_gate_decision.qualified_authorization) {
        state.healthy = false;
        return state;
    }

    // 3. Record verified context-bound ALCOA entry with actual dynamic epoch & policy context
    ledger::AlcoaEntry entry;
    entry.operator_id = envelope.principal_id;
    entry.system_id = "ailee-v39-governed-runtime";
    entry.operator_signature = state.last_gate_decision.envelope_digest;
    entry.human_readable_summary = "Authorized " + envelope.operation + ": " + state.posture.summary;
    entry.regime_label = state.posture.regime_id;
    entry.compartment_label = "governance-gate";
    entry.epoch_id = active_epoch_id_;
    entry.epoch_hash = active_epoch_hash_;
    entry.source_system = "AILEE-Runtime-Protocol";
    entry.posture_regime_id = state.posture.regime_id;
    entry.posture_score = state.posture.risk_score;
    entry.zk_recursion_root = zk_recursion_root;
    entry.temporal_coherence_index = state.posture.temporal_coherence_index;
    entry.signal_energy = *state.posture.canonical_signal_energy;
    entry.coherence_score = state.posture.temporal_coherence_index;
    entry.policy_version = envelope.policy_version;
    entry.policy_digest = envelope.policy_digest;
    entry.envelope_digest = state.last_gate_decision.envelope_digest;
    entry.runtime_network_id = envelope.runtime_network_id;
    entry.transition_context = transition_context;
    entry.qualified_authorization = true;
    entry.distinct_verified_signers = state.last_gate_decision.distinct_verified_signers;

    ledger_.record_entry(entry);
    state.last_ledger_entry = ledger_.get_latest_entry();
    state.healthy = (state.interpretation.regime == interpretation::InterpretationRegime::NOMINAL);
    return state;
}

} // namespace ailee::protocol
