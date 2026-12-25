#pragma once

#include "ailee/governance/GovernanceConstitution.hpp"
#include "ailee/posture/PostureEngine.hpp"
#include "ailee/interpretation/InterpretationEngine.hpp"
#include "ailee/approval/ApprovalGate.hpp"
#include "ailee/ledger/AlcoaLedger.hpp"
#include "ailee/compartments/CompartmentStateMachine.hpp"

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace ailee::protocol {

struct RuntimeState {
    std::string version{"45.0.0"};
    uint64_t active_epoch_id{1};
    posture::PostureResult posture;
    interpretation::InterpretationResult interpretation;
    approval::GateDecision last_gate_decision;
    ledger::AlcoaEntry last_ledger_entry;
    bool healthy{true};
};

class RuntimeProtocol {
public:
    RuntimeProtocol();
    explicit RuntimeProtocol(governance::GovernanceConstitution constitution);

    // Legacy advisory compatibility pipeline (advisory_only=true, qualified_authorization=false).
    // Preserved for backward-compatibility tests; never authorizes governed state transitions.
    RuntimeState evaluate_and_record(const posture::PostureEvaluationInput& posture_input,
                                     const approval::ApprovalFactors& approval_factors,
                                     const std::string& operator_id,
                                     const std::string& operator_sig);

    // Context-bound cryptographic authorization pipeline (Phase 39C).
    // Evaluates authoritative posture/coherence, verifies distinct cryptographic approvals
    // against TrustedKeyRegistry and ReplayNonceRegistry, and appends to ALCOA ledger ONLY
    // when authorization succeeds.
    RuntimeState authorize_and_record(const posture::PostureEvaluationInput& posture_input,
                                      const auth::AuthorizationEnvelope& envelope,
                                      const std::vector<auth::SignedApproval>& approvals,
                                      const auth::TrustedKeyRegistry& registry,
                                      auth::ReplayNonceRegistry& replay_cache,
                                      uint64_t current_tick,
                                      const std::string& zk_recursion_root,
                                      bool zk_state_consistent,
                                      const std::string& transition_context = "governed-transition");

    void set_active_epoch(uint64_t epoch_id, const std::string& epoch_hash = "");
    uint64_t active_epoch_id() const { return active_epoch_id_; }
    const std::string& active_epoch_hash() const { return active_epoch_hash_; }

    posture::PostureEngine& posture_engine() { return posture_engine_; }
    interpretation::InterpretationEngine& interpretation_engine() { return interpretation_engine_; }
    approval::ApprovalGate& approval_gate() { return approval_gate_; }
    ledger::AlcoaLedger& ledger() { return ledger_; }
    compartments::CompartmentStateMachine& compartment_state_machine() { return compartment_sm_; }

private:
    governance::GovernanceConstitution constitution_;
    posture::PostureEngine posture_engine_;
    interpretation::InterpretationEngine interpretation_engine_;
    approval::ApprovalGate approval_gate_;
    ledger::AlcoaLedger ledger_;
    compartments::CompartmentStateMachine compartment_sm_;
    uint64_t active_epoch_id_{1};
    std::string active_epoch_hash_;
};

} // namespace ailee::protocol
