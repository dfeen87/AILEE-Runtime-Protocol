#pragma once

#include "ailee/approval/ApprovalGate.hpp"
#include "ailee/auth/AuthorizationEnvelope.hpp"
#include "ailee/dual_clock/CheckpointStateMachine.hpp"
#include "ailee/governance/GovernanceConstitution.hpp"
#include "ailee/ledger/AlcoaLedger.hpp"
#include "ailee/posture/PostureEngine.hpp"
#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace ailee::protocol {

enum class EpochLifecycleStatus {
    ACTIVE,
    EXPIRED,
    RENEWED,
    REVOKED,
    RECOVERED_LOCAL_ONLY
};

std::string epoch_status_to_string(EpochLifecycleStatus status);

struct EpochStateRecord {
    uint64_t epoch_id{1};
    uint64_t parent_epoch_id{0};
    std::string epoch_hash;
    std::string policy_version;
    std::string policy_digest;
    std::string transition_context;
    uint64_t activated_tick{1};
    uint64_t expires_tick{1000};
    uint64_t revoked_tick{0};
    EpochLifecycleStatus status{EpochLifecycleStatus::ACTIVE};
    std::string status_reason;
};

struct RejectionEvidenceRecord {
    uint64_t sequence{0};
    uint64_t tick{0};
    uint64_t epoch_id{0};
    std::string operation;
    std::string envelope_digest;
    std::string policy_digest;
    std::string reason;
    std::string evidence_digest;
};

struct EpochTransitionOutcome {
    bool accepted{false};
    bool duplicate_ignored{false};
    bool local_recovery_valid{false};
    bool bitcoin_consensus_restored{false};
    bool durable_write_failed{false};
    uint64_t active_epoch_id{0};
    std::string ledger_entry_id;
    std::string rejection_evidence_digest;
    std::string state_root;
    std::string detail;
};

struct RecoveryLoadReport {
    bool ok{false};
    bool snapshot_loaded{false};
    bool snapshot_root_corrupt{false};
    bool stale_snapshot_detected{false};
    bool partial_journal_tail_discarded{false};
    uint64_t replayed_journal_records{0};
    uint64_t ignored_duplicate_records{0};
    uint64_t active_epoch_id{0};
    std::string state_root;
    std::string detail;
};

/**
 * Phase 39E / 39I Governed Epoch Renewal, Revocation Isolation, and Atomic Recovery Manager.
 *
 * Enforces:
 * 1. Cross-epoch approval pooling rejected; all approvals verified within single active non-expired epoch.
 * 2. Policy-defined thresholds (min_recovery_quorum, duration bounds) & cryptographic binding of all
 *    transition parameters into envelope.payload_digest via canonical_transition_payload_digest.
 * 3. Non-poisoning rejection evidence isolation: unauthenticated/unsigned failures log to
 *    rejection_evidence.jsonl ONLY without tombstoning valid envelope digests; authenticated revocations
 *    and consumed replay nonces are monotonic and survive reorgs & crashes.
 * 4. Atomic Prepare -> WAL Fsync -> In-Memory Commit semantics (failed disk writes abort cleanly
 *    without partial state or replay mutation).
 * 5. Deterministic fresh-process recovery restoring ledger, epochs, revocations, enrolled keys,
 *    and consumed replay nonces while never conflating local recovery with Bitcoin consensus restoration.
 */
class EpochLifecycleManager {
public:
    explicit EpochLifecycleManager(
        const governance::GovernanceConstitution& constitution = governance::GovernanceConstitution(),
        std::string journal_dir = ""
    );

    void configure_persistence(const std::string& journal_dir);
    void inject_write_failure_for_test(bool fail_wal_write, bool fail_snapshot_write = false);

    void advance_tick(uint64_t new_tick);
    uint64_t current_tick() const { return current_tick_; }
    uint64_t active_epoch_id() const { return active_epoch_id_; }
    uint64_t highest_epoch_id() const { return highest_epoch_id_; }
    uint64_t last_applied_sequence() const { return last_applied_seq_; }
    const governance::GovernanceConstitution& constitution() const { return constitution_; }
    std::string compute_state_root() const;

    bool is_key_permanently_revoked(const std::string& key_id) const;
    bool is_epoch_revoked(uint64_t epoch_id) const;
    bool is_approval_tombstoned(const std::string& envelope_digest) const;

    EpochTransitionOutcome execute_governed_operation(
        const posture::PostureEvaluationInput& telemetry,
        const auth::AuthorizationEnvelope& envelope,
        const std::string& base_payload_digest,
        const std::vector<auth::SignedApproval>& approvals,
        const std::vector<uint64_t>& approval_claimed_epochs,
        auth::TrustedKeyRegistry& registry,
        auth::ReplayNonceRegistry& replay_cache,
        const std::string& transition_context = "governed-operation"
    );

    EpochTransitionOutcome renew_epoch(
        const posture::PostureEvaluationInput& telemetry,
        const auth::AuthorizationEnvelope& envelope,
        const std::string& base_payload_digest,
        const std::vector<auth::SignedApproval>& approvals,
        auth::TrustedKeyRegistry& registry,
        auth::ReplayNonceRegistry& replay_cache,
        uint64_t new_epoch_duration_ticks = 1000
    );

    /// Governed key enrollment bound to ENROLL_TRUSTED_KEY payload digest; atomic WAL persistence.
    EpochTransitionOutcome enroll_key_governed(
        const posture::PostureEvaluationInput& telemetry,
        const auth::AuthorizationEnvelope& envelope,
        const auth::TrustedKeyRecord& new_key,
        const std::vector<auth::SignedApproval>& approvals,
        auth::TrustedKeyRegistry& registry,
        auth::ReplayNonceRegistry& replay_cache
    );

    /// Governed revocation bound to REVOKE_AUTHORITY payload digest.
    EpochTransitionOutcome revoke_authority_governed(
        const posture::PostureEvaluationInput& telemetry,
        const auth::AuthorizationEnvelope& envelope,
        const std::vector<auth::SignedApproval>& approvals,
        uint64_t target_epoch_id,
        const std::string& target_key_id,
        const std::string& reason,
        auth::TrustedKeyRegistry& registry,
        auth::ReplayNonceRegistry& replay_cache
    );

    /// Internal/incident-drill revocation (never exposed to unauthenticated network callers).
    EpochTransitionOutcome revoke_authority_internal(
        uint64_t epoch_id,
        const std::string& key_id,
        const std::string& reason,
        auth::TrustedKeyRegistry* registry = nullptr
    );

    /// Governed recovery using strictly policy-defined `constitution_.rules().min_recovery_quorum`
    /// and signed duration/target-epoch payload binding (zero caller-supplied quorum override).
    EpochTransitionOutcome recover_governed(
        const posture::PostureEvaluationInput& telemetry,
        const auth::AuthorizationEnvelope& envelope,
        const std::string& base_payload_digest,
        const std::vector<auth::SignedApproval>& recovery_approvals,
        auth::TrustedKeyRegistry& registry,
        auth::ReplayNonceRegistry& replay_cache,
        uint64_t recovered_epoch_duration_ticks = 1000
    );

    EpochTransitionOutcome reconcile_external_reorg(
        dual_clock::CheckpointStateMachine& checkpoint_sm,
        uint64_t active_tip_height,
        const std::map<uint64_t, dual_clock::ExternalBlockObservation>& active_chain,
        const std::string& reason
    );

    bool save_snapshot_atomic(std::string* err = nullptr) const;

    RecoveryLoadReport recover_from_persistence(
        auth::TrustedKeyRegistry* registry_to_sync = nullptr,
        auth::ReplayNonceRegistry* replay_to_sync = nullptr,
        bool reject_corrupt_snapshot_fallback = false
    );

    const std::map<uint64_t, EpochStateRecord>& epochs() const { return epochs_; }
    const ledger::AlcoaLedger& accepted_ledger() const { return accepted_ledger_; }
    const std::vector<RejectionEvidenceRecord>& rejection_evidence() const { return rejection_evidence_; }
    const std::set<std::string>& revoked_key_ids() const { return revoked_key_ids_; }
    const std::set<uint64_t>& revoked_epoch_ids() const { return revoked_epoch_ids_; }
    const std::set<std::string>& rejected_envelope_digests() const { return rejected_envelope_digests_; }

private:
    governance::GovernanceConstitution constitution_;
    posture::PostureEngine posture_engine_;
    approval::ApprovalGate approval_gate_;
    ledger::AlcoaLedger accepted_ledger_;
    std::string journal_dir_;
    bool fail_wal_write_for_test_{false};
    bool fail_snapshot_write_for_test_{false};

    uint64_t current_tick_{1};
    uint64_t active_epoch_id_{1};
    uint64_t highest_epoch_id_{1};
    uint64_t last_applied_seq_{0};
    std::string last_journal_digest_;

    std::map<uint64_t, EpochStateRecord> epochs_;
    std::set<std::string> revoked_key_ids_;
    std::set<uint64_t> revoked_epoch_ids_;
    std::set<std::string> rejected_envelope_digests_;
    std::set<std::string> applied_event_digests_;
    std::set<auth::ReplayNonceRegistry::NonceKey> durably_consumed_nonces_;
    std::map<std::string, auth::TrustedKeyRecord> durably_enrolled_keys_;
    std::vector<RejectionEvidenceRecord> rejection_evidence_;

    void sync_expiry_locked();
    void record_rejection(
        uint64_t epoch_id,
        const std::string& operation,
        const std::string& envelope_digest,
        const std::string& policy_digest,
        const std::string& reason,
        bool authenticated_revoked_tombstone
    );
    bool append_accepted_journal_atomic(
        const std::string& event_type,
        const std::string& payload_json_str,
        const std::string& event_digest,
        uint64_t& out_new_seq,
        std::string& out_new_digest
    ) const;
    bool apply_journal_event(const std::string& event_type, const std::string& payload_str);
};

} // namespace ailee::protocol
