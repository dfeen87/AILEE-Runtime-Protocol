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
    bool bitcoin_consensus_restored{false}; // Explicitly NEVER equated with local governance recovery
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
 * Phase 39E Governed Epoch Renewal, Revocation Isolation, and Durable Recovery Manager.
 *
 * Security invariants enforced:
 * 1. Cross-epoch approval pooling is rejected (every approval must match active epoch_id).
 * 2. Rejected envelopes are recorded strictly in separate rejection evidence (never mutated into ALCOA state)
 *    and stored in a monotonic tombstone set that cannot be resurrected by external reorgs.
 * 3. Key and epoch revocations are monotonic; external Bitcoin reorgs reconcile checkpoint confirmation
 *    state ONLY and never restore revoked keys, revoked epochs, or rejected approvals.
 * 4. Recovery after compromise/revocation requires governed cryptographic authorization via
 *    RECOVERY_AUTHORITY keys rather than bypassing policy boundaries.
 * 5. Valid local recovery explicitly sets bitcoin_consensus_restored = false.
 */
class EpochLifecycleManager {
public:
    explicit EpochLifecycleManager(
        const governance::GovernanceConstitution& constitution = governance::GovernanceConstitution(),
        std::string journal_dir = ""
    );

    void configure_persistence(const std::string& journal_dir);
    void advance_tick(uint64_t new_tick);
    uint64_t current_tick() const { return current_tick_; }
    uint64_t active_epoch_id() const { return active_epoch_id_; }
    uint64_t highest_epoch_id() const { return highest_epoch_id_; }
    uint64_t last_applied_sequence() const { return last_applied_seq_; }
    std::string compute_state_root() const;

    bool is_key_permanently_revoked(const std::string& key_id) const;
    bool is_epoch_revoked(uint64_t epoch_id) const;
    bool is_approval_tombstoned(const std::string& envelope_digest) const;

    /// Evaluates context-bound approvals strictly within the single active non-expired epoch.
    /// Rejects cross-epoch pooled approvals (`signed_epoch_id != active_epoch_id`).
    EpochTransitionOutcome execute_governed_operation(
        const posture::PostureEvaluationInput& telemetry,
        const auth::AuthorizationEnvelope& envelope,
        const std::vector<auth::SignedApproval>& approvals,
        const std::vector<uint64_t>& approval_claimed_epochs,
        auth::TrustedKeyRegistry& registry,
        auth::ReplayNonceRegistry& replay_cache,
        const std::string& zk_recursion_root,
        bool zk_state_consistent,
        const std::string& transition_context = "governed-operation"
    );

    /// Governed epoch renewal: closes active epoch as RENEWED and activates epoch_id + 1.
    EpochTransitionOutcome renew_epoch(
        const posture::PostureEvaluationInput& telemetry,
        const auth::AuthorizationEnvelope& envelope,
        const std::vector<auth::SignedApproval>& approvals,
        auth::TrustedKeyRegistry& registry,
        auth::ReplayNonceRegistry& replay_cache,
        const std::string& zk_recursion_root,
        bool zk_state_consistent,
        uint64_t new_epoch_duration_ticks = 1000
    );

    /// Monotonically revokes a key and/or current epoch; optionally revokes keys in registry too.
    EpochTransitionOutcome revoke_authority(
        uint64_t epoch_id,
        const std::string& key_id,
        const std::string& reason,
        auth::TrustedKeyRegistry* registry = nullptr
    );

    /// Governed recovery transition: requires cryptographic verification by >= min_recovery_quorum
    /// non-revoked RECOVERY_AUTHORITY signers over operation "GOVERNED_EPOCH_RECOVERY".
    /// Never bypasses cryptographic verification or resets revocation tombstones.
    EpochTransitionOutcome recover_governed(
        const posture::PostureEvaluationInput& telemetry,
        const auth::AuthorizationEnvelope& envelope,
        const std::vector<auth::SignedApproval>& recovery_approvals,
        auth::TrustedKeyRegistry& registry,
        auth::ReplayNonceRegistry& replay_cache,
        const std::string& zk_recursion_root,
        bool zk_state_consistent,
        uint32_t min_recovery_quorum = 2,
        uint64_t recovered_epoch_duration_ticks = 1000
    );

    /// Handles external Bitcoin chain reorganization by invalidating orphaned checkpoints while
    /// preserving all monotonic revocations and rejected-approval tombstones.
    EpochTransitionOutcome reconcile_external_reorg(
        dual_clock::CheckpointStateMachine& checkpoint_sm,
        uint64_t active_tip_height,
        const std::map<uint64_t, dual_clock::ExternalBlockObservation>& active_chain,
        const std::string& reason
    );

    /// Atomically persists verified state snapshot (write temp -> flush -> rename).
    bool save_snapshot_atomic(std::string* err = nullptr) const;

    /// Deterministic recovery from snapshot + WAL journal, handling partial tail writes,
    /// stale snapshots, corrupt snapshot roots, corrupt WAL lines, and duplicates.
    RecoveryLoadReport recover_from_persistence(
        auth::TrustedKeyRegistry* registry_to_sync = nullptr,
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
    std::vector<RejectionEvidenceRecord> rejection_evidence_;

    void sync_expiry_locked();
    void record_rejection(
        uint64_t epoch_id,
        const std::string& operation,
        const std::string& envelope_digest,
        const std::string& policy_digest,
        const std::string& reason
    );
    bool append_accepted_journal(
        const std::string& event_type,
        const std::string& payload_json_str,
        const std::string& event_digest
    );
    bool apply_journal_event(const std::string& event_type, const std::string& payload_str);
};

} // namespace ailee::protocol
