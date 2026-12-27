#pragma once

#include "ailee/dual_clock/DualClockTypes.hpp"
#include <cstdint>
#include <istream>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace ailee::dual_clock {

class CheckpointStateMachine {
public:
    explicit CheckpointStateMachine(uint64_t required_confirmations = 6);

    uint64_t required_confirmations() const { return required_confirmations_; }

    // Creates a PROVISIONAL checkpoint for ongoing fast-clock work.
    std::string begin_provisional(uint64_t fast_tick_index, uint64_t local_epoch_id);

    // Commits a fast-clock epoch locally (PROVISIONAL -> LOCALLY_COMMITTED).
    // Never marks on_chain_settled = true.
    bool commit_locally(
        const std::string& checkpoint_id,
        uint64_t fast_tick_index,
        uint64_t local_epoch_id,
        const std::string& local_state_root,
        const std::string& local_anchor_commitment
    );

    // Attaches external block header/ancestry observation to a LOCALLY_COMMITTED checkpoint.
    // Header observation alone NEVER marks on_chain_settled = true.
    bool observe_external(
        const std::string& checkpoint_id,
        const ExternalBlockObservation& observation
    );

    // Updates confirmation depths across active checkpoints against the current active chain.
    // Transitions checkpoints whose observed_block_hash is no longer in active_chain to ORPHANED.
    std::vector<std::string> reconcile_against_active_chain(
        uint64_t active_tip_height,
        const std::map<uint64_t, ExternalBlockObservation>& active_chain,
        uint64_t fast_tick_index
    );

    // Explicit rollback/reconciliation path from ORPHANED -> LOCALLY_COMMITTED
    // so the local commitment can be re-observed on the new canonical branch.
    bool reconcile_orphaned(
        const std::string& checkpoint_id,
        uint64_t fast_tick_index,
        const std::string& reason
    );

    // Quarantines a checkpoint upon contradictory or corrupted observation evidence.
    bool quarantine(const std::string& checkpoint_id, const std::string& reason);

    std::optional<DualClockCheckpoint> get_checkpoint(const std::string& checkpoint_id) const;
    const std::vector<DualClockCheckpoint>& checkpoints() const { return checkpoints_; }
    const std::vector<CheckpointRollbackRecord>& rollbacks() const { return rollbacks_; }

    static bool is_valid_transition(CheckpointState from, CheckpointState to);

    bool save_to_file(const std::string& path, std::string* err = nullptr) const;
    static bool load_from_file(const std::string& path, CheckpointStateMachine& out, std::string* err = nullptr);
    static bool load_from_stream(std::istream& in, CheckpointStateMachine& out, std::string* err = nullptr);

private:
    friend class DualClockRuntime;

    // Internal transition: only the configured observer may supply validated evidence.
    bool confirm_settlement_inclusion(
        const std::string& checkpoint_id,
        const ExternalBlockObservation& observation,
        const AnchorSettlementEvidence& evidence
    );

    uint64_t required_confirmations_{6};
    uint64_t next_seq_{0};
    uint64_t next_rollback_seq_{0};
    std::vector<DualClockCheckpoint> checkpoints_;
    std::vector<CheckpointRollbackRecord> rollbacks_;

    DualClockCheckpoint* find_mutable(const std::string& checkpoint_id);
};

} // namespace ailee::dual_clock
