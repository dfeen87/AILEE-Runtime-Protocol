#pragma once

#include "ailee/dual_clock/BitcoinRpcObserver.hpp"
#include "ailee/dual_clock/CheckpointStateMachine.hpp"
#include "ailee/dual_clock/DualClockTypes.hpp"
#include "ailee/dual_clock/ObservationJournal.hpp"
#include "../../src/heartbeat/HeartbeatOrchestrator.hpp"
#include "../../src/heartbeat/HeartbeatRunner.hpp"
#include "../../src/wnn/core/wave_native_network_core.hpp"
#include "ambient_ai_runtime_model.hpp"
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace ailee::dual_clock {

struct DualClockConfig {
    OperatingMode mode{OperatingMode::SIMULATED};
    uint64_t required_confirmations{6};
    double wnn_omega{126000.0};
    uint64_t initial_sync_window{20};
    uint64_t max_reorg_walk{256};
    // Empty preserves the released per-checkpoint behavior byte-for-byte.
    // A nonzero, independently selected scope enables the v50 cumulative pilot.
    std::string continuity_scope;
    std::string continuity_restore_pin;
};

struct ReplayObservationEvent {
    enum class Kind {
        FAST_TICKS = 0,
        ZMQ_HINT = 1,
        DIRECT_BLOCK = 2,
        RECONCILE_RPC = 3,
        RECONCILE_ORPHANS = 4
    };

    Kind kind{Kind::FAST_TICKS};
    uint64_t fast_ticks{0};
    ZmqBlockHint zmq_hint;
    ExternalBlockObservation block;
    ObservationSource source{ObservationSource::REPLAY_INPUT};
    uint64_t source_seq{0};
    std::string reason;
};

struct DualClockSnapshotSummary {
    OperatingMode mode{OperatingMode::SIMULATED};
    uint64_t fast_tick_index{0};
    uint64_t local_epoch_id{0};
    uint64_t completed_epochs{0};
    std::string local_state_root;
    std::string last_local_anchor_commitment{"none"};
    bool external_connected{false};
    uint64_t external_height{0};
    std::string external_tip_hash;
    std::string external_chainwork;
    std::string last_journal_entry_hash;
    size_t journal_size{0};
    size_t checkpoint_count{0};
    size_t rollback_count{0};
    bool quarantined{false};

    std::string to_json_string() const;
};

class DualClockRuntime {
public:
    DualClockRuntime(
        const DualClockConfig& config,
        std::shared_ptr<IExternalChainObserver> observer
    );

    // Advances deterministic fast execution clock by N ticks without requiring Bitcoin L1 connectivity.
    bool step_fast_clock(uint64_t ticks, std::string* err = nullptr);

    // Ingests an untrusted ZMQ notification hint; optionally triggers RPC reconciliation.
    ZmqIngestResult ingest_zmq_hint(const ZmqBlockHint& hint, bool auto_reconcile = true);

    // Ingests a direct external block observation (for replay/adversarial testing).
    ValidationStatus ingest_direct_observation(
        ObservationSource source,
        uint64_t source_seq,
        const ExternalBlockObservation& obs
    );

    // Queries authoritative external observer and reconciles missed blocks, confirmations, and reorgs.
    bool reconcile_with_external_clock(std::string* err = nullptr);

    // Verifies and attaches explicit on-chain anchor settlement evidence for a checkpoint.
    bool confirm_anchor_settlement(
        const std::string& checkpoint_id,
        const AnchorSettlementEvidence& evidence,
        std::string* err = nullptr
    );

    // Explicitly rolls back ORPHANED checkpoints to LOCALLY_COMMITTED so they can re-anchor.
    size_t reconcile_orphaned_checkpoints(const std::string& reason = "");

    // Replays an ordered event log deterministically and returns resulting state summary.
    bool replay_events(const std::vector<ReplayObservationEvent>& events, std::string* err = nullptr);

    DualClockSnapshotSummary summary() const;

    OperatingMode mode() const { return config_.mode; }
    bool is_external_connected() const { return external_connected_; }
    const ObservationJournal& journal() const { return journal_; }
    const CheckpointStateMachine& checkpoints() const { return checkpoints_; }

    // Select the latest cumulative root once connected. This is evidence only;
    // never a transaction or authority to submit/spend. Retry retains selection.
    void select_continuity_tip();
    std::string continuity_summary_json() const;
    bool save_snapshot(const std::string& state_dir, std::string* err = nullptr,
                       std::string* continuity_snapshot_pin = nullptr) const;
    bool load_snapshot(const std::string& state_dir, std::string* err = nullptr);

    static bool export_replay_events_json(
        const std::string& path,
        const std::vector<ReplayObservationEvent>& events,
        std::string* err = nullptr
    );
    static bool load_replay_events_json(
        const std::string& path,
        std::vector<ReplayObservationEvent>& out_events,
        std::string* err = nullptr
    );

private:
    DualClockConfig config_;
    std::shared_ptr<IExternalChainObserver> observer_;

    // Fast execution clock components (reusing WNN + Heartbeat + AmbientRuntime).
    ailee::wnn::WaveState wave_state_;
    ailee::wnn::DuffingOscillator oscillator_;
    ailee::runtime::AmbientRuntime runtime_;
    ailee::heartbeat::WavePhaseController phase_controller_;
    ailee::heartbeat::EpochScheduler epoch_scheduler_;
    ailee::heartbeat::DeterministicEpochExecutorWrapper epoch_executor_;
    ailee::heartbeat::DeterministicBitcoinAnchor bitcoin_anchor_;
    ailee::heartbeat::HeartbeatOrchestrator orchestrator_;

    ObservationJournal journal_;
    CheckpointStateMachine checkpoints_;
    std::string active_provisional_checkpoint_id_;
    bool external_connected_{false};
    uint64_t rpc_seq_{0};

    struct ContinuitySelection {
        uint64_t checkpoint_count{0};
        std::string root;
        uint64_t external_tip_height{0};
        std::string external_tip_hash;
        std::string selection_id;
    };
    std::string continuity_root_;
    uint64_t continuity_count_{0};
    uint64_t continuity_last_tick_{0};
    uint64_t continuity_last_epoch_{0};
    std::optional<ContinuitySelection> continuity_selected_;
    std::string continuity_selection_status_{"unselected"};
    // Local cooperating-writer CAS; not independent anti-rollback storage.
    mutable std::string continuity_snapshot_directory_;
    mutable std::string continuity_last_snapshot_pin_;
    mutable std::string continuity_persisted_selection_id_;

    std::string expected_chain_name() const;
    void attach_locally_committed_to_tip(const ExternalBlockObservation& tip);
};

} // namespace ailee::dual_clock
