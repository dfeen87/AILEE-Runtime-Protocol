#ifndef AILEE_HEARTBEAT_ORCHESTRATOR_HPP
#define AILEE_HEARTBEAT_ORCHESTRATOR_HPP

#include "WavePhaseController.hpp"
#include "EpochScheduler.hpp"
#include "DeterministicEpochExecutorWrapper.hpp"
#include "BitcoinAnchoringInterface.hpp"
#include <cstdint>
#include <ostream>
#include <string>

namespace ailee {
namespace heartbeat {

struct HeartbeatTickRecord {
    uint64_t tick_index{0};
    double phase{0.0};
    std::string phase_repr;
    double raw_theta{0.0};
    uint64_t epoch_id{0};
    uint64_t completed_epochs{0};
    std::string previous_root;
    std::string state_root;
    std::string epoch_exec_root{"none"};
    std::string transition_outcome;
    std::string local_anchor_commitment{"none"};
    bool state_accepted{false};
    std::string detail;

    std::string to_json_line() const;
};

class HeartbeatOrchestrator {
public:
    HeartbeatOrchestrator(
        WavePhaseController& phase_controller,
        EpochScheduler& epoch_scheduler,
        DeterministicEpochExecutorWrapper& epoch_executor,
        IBitcoinAnchor& bitcoin_anchor
    );

    // Evaluates current phase controller state, executes deterministic epoch rollover
    // when triggered, and emits canonical record state.
    HeartbeatTickRecord step_record(bool log_to_stdout = false);

    // Backward-compatible wrapper around step_record(true).
    void step();

    uint64_t get_tick_index() const { return tick_index_; }
    const std::string& get_current_root() const { return current_root_; }
    const std::string& get_last_local_anchor_commitment() const { return last_local_anchor_commitment_; }

    void restore_state(
        uint64_t tick_index,
        const std::string& current_root,
        const std::string& last_local_anchor_commitment
    );

    static std::string genesis_root();
    static std::string format_phase_repr(double phase);
    static std::string compute_tick_state_root(
        const std::string& previous_root,
        uint64_t tick_index,
        const std::string& phase_repr,
        uint64_t epoch_id,
        const std::string& transition_outcome,
        const std::string& epoch_exec_root
    );

private:
    WavePhaseController& phase_controller_;
    EpochScheduler& epoch_scheduler_;
    DeterministicEpochExecutorWrapper& epoch_executor_;
    IBitcoinAnchor& bitcoin_anchor_;

    uint64_t tick_index_{0};
    std::string current_root_;
    std::string last_local_anchor_commitment_{"none"};
};

} // namespace heartbeat
} // namespace ailee

#endif // AILEE_HEARTBEAT_ORCHESTRATOR_HPP
