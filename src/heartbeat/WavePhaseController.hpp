#ifndef AILEE_HEARTBEAT_WAVE_PHASE_CONTROLLER_HPP
#define AILEE_HEARTBEAT_WAVE_PHASE_CONTROLLER_HPP

#include "../../src/wnn/core/wave_native_network_core.hpp"
#include <cstdint>
#include <string>

namespace ailee {
namespace heartbeat {

enum class PhaseTransitionOutcome {
    PHASE_ADVANCE,
    EPOCH_ROLLOVER,
    DUPLICATE_OBSERVATION,
    REJECTED_MALFORMED,
    REJECTED_STALE_TIMESTAMP,
    REJECTED_PHASE_REGRESSION,
    REJECTED_OVERFLOW_OR_JUMP
};

std::string to_string(PhaseTransitionOutcome outcome);

struct PhaseStepResult {
    PhaseTransitionOutcome outcome{PhaseTransitionOutcome::PHASE_ADVANCE};
    double wrapped_phase{0.0};
    double raw_theta{0.0};
    uint64_t cycle_index{0};
    bool rollover{false};
    bool state_accepted{false};
    std::string detail;
};

struct PhaseControllerSnapshot {
    bool initialized{false};
    double previous_raw_theta{0.0};
    double previous_wrapped_phase{0.0};
    double previous_ts{0.0};
    uint64_t previous_cycle_index{0};
};

class WavePhaseController {
public:
    explicit WavePhaseController(ailee::wnn::WaveState& wave_state);

    // Evaluates current wave_state_ observation against deterministic phase rules.
    PhaseStepResult evaluate_observation();

    // Backward-compatible rollover query (returns true iff outcome == EPOCH_ROLLOVER).
    bool detect_rollover();

    double wrapped_phase() const { return previous_wrapped_phase_; }
    uint64_t cycle_index() const { return previous_cycle_index_; }
    double last_ts() const { return previous_ts_; }
    double last_raw_theta() const { return previous_raw_theta_; }
    bool is_initialized() const { return initialized_; }

    PhaseControllerSnapshot snapshot() const;
    bool restore_snapshot(const PhaseControllerSnapshot& snap);

    static double wrap_phase(double theta);

private:
    ailee::wnn::WaveState& wave_state_;
    bool initialized_{false};
    double previous_raw_theta_{0.0};
    double previous_wrapped_phase_{0.0};
    double previous_ts_{0.0};
    uint64_t previous_cycle_index_{0};
};

} // namespace heartbeat
} // namespace ailee

#endif // AILEE_HEARTBEAT_WAVE_PHASE_CONTROLLER_HPP
