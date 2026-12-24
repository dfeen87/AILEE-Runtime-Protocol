#include "WavePhaseController.hpp"
#include <cmath>
#include <limits>

namespace ailee {
namespace heartbeat {

namespace {
constexpr double kPi = 3.1415926535897932384626433832795;
constexpr double kTwoPi = ailee::wnn::WaveDomainBounds::kTwoPi;
} // namespace

std::string to_string(PhaseTransitionOutcome outcome) {
    switch (outcome) {
        case PhaseTransitionOutcome::PHASE_ADVANCE:
            return "PHASE_ADVANCE";
        case PhaseTransitionOutcome::EPOCH_ROLLOVER:
            return "EPOCH_ROLLOVER";
        case PhaseTransitionOutcome::DUPLICATE_OBSERVATION:
            return "DUPLICATE_OBSERVATION";
        case PhaseTransitionOutcome::REJECTED_MALFORMED:
            return "REJECTED_MALFORMED";
        case PhaseTransitionOutcome::REJECTED_STALE_TIMESTAMP:
            return "REJECTED_STALE_TIMESTAMP";
        case PhaseTransitionOutcome::REJECTED_PHASE_REGRESSION:
            return "REJECTED_PHASE_REGRESSION";
        case PhaseTransitionOutcome::REJECTED_OVERFLOW_OR_JUMP:
            return "REJECTED_OVERFLOW_OR_JUMP";
    }
    return "UNKNOWN";
}

double WavePhaseController::wrap_phase(double theta) {
    double w = std::fmod(theta, kTwoPi);
    if (w < 0.0) {
        w += kTwoPi;
    }
    if (w >= kTwoPi) {
        w = 0.0;
    }
    return w;
}

WavePhaseController::WavePhaseController(ailee::wnn::WaveState& wave_state)
    : wave_state_(wave_state) {
    if (ailee::wnn::is_valid_wave_state(wave_state_)) {
        initialized_ = true;
        previous_raw_theta_ = wave_state_.theta;
        previous_wrapped_phase_ = wrap_phase(wave_state_.theta);
        previous_ts_ = wave_state_.ts;
        previous_cycle_index_ = static_cast<uint64_t>(std::floor(wave_state_.theta / kTwoPi));
    }
}

PhaseStepResult WavePhaseController::evaluate_observation() {
    PhaseStepResult res;
    res.wrapped_phase = previous_wrapped_phase_;
    res.raw_theta = previous_raw_theta_;
    res.cycle_index = previous_cycle_index_;

    std::string reason;
    if (!ailee::wnn::is_valid_wave_state(wave_state_, &reason)) {
        res.outcome = PhaseTransitionOutcome::REJECTED_MALFORMED;
        res.detail = reason;
        return res;
    }

    const double current_theta = wave_state_.theta;
    const double current_ts = wave_state_.ts;
    const double current_wrapped = wrap_phase(current_theta);

    if (!initialized_) {
        initialized_ = true;
        previous_raw_theta_ = current_theta;
        previous_wrapped_phase_ = current_wrapped;
        previous_ts_ = current_ts;
        previous_cycle_index_ = static_cast<uint64_t>(std::floor(current_theta / kTwoPi));
        res.outcome = PhaseTransitionOutcome::PHASE_ADVANCE;
        res.wrapped_phase = previous_wrapped_phase_;
        res.raw_theta = previous_raw_theta_;
        res.cycle_index = previous_cycle_index_;
        res.state_accepted = true;
        res.detail = "Initialized baseline from valid WaveState";
        return res;
    }

    // Stale (backward) timestamp must be rejected without mutating controller state.
    if (current_ts < previous_ts_) {
        res.outcome = PhaseTransitionOutcome::REJECTED_STALE_TIMESTAMP;
        res.detail = "Observation timestamp precedes last accepted timestamp";
        return res;
    }

    // Exact duplicate observation (same theta and ts) is a no-op and must not roll over.
    if (current_theta == previous_raw_theta_ && current_ts == previous_ts_) {
        res.outcome = PhaseTransitionOutcome::DUPLICATE_OBSERVATION;
        res.detail = "Duplicate WaveState observation ignored";
        return res;
    }

    // Monotonic phase accumulator advancement (e.g. DuffingOscillator::step).
    if (current_theta >= previous_raw_theta_) {
        const double delta_theta = current_theta - previous_raw_theta_;
        if (delta_theta >= kTwoPi) {
            res.outcome = PhaseTransitionOutcome::REJECTED_OVERFLOW_OR_JUMP;
            res.detail = "Single-step phase delta >= 2*pi exceeds Nyquist sampling bound";
            return res;
        }

        const uint64_t current_cycle = static_cast<uint64_t>(std::floor(current_theta / kTwoPi));
        if (current_cycle < previous_cycle_index_) {
            res.outcome = PhaseTransitionOutcome::REJECTED_PHASE_REGRESSION;
            res.detail = "Cycle index regressed";
            return res;
        }

        if (current_cycle > previous_cycle_index_) {
            if (current_cycle - previous_cycle_index_ > 1) {
                res.outcome = PhaseTransitionOutcome::REJECTED_OVERFLOW_OR_JUMP;
                res.detail = "Multi-cycle jump in a single observation";
                return res;
            }
            if (previous_cycle_index_ == std::numeric_limits<uint64_t>::max()) {
                res.outcome = PhaseTransitionOutcome::REJECTED_OVERFLOW_OR_JUMP;
                res.detail = "Cycle index overflow";
                return res;
            }
            previous_cycle_index_ = current_cycle;
            previous_raw_theta_ = current_theta;
            previous_wrapped_phase_ = current_wrapped;
            previous_ts_ = current_ts;

            res.outcome = PhaseTransitionOutcome::EPOCH_ROLLOVER;
            res.wrapped_phase = current_wrapped;
            res.raw_theta = current_theta;
            res.cycle_index = previous_cycle_index_;
            res.rollover = true;
            res.state_accepted = true;
            res.detail = "Monotonic 2*pi wave-phase boundary crossed";
            return res;
        }

        // Same cycle advance (or time-only advance when omega == 0).
        previous_raw_theta_ = current_theta;
        previous_wrapped_phase_ = current_wrapped;
        previous_ts_ = current_ts;

        res.outcome = PhaseTransitionOutcome::PHASE_ADVANCE;
        res.wrapped_phase = current_wrapped;
        res.raw_theta = current_theta;
        res.cycle_index = previous_cycle_index_;
        res.rollover = false;
        res.state_accepted = true;
        res.detail = (delta_theta == 0.0) ? "Stationary phase time advance" : "Phase advanced within epoch";
        return res;
    }

    // Decreasing theta: legitimate ONLY if externally wrapped within [0, 2*pi) across the 2*pi boundary.
    if (previous_raw_theta_ < kTwoPi && current_theta < kTwoPi &&
        (previous_raw_theta_ - current_theta) > kPi) {
        if (previous_cycle_index_ == std::numeric_limits<uint64_t>::max()) {
            res.outcome = PhaseTransitionOutcome::REJECTED_OVERFLOW_OR_JUMP;
            res.detail = "Cycle index overflow on wrapped rollover";
            return res;
        }
        previous_cycle_index_ += 1;
        previous_raw_theta_ = current_theta;
        previous_wrapped_phase_ = current_wrapped;
        previous_ts_ = current_ts;

        res.outcome = PhaseTransitionOutcome::EPOCH_ROLLOVER;
        res.wrapped_phase = current_wrapped;
        res.raw_theta = current_theta;
        res.cycle_index = previous_cycle_index_;
        res.rollover = true;
        res.state_accepted = true;
        res.detail = "Wrapped [0, 2*pi) wave-phase rollover detected";
        return res;
    }

    res.outcome = PhaseTransitionOutcome::REJECTED_PHASE_REGRESSION;
    res.detail = "Phase regressed without crossing 2*pi boundary";
    return res;
}

bool WavePhaseController::detect_rollover() {
    return evaluate_observation().rollover;
}

PhaseControllerSnapshot WavePhaseController::snapshot() const {
    return PhaseControllerSnapshot{
        initialized_,
        previous_raw_theta_,
        previous_wrapped_phase_,
        previous_ts_,
        previous_cycle_index_
    };
}

bool WavePhaseController::restore_snapshot(const PhaseControllerSnapshot& snap) {
    if (!std::isfinite(snap.previous_raw_theta) ||
        !std::isfinite(snap.previous_wrapped_phase) ||
        !std::isfinite(snap.previous_ts) ||
        snap.previous_raw_theta < 0.0 ||
        snap.previous_raw_theta > ailee::wnn::WaveDomainBounds::kMaxTheta ||
        snap.previous_wrapped_phase < 0.0 ||
        snap.previous_wrapped_phase >= kTwoPi ||
        snap.previous_ts < 0.0 ||
        snap.previous_ts > ailee::wnn::WaveDomainBounds::kMaxTimestamp) {
        return false;
    }
    initialized_ = snap.initialized;
    previous_raw_theta_ = snap.previous_raw_theta;
    previous_wrapped_phase_ = snap.previous_wrapped_phase;
    previous_ts_ = snap.previous_ts;
    previous_cycle_index_ = snap.previous_cycle_index;
    return true;
}

} // namespace heartbeat
} // namespace ailee
