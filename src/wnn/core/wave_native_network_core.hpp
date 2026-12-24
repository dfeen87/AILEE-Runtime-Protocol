#pragma once

#include <string>

namespace ailee {
namespace wnn {

struct WaveState {
    double A;
    double theta;
    double omega;
    double x_dot;
    double ts;
};

struct WaveDomainBounds {
    static constexpr double kTwoPi = 6.283185307179586476925286766559;
    static constexpr double kMaxAmplitude = 1.0e6;
    static constexpr double kMaxVelocity = 1.0e6;
    static constexpr double kMaxOmega = 6.0e6; // Keeps omega * dt < 2*pi for dt = 1e-6
    static constexpr double kMaxTheta = 1.0e12;
    static constexpr double kMaxTimestamp = 1.0e12;
};

bool is_valid_wave_state(const WaveState& state, std::string* reason = nullptr);

struct KahanCompensators {
    double sum_x_c = 0.0;
    double sum_v_c = 0.0;
    double sum_ts_c = 0.0;
    double sum_theta_c = 0.0;
};

class DuffingOscillator {
public:
    void step(WaveState& state);
    bool step_checked(WaveState& state, std::string* reason = nullptr);

    KahanCompensators get_compensators() const;
    void set_compensators(const KahanCompensators& compensators);

private:
    double sum_x_c_ = 0.0;
    double sum_v_c_ = 0.0;
    double sum_ts_c_ = 0.0;
    double sum_theta_c_ = 0.0;
};

class DistributedPLL {
public:
    void synchronize(double aggregate_anchor_error);
private:
    double local_phase_ = 0.0;
};

class MeshOrchestrator;
class CoherenceEngine;
class RoutingEngine;

} // namespace wnn
} // namespace ailee
