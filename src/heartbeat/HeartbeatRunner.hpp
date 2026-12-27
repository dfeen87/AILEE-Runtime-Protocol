#ifndef AILEE_HEARTBEAT_RUNNER_HPP
#define AILEE_HEARTBEAT_RUNNER_HPP

#include "HeartbeatOrchestrator.hpp"
#include "../wnn/core/wave_native_network_core.hpp"
#include <cstdint>
#include <istream>
#include <ostream>
#include <string>

namespace ailee {
namespace heartbeat {

struct HeartbeatCliOptions {
    bool show_help{false};
    bool heartbeat{false};
    bool simulate_wnn{false};
    bool web_mode{false};
    bool has_ticks{false};
    uint64_t ticks{0};
    bool has_omega{false};
    double omega{126000.0}; // ~49.87 ticks/epoch => ~10 epochs in 500 ticks
    std::string state_file;
    bool quiet_ticks{false};
    bool run_default_daemon{false};
};

struct HeartbeatCheckpoint {
    uint64_t tick_index{0};
    uint64_t epoch_id{0};
    uint64_t completed_epochs{0};
    std::string current_root;
    std::string last_local_anchor_commitment{"none"};
    ailee::wnn::WaveState wave_state{};
    ailee::wnn::KahanCompensators compensators{};
    PhaseControllerSnapshot controller_snapshot{};
    std::string integrity_digest;

    std::string compute_integrity_digest() const;
    bool validate() const;
    bool save_to_file(const std::string& path, std::string* error_out = nullptr) const;
    static bool load_from_file(const std::string& path, HeartbeatCheckpoint& out, std::string* error_out = nullptr);
    static bool load_from_stream(std::istream& in, HeartbeatCheckpoint& out, std::string* error_out = nullptr);
};

struct HeartbeatSimulationSummary {
    bool success{false};
    bool heartbeat_build_enabled{false};
    uint64_t ticks_requested{0};
    uint64_t ticks_executed{0};
    uint64_t initial_tick_index{0};
    uint64_t final_tick_index{0};
    uint64_t completed_epochs{0};
    uint64_t final_epoch_id{0};
    std::string genesis_root;
    std::string final_state_root;
    std::string final_local_anchor_commitment{"none"};
    std::string error_message;

    std::string to_json_line() const;
};

constexpr uint64_t kMaxSimulatedTicks = 10000000ULL;

// Parses and strictly validates CLI arguments.
bool parse_cli_args(int argc, const char* const argv[], HeartbeatCliOptions& out, std::string& error_out);

// Formats CLI usage string.
std::string format_cli_usage(const char* program_name);

// Executes bounded deterministic WNN simulation (only if AILEE_ENABLE_HEARTBEAT=1).
HeartbeatSimulationSummary run_bounded_wnn_simulation(
    const HeartbeatCliOptions& opts,
    std::ostream& out,
    std::ostream& err
);

// Helper callable directly in unit tests regardless of compile flag.
HeartbeatSimulationSummary execute_wnn_simulation_core(
    const HeartbeatCliOptions& opts,
    std::ostream& out
);

} // namespace heartbeat
} // namespace ailee

#endif // AILEE_HEARTBEAT_RUNNER_HPP
