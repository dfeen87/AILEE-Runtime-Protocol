#include "HeartbeatRunner.hpp"
#include "../../include/ambient_ai_runtime_model.hpp"
#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <limits>
#include <locale>
#include <openssl/sha.h>
#include <sstream>

namespace ailee {
namespace heartbeat {

namespace {

bool is_hex_root_64(const std::string& s) {
    if (s.size() != 66 || s[0] != '0' || s[1] != 'x') {
        return false;
    }
    return std::all_of(s.begin() + 2, s.end(), [](unsigned char ch) {
        return std::isxdigit(ch) != 0;
    });
}

bool parse_strict_uint64(const std::string& s, uint64_t& value_out) {
    if (s.empty()) {
        return false;
    }
    for (unsigned char ch : s) {
        if (!std::isdigit(ch)) {
            return false;
        }
    }
    try {
        size_t pos = 0;
        unsigned long long val = std::stoull(s, &pos, 10);
        if (pos != s.size()) {
            return false;
        }
        value_out = static_cast<uint64_t>(val);
        return true;
    } catch (...) {
        return false;
    }
}

bool parse_strict_double(const std::string& s, double& value_out) {
    if (s.empty()) {
        return false;
    }
    // Reject leading/trailing whitespace.
    if (std::isspace(static_cast<unsigned char>(s.front())) ||
        std::isspace(static_cast<unsigned char>(s.back()))) {
        return false;
    }
    try {
        size_t pos = 0;
        double val = std::stod(s, &pos);
        if (pos != s.size() || !std::isfinite(val)) {
            return false;
        }
        value_out = val;
        return true;
    } catch (...) {
        return false;
    }
}

std::string sha256_hex_prefixed(const std::string& input) {
    unsigned char digest[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char*>(input.data()), input.size(), digest);
    std::ostringstream oss;
    oss.imbue(std::locale::classic());
    oss << "0x";
    for (unsigned char b : digest) {
        oss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(b);
    }
    return oss.str();
}

std::string format_double_exact(double v) {
    std::ostringstream oss;
    oss.imbue(std::locale::classic());
    oss << std::setprecision(std::numeric_limits<double>::max_digits10) << v;
    return oss.str();
}

std::string json_escape(const std::string& s) {
    std::ostringstream oss;
    for (char c : s) {
        switch (c) {
            case '"': oss << "\\\""; break;
            case '\\': oss << "\\\\"; break;
            case '\n': oss << "\\n"; break;
            case '\r': oss << "\\r"; break;
            case '\t': oss << "\\t"; break;
            default: oss << c; break;
        }
    }
    return oss.str();
}

} // namespace

std::string HeartbeatCheckpoint::compute_integrity_digest() const {
    std::ostringstream oss;
    oss.imbue(std::locale::classic());
    oss << std::setprecision(std::numeric_limits<double>::max_digits10);
    oss << "AILEE_HB_CKPT_V1|"
        << tick_index << "|"
        << epoch_id << "|"
        << completed_epochs << "|"
        << current_root << "|"
        << last_local_anchor_commitment << "|"
        << wave_state.A << "|"
        << wave_state.theta << "|"
        << wave_state.omega << "|"
        << wave_state.x_dot << "|"
        << wave_state.ts << "|"
        << compensators.sum_x_c << "|"
        << compensators.sum_v_c << "|"
        << compensators.sum_ts_c << "|"
        << compensators.sum_theta_c << "|"
        << (controller_snapshot.initialized ? 1 : 0) << "|"
        << controller_snapshot.previous_raw_theta << "|"
        << controller_snapshot.previous_wrapped_phase << "|"
        << controller_snapshot.previous_ts << "|"
        << controller_snapshot.previous_cycle_index;
    return sha256_hex_prefixed(oss.str());
}

bool HeartbeatCheckpoint::validate() const {
    if (!is_hex_root_64(current_root)) {
        return false;
    }
    if (last_local_anchor_commitment != "none" && !is_hex_root_64(last_local_anchor_commitment)) {
        return false;
    }
    if (completed_epochs > epoch_id) {
        return false;
    }
    if (!ailee::wnn::is_valid_wave_state(wave_state)) {
        return false;
    }
    if (!std::isfinite(compensators.sum_x_c) ||
        !std::isfinite(compensators.sum_v_c) ||
        !std::isfinite(compensators.sum_ts_c) ||
        !std::isfinite(compensators.sum_theta_c)) {
        return false;
    }
    if (!std::isfinite(controller_snapshot.previous_raw_theta) ||
        !std::isfinite(controller_snapshot.previous_wrapped_phase) ||
        !std::isfinite(controller_snapshot.previous_ts) ||
        controller_snapshot.previous_wrapped_phase < 0.0 ||
        controller_snapshot.previous_wrapped_phase >= ailee::wnn::WaveDomainBounds::kTwoPi) {
        return false;
    }
    return integrity_digest == compute_integrity_digest();
}

bool HeartbeatCheckpoint::save_to_file(const std::string& path, std::string* error_out) const {
    HeartbeatCheckpoint copy = *this;
    copy.integrity_digest = copy.compute_integrity_digest();
    if (!copy.validate()) {
        if (error_out) *error_out = "Refusing to save invalid HeartbeatCheckpoint";
        return false;
    }

    const std::filesystem::path target(path);
    if (target.has_parent_path()) {
        std::error_code ec;
        std::filesystem::create_directories(target.parent_path(), ec);
    }
    const std::string tmp_path = path + ".tmp";
    {
        std::ofstream out(tmp_path, std::ios::trunc);
        if (!out.is_open()) {
            if (error_out) *error_out = "Failed to open temporary checkpoint file: " + tmp_path;
            return false;
        }
        out.imbue(std::locale::classic());
        out << "AILEE_HB_CKPT_V1\n"
            << "tick_index=" << copy.tick_index << "\n"
            << "epoch_id=" << copy.epoch_id << "\n"
            << "completed_epochs=" << copy.completed_epochs << "\n"
            << "current_root=" << copy.current_root << "\n"
            << "last_local_anchor_commitment=" << copy.last_local_anchor_commitment << "\n"
            << "wave_A=" << format_double_exact(copy.wave_state.A) << "\n"
            << "wave_theta=" << format_double_exact(copy.wave_state.theta) << "\n"
            << "wave_omega=" << format_double_exact(copy.wave_state.omega) << "\n"
            << "wave_x_dot=" << format_double_exact(copy.wave_state.x_dot) << "\n"
            << "wave_ts=" << format_double_exact(copy.wave_state.ts) << "\n"
            << "kahan_x=" << format_double_exact(copy.compensators.sum_x_c) << "\n"
            << "kahan_v=" << format_double_exact(copy.compensators.sum_v_c) << "\n"
            << "kahan_ts=" << format_double_exact(copy.compensators.sum_ts_c) << "\n"
            << "kahan_theta=" << format_double_exact(copy.compensators.sum_theta_c) << "\n"
            << "ctrl_init=" << (copy.controller_snapshot.initialized ? 1 : 0) << "\n"
            << "ctrl_prev_raw_theta=" << format_double_exact(copy.controller_snapshot.previous_raw_theta) << "\n"
            << "ctrl_prev_wrapped=" << format_double_exact(copy.controller_snapshot.previous_wrapped_phase) << "\n"
            << "ctrl_prev_ts=" << format_double_exact(copy.controller_snapshot.previous_ts) << "\n"
            << "ctrl_prev_cycle=" << copy.controller_snapshot.previous_cycle_index << "\n"
            << "integrity_digest=" << copy.integrity_digest << "\n";
        out.flush();
        if (!out.good()) {
            if (error_out) *error_out = "Failed writing checkpoint file: " + tmp_path;
            std::error_code ec;
            std::filesystem::remove(tmp_path, ec);
            return false;
        }
    }

    std::error_code rename_ec;
    std::filesystem::rename(tmp_path, path, rename_ec);
    if (rename_ec) {
        if (error_out) *error_out = "Failed atomic checkpoint rename: " + rename_ec.message();
        std::error_code ec;
        std::filesystem::remove(tmp_path, ec);
        return false;
    }
    return true;
}

bool HeartbeatCheckpoint::load_from_file(const std::string& path, HeartbeatCheckpoint& out, std::string* error_out) {
    std::ifstream in(path);
    if (!in.is_open()) {
        if (error_out) *error_out = "Failed to open checkpoint file: " + path;
        return false;
    }
    return load_from_stream(in, out, error_out);
}

bool HeartbeatCheckpoint::load_from_stream(std::istream& in, HeartbeatCheckpoint& out, std::string* error_out) {

    std::string header;
    if (!std::getline(in, header) || header != "AILEE_HB_CKPT_V1") {
        if (error_out) *error_out = "Invalid or truncated checkpoint header";
        return false;
    }

    HeartbeatCheckpoint parsed;
    int seen_fields = 0;
    std::string line;
    while (std::getline(in, line)) {
        if (line.empty()) continue;
        const size_t eq = line.find('=');
        if (eq == std::string::npos) {
            if (error_out) *error_out = "Malformed checkpoint key-value line";
            return false;
        }
        const std::string key = line.substr(0, eq);
        const std::string val = line.substr(eq + 1);

        if (key == "tick_index") {
            if (!parse_strict_uint64(val, parsed.tick_index)) return false;
        } else if (key == "epoch_id") {
            if (!parse_strict_uint64(val, parsed.epoch_id)) return false;
        } else if (key == "completed_epochs") {
            if (!parse_strict_uint64(val, parsed.completed_epochs)) return false;
        } else if (key == "current_root") {
            parsed.current_root = val;
        } else if (key == "last_local_anchor_commitment") {
            parsed.last_local_anchor_commitment = val;
        } else if (key == "wave_A") {
            if (!parse_strict_double(val, parsed.wave_state.A)) return false;
        } else if (key == "wave_theta") {
            if (!parse_strict_double(val, parsed.wave_state.theta)) return false;
        } else if (key == "wave_omega") {
            if (!parse_strict_double(val, parsed.wave_state.omega)) return false;
        } else if (key == "wave_x_dot") {
            if (!parse_strict_double(val, parsed.wave_state.x_dot)) return false;
        } else if (key == "wave_ts") {
            if (!parse_strict_double(val, parsed.wave_state.ts)) return false;
        } else if (key == "kahan_x") {
            if (!parse_strict_double(val, parsed.compensators.sum_x_c)) return false;
        } else if (key == "kahan_v") {
            if (!parse_strict_double(val, parsed.compensators.sum_v_c)) return false;
        } else if (key == "kahan_ts") {
            if (!parse_strict_double(val, parsed.compensators.sum_ts_c)) return false;
        } else if (key == "kahan_theta") {
            if (!parse_strict_double(val, parsed.compensators.sum_theta_c)) return false;
        } else if (key == "ctrl_init") {
            uint64_t b = 0;
            if (!parse_strict_uint64(val, b) || (b != 0 && b != 1)) return false;
            parsed.controller_snapshot.initialized = (b == 1);
        } else if (key == "ctrl_prev_raw_theta") {
            if (!parse_strict_double(val, parsed.controller_snapshot.previous_raw_theta)) return false;
        } else if (key == "ctrl_prev_wrapped") {
            if (!parse_strict_double(val, parsed.controller_snapshot.previous_wrapped_phase)) return false;
        } else if (key == "ctrl_prev_ts") {
            if (!parse_strict_double(val, parsed.controller_snapshot.previous_ts)) return false;
        } else if (key == "ctrl_prev_cycle") {
            if (!parse_strict_uint64(val, parsed.controller_snapshot.previous_cycle_index)) return false;
        } else if (key == "integrity_digest") {
            parsed.integrity_digest = val;
        } else {
            if (error_out) *error_out = "Unknown field in checkpoint: " + key;
            return false;
        }
        ++seen_fields;
    }

    if (seen_fields != 20 || !parsed.validate()) {
        if (error_out) *error_out = "Checkpoint failed integrity or completeness validation";
        return false;
    }

    out = parsed;
    return true;
}

std::string HeartbeatSimulationSummary::to_json_line() const {
    std::ostringstream oss;
    oss.imbue(std::locale::classic());
    oss << "{\"record_type\":\"heartbeat_summary\""
        << ",\"status\":\"" << (success ? "COMPLETED" : "FAILED") << "\""
        << ",\"build_heartbeat_enabled\":" << (heartbeat_build_enabled ? "true" : "false")
        << ",\"ticks_requested\":" << ticks_requested
        << ",\"ticks_executed\":" << ticks_executed
        << ",\"initial_tick_index\":" << initial_tick_index
        << ",\"final_tick_index\":" << final_tick_index
        << ",\"completed_epochs\":" << completed_epochs
        << ",\"final_epoch_id\":" << final_epoch_id
        << ",\"genesis_root\":\"" << json_escape(genesis_root) << "\""
        << ",\"final_state_root\":\"" << json_escape(final_state_root) << "\""
        << ",\"final_local_anchor_commitment\":\"" << json_escape(final_local_anchor_commitment) << "\""
        << ",\"error_message\":\"" << json_escape(error_message) << "\""
        << "}";
    return oss.str();
}

std::string format_cli_usage(const char* program_name) {
    const std::string prog = (program_name && *program_name) ? program_name : "ailee_node";
    std::ostringstream oss;
    oss << "Usage:\n"
        << "  " << prog << "                                   Start full AILEE node daemon (default)\n"
        << "  " << prog << " --web [--heartbeat]               Start AILEE node daemon in web mode\n"
        << "  " << prog << " --heartbeat --simulate-wnn --ticks <N> [options]\n"
        << "                                                    Run bounded WNN heartbeat simulation and exit\n"
        << "  " << prog << " --help | -h                       Show this help message\n\n"
        << "Simulation options:\n"
        << "  --ticks <N>         Number of deterministic ticks to execute [1.." << kMaxSimulatedTicks << "]\n"
        << "  --omega <rad_s>     WNN angular forcing frequency (0, " << ailee::wnn::WaveDomainBounds::kMaxOmega << "]\n"
        << "  --state-file <path> Load/save verified checkpoint across restarts\n"
        << "  --quiet-ticks       Emit summary and epoch transitions only (still verifies full chain)\n";
    return oss.str();
}

bool parse_cli_args(int argc, const char* const argv[], HeartbeatCliOptions& out, std::string& error_out) {
    out = HeartbeatCliOptions{};
    error_out.clear();

    if (argc <= 1) {
        out.run_default_daemon = true;
        return true;
    }

    auto take_value = [&](int& idx, const std::string& flag, const std::string& inline_val, bool has_inline, std::string& val_out) -> bool {
        if (has_inline) {
            if (inline_val.empty()) {
                error_out = "Empty value for " + flag;
                return false;
            }
            val_out = inline_val;
            return true;
        }
        if (idx + 1 >= argc) {
            error_out = "Missing value for " + flag;
            return false;
        }
        val_out = argv[++idx];
        if (val_out.empty() || val_out.rfind("--", 0) == 0) {
            error_out = "Missing or invalid value for " + flag + ": " + val_out;
            return false;
        }
        return true;
    };

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i] ? argv[i] : "";
        std::string flag = arg;
        std::string inline_val;
        bool has_inline = false;
        const size_t eq = arg.find('=');
        if (eq != std::string::npos) {
            flag = arg.substr(0, eq);
            inline_val = arg.substr(eq + 1);
            has_inline = true;
        }

        if (flag == "--help" || flag == "-h") {
            if (has_inline) {
                error_out = flag + " does not accept a value";
                return false;
            }
            out.show_help = true;
        } else if (flag == "--heartbeat") {
            if (has_inline) {
                error_out = "--heartbeat does not accept a value";
                return false;
            }
            if (out.heartbeat) {
                error_out = "Duplicate --heartbeat flag";
                return false;
            }
            out.heartbeat = true;
        } else if (flag == "--simulate-wnn") {
            if (has_inline) {
                error_out = "--simulate-wnn does not accept a value";
                return false;
            }
            if (out.simulate_wnn) {
                error_out = "Duplicate --simulate-wnn flag";
                return false;
            }
            out.simulate_wnn = true;
        } else if (flag == "--web") {
            if (has_inline) {
                error_out = "--web does not accept a value";
                return false;
            }
            if (out.web_mode) {
                error_out = "Duplicate --web flag";
                return false;
            }
            out.web_mode = true;
        } else if (flag == "--quiet-ticks") {
            if (has_inline) {
                error_out = "--quiet-ticks does not accept a value";
                return false;
            }
            out.quiet_ticks = true;
        } else if (flag == "--ticks") {
            if (out.has_ticks) {
                error_out = "Duplicate --ticks flag";
                return false;
            }
            std::string val;
            if (!take_value(i, flag, inline_val, has_inline, val)) {
                return false;
            }
            uint64_t parsed_ticks = 0;
            if (!parse_strict_uint64(val, parsed_ticks) || parsed_ticks == 0 || parsed_ticks > kMaxSimulatedTicks) {
                error_out = "Invalid --ticks domain (expected integer in [1, " +
                            std::to_string(kMaxSimulatedTicks) + "]): " + val;
                return false;
            }
            out.has_ticks = true;
            out.ticks = parsed_ticks;
        } else if (flag == "--omega") {
            if (out.has_omega) {
                error_out = "Duplicate --omega flag";
                return false;
            }
            std::string val;
            if (!take_value(i, flag, inline_val, has_inline, val)) {
                return false;
            }
            double parsed_omega = 0.0;
            if (!parse_strict_double(val, parsed_omega) ||
                parsed_omega <= 0.0 ||
                parsed_omega > ailee::wnn::WaveDomainBounds::kMaxOmega) {
                error_out = "Invalid --omega domain (expected finite value in (0, " +
                            format_double_exact(ailee::wnn::WaveDomainBounds::kMaxOmega) + "]): " + val;
                return false;
            }
            out.has_omega = true;
            out.omega = parsed_omega;
        } else if (flag == "--state-file") {
            if (!out.state_file.empty()) {
                error_out = "Duplicate --state-file flag";
                return false;
            }
            std::string val;
            if (!take_value(i, flag, inline_val, has_inline, val)) {
                return false;
            }
            out.state_file = val;
        } else {
            error_out = "Unknown or unsupported argument: " + arg;
            return false;
        }
    }

    if (out.show_help) {
        return true;
    }

    if (out.simulate_wnn && !out.heartbeat) {
        error_out = "--simulate-wnn requires --heartbeat";
        return false;
    }
    if (out.simulate_wnn && out.web_mode) {
        error_out = "--simulate-wnn cannot be combined with --web daemon mode";
        return false;
    }
    if (out.heartbeat && !out.simulate_wnn && !out.web_mode) {
        error_out = "--heartbeat requires an explicit mode (--simulate-wnn or --web)";
        return false;
    }
    if (out.has_ticks && !out.simulate_wnn) {
        error_out = "--ticks is only valid with --heartbeat --simulate-wnn";
        return false;
    }
    if (out.has_omega && !out.simulate_wnn) {
        error_out = "--omega is only valid with --heartbeat --simulate-wnn";
        return false;
    }
    if (!out.state_file.empty() && !out.simulate_wnn) {
        error_out = "--state-file is only valid with --heartbeat --simulate-wnn";
        return false;
    }
    if (out.quiet_ticks && !out.simulate_wnn) {
        error_out = "--quiet-ticks is only valid with --heartbeat --simulate-wnn";
        return false;
    }
    if (out.simulate_wnn && !out.has_ticks) {
        error_out = "--simulate-wnn requires --ticks <N>";
        return false;
    }

    if (out.web_mode) {
        out.run_default_daemon = true;
    }

    return true;
}

HeartbeatSimulationSummary execute_wnn_simulation_core(
    const HeartbeatCliOptions& opts,
    std::ostream& out
) {
    HeartbeatSimulationSummary summary;
#if defined(AILEE_ENABLE_HEARTBEAT) && AILEE_ENABLE_HEARTBEAT == 1
    summary.heartbeat_build_enabled = true;
#else
    summary.heartbeat_build_enabled = false;
#endif
    summary.ticks_requested = opts.ticks;
    summary.genesis_root = HeartbeatOrchestrator::genesis_root();

    if (!opts.simulate_wnn || !opts.heartbeat || !opts.has_ticks ||
        opts.ticks == 0 || opts.ticks > kMaxSimulatedTicks) {
        summary.error_message = "Invalid simulation parameters";
        return summary;
    }

    ailee::wnn::WaveState wave_state{0.5, 0.0, opts.omega, 0.0, 0.0};
    ailee::wnn::DuffingOscillator oscillator;
    ailee::runtime::AmbientRuntimeConfig rt_cfg;
    ailee::runtime::AmbientRuntime runtime(rt_cfg);
    runtime.initialize();

    WavePhaseController phase_controller(wave_state);
    EpochScheduler epoch_scheduler;
    DeterministicEpochExecutorWrapper epoch_executor(runtime);
    DeterministicBitcoinAnchor bitcoin_anchor;
    HeartbeatOrchestrator orchestrator(
        phase_controller, epoch_scheduler, epoch_executor, bitcoin_anchor
    );

    if (!opts.state_file.empty() && std::filesystem::exists(opts.state_file)) {
        HeartbeatCheckpoint ckpt;
        std::string load_err;
        if (!HeartbeatCheckpoint::load_from_file(opts.state_file, ckpt, &load_err)) {
            summary.error_message = "Failed to load heartbeat checkpoint: " + load_err;
            return summary;
        }
        wave_state = ckpt.wave_state;
        oscillator.set_compensators(ckpt.compensators);
        if (!phase_controller.restore_snapshot(ckpt.controller_snapshot)) {
            summary.error_message = "Failed to restore WavePhaseController snapshot";
            return summary;
        }
        epoch_scheduler.set_state(ckpt.epoch_id, ckpt.completed_epochs);
        orchestrator.restore_state(
            ckpt.tick_index,
            ckpt.current_root,
            ckpt.last_local_anchor_commitment
        );
    }

    summary.initial_tick_index = orchestrator.get_tick_index();
    summary.final_state_root = orchestrator.get_current_root();
    summary.final_local_anchor_commitment = orchestrator.get_last_local_anchor_commitment();

    for (uint64_t step_num = 0; step_num < opts.ticks; ++step_num) {
        std::string step_err;
        if (!oscillator.step_checked(wave_state, &step_err)) {
            summary.error_message = "Oscillator step failed domain check: " + step_err;
            return summary;
        }

        const HeartbeatTickRecord rec = orchestrator.step_record(false);
        if (!rec.state_accepted) {
            summary.error_message = "HeartbeatOrchestrator rejected tick: " + rec.transition_outcome +
                                    " (" + rec.detail + ")";
            return summary;
        }

        summary.ticks_executed += 1;
        summary.final_tick_index = rec.tick_index;
        summary.completed_epochs = rec.completed_epochs;
        summary.final_epoch_id = rec.epoch_id;
        summary.final_state_root = rec.state_root;
        if (rec.local_anchor_commitment != "none") {
            summary.final_local_anchor_commitment = rec.local_anchor_commitment;
        }

        if (!opts.quiet_ticks) {
            out << rec.to_json_line() << "\n";
        }
    }

    if (!opts.state_file.empty()) {
        HeartbeatCheckpoint ckpt;
        ckpt.tick_index = orchestrator.get_tick_index();
        ckpt.epoch_id = epoch_scheduler.get_current_epoch();
        ckpt.completed_epochs = epoch_scheduler.get_completed_epochs();
        ckpt.current_root = orchestrator.get_current_root();
        ckpt.last_local_anchor_commitment = orchestrator.get_last_local_anchor_commitment();
        ckpt.wave_state = wave_state;
        ckpt.compensators = oscillator.get_compensators();
        ckpt.controller_snapshot = phase_controller.snapshot();

        std::string save_err;
        if (!ckpt.save_to_file(opts.state_file, &save_err)) {
            summary.error_message = "Failed to save heartbeat checkpoint: " + save_err;
            return summary;
        }
    }

    runtime.shutdown();
    summary.success = true;
    out << summary.to_json_line() << "\n";
    out.flush();
    return summary;
}

HeartbeatSimulationSummary run_bounded_wnn_simulation(
    const HeartbeatCliOptions& opts,
    std::ostream& out,
    std::ostream& err
) {
    HeartbeatSimulationSummary summary;
    summary.ticks_requested = opts.ticks;
    summary.genesis_root = HeartbeatOrchestrator::genesis_root();

#if !defined(AILEE_ENABLE_HEARTBEAT) || AILEE_ENABLE_HEARTBEAT == 0
    (void)out;
    summary.heartbeat_build_enabled = false;
    summary.error_message = "Heartbeat mode disabled at build time; reconfigure CMake with -DENABLE_HEARTBEAT=ON";
    err << "[ERROR] " << summary.error_message << "\n";
    return summary;
#else
    summary = execute_wnn_simulation_core(opts, out);
    if (!summary.success) {
        err << "[ERROR] " << summary.error_message << "\n";
    }
    return summary;
#endif
}

} // namespace heartbeat
} // namespace ailee
