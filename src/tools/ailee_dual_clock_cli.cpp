#include "ailee/dual_clock/DualClockRuntime.hpp"
#include "ailee/dual_clock/BitcoinRpcObserver.hpp"
#include <filesystem>
#include <algorithm>
#include <charconv>
#include <iomanip>
#include <iostream>
#include <json/json.h>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

#if defined(AILEE_HAS_ZMQ)
#include <zmq.hpp>
#endif

using namespace ailee::dual_clock;

namespace {

bool drain_zmq_block_hints(const std::string& endpoint, std::vector<ZmqBlockHint>& hints_out, int max_wait_ms) {
#if !defined(AILEE_HAS_ZMQ)
    (void)endpoint;
    (void)hints_out;
    (void)max_wait_ms;
    return false;
#else
    try {
        zmq::context_t ctx(1);
        zmq::socket_t sub(ctx, ZMQ_SUB);
        sub.connect(endpoint);
        sub.set(zmq::sockopt::subscribe, "hashblock");
        sub.set(zmq::sockopt::rcvtimeo, max_wait_ms);

        while (true) {
            zmq::message_t topic;
            if (!sub.recv(topic, zmq::recv_flags::none)) {
                break;
            }
            std::vector<zmq::message_t> frames;
            frames.push_back(std::move(topic));
            while (sub.get(zmq::sockopt::rcvmore)) {
                zmq::message_t frame;
                if (!sub.recv(frame, zmq::recv_flags::none)) {
                    break;
                }
                frames.push_back(std::move(frame));
            }
            if (frames.size() >= 2 && frames[1].size() == 32) {
                std::ostringstream oss;
                oss << std::hex << std::setfill('0');
                const auto* bytes = static_cast<const uint8_t*>(frames[1].data());
                for (size_t i = 0; i < 32; ++i) {
                    oss << std::setw(2) << static_cast<int>(bytes[i]);
                }
                uint64_t seq = hints_out.size() + 1;
                if (frames.size() >= 3 && frames[2].size() == 4) {
                    const auto* s = static_cast<const uint8_t*>(frames[2].data());
                    seq = static_cast<uint64_t>(s[0]) |
                          (static_cast<uint64_t>(s[1]) << 8) |
                          (static_cast<uint64_t>(s[2]) << 16) |
                          (static_cast<uint64_t>(s[3]) << 24);
                }
                hints_out.push_back(ZmqBlockHint{oss.str(), seq, 0});
            }
        }
        sub.close();
        ctx.close();
        return true;
    } catch (...) {
        return false;
    }
#endif
}

Json::Value parse_json_or_null(const std::string& s) {
    Json::Value val;
    Json::CharReaderBuilder builder;
    std::string errs;
    std::istringstream iss(s);
    Json::parseFromStream(builder, iss, &val, &errs);
    return val;
}

} // namespace

int main(int argc, char* argv[]) {
    std::string mode_str = "SIMULATED";
    std::string rpc_url;
    std::string cookie_file;
    std::string zmq_endpoint;
    std::string state_dir;
    std::string replay_file;
    std::string continuity_scope;
    std::string continuity_pin;
    bool select_continuity = false;
    bool simulate_external_outage = false;
    uint64_t fast_ticks = 60;
    uint64_t required_confs = 2;
    bool opt_in_mainnet = false;
    bool reconcile_orphans = false;
    int zmq_wait_ms = 150;

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        auto next = [&](const char* name) -> std::string {
            if (i + 1 >= argc) {
                std::cerr << "Missing argument for " << name << "\n";
                std::exit(2);
            }
            return argv[++i];
        };
        auto unsigned_value = [&](const char* name) {
            const auto text = next(name);
            uint64_t value = 0;
            const auto end = text.data() + text.size();
            const auto parsed = std::from_chars(text.data(), end, value);
            if (parsed.ec != std::errc{} || parsed.ptr != end) {
                std::cerr << "Invalid unsigned value for " << name << "\n";
                std::exit(2);
            }
            return value;
        };
        auto owner_option = [&](std::string& field) {
            const auto value = next(arg.c_str());
            if (value.empty() || !field.empty()) {
                std::cerr << "Empty or repeated " << arg << "\n";
                std::exit(2);
            }
            field = value;
        };
        if (arg == "--mode") mode_str = next("--mode");
        else if (arg == "--rpc-url") rpc_url = next("--rpc-url");
        else if (arg == "--cookie-file") cookie_file = next("--cookie-file");
        else if (arg == "--zmq-endpoint") zmq_endpoint = next("--zmq-endpoint");
        else if (arg == "--state-dir") owner_option(state_dir);
        else if (arg == "--replay") replay_file = next("--replay");
        else if (arg == "--continuity-scope") owner_option(continuity_scope);
        else if (arg == "--continuity-state-pin") owner_option(continuity_pin);
        else if (arg == "--select-continuity-tip") select_continuity = true;
        else if (arg == "--simulate-external-outage") simulate_external_outage = true;
        else if (arg == "--fast-ticks") fast_ticks = unsigned_value("--fast-ticks");
        else if (arg == "--required-confs") required_confs = unsigned_value("--required-confs");
        else if (arg == "--zmq-wait-ms") zmq_wait_ms = std::stoi(next("--zmq-wait-ms"));
        else if (arg == "--opt-in-mainnet") opt_in_mainnet = true;
        else if (arg == "--reconcile-orphans") reconcile_orphans = true;
        else {
            std::cerr << "Unknown argument: " << arg << "\n";
            return 2;
        }
    }

    OperatingMode mode;
    if (!parse_operating_mode(mode_str, mode)) {
        std::cerr << "Invalid mode: " << mode_str << "\n";
        return 2;
    }

    auto strict_pin = [](const std::string& s) {
        return s.size()==64 && s!=std::string(64,'0') && std::all_of(s.begin(),s.end(),[](unsigned char c) {
            return (c>='0' && c<='9') || (c>='a' && c<='f');
        });
    };
    if ((!continuity_scope.empty() && (!strict_pin(continuity_scope) || required_confs==0)) ||
        (!continuity_pin.empty() && !strict_pin(continuity_pin)) ||
        (continuity_scope.empty() && (!continuity_pin.empty() || select_continuity || simulate_external_outage)) ||
        (simulate_external_outage && mode!=OperatingMode::SIMULATED) ||
        (!continuity_pin.empty() && (state_dir.empty() ||
            !std::filesystem::exists(state_dir + "/runtime_meta.json")))) {
        std::cerr << "Invalid cumulative continuity options or restore pin\n";
        return 2;
    }
    if (!continuity_scope.empty() && !state_dir.empty() && std::filesystem::exists(state_dir)) {
        if (!std::filesystem::is_directory(state_dir) || std::filesystem::is_symlink(state_dir) ||
            (!std::filesystem::exists(state_dir + "/runtime_meta.json") && !std::filesystem::is_empty(state_dir))) {
            std::cerr << "Unsafe or incomplete cumulative state directory\n";
            return 2;
        }
    }
    DualClockConfig cfg;
    cfg.mode = mode;
    cfg.required_confirmations = required_confs;
    cfg.continuity_scope = continuity_scope;
    cfg.continuity_restore_pin = continuity_pin;

    std::shared_ptr<IExternalChainObserver> observer;
    if (mode == OperatingMode::SIMULATED) {
        auto sim = std::make_shared<SimulatedChainObserver>();
        sim->mine_next_block();
        if (simulate_external_outage) sim->set_available(false);
        observer = sim;
    } else {
        BitcoinRpcEndpointConfig rpc_cfg;
        rpc_cfg.mode = mode;
        rpc_cfg.rpc_url = rpc_url;
        rpc_cfg.cookie_file_path = cookie_file;
        rpc_cfg.opt_in_mainnet_read_only = opt_in_mainnet;
        auto rpc_obs = std::make_shared<BitcoinCoreRpcObserver>(rpc_cfg);
        std::string cfg_err;
        if (!rpc_obs->validate_config(&cfg_err)) {
            std::cerr << "Config validation failed: " << cfg_err << "\n";
            return 2;
        }
        observer = rpc_obs;
    }

    DualClockRuntime runtime(cfg, observer);
    std::string err;

    if (!state_dir.empty() && std::filesystem::exists(state_dir + "/runtime_meta.json")) {
        if (!runtime.load_snapshot(state_dir, &err)) {
            std::cerr << "Failed loading snapshot: " << err << "\n";
            return 2;
        }
    }

    if (!replay_file.empty()) {
        std::vector<ReplayObservationEvent> events;
        if (!DualClockRuntime::load_replay_events_json(replay_file, events, &err) ||
            !runtime.replay_events(events, &err)) {
            std::cerr << "Replay failed: " << err << "\n";
            return 2;
        }
    } else {
        if (fast_ticks > 0 && !runtime.step_fast_clock(fast_ticks, &err)) {
            std::cerr << "Fast clock error: " << err << "\n";
            return 2;
        }
        if (!zmq_endpoint.empty()) {
            std::vector<ZmqBlockHint> hints;
            drain_zmq_block_hints(zmq_endpoint, hints, zmq_wait_ms);
            for (const auto& h : hints) {
                runtime.ingest_zmq_hint(h, false);
            }
        }
        runtime.reconcile_with_external_clock(&err);
        if (reconcile_orphans) {
            runtime.reconcile_orphaned_checkpoints("CLI governed orphan reconciliation");
        }
    }

    if (select_continuity) runtime.select_continuity_tip();
    std::string saved_continuity_pin;
    if (!state_dir.empty()) {
        if (!runtime.save_snapshot(state_dir, &err, &saved_continuity_pin)) {
            std::cerr << "Failed saving snapshot: " << err << "\n";
            return 2;
        }
    }

    Json::Value out = parse_json_or_null(runtime.summary().to_json_string());
    out["rpc_reconcile_error"] = err;
    if (!continuity_scope.empty()) {
        out["continuity"] = parse_json_or_null(runtime.continuity_summary_json());
        if (!saved_continuity_pin.empty()) out["continuity_snapshot_pin"] = saved_continuity_pin;
    }

    Json::Value cps(Json::arrayValue);
    for (const auto& cp : runtime.checkpoints().checkpoints()) {
        cps.append(parse_json_or_null(cp.to_json_line()));
    }
    out["checkpoints"] = cps;

    Json::Value rbs(Json::arrayValue);
    for (const auto& rb : runtime.checkpoints().rollbacks()) {
        Json::Value item(Json::objectValue);
        item["rollback_seq"] = static_cast<Json::UInt64>(rb.rollback_seq);
        item["checkpoint_id"] = rb.checkpoint_id;
        item["previous_state"] = to_string(rb.previous_state);
        item["restored_state"] = to_string(rb.restored_state);
        item["orphaned_block_hash"] = rb.orphaned_block_hash;
        item["orphaned_height"] = static_cast<Json::UInt64>(rb.orphaned_height);
        item["new_tip_hash"] = rb.new_tip_hash;
        item["new_tip_height"] = static_cast<Json::UInt64>(rb.new_tip_height);
        rbs.append(item);
    }
    out["rollbacks"] = rbs;

    Json::Value jtail(Json::arrayValue);
    const auto& entries = runtime.journal().entries();
    const size_t start = entries.size() > 10 ? entries.size() - 10 : 0;
    for (size_t i = start; i < entries.size(); ++i) {
        jtail.append(parse_json_or_null(entries[i].to_json_line()));
    }
    out["journal_tail"] = jtail;

    Json::StreamWriterBuilder writer;
    std::cout << Json::writeString(writer, out) << "\n";
    return 0;
}
