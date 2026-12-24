#include "HeartbeatOrchestrator.hpp"
#include <iomanip>
#include <iostream>
#include <limits>
#include <locale>
#include <openssl/sha.h>
#include <sstream>

namespace ailee {
namespace heartbeat {

namespace {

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

std::string normalize_root_hex(const std::string& root) {
    if (root.rfind("0x", 0) == 0 || root.rfind("0X", 0) == 0) {
        std::string out = "0x";
        for (size_t i = 2; i < root.size(); ++i) {
            out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(root[i]))));
        }
        return out;
    }
    std::string out = "0x";
    for (unsigned char ch : root) {
        out.push_back(static_cast<char>(std::tolower(ch)));
    }
    return out;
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

std::string HeartbeatTickRecord::to_json_line() const {
    std::ostringstream oss;
    oss.imbue(std::locale::classic());
    oss << "{\"record_type\":\"heartbeat_tick\""
        << ",\"tick_index\":" << tick_index
        << ",\"phase\":" << phase_repr
        << ",\"phase_repr\":\"" << phase_repr << "\""
        << ",\"raw_theta\":" << std::fixed << std::setprecision(12) << raw_theta
        << ",\"epoch_id\":" << epoch_id
        << ",\"completed_epochs\":" << completed_epochs
        << ",\"previous_root\":\"" << json_escape(previous_root) << "\""
        << ",\"state_root\":\"" << json_escape(state_root) << "\""
        << ",\"epoch_exec_root\":\"" << json_escape(epoch_exec_root) << "\""
        << ",\"transition_outcome\":\"" << json_escape(transition_outcome) << "\""
        << ",\"local_anchor_commitment\":\"" << json_escape(local_anchor_commitment) << "\""
        << ",\"state_accepted\":" << (state_accepted ? "true" : "false")
        << "}";
    return oss.str();
}

std::string HeartbeatOrchestrator::genesis_root() {
    return sha256_hex_prefixed("AILEE_HEARTBEAT_GENESIS_V39A");
}

std::string HeartbeatOrchestrator::format_phase_repr(double phase) {
    std::ostringstream oss;
    oss.imbue(std::locale::classic());
    oss << std::fixed << std::setprecision(12) << phase;
    return oss.str();
}

std::string HeartbeatOrchestrator::compute_tick_state_root(
    const std::string& previous_root,
    uint64_t tick_index,
    const std::string& phase_repr,
    uint64_t epoch_id,
    const std::string& transition_outcome,
    const std::string& epoch_exec_root
) {
    std::ostringstream preimage;
    preimage.imbue(std::locale::classic());
    preimage << "AILEE_HB_TICK_V1|"
             << previous_root << "|"
             << tick_index << "|"
             << phase_repr << "|"
             << epoch_id << "|"
             << transition_outcome << "|"
             << epoch_exec_root;
    return sha256_hex_prefixed(preimage.str());
}

HeartbeatOrchestrator::HeartbeatOrchestrator(
    WavePhaseController& phase_controller,
    EpochScheduler& epoch_scheduler,
    DeterministicEpochExecutorWrapper& epoch_executor,
    IBitcoinAnchor& bitcoin_anchor
) : phase_controller_(phase_controller),
    epoch_scheduler_(epoch_scheduler),
    epoch_executor_(epoch_executor),
    bitcoin_anchor_(bitcoin_anchor),
    current_root_(genesis_root()) {}

void HeartbeatOrchestrator::restore_state(
    uint64_t tick_index,
    const std::string& current_root,
    const std::string& last_local_anchor_commitment
) {
    tick_index_ = tick_index;
    current_root_ = current_root;
    last_local_anchor_commitment_ = last_local_anchor_commitment;
}

HeartbeatTickRecord HeartbeatOrchestrator::step_record(bool log_to_stdout) {
    HeartbeatTickRecord record;
    record.previous_root = current_root_;
    record.phase = phase_controller_.wrapped_phase();
    record.phase_repr = format_phase_repr(record.phase);
    record.raw_theta = phase_controller_.last_raw_theta();
    record.epoch_id = epoch_scheduler_.get_current_epoch();
    record.completed_epochs = epoch_scheduler_.get_completed_epochs();

    if (tick_index_ == std::numeric_limits<uint64_t>::max()) {
        record.tick_index = tick_index_;
        record.state_root = current_root_;
        record.transition_outcome = to_string(PhaseTransitionOutcome::REJECTED_OVERFLOW_OR_JUMP);
        record.local_anchor_commitment = "none";
        record.state_accepted = false;
        record.detail = "Tick index overflow at UINT64_MAX";
        return record;
    }

    const PhaseStepResult phase_step = phase_controller_.evaluate_observation();
    record.phase = phase_step.wrapped_phase;
    record.phase_repr = format_phase_repr(phase_step.wrapped_phase);
    record.raw_theta = phase_step.raw_theta;
    record.detail = phase_step.detail;

    if (!phase_step.state_accepted) {
        // Non-mutating rejection: do not advance tick_index_, epoch_id, or state_root.
        record.tick_index = tick_index_;
        record.state_root = current_root_;
        record.transition_outcome = to_string(phase_step.outcome);
        record.local_anchor_commitment = "none";
        record.state_accepted = false;
        return record;
    }

    const uint64_t next_tick_index = tick_index_ + 1;
    record.tick_index = next_tick_index;

    if (phase_step.outcome == PhaseTransitionOutcome::EPOCH_ROLLOVER) {
        if (!epoch_scheduler_.try_advance_epoch()) {
            record.tick_index = tick_index_;
            record.state_root = current_root_;
            record.transition_outcome = to_string(PhaseTransitionOutcome::REJECTED_OVERFLOW_OR_JUMP);
            record.local_anchor_commitment = "none";
            record.state_accepted = false;
            record.detail = "Epoch counter overflow at UINT64_MAX";
            return record;
        }

        const uint64_t current_epoch = epoch_scheduler_.get_current_epoch();
        const uint64_t completed = epoch_scheduler_.get_completed_epochs();
        const std::string raw_epoch_root = epoch_executor_.run_epoch(current_epoch);
        const std::string epoch_exec_root = normalize_root_hex(raw_epoch_root);

        record.epoch_id = current_epoch;
        record.completed_epochs = completed;
        record.epoch_exec_root = epoch_exec_root;
        record.transition_outcome = to_string(PhaseTransitionOutcome::EPOCH_ROLLOVER);
        record.state_root = compute_tick_state_root(
            record.previous_root,
            record.tick_index,
            record.phase_repr,
            record.epoch_id,
            record.transition_outcome,
            record.epoch_exec_root
        );

        const AnchorResult anchor_res = bitcoin_anchor_.anchor_state_root(current_epoch, record.state_root);
        record.local_anchor_commitment = normalize_root_hex(anchor_res.commitment_hash);

        tick_index_ = next_tick_index;
        current_root_ = record.state_root;
        last_local_anchor_commitment_ = record.local_anchor_commitment;
        record.state_accepted = true;

        if (log_to_stdout) {
            std::cout << "[HeartbeatOrchestrator] Wave-phase rollover detected at tick "
                      << record.tick_index << ". Triggering local epoch transition." << std::endl;
            std::cout << "[HeartbeatOrchestrator] Advanced to epoch: " << current_epoch
                      << " (completed_epochs=" << completed << ")" << std::endl;
            std::cout << "[HeartbeatOrchestrator] Epoch execution complete. State root: "
                      << record.state_root << std::endl;
            std::cout << "[HeartbeatOrchestrator] Local anchor commitment (non-settled): "
                      << record.local_anchor_commitment << std::endl;
        }
        return record;
    }

    // Normal phase advance within current epoch.
    record.epoch_id = epoch_scheduler_.get_current_epoch();
    record.completed_epochs = epoch_scheduler_.get_completed_epochs();
    record.epoch_exec_root = "none";
    record.transition_outcome = to_string(PhaseTransitionOutcome::PHASE_ADVANCE);
    record.local_anchor_commitment = "none";
    record.state_root = compute_tick_state_root(
        record.previous_root,
        record.tick_index,
        record.phase_repr,
        record.epoch_id,
        record.transition_outcome,
        record.epoch_exec_root
    );

    tick_index_ = next_tick_index;
    current_root_ = record.state_root;
    record.state_accepted = true;
    return record;
}

void HeartbeatOrchestrator::step() {
    (void)step_record(true);
}

} // namespace heartbeat
} // namespace ailee
