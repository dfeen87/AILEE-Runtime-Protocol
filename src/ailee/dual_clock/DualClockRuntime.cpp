#include "ailee/dual_clock/DualClockRuntime.hpp"
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <json/json.h>
#include <stdexcept>
#include <sstream>
#include <initializer_list>
#include <limits>
#include <array>
#if defined(__unix__) || defined(__APPLE__)
#include <sys/file.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#endif

namespace ailee::dual_clock {
namespace {

constexpr uint64_t kContinuityFileLimit = 64ULL * 1024 * 1024;
constexpr const char* kContinuityLock = "continuity.lock";

// Advisory lock serializes cooperating processes during snapshot CAS. A
// different owner or replaced lock is rejected; malicious OS/storage and
// physical power loss are deliberately not qualified by this local pilot.
class SnapshotLease {
public:
    SnapshotLease() = default;
    SnapshotLease(const SnapshotLease&) = delete;
    SnapshotLease& operator=(const SnapshotLease&) = delete;
    ~SnapshotLease() {
#if defined(__unix__) || defined(__APPLE__)
        if (fd_ >= 0) ::close(fd_);
#endif
    }
    // Both modes publish to the same names. Serialize the first check
    // and publication even when there is no continuity.lock yet.
    bool acquire_directory(const std::filesystem::path& dir) {
#if defined(__unix__) || defined(__APPLE__)
        fd_ = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        return fd_ >= 0 && ::flock(fd_, LOCK_EX | LOCK_NB) == 0;
#else
        (void)dir;
        return true;  // Legacy only. Cumulative acquire still fails closed.
#endif
    }
    bool acquire(const std::filesystem::path& dir, bool initial) {
#if defined(__unix__) || defined(__APPLE__)
        const auto path = dir / kContinuityLock;
        fd_ = ::open(path.c_str(), O_RDWR | (initial ? O_CREAT | O_EXCL : 0) | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (fd_ < 0) return false;
        struct stat opened{}, retained{};
        if (::fstat(fd_, &opened) || !S_ISREG(opened.st_mode) || opened.st_nlink != 1 ||
            opened.st_uid != ::geteuid() || (opened.st_mode & (S_IRWXG | S_IRWXO)) ||
            ::flock(fd_, LOCK_EX | LOCK_NB) || ::lstat(path.c_str(), &retained) ||
            retained.st_dev != opened.st_dev || retained.st_ino != opened.st_ino) return false;
        return true;
#else
        (void)dir; (void)initial;
        return false;
#endif
    }
private:
    int fd_{-1};
};

bool snapshot_directory(const std::filesystem::path& path, std::filesystem::path& out) {
    std::error_code ec;
    const auto st=std::filesystem::symlink_status(path,ec);
    if (ec || !std::filesystem::is_directory(st)) return false;
    out=std::filesystem::canonical(path,ec);
    return !ec;
}

bool strict_digest(const std::string& v) {
    return v.size() == 64 && v != std::string(64, '0') &&
        std::all_of(v.begin(), v.end(), [](unsigned char c) {
            return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        });
}

std::string exact_local_digest(const std::string& v) {
    const std::string h = v.rfind("0x", 0) == 0 ? v.substr(2) : v;
    return strict_digest(h) ? h : std::string{};
}

std::string continuity_hash(std::initializer_list<std::string> parts) {
    std::string data;
    bool first = true;
    for (const auto& p : parts) {
        if (!first) data.push_back('\0');
        data += p;
        first = false;
    }
    return sha256_hex(data);
}

std::string continuity_genesis(const std::string& scope, OperatingMode mode) {
    return continuity_hash({"ailee-runtime-continuity-1/genesis", scope, to_string(mode)});
}

std::string continuity_next(const std::string& scope, const std::string& previous,
                            uint64_t count, uint64_t tick, uint64_t epoch,
                            const std::string& id, const std::string& state, const std::string& anchor) {
    const auto state_hash = exact_local_digest(state);
    const auto anchor_hash = exact_local_digest(anchor);
    if (state_hash.empty() || anchor_hash.empty() || id.empty() || id.find('\0') != std::string::npos) return {};
    auto leaf = continuity_hash({"ailee-runtime-continuity-1/checkpoint", scope, std::to_string(count),
                                 std::to_string(tick), std::to_string(epoch), id, state_hash, anchor_hash});
    return continuity_hash({"ailee-runtime-continuity-1/link", previous, leaf});
}

std::string continuity_selection_id(const std::string& scope, const std::string& root,
                                    uint64_t count, uint64_t height, const std::string& tip) {
    return continuity_hash({"ailee-runtime-continuity-1/selection", scope, root, std::to_string(count),
                            std::to_string(height), tip});
}

// Exact bounded component reads. Independent meta pin detects replacement or
// interrupted multi-file snapshots; this is not a power-loss atomicity claim.
bool read_exact_file(const std::filesystem::path& path, std::string& data, uint64_t max) {
    std::error_code ec;
    const auto status = std::filesystem::symlink_status(path, ec);
    if (ec || !std::filesystem::is_regular_file(status)) return false;
    auto size = std::filesystem::file_size(path, ec);
    if (ec || size == 0 || size > max) return false;
    std::ifstream in(path, std::ios::binary);
    if (!in.is_open()) return false;
    data.assign(static_cast<size_t>(size), '\0');
    if (!in.read(data.data(), static_cast<std::streamsize>(size))) return false;
    return in.peek() == std::char_traits<char>::eof();
}

// A retained directory is dedicated to this snapshot. In particular, a
// leftover publication target must never be opened for truncation.
bool complete_layout(const std::filesystem::path& root) {
    std::error_code ec;
    size_t count = 0;
    for (std::filesystem::directory_iterator it(root, ec), end; !ec && it != end; it.increment(ec)) {
        auto name = it->path().filename();
        if (name != kContinuityLock && name != "runtime_meta.json" && name != "heartbeat.ckpt" &&
            name != "journal.json" && name != "checkpoints.json") return false;
        if (!std::filesystem::is_regular_file(it->symlink_status(ec)) || ec ||
            it->hard_link_count(ec) != 1 || ec) return false;
        ++count;
    }
    return !ec && count == 5;
}

bool legacy_destination(const std::filesystem::path& root) {
    std::error_code ec;
    if (std::filesystem::symlink_status(root / kContinuityLock, ec).type() !=
        std::filesystem::file_type::not_found) return false;
    for (const char* target : {"heartbeat.ckpt.tmp", "journal.json.tmp",
                               "checkpoints.json.tmp", "runtime_meta.json.tmp"}) {
        if (std::filesystem::symlink_status(root / target, ec).type() !=
            std::filesystem::file_type::not_found) return false;
    }
    auto path = root / "runtime_meta.json";
    if (std::filesystem::symlink_status(path, ec).type() == std::filesystem::file_type::not_found) {
        for (const char* name : {"heartbeat.ckpt", "journal.json", "checkpoints.json"}) {
            if (std::filesystem::symlink_status(root / name, ec).type() !=
                std::filesystem::file_type::not_found) return false;
        }
        return true;
    }
    std::string bytes, errors;
    if (!read_exact_file(path, bytes, 65536)) return false;
    Json::CharReaderBuilder builder;
    builder["rejectDupKeys"] = true;
    builder["failIfExtra"] = true;
    Json::Value meta;
    std::istringstream input(bytes);
    return Json::parseFromStream(builder, input, &meta, &errors) && meta.isObject() &&
           meta["format"] == "AILEE_DUAL_CLOCK_META_V1" &&
           !meta.isMember("continuity") && !meta.isMember("continuity_inventory");
}

template<class Component>
bool restore_component(const std::filesystem::path& dir, const char* name, const Json::Value& inventory,
                       Component& component, std::string* err) {
    const auto path = dir / name;
    if (inventory.isNull()) return Component::load_from_file(path.string(), component, err);
    // Parse precisely the bytes compared to the retained digest. A second
    // path lookup for parsing would undermine the independent inventory.
    std::string bytes;
    if (!read_exact_file(path, bytes, kContinuityFileLimit) || inventory[name] != sha256_hex(bytes)) {
        if (err) *err = "Cumulative snapshot component mismatch";
        return false;
    }
    std::istringstream input(bytes);
    return Component::load_from_stream(input, component, err);
}

bool snapshot_inventory(const std::filesystem::path& root, Json::Value& inventory) {
    inventory = Json::Value(Json::objectValue);
    for (const char* name : {"heartbeat.ckpt", "journal.json", "checkpoints.json"}) {
        std::string bytes;
        if (!read_exact_file(root / name, bytes, kContinuityFileLimit)) return false;
        inventory[name] = sha256_hex(bytes);
    }
    return true;
}

} // namespace


std::string DualClockSnapshotSummary::to_json_string() const {
    Json::Value j(Json::objectValue);
    j["mode"] = to_string(mode);
    j["fast_tick_index"] = static_cast<Json::UInt64>(fast_tick_index);
    j["local_epoch_id"] = static_cast<Json::UInt64>(local_epoch_id);
    j["completed_epochs"] = static_cast<Json::UInt64>(completed_epochs);
    j["local_state_root"] = local_state_root;
    j["last_local_anchor_commitment"] = last_local_anchor_commitment;
    j["external_connected"] = external_connected;
    j["external_height"] = static_cast<Json::UInt64>(external_height);
    j["external_tip_hash"] = external_tip_hash;
    j["external_chainwork"] = external_chainwork;
    j["last_journal_entry_hash"] = last_journal_entry_hash;
    j["journal_size"] = static_cast<Json::UInt64>(journal_size);
    j["checkpoint_count"] = static_cast<Json::UInt64>(checkpoint_count);
    j["rollback_count"] = static_cast<Json::UInt64>(rollback_count);
    j["quarantined"] = quarantined;
    Json::StreamWriterBuilder writer;
    return Json::writeString(writer, j);
}

DualClockRuntime::DualClockRuntime(
    const DualClockConfig& config,
    std::shared_ptr<IExternalChainObserver> observer
)
    : config_(config),
      observer_(std::move(observer)),
      wave_state_{0.5, 0.0, config.wnn_omega, 0.0, 0.0},
      runtime_(ailee::runtime::AmbientRuntimeConfig{}),
      phase_controller_(wave_state_),
      epoch_executor_(runtime_),
      orchestrator_(phase_controller_, epoch_scheduler_, epoch_executor_, bitcoin_anchor_),
      checkpoints_(config.required_confirmations) {
    if (observer_ && observer_->mode() != config_.mode) {
        throw std::invalid_argument(
            "DualClockRuntime mode mismatch: observer mode differs from runtime mode (no automatic fallback allowed)"
        );
    }
    if (!config_.continuity_scope.empty()) {
        if (!strict_digest(config_.continuity_scope) || config_.required_confirmations==0 ||
            (!config_.continuity_restore_pin.empty() && !strict_digest(config_.continuity_restore_pin))) {
            throw std::invalid_argument("Invalid cumulative continuity scope or restore pin");
        }
        continuity_root_ = continuity_genesis(config_.continuity_scope, config_.mode);
    } else if (!config_.continuity_restore_pin.empty()) {
        throw std::invalid_argument("Continuity restore pin requires opt-in scope");
    }
    runtime_.initialize();
    active_provisional_checkpoint_id_ = checkpoints_.begin_provisional(0, 0);
}

std::string DualClockRuntime::expected_chain_name() const {
    switch (config_.mode) {
        case OperatingMode::SIMULATED: return "simulated";
        case OperatingMode::REGTEST_OBSERVATION: return "regtest";
        case OperatingMode::MAINNET_READ_ONLY: return "main";
    }
    return "unknown";
}

bool DualClockRuntime::step_fast_clock(uint64_t ticks, std::string* err) {
    for (uint64_t i = 0; i < ticks; ++i) {
        std::string step_err;
        if (!oscillator_.step_checked(wave_state_, &step_err)) {
            if (err) *err = "Fast-clock oscillator error: " + step_err;
            return false;
        }
        const auto rec = orchestrator_.step_record(false);
        if (!rec.state_accepted) {
            if (err) *err = "Fast-clock orchestrator rejected step: " + rec.detail;
            return false;
        }

        if (rec.transition_outcome == "EPOCH_ROLLOVER") {
            std::string next_continuity;
            if (!config_.continuity_scope.empty()) {
                if (continuity_count_ == std::numeric_limits<uint64_t>::max() ||
                    rec.tick_index <= continuity_last_tick_ || rec.epoch_id <= continuity_last_epoch_) {
                    if (err) *err = "Invalid cumulative checkpoint sequence";
                    return false;
                }
                next_continuity = continuity_next(config_.continuity_scope, continuity_root_,
                    continuity_count_+1, rec.tick_index, rec.epoch_id, active_provisional_checkpoint_id_,
                    rec.state_root, rec.local_anchor_commitment);
                if (next_continuity.empty()) {
                    if (err) *err = "Invalid cumulative checkpoint local digest";
                    return false;
                }
            }
            if (!checkpoints_.commit_locally(
                    active_provisional_checkpoint_id_,
                    rec.tick_index,
                    rec.epoch_id,
                    rec.state_root,
                    rec.local_anchor_commitment)) {
                if (err) *err = "Failed to transition provisional checkpoint to LOCALLY_COMMITTED";
                return false;
            }
            if (!config_.continuity_scope.empty()) {
                continuity_root_ = std::move(next_continuity);
                ++continuity_count_;
                continuity_last_tick_ = rec.tick_index;
                continuity_last_epoch_ = rec.epoch_id;
            }
            active_provisional_checkpoint_id_ = checkpoints_.begin_provisional(
                rec.tick_index, rec.epoch_id
            );
        }
    }
    return true;
}

ZmqIngestResult DualClockRuntime::ingest_zmq_hint(const ZmqBlockHint& hint, bool auto_reconcile) {
    ZmqBlockHint stamped = hint;
    if (stamped.observed_fast_tick == 0) {
        stamped.observed_fast_tick = orchestrator_.get_tick_index();
    }
    auto res = journal_.record_zmq_hint(stamped, expected_chain_name());
    if (res.contradictory) {
        external_connected_ = false;
        return res;
    }
    if (config_.continuity_scope.empty() && auto_reconcile && res.needs_rpc_reconciliation && observer_) {
        (void)reconcile_with_external_clock(nullptr);
    }
    return res;
}

ValidationStatus DualClockRuntime::ingest_direct_observation(
    ObservationSource source,
    uint64_t source_seq,
    const ExternalBlockObservation& obs
) {
    // Replay inputs are synthetic; never allow caller-supplied headers into a live observation journal.
    if (config_.mode != OperatingMode::SIMULATED) {
        return ValidationStatus::PENDING_RECONCILIATION;
    }
    const uint64_t fast_tick = orchestrator_.get_tick_index();
    const auto status = journal_.ingest_direct_observation(source, source_seq, fast_tick, obs);
    if (status == ValidationStatus::CONTRADICTORY) {
        external_connected_ = false;
        for (const auto& cp : checkpoints_.checkpoints()) {
            if (cp.observed_height == obs.height &&
                (cp.state == CheckpointState::EXTERNALLY_OBSERVED ||
                 cp.state == CheckpointState::CONFIRMATION_QUALIFIED)) {
                checkpoints_.quarantine(cp.checkpoint_id, "Contradictory external observation at height " + std::to_string(obs.height));
            }
        }
        return status;
    }

    if (status == ValidationStatus::VALIDATED && journal_.best_tip().has_value()) {
        external_connected_ = true;
        const auto tip = journal_.best_tip().value();
        if (config_.continuity_scope.empty())
            checkpoints_.reconcile_against_active_chain(tip.height, journal_.active_chain(), fast_tick);
        if (!journal_.is_quarantined()) {
            attach_locally_committed_to_tip(tip);
        }
    }
    return status;
}

void DualClockRuntime::attach_locally_committed_to_tip(const ExternalBlockObservation& tip) {
    // Coalesced mode never makes per-checkpoint external checks or legacy
    // settlement transitions. It selects exactly one cumulative draft.
    if (!config_.continuity_scope.empty() || !tip.connected || journal_.is_quarantined()) {
        return;
    }
    for (const auto& cp : checkpoints_.checkpoints()) {
        if (cp.state != CheckpointState::LOCALLY_COMMITTED &&
            (cp.state != CheckpointState::EXTERNALLY_OBSERVED || cp.anchor_inclusion_verified)) {
            continue;
        }
        // Previously observed blocks may contain the anchor after restart;
        // the current tip may also carry a commitment mined after initial observation.
        auto verify_block = [&](uint64_t height, const std::string& expected_hash) {
            std::string found_txid;
            ExternalBlockObservation verified_block;
            if (!observer_ ||
                !observer_->get_block_by_height(height, verified_block) ||
                !verified_block.connected || verified_block.chain_name != expected_chain_name() ||
                normalize_hex_64(verified_block.block_hash) != normalize_hex_64(expected_hash) ||
                !observer_->verify_commitment_in_block(verified_block.block_hash, cp.local_anchor_commitment, found_txid)) {
                return false;
            }
            AnchorSettlementEvidence ev{found_txid, cp.local_anchor_commitment, verified_block.block_hash, true};
            return checkpoints_.confirm_settlement_inclusion(cp.checkpoint_id, verified_block, ev);
        };
        bool verified = false;
        if (cp.state == CheckpointState::EXTERNALLY_OBSERVED && cp.observed_block_hash != tip.block_hash) {
            verified = verify_block(cp.observed_height, cp.observed_block_hash);
        }
        if (!verified) verified = verify_block(tip.height, tip.block_hash);
        if (!verified && cp.state == CheckpointState::LOCALLY_COMMITTED) {
            // Header observation alone cannot settle.
            (void)checkpoints_.observe_external(cp.checkpoint_id, tip);
        }
    }
}

bool DualClockRuntime::confirm_anchor_settlement(
    const std::string& checkpoint_id,
    const AnchorSettlementEvidence& evidence,
    std::string* err
) {
    if (!config_.continuity_scope.empty()) {
        if (err) *err = "Legacy individual settlement disabled in cumulative continuity mode";
        return false;
    }
    if (journal_.is_quarantined()) {
        if (err) *err = "Journal is quarantined";
        return false;
    }
    if (!evidence.valid_format()) {
        if (err) *err = "Malformed anchor settlement evidence";
        return false;
    }
    const std::string target_block = normalize_hex_64(evidence.block_hash);
    std::optional<ExternalBlockObservation> matched_blk;
    for (const auto& [h, blk] : journal_.active_chain()) {
        (void)h;
        if (normalize_hex_64(blk.block_hash) == target_block && blk.connected) {
            matched_blk = blk;
            break;
        }
    }
    if (!matched_blk.has_value()) {
        if (err) *err = "Settlement block not present on connected active chain";
        return false;
    }
    // Caller evidence is only a lookup hint. Re-read the selected observer's
    // active chain and check the actual transaction output, not a supplied bool.
    ExternalBlockObservation obs;
    std::string verified_txid;
    const auto cp = checkpoints_.get_checkpoint(checkpoint_id);
    if (!cp || !observer_ ||
        !observer_->get_block_by_height(matched_blk->height, obs, err) ||
        !obs.connected || obs.chain_name != expected_chain_name() || normalize_hex_64(obs.block_hash) != target_block ||
        !observer_->verify_commitment_in_block(target_block, cp->local_anchor_commitment, verified_txid, err) ||
        normalize_hex_64(verified_txid) != normalize_hex_64(evidence.anchor_txid) ||
        normalize_hex_64(evidence.commitment_hash) != normalize_hex_64(cp->local_anchor_commitment)) {
        if (err) *err = "Anchor not independently verified by configured chain observer";
        return false;
    }
    AnchorSettlementEvidence verified{verified_txid, cp->local_anchor_commitment, obs.block_hash, true};
    if (!checkpoints_.confirm_settlement_inclusion(checkpoint_id, obs, verified)) {
        if (err) *err = "Settlement evidence commitment/state check failed";
        return false;
    }
    return true;
}

bool DualClockRuntime::reconcile_with_external_clock(std::string* err) {
    const uint64_t fast_tick = orchestrator_.get_tick_index();
    const uint64_t seq = ++rpc_seq_;

    if (!observer_) {
        external_connected_ = false;
        journal_.record_unavailable(ObservationSource::RPC_RECONCILE, seq, fast_tick, "No external chain observer configured");
        if (err) *err = "No external chain observer configured";
        return false;
    }
    if (observer_->mode() != config_.mode) {
        external_connected_ = false;
        journal_.record_unavailable(ObservationSource::RPC_RECONCILE, seq, fast_tick, "Observer mode mismatch");
        if (err) *err = "Observer mode mismatch";
        return false;
    }

    std::string chain_name;
    uint64_t tip_height = 0;
    std::string best_hash;
    std::string rpc_err;
    if (!observer_->get_chain_info(chain_name, tip_height, best_hash, &rpc_err)) {
        external_connected_ = false;
        journal_.record_unavailable(ObservationSource::RPC_RECONCILE, seq, fast_tick, rpc_err);
        if (err) *err = rpc_err;
        return false;
    }

    if (chain_name != expected_chain_name()) {
        external_connected_ = false;
        ExternalBlockObservation bad;
        bad.height = tip_height;
        bad.block_hash = best_hash;
        bad.chain_name = chain_name;
        journal_.record_contradiction(
            ObservationSource::RPC_RECONCILE, seq, fast_tick, bad,
            "Chain mismatch: expected " + expected_chain_name() + ", got " + chain_name
        );
        if (err) *err = "Chain mismatch: expected " + expected_chain_name() + ", got " + chain_name;
        return false;
    }

    const auto existing_tip = journal_.best_tip();
    if (existing_tip.has_value() &&
        existing_tip->height == tip_height &&
        existing_tip->block_hash == normalize_hex_64(best_hash)) {
        external_connected_ = true;
        journal_.mark_reconciled();
        if (config_.continuity_scope.empty())
            checkpoints_.reconcile_against_active_chain(tip_height, journal_.active_chain(), fast_tick);
        if (!journal_.is_quarantined()) {
            attach_locally_committed_to_tip(*existing_tip);
        }
        return true;
    }

    std::vector<ExternalBlockObservation> reverse_branch;
    std::string cursor_hash = normalize_hex_64(best_hash);
    const uint64_t min_walk_height = journal_.active_chain().empty()
        ? (tip_height >= config_.initial_sync_window ? (tip_height - config_.initial_sync_window + 1) : 0)
        : 0;

    uint64_t steps = 0;
    bool reached_anchor = false;
    while (steps < config_.max_reorg_walk) {
        ExternalBlockObservation blk;
        if (!observer_->get_block_by_hash(cursor_hash, blk, &rpc_err)) {
            external_connected_ = false;
            journal_.record_unavailable(ObservationSource::RPC_RECONCILE, seq, fast_tick, rpc_err);
            if (err) *err = rpc_err;
            return false;
        }
        if (!blk.connected) {
            external_connected_ = false;
            journal_.record_contradiction(
                ObservationSource::RPC_RECONCILE, seq, fast_tick, blk,
                "RPC returned disconnected block on active tip walk"
            );
            if (err) *err = "Disconnected block encountered during tip walk";
            return false;
        }

        auto known = journal_.block_at_height(blk.height);
        if (known.has_value() && known->block_hash == normalize_hex_64(blk.block_hash)) {
            if (reverse_branch.empty() && existing_tip.has_value() && tip_height < existing_tip->height) {
                reverse_branch.push_back(blk);
            }
            reached_anchor = true;
            break;
        }

        reverse_branch.push_back(blk);
        if (blk.height == 0 || blk.height <= min_walk_height) {
            reached_anchor = true;
            break;
        }
        cursor_hash = normalize_hex_64(blk.prev_block_hash);
        ++steps;
    }

    if (!reached_anchor) {
        external_connected_ = false;
        journal_.record_unavailable(
            ObservationSource::RPC_RECONCILE, seq, fast_tick,
            "Reorg walk exceeded max_reorg_walk before reaching common ancestor"
        );
        if (err) *err = "Reorg depth exceeded max_reorg_walk; manual operator verification required";
        return false;
    }

    if (reverse_branch.empty()) {
        external_connected_ = true;
        journal_.mark_reconciled();
        return true;
    }

    std::reverse(reverse_branch.begin(), reverse_branch.end());
    std::vector<ExternalBlockObservation> detached_blocks;
    std::string recon_err;
    if (!journal_.reconcile_authoritative_branch(
            ObservationSource::RPC_RECONCILE, seq, fast_tick, reverse_branch, detached_blocks, &recon_err)) {
        external_connected_ = false;
        if (err) *err = recon_err;
        return false;
    }

    external_connected_ = true;
    if (config_.continuity_scope.empty())
        checkpoints_.reconcile_against_active_chain(tip_height, journal_.active_chain(), fast_tick);
    if (!journal_.is_quarantined() && journal_.best_tip().has_value()) {
        attach_locally_committed_to_tip(journal_.best_tip().value());
    }
    return true;
}

size_t DualClockRuntime::reconcile_orphaned_checkpoints(const std::string& reason) {
    if (!config_.continuity_scope.empty()) return 0;
    size_t count = 0;
    const uint64_t fast_tick = orchestrator_.get_tick_index();
    for (const auto& cp : checkpoints_.checkpoints()) {
        if (cp.state == CheckpointState::ORPHANED) {
            if (checkpoints_.reconcile_orphaned(cp.checkpoint_id, fast_tick, reason)) {
                ++count;
            }
        }
    }
    if (count > 0 && external_connected_ && !journal_.is_quarantined() && journal_.best_tip().has_value()) {
        attach_locally_committed_to_tip(journal_.best_tip().value());
    }
    return count;
}

bool DualClockRuntime::replay_events(const std::vector<ReplayObservationEvent>& events, std::string* err) {
    for (const auto& ev : events) {
        switch (ev.kind) {
            case ReplayObservationEvent::Kind::FAST_TICKS:
                if (!step_fast_clock(ev.fast_ticks, err)) {
                    return false;
                }
                break;
            case ReplayObservationEvent::Kind::ZMQ_HINT: {
                ZmqBlockHint hint = ev.zmq_hint;
                hint.observed_fast_tick = orchestrator_.get_tick_index();
                (void)ingest_zmq_hint(hint, false);
                break;
            }
            case ReplayObservationEvent::Kind::DIRECT_BLOCK:
                (void)ingest_direct_observation(ev.source, ev.source_seq, ev.block);
                break;
            case ReplayObservationEvent::Kind::RECONCILE_RPC:
                (void)reconcile_with_external_clock(nullptr);
                break;
            case ReplayObservationEvent::Kind::RECONCILE_ORPHANS:
                (void)reconcile_orphaned_checkpoints(ev.reason);
                break;
        }
    }
    return true;
}

DualClockSnapshotSummary DualClockRuntime::summary() const {
    DualClockSnapshotSummary s;
    s.mode = config_.mode;
    s.fast_tick_index = orchestrator_.get_tick_index();
    s.local_epoch_id = epoch_scheduler_.get_current_epoch();
    s.completed_epochs = epoch_scheduler_.get_completed_epochs();
    s.local_state_root = orchestrator_.get_current_root();
    s.last_local_anchor_commitment = orchestrator_.get_last_local_anchor_commitment();
    s.external_connected = external_connected_;
    if (journal_.best_tip().has_value()) {
        const auto tip = journal_.best_tip().value();
        s.external_height = tip.height;
        s.external_tip_hash = tip.block_hash;
        s.external_chainwork = tip.chainwork;
    }
    s.last_journal_entry_hash = journal_.entries().empty()
        ? ObservationJournal::genesis_entry_hash()
        : journal_.entries().back().entry_hash;
    s.journal_size = journal_.entries().size();
    s.checkpoint_count = checkpoints_.checkpoints().size();
    s.rollback_count = checkpoints_.rollbacks().size();
    s.quarantined = journal_.is_quarantined();
    return s;
}

void DualClockRuntime::select_continuity_tip() {
    if (config_.continuity_scope.empty()) return;
    if (continuity_selected_) {
        continuity_selection_status_ = "retained_selection";
        return;
    }
    const auto tip = journal_.best_tip();
    if (!external_connected_ || journal_.is_quarantined() || !tip || !tip->connected ||
        !strict_digest(tip->block_hash)) {
        continuity_selection_status_ = "hold_unavailable";
        return;
    }
    if (!continuity_count_) {
        continuity_selection_status_ = "hold_no_checkpoint";
        return;
    }
    ContinuitySelection selected;
    selected.checkpoint_count = continuity_count_;
    selected.root = continuity_root_;
    selected.external_tip_height = tip->height;
    selected.external_tip_hash = tip->block_hash;
    selected.selection_id = continuity_selection_id(config_.continuity_scope, selected.root,
                             selected.checkpoint_count, selected.external_tip_height, selected.external_tip_hash);
    continuity_selected_ = selected;
    continuity_selection_status_ = "selected";
}

std::string DualClockRuntime::continuity_summary_json() const {
    if (config_.continuity_scope.empty()) return "null";
    Json::Value j(Json::objectValue);
    j["version"] = "AILEE_RUNTIME_CONTINUITY_V1";
    j["scope"] = config_.continuity_scope;
    j["root"] = continuity_root_;
    j["checkpoint_count"] = static_cast<Json::UInt64>(continuity_count_);
    j["last_tick"] = static_cast<Json::UInt64>(continuity_last_tick_);
    j["last_epoch"] = static_cast<Json::UInt64>(continuity_last_epoch_);
    j["selection_status"] = continuity_selection_status_;
    j["selected"] = Json::Value(Json::nullValue);
    if (continuity_selected_) {
        const auto& s = *continuity_selected_;
        auto& o = j["selected"];
        o["root"] = s.root; o["checkpoint_count"] = static_cast<Json::UInt64>(s.checkpoint_count);
        o["external_tip_height"] = static_cast<Json::UInt64>(s.external_tip_height);
        o["external_tip_hash"] = s.external_tip_hash; o["selection_id"] = s.selection_id;
    }
    j["pending_after_selection"] = static_cast<Json::UInt64>(
        continuity_count_ - (continuity_selected_ ? continuity_selected_->checkpoint_count : 0));
    j["selection_persisted"] = continuity_selected_ &&
        continuity_selected_->selection_id == continuity_persisted_selection_id_;
    j["per_checkpoint_anchor_scan_enabled"] = false;
    j["settlement_verified"] = false; j["transaction_created"] = false;
    j["broadcast_authorized"] = false; j["execution_authorized"] = false;
    j["independent_administration_proven"] = false;
    Json::StreamWriterBuilder writer;
    return Json::writeString(writer, j);
}

bool DualClockRuntime::save_snapshot(const std::string& state_dir, std::string* err,
                                    std::string* continuity_snapshot_pin) const {
    std::error_code ec;
    std::filesystem::create_directories(state_dir, ec);
    SnapshotLease publication;
    if (ec || !publication.acquire_directory(state_dir)) {
        if (err) *err = "Snapshot publication directory unavailable or busy";
        return false;
    }
    const bool cumulative = !config_.continuity_scope.empty();
    SnapshotLease lease;
    std::filesystem::path canonical_dir;
    if (cumulative) {
        if (ec || !snapshot_directory(state_dir,canonical_dir) ||
            (!continuity_snapshot_directory_.empty() && continuity_snapshot_directory_!=canonical_dir.string()) ||
            (continuity_last_snapshot_pin_.empty() && !std::filesystem::is_empty(canonical_dir, ec)) ||
            ec || !lease.acquire(canonical_dir, continuity_last_snapshot_pin_.empty())) {
            if (err) *err = "Cumulative snapshot directory unavailable or busy";
            return false;
        }
        const auto meta_path=canonical_dir/"runtime_meta.json";
        std::string current_meta;
        const bool has_meta=std::filesystem::exists(meta_path,ec);
        if (ec) { if(err) *err="Cannot inspect cumulative metadata"; return false; }
        if (has_meta) {
            if (continuity_last_snapshot_pin_.empty() || !complete_layout(canonical_dir) ||
                !read_exact_file(meta_path,current_meta,65536) ||
                sha256_hex(current_meta)!=continuity_last_snapshot_pin_) {
                if (err) *err="Cumulative snapshot CAS refused stale or unretained owner";
                return false;
            }
            // Refuse a changed component before overwriting any file, even
            // when the metadata itself is unchanged.
            Json::Value retained, current_inventory;
            Json::CharReaderBuilder br;
            br["rejectDupKeys"]=true; br["failIfExtra"]=true;
            std::istringstream retained_stream(current_meta);
            std::string parse_error;
            if (!Json::parseFromStream(br,retained_stream,&retained,&parse_error) ||
                !snapshot_inventory(canonical_dir,current_inventory) ||
                retained["continuity_inventory"]!=current_inventory) {
                if (err) *err="Cumulative snapshot CAS refused changed component inventory";
                return false;
            }
        } else {
            if (!continuity_last_snapshot_pin_.empty() || !continuity_snapshot_directory_.empty() ||
                !config_.continuity_restore_pin.empty()) {
                if (err) *err="Previously retained cumulative snapshot missing";
                return false;
            }
            for (std::filesystem::directory_iterator it(canonical_dir,ec),end; !ec && it!=end; it.increment(ec)) {
                if (it->path().filename()!=kContinuityLock) {
                    if (err) *err="Incomplete cumulative snapshot cannot be reset";
                    return false;
                }
            }
            if (ec) { if(err) *err="Cannot inspect cumulative directory"; return false; }
        }
    } else if (ec || !legacy_destination(state_dir)) {
        if (err) *err = "Cannot overwrite cumulative or invalid state with a legacy snapshot";
        return false;
    }

    const auto target_dir=cumulative ? canonical_dir : std::filesystem::path(state_dir);
    ailee::heartbeat::HeartbeatCheckpoint hb;
    hb.tick_index = orchestrator_.get_tick_index();
    hb.epoch_id = epoch_scheduler_.get_current_epoch();
    hb.completed_epochs = epoch_scheduler_.get_completed_epochs();
    hb.current_root = orchestrator_.get_current_root();
    hb.last_local_anchor_commitment = orchestrator_.get_last_local_anchor_commitment();
    hb.wave_state = wave_state_;
    hb.compensators = oscillator_.get_compensators();
    hb.controller_snapshot = phase_controller_.snapshot();

    if (!hb.save_to_file((target_dir / "heartbeat.ckpt").string(), err)) {
        return false;
    }
    if (!journal_.save_to_file((target_dir / "journal.json").string(), err)) {
        return false;
    }
    if (!checkpoints_.save_to_file((target_dir / "checkpoints.json").string(), err)) {
        return false;
    }

    Json::Value meta(Json::objectValue);
    meta["format"] = "AILEE_DUAL_CLOCK_META_V1";
    meta["mode"] = to_string(config_.mode);
    meta["required_confirmations"] = static_cast<Json::UInt64>(config_.required_confirmations);
    meta["wnn_omega"] = config_.wnn_omega;
    meta["active_provisional_checkpoint_id"] = active_provisional_checkpoint_id_;
    meta["external_connected"] = external_connected_;
    meta["rpc_seq"] = static_cast<Json::UInt64>(rpc_seq_);
    if (!config_.continuity_scope.empty()) {
        Json::Value persisted;
        Json::CharReaderBuilder reader;
        std::istringstream summary(continuity_summary_json());
        std::string parse_err;
        if (!Json::parseFromStream(reader, summary, &persisted, &parse_err) ||
            !snapshot_inventory(target_dir, meta["continuity_inventory"])) {
            if (err) *err = "Failed to bind cumulative snapshot components";
            return false;
        }
        Json::Value c(Json::objectValue);
        for (const char* name : {"scope","root","checkpoint_count","last_tick","last_epoch","selected"})
            c[name] = persisted[name];
        meta["continuity"] = c;
    }

    const std::string meta_path = (target_dir / "runtime_meta.json").string();
    const std::string tmp = meta_path + ".tmp";
    Json::StreamWriterBuilder writer;
    const std::string meta_bytes = Json::writeString(writer, meta) + "\n";
    {
        std::ofstream out(tmp, std::ios::trunc);
        if (!out.is_open()) {
            if (err) *err = "Failed to write runtime_meta.json.tmp";
            return false;
        }
        out << meta_bytes;
        out.flush();
        if (!out.good()) {
            if (err) *err = "Failed flushing runtime_meta.json.tmp";
            return false;
        }
    }
    std::filesystem::rename(tmp, meta_path, ec);
    if (ec) {
        if (err) *err = "Atomic rename failed for runtime_meta.json";
        return false;
    }
    if (cumulative) {
        continuity_snapshot_directory_=canonical_dir.string();
        continuity_last_snapshot_pin_=sha256_hex(meta_bytes);
        continuity_persisted_selection_id_=continuity_selected_ ? continuity_selected_->selection_id : "";
        if (continuity_snapshot_pin) *continuity_snapshot_pin=continuity_last_snapshot_pin_;
    }
    return true;
}

bool DualClockRuntime::load_snapshot(const std::string& state_dir, std::string* err) {
    const bool cumulative = !config_.continuity_scope.empty();
    SnapshotLease lease;
    std::filesystem::path canonical_dir;
    if (cumulative &&
        (orchestrator_.get_tick_index()!=0 || continuity_count_ || continuity_selected_ ||
         !continuity_snapshot_directory_.empty() || !snapshot_directory(state_dir,canonical_dir) ||
         !lease.acquire(canonical_dir, false) || !complete_layout(canonical_dir))) {
        if (err) *err="Cumulative restore requires a fresh owner and exclusive snapshot access";
        return false;
    }
    const auto target_dir=cumulative ? canonical_dir : std::filesystem::path(state_dir);
    const std::string meta_path = (target_dir / "runtime_meta.json").string();
    std::ifstream in;
    if (!cumulative && legacy_destination(target_dir)) in.open(meta_path);
    if (!cumulative && !in.is_open()) {
        if (err) *err = "Failed to open runtime_meta.json";
        return false;
    }

    Json::Value meta;
    Json::CharReaderBuilder builder;
    std::string errs;
    if (!config_.continuity_scope.empty()) {
        std::string bytes;
        if (config_.continuity_restore_pin.empty() ||
            !read_exact_file(meta_path, bytes, 65536) ||
            sha256_hex(bytes) != config_.continuity_restore_pin) {
            if (err) *err = "Independently retained cumulative snapshot pin required";
            return false;
        }
        builder["rejectDupKeys"] = true;
        builder["failIfExtra"] = true;
        std::istringstream pinned(bytes);
        if (!Json::parseFromStream(builder, pinned, &meta, &errs)) {
            if (err) *err = "Invalid pinned cumulative metadata";
            return false;
        }
    } else if (!Json::parseFromStream(builder, in, &meta, &errs)) {
        if (err) *err = "Failed parsing runtime_meta.json: " + errs;
        return false;
    }
    if (!meta.isObject() || meta["format"].asString() != "AILEE_DUAL_CLOCK_META_V1") {
        if (err) *err = "Invalid dual-clock meta format";
        return false;
    }
    OperatingMode saved_mode;
    if (!parse_operating_mode(meta["mode"].asString(), saved_mode) ||
        saved_mode != config_.mode) {
        if (err) *err = "Snapshot mode mismatch (cannot load snapshot across operating modes)";
        return false;
    }

    Json::Value inventory;
    if (cumulative != meta.isMember("continuity") || cumulative != meta.isMember("continuity_inventory")) {
        if (err) *err = "Cannot upgrade/downgrade a retained continuity snapshot implicitly";
        return false;
    }
    if (cumulative) {
        inventory = meta["continuity_inventory"];
        if (!inventory.isObject() || inventory.size() != 3) {
            if (err) *err = "Cumulative snapshot inventory mismatch";
            return false;
        }
    }

    ailee::heartbeat::HeartbeatCheckpoint hb;
    ObservationJournal loaded_journal;
    CheckpointStateMachine loaded_cp;
    if (!restore_component(target_dir, "heartbeat.ckpt", inventory, hb, err) ||
        !restore_component(target_dir, "journal.json", inventory, loaded_journal, err) ||
        !restore_component(target_dir, "checkpoints.json", inventory, loaded_cp, err)) return false;

    std::string loaded_root;
    uint64_t loaded_count=0, loaded_tick=0, loaded_epoch=0;
    std::optional<ContinuitySelection> loaded_selection;
    if (cumulative) {
        auto refuse = [&]() {
            if (err) *err = "Cumulative snapshot history, scope or selection mismatch";
            return false;
        };
        const auto& c = meta["continuity"];
        if (!c.isObject() || c.size()!=6 || c["scope"]!=config_.continuity_scope ||
            !c["root"].isString() || !strict_digest(c["root"].asString()) ||
            !c["checkpoint_count"].isUInt64() || !c["last_tick"].isUInt64() ||
            !c["last_epoch"].isUInt64() || !c.isMember("selected") ||
            !meta["required_confirmations"].isUInt64() ||
            meta["required_confirmations"].asUInt64()!=config_.required_confirmations ||
            loaded_cp.required_confirmations()!=config_.required_confirmations) return refuse();
        loaded_root=continuity_genesis(config_.continuity_scope,config_.mode);
        const auto& cps=loaded_cp.checkpoints();
        if (cps.empty() || c["checkpoint_count"].asUInt64()!=cps.size()-1 ||
            hb.completed_epochs!=cps.size()-1 || !loaded_cp.rollbacks().empty()) return refuse();
        const auto& sel=c["selected"];
        uint64_t selected_count=0;
        if (!sel.isNull()) {
            if (!sel.isObject() || sel.size()!=5 || !sel["root"].isString() ||
                !strict_digest(sel["root"].asString()) || !sel["checkpoint_count"].isUInt64() ||
                !sel["external_tip_height"].isUInt64() || !sel["external_tip_hash"].isString() ||
                !strict_digest(sel["external_tip_hash"].asString()) || !sel["selection_id"].isString()) return refuse();
            selected_count=sel["checkpoint_count"].asUInt64();
            if (!selected_count || selected_count>=cps.size()) return refuse();
        }
        for (size_t i=0;i+1<cps.size();++i) {
            const auto& cp=cps[i];
            if (cp.state!=CheckpointState::LOCALLY_COMMITTED || cp.on_chain_settled || cp.anchor_inclusion_verified ||
                cp.required_confirmations!=config_.required_confirmations || cp.fast_tick_index<=loaded_tick ||
                cp.local_epoch_id<=loaded_epoch || !cp.observed_block_hash.empty() || !cp.settlement_txid.empty()) return refuse();
            ++loaded_count; loaded_tick=cp.fast_tick_index; loaded_epoch=cp.local_epoch_id;
            loaded_root=continuity_next(config_.continuity_scope,loaded_root,loaded_count,loaded_tick,loaded_epoch,
                                        cp.checkpoint_id,cp.local_state_root,cp.local_anchor_commitment);
            if (loaded_root.empty()) return refuse();
            if (loaded_count==selected_count) {
                ContinuitySelection saved{selected_count,sel["root"].asString(),sel["external_tip_height"].asUInt64(),
                                          sel["external_tip_hash"].asString(),sel["selection_id"].asString()};
                bool witnessed=false;
                for (const auto& entry:loaded_journal.entries()) {
                    if (entry.block.height==saved.external_tip_height && entry.block.block_hash==saved.external_tip_hash &&
                        entry.block.connected) { witnessed=true; break; }
                }
                if (saved.root!=loaded_root || !witnessed || saved.selection_id!=continuity_selection_id(
                     config_.continuity_scope,saved.root,saved.checkpoint_count,saved.external_tip_height,saved.external_tip_hash))
                    return refuse();
                loaded_selection=saved;
            }
        }
        const auto& active=cps.back();
        if (active.state!=CheckpointState::PROVISIONAL || active.on_chain_settled || active.anchor_inclusion_verified ||
            active.required_confirmations!=config_.required_confirmations ||
            active.checkpoint_id!=meta["active_provisional_checkpoint_id"].asString() ||
            active.fast_tick_index!=loaded_tick || active.local_epoch_id!=loaded_epoch ||
            hb.tick_index<loaded_tick || loaded_count!=c["checkpoint_count"].asUInt64() ||
            loaded_root!=c["root"].asString() || loaded_tick!=c["last_tick"].asUInt64() || loaded_epoch!=c["last_epoch"].asUInt64() ||
            (selected_count>0 && !loaded_selection) ||
            (loaded_count>0 && hb.last_local_anchor_commitment!=cps[cps.size()-2].local_anchor_commitment))
            return refuse();
        Json::Value after;
        if (!complete_layout(target_dir) || !snapshot_inventory(target_dir,after) || after!=inventory) return refuse();
    }

    wave_state_ = hb.wave_state;
    oscillator_.set_compensators(hb.compensators);
    if (!phase_controller_.restore_snapshot(hb.controller_snapshot)) {
        if (err) *err = "Failed restoring WavePhaseController snapshot";
        return false;
    }
    epoch_scheduler_.set_state(hb.epoch_id, hb.completed_epochs);
    orchestrator_.restore_state(hb.tick_index, hb.current_root, hb.last_local_anchor_commitment);

    journal_ = std::move(loaded_journal);
    checkpoints_ = std::move(loaded_cp);
    active_provisional_checkpoint_id_ = meta["active_provisional_checkpoint_id"].asString();
    external_connected_ = cumulative ? false : meta["external_connected"].asBool();
    rpc_seq_ = meta["rpc_seq"].asUInt64();
    if (cumulative) {
        continuity_root_=std::move(loaded_root);continuity_count_=loaded_count;
        continuity_last_tick_=loaded_tick;continuity_last_epoch_=loaded_epoch;
        continuity_selected_=std::move(loaded_selection);
        continuity_selection_status_=continuity_selected_ ? "retained_selection" : "unselected";
        continuity_snapshot_directory_=canonical_dir.string();
        continuity_last_snapshot_pin_=config_.continuity_restore_pin;
        continuity_persisted_selection_id_=continuity_selected_ ? continuity_selected_->selection_id : "";
    }
    return true;
}

bool DualClockRuntime::export_replay_events_json(
    const std::string& path,
    const std::vector<ReplayObservationEvent>& events,
    std::string* err
) {
    Json::Value arr(Json::arrayValue);
    for (const auto& ev : events) {
        Json::Value j(Json::objectValue);
        j["kind"] = static_cast<int>(ev.kind);
        j["fast_ticks"] = static_cast<Json::UInt64>(ev.fast_ticks);
        j["zmq_hash"] = ev.zmq_hint.block_hash;
        j["zmq_seq"] = static_cast<Json::UInt64>(ev.zmq_hint.sequence);
        j["source"] = to_string(ev.source);
        j["source_seq"] = static_cast<Json::UInt64>(ev.source_seq);
        j["reason"] = ev.reason;
        Json::Value b(Json::objectValue);
        b["height"] = static_cast<Json::UInt64>(ev.block.height);
        b["block_hash"] = ev.block.block_hash;
        b["prev_block_hash"] = ev.block.prev_block_hash;
        b["chainwork"] = ev.block.chainwork;
        b["confirmations"] = static_cast<Json::UInt64>(ev.block.confirmations);
        b["chain_name"] = ev.block.chain_name;
        b["informational_block_time"] = static_cast<Json::UInt64>(ev.block.informational_block_time);
        b["connected"] = ev.block.connected;
        j["block"] = b;
        arr.append(j);
    }

    std::ofstream out(path, std::ios::trunc);
    if (!out.is_open()) {
        if (err) *err = "Failed opening replay export file";
        return false;
    }
    Json::StreamWriterBuilder writer;
    out << Json::writeString(writer, arr) << "\n";
    return out.good();
}

bool DualClockRuntime::load_replay_events_json(
    const std::string& path,
    std::vector<ReplayObservationEvent>& out_events,
    std::string* err
) {
    out_events.clear();
    std::ifstream in(path);
    if (!in.is_open()) {
        if (err) *err = "Failed opening replay input file";
        return false;
    }
    Json::Value arr;
    Json::CharReaderBuilder builder;
    std::string errs;
    if (!Json::parseFromStream(builder, in, &arr, &errs) || !arr.isArray()) {
        if (err) *err = "Replay JSON root must be a JSON array: " + errs;
        return false;
    }
    for (const auto& j : arr) {
        ReplayObservationEvent ev;
        ev.kind = static_cast<ReplayObservationEvent::Kind>(j["kind"].asInt());
        ev.fast_ticks = j.isMember("fast_ticks") ? j["fast_ticks"].asUInt64() : 0;
        ev.zmq_hint.block_hash = j.isMember("zmq_hash") ? j["zmq_hash"].asString() : "";
        ev.zmq_hint.sequence = j.isMember("zmq_seq") ? j["zmq_seq"].asUInt64() : 0;
        const std::string src_str = j.isMember("source") ? j["source"].asString() : "REPLAY_INPUT";
        if (!parse_observation_source(src_str, ev.source)) {
            if (err) *err = "Unknown source in replay event: " + src_str;
            return false;
        }
        ev.source_seq = j.isMember("source_seq") ? j["source_seq"].asUInt64() : 0;
        ev.reason = j.isMember("reason") ? j["reason"].asString() : "";
        if (j.isMember("block") && j["block"].isObject()) {
            const auto& b = j["block"];
            ev.block.height = b.isMember("height") ? b["height"].asUInt64() : 0;
            ev.block.block_hash = b.isMember("block_hash") ? b["block_hash"].asString() : "";
            ev.block.prev_block_hash = b.isMember("prev_block_hash") ? b["prev_block_hash"].asString() : "";
            ev.block.chainwork = b.isMember("chainwork") ? b["chainwork"].asString() : "";
            ev.block.confirmations = b.isMember("confirmations") ? b["confirmations"].asUInt64() : 0;
            ev.block.chain_name = b.isMember("chain_name") ? b["chain_name"].asString() : "";
            ev.block.informational_block_time = b.isMember("informational_block_time") ? b["informational_block_time"].asUInt64() : 0;
            ev.block.connected = b.isMember("connected") ? b["connected"].asBool() : false;
        }
        out_events.push_back(std::move(ev));
    }
    return true;
}

} // namespace ailee::dual_clock
