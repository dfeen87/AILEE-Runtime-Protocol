#include "ailee/dual_clock/DualClockRuntime.hpp"
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <json/json.h>
#include <stdexcept>

namespace ailee::dual_clock {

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
            if (!checkpoints_.commit_locally(
                    active_provisional_checkpoint_id_,
                    rec.tick_index,
                    rec.epoch_id,
                    rec.state_root,
                    rec.local_anchor_commitment)) {
                if (err) *err = "Failed to transition provisional checkpoint to LOCALLY_COMMITTED";
                return false;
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
    if (auto_reconcile && res.needs_rpc_reconciliation && observer_) {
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
        checkpoints_.reconcile_against_active_chain(tip.height, journal_.active_chain(), fast_tick);
        if (!journal_.is_quarantined()) {
            attach_locally_committed_to_tip(tip);
        }
    }
    return status;
}

void DualClockRuntime::attach_locally_committed_to_tip(const ExternalBlockObservation& tip) {
    if (!tip.connected || journal_.is_quarantined()) {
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
    checkpoints_.reconcile_against_active_chain(tip_height, journal_.active_chain(), fast_tick);
    if (!journal_.is_quarantined() && journal_.best_tip().has_value()) {
        attach_locally_committed_to_tip(journal_.best_tip().value());
    }
    return true;
}

size_t DualClockRuntime::reconcile_orphaned_checkpoints(const std::string& reason) {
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

bool DualClockRuntime::save_snapshot(const std::string& state_dir, std::string* err) const {
    std::error_code ec;
    std::filesystem::create_directories(state_dir, ec);

    ailee::heartbeat::HeartbeatCheckpoint hb;
    hb.tick_index = orchestrator_.get_tick_index();
    hb.epoch_id = epoch_scheduler_.get_current_epoch();
    hb.completed_epochs = epoch_scheduler_.get_completed_epochs();
    hb.current_root = orchestrator_.get_current_root();
    hb.last_local_anchor_commitment = orchestrator_.get_last_local_anchor_commitment();
    hb.wave_state = wave_state_;
    hb.compensators = oscillator_.get_compensators();
    hb.controller_snapshot = phase_controller_.snapshot();

    if (!hb.save_to_file((std::filesystem::path(state_dir) / "heartbeat.ckpt").string(), err)) {
        return false;
    }
    if (!journal_.save_to_file((std::filesystem::path(state_dir) / "journal.json").string(), err)) {
        return false;
    }
    if (!checkpoints_.save_to_file((std::filesystem::path(state_dir) / "checkpoints.json").string(), err)) {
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

    const std::string meta_path = (std::filesystem::path(state_dir) / "runtime_meta.json").string();
    const std::string tmp = meta_path + ".tmp";
    {
        std::ofstream out(tmp, std::ios::trunc);
        if (!out.is_open()) {
            if (err) *err = "Failed to write runtime_meta.json.tmp";
            return false;
        }
        Json::StreamWriterBuilder writer;
        out << Json::writeString(writer, meta) << "\n";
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
    return true;
}

bool DualClockRuntime::load_snapshot(const std::string& state_dir, std::string* err) {
    const std::string meta_path = (std::filesystem::path(state_dir) / "runtime_meta.json").string();
    std::ifstream in(meta_path);
    if (!in.is_open()) {
        if (err) *err = "Failed to open runtime_meta.json";
        return false;
    }

    Json::Value meta;
    Json::CharReaderBuilder builder;
    std::string errs;
    if (!Json::parseFromStream(builder, in, &meta, &errs)) {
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

    ailee::heartbeat::HeartbeatCheckpoint hb;
    if (!ailee::heartbeat::HeartbeatCheckpoint::load_from_file(
            (std::filesystem::path(state_dir) / "heartbeat.ckpt").string(), hb, err)) {
        return false;
    }

    ObservationJournal loaded_journal;
    if (!ObservationJournal::load_from_file(
            (std::filesystem::path(state_dir) / "journal.json").string(), loaded_journal, err)) {
        return false;
    }

    CheckpointStateMachine loaded_cp;
    if (!CheckpointStateMachine::load_from_file(
            (std::filesystem::path(state_dir) / "checkpoints.json").string(), loaded_cp, err)) {
        return false;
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
    external_connected_ = meta["external_connected"].asBool();
    rpc_seq_ = meta["rpc_seq"].asUInt64();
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
