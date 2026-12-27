#include "ailee/dual_clock/CheckpointStateMachine.hpp"
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <json/json.h>

namespace ailee::dual_clock {

CheckpointStateMachine::CheckpointStateMachine(uint64_t required_confirmations)
    : required_confirmations_(std::max<uint64_t>(1, required_confirmations)) {}

bool CheckpointStateMachine::is_valid_transition(CheckpointState from, CheckpointState to) {
    if (from == to) {
        return true;
    }
    switch (from) {
        case CheckpointState::PROVISIONAL:
            return to == CheckpointState::LOCALLY_COMMITTED ||
                   to == CheckpointState::QUARANTINED;
        case CheckpointState::LOCALLY_COMMITTED:
            return to == CheckpointState::EXTERNALLY_OBSERVED ||
                   to == CheckpointState::QUARANTINED;
        case CheckpointState::EXTERNALLY_OBSERVED:
            return to == CheckpointState::CONFIRMATION_QUALIFIED ||
                   to == CheckpointState::ORPHANED ||
                   to == CheckpointState::QUARANTINED;
        case CheckpointState::CONFIRMATION_QUALIFIED:
            return to == CheckpointState::ORPHANED ||
                   to == CheckpointState::QUARANTINED;
        case CheckpointState::ORPHANED:
            return to == CheckpointState::LOCALLY_COMMITTED ||
                   to == CheckpointState::QUARANTINED;
        case CheckpointState::QUARANTINED:
            return false;
    }
    return false;
}

DualClockCheckpoint* CheckpointStateMachine::find_mutable(const std::string& checkpoint_id) {
    for (auto& cp : checkpoints_) {
        if (cp.checkpoint_id == checkpoint_id) {
            return &cp;
        }
    }
    return nullptr;
}

std::string CheckpointStateMachine::begin_provisional(uint64_t fast_tick_index, uint64_t local_epoch_id) {
    ++next_seq_;
    DualClockCheckpoint cp;
    cp.checkpoint_id = "ckpt-" + std::to_string(next_seq_) + "-e" + std::to_string(local_epoch_id);
    cp.fast_tick_index = fast_tick_index;
    cp.local_epoch_id = local_epoch_id;
    cp.state = CheckpointState::PROVISIONAL;
    cp.on_chain_settled = false;
    cp.required_confirmations = required_confirmations_;
    checkpoints_.push_back(cp);
    return cp.checkpoint_id;
}

bool CheckpointStateMachine::commit_locally(
    const std::string& checkpoint_id,
    uint64_t fast_tick_index,
    uint64_t local_epoch_id,
    const std::string& local_state_root,
    const std::string& local_anchor_commitment
) {
    auto* cp = find_mutable(checkpoint_id);
    if (!cp || !is_valid_transition(cp->state, CheckpointState::LOCALLY_COMMITTED)) {
        return false;
    }
    if (local_state_root.empty() || local_anchor_commitment.empty() || local_anchor_commitment == "none") {
        return false;
    }
    cp->fast_tick_index = fast_tick_index;
    cp->local_epoch_id = local_epoch_id;
    cp->local_state_root = local_state_root;
    cp->local_anchor_commitment = local_anchor_commitment;
    cp->state = CheckpointState::LOCALLY_COMMITTED;
    cp->on_chain_settled = false;
    return true;
}

bool CheckpointStateMachine::observe_external(
    const std::string& checkpoint_id,
    const ExternalBlockObservation& observation
) {
    auto* cp = find_mutable(checkpoint_id);
    if (!cp || !observation.connected || !observation.valid_format()) {
        return false;
    }
    if (cp->state != CheckpointState::LOCALLY_COMMITTED &&
        cp->state != CheckpointState::EXTERNALLY_OBSERVED) {
        return false;
    }

    // Header observation alone NEVER establishes on_chain_settled = true without anchor inclusion proof.
    if (!is_valid_transition(cp->state, CheckpointState::EXTERNALLY_OBSERVED)) {
        return false;
    }

    cp->observed_height = observation.height;
    cp->observed_block_hash = normalize_hex_64(observation.block_hash);
    cp->observed_prev_hash = normalize_hex_64(observation.prev_block_hash);
    cp->observed_chainwork = normalize_hex_64(observation.chainwork);
    cp->observed_confirmations = observation.confirmations;
    cp->state = CheckpointState::EXTERNALLY_OBSERVED;
    const bool settled = cp->anchor_inclusion_verified &&
                         !cp->settlement_txid.empty() &&
                         cp->settlement_block_hash == cp->observed_block_hash &&
                         observation.confirmations >= cp->required_confirmations;
    if (settled) {
        cp->state = CheckpointState::CONFIRMATION_QUALIFIED;
    }
    cp->on_chain_settled = settled;
    return true;
}

bool CheckpointStateMachine::confirm_settlement_inclusion(
    const std::string& checkpoint_id,
    const ExternalBlockObservation& observation,
    const AnchorSettlementEvidence& evidence
) {
    auto* cp = find_mutable(checkpoint_id);
    if (!cp || !observation.connected || !observation.valid_format() || !evidence.valid_format()) {
        return false;
    }
    if (cp->state != CheckpointState::LOCALLY_COMMITTED &&
        cp->state != CheckpointState::EXTERNALLY_OBSERVED &&
        cp->state != CheckpointState::CONFIRMATION_QUALIFIED) {
        return false;
    }

    const std::string norm_obs_hash = normalize_hex_64(observation.block_hash);
    const std::string norm_ev_block = normalize_hex_64(evidence.block_hash);
    const std::string norm_ev_comm = normalize_hex_64(evidence.commitment_hash);
    const std::string norm_local_comm = normalize_hex_64(cp->local_anchor_commitment);

    if (norm_ev_block != norm_obs_hash) {
        return false;
    }
    if (!is_hex_64(norm_local_comm) || norm_ev_comm != norm_local_comm) {
        return false;
    }

    cp->observed_height = observation.height;
    cp->observed_block_hash = norm_obs_hash;
    cp->observed_prev_hash = normalize_hex_64(observation.prev_block_hash);
    cp->observed_chainwork = normalize_hex_64(observation.chainwork);
    cp->observed_confirmations = observation.confirmations;
    cp->anchor_inclusion_verified = true;
    cp->settlement_txid = normalize_hex_64(evidence.anchor_txid);
    cp->settlement_block_hash = norm_obs_hash;

    if (observation.confirmations >= cp->required_confirmations) {
        cp->state = CheckpointState::CONFIRMATION_QUALIFIED;
        cp->on_chain_settled = true;
    } else {
        cp->state = CheckpointState::EXTERNALLY_OBSERVED;
        cp->on_chain_settled = false;
    }
    return true;
}

std::vector<std::string> CheckpointStateMachine::reconcile_against_active_chain(
    uint64_t active_tip_height,
    const std::map<uint64_t, ExternalBlockObservation>& active_chain,
    uint64_t fast_tick_index
) {
    std::vector<std::string> orphaned_ids;
    std::string active_tip_hash;
    auto tip_it = active_chain.find(active_tip_height);
    if (tip_it != active_chain.end()) {
        active_tip_hash = tip_it->second.block_hash;
    }

    for (auto& cp : checkpoints_) {
        if (cp.state != CheckpointState::EXTERNALLY_OBSERVED &&
            cp.state != CheckpointState::CONFIRMATION_QUALIFIED) {
            continue;
        }

        auto blk_it = active_chain.find(cp.observed_height);
        const bool still_on_chain =
            (blk_it != active_chain.end()) &&
            (normalize_hex_64(blk_it->second.block_hash) == cp.observed_block_hash) &&
            (cp.observed_height <= active_tip_height);

        if (!still_on_chain) {
            CheckpointRollbackRecord rb;
            rb.rollback_seq = ++next_rollback_seq_;
            rb.checkpoint_id = cp.checkpoint_id;
            rb.previous_state = cp.state;
            rb.restored_state = CheckpointState::ORPHANED;
            rb.orphaned_block_hash = cp.observed_block_hash;
            rb.orphaned_height = cp.observed_height;
            rb.new_tip_hash = active_tip_hash;
            rb.new_tip_height = active_tip_height;
            rb.fast_tick = fast_tick_index;
            rb.reason = "Observed Bitcoin block detached by reorganization";
            rollbacks_.push_back(rb);

            cp.state = CheckpointState::ORPHANED;
            cp.on_chain_settled = false;
            cp.anchor_inclusion_verified = false;
            cp.settlement_txid.clear();
            cp.settlement_block_hash.clear();
            cp.observed_confirmations = 0;
            orphaned_ids.push_back(cp.checkpoint_id);
            continue;
        }

        const uint64_t confs = (active_tip_height - cp.observed_height) + 1;
        cp.observed_confirmations = confs;
        if (cp.anchor_inclusion_verified &&
            !cp.settlement_txid.empty() &&
            cp.settlement_block_hash == cp.observed_block_hash &&
            confs >= cp.required_confirmations) {
            cp.state = CheckpointState::CONFIRMATION_QUALIFIED;
            cp.on_chain_settled = true;
        } else {
            cp.state = CheckpointState::EXTERNALLY_OBSERVED;
            cp.on_chain_settled = false;
        }
    }
    return orphaned_ids;
}

bool CheckpointStateMachine::reconcile_orphaned(
    const std::string& checkpoint_id,
    uint64_t fast_tick_index,
    const std::string& reason
) {
    auto* cp = find_mutable(checkpoint_id);
    if (!cp || cp->state != CheckpointState::ORPHANED) {
        return false;
    }

    CheckpointRollbackRecord rb;
    rb.rollback_seq = ++next_rollback_seq_;
    rb.checkpoint_id = cp->checkpoint_id;
    rb.previous_state = CheckpointState::ORPHANED;
    rb.restored_state = CheckpointState::LOCALLY_COMMITTED;
    rb.orphaned_block_hash = cp->observed_block_hash;
    rb.orphaned_height = cp->observed_height;
    rb.fast_tick = fast_tick_index;
    rb.reason = reason.empty() ? "Orphaned checkpoint rolled back to LOCALLY_COMMITTED for re-anchoring" : reason;
    rollbacks_.push_back(rb);

    cp->state = CheckpointState::LOCALLY_COMMITTED;
    cp->on_chain_settled = false;
    cp->anchor_inclusion_verified = false;
    cp->settlement_txid.clear();
    cp->settlement_block_hash.clear();
    cp->observed_height = 0;
    cp->observed_block_hash.clear();
    cp->observed_prev_hash.clear();
    cp->observed_chainwork.clear();
    cp->observed_confirmations = 0;
    return true;
}

bool CheckpointStateMachine::quarantine(const std::string& checkpoint_id, const std::string& reason) {
    auto* cp = find_mutable(checkpoint_id);
    if (!cp || !is_valid_transition(cp->state, CheckpointState::QUARANTINED)) {
        return false;
    }
    cp->state = CheckpointState::QUARANTINED;
    cp->on_chain_settled = false;
    cp->quarantine_reason = reason;
    return true;
}

std::optional<DualClockCheckpoint> CheckpointStateMachine::get_checkpoint(const std::string& checkpoint_id) const {
    for (const auto& cp : checkpoints_) {
        if (cp.checkpoint_id == checkpoint_id) {
            return cp;
        }
    }
    return std::nullopt;
}

bool CheckpointStateMachine::save_to_file(const std::string& path, std::string* err) const {
    Json::Value root(Json::objectValue);
    root["format"] = "AILEE_CKPT_SM_V1";
    root["required_confirmations"] = static_cast<Json::UInt64>(required_confirmations_);
    root["next_seq"] = static_cast<Json::UInt64>(next_seq_);
    root["next_rollback_seq"] = static_cast<Json::UInt64>(next_rollback_seq_);

    Json::Value cps(Json::arrayValue);
    for (const auto& cp : checkpoints_) {
        Json::Value item(Json::objectValue);
        item["checkpoint_id"] = cp.checkpoint_id;
        item["fast_tick_index"] = static_cast<Json::UInt64>(cp.fast_tick_index);
        item["local_epoch_id"] = static_cast<Json::UInt64>(cp.local_epoch_id);
        item["local_state_root"] = cp.local_state_root;
        item["local_anchor_commitment"] = cp.local_anchor_commitment;
        item["state"] = to_string(cp.state);
        item["on_chain_settled"] = cp.on_chain_settled;
        item["anchor_inclusion_verified"] = cp.anchor_inclusion_verified;
        item["settlement_txid"] = cp.settlement_txid;
        item["settlement_block_hash"] = cp.settlement_block_hash;
        item["observed_height"] = static_cast<Json::UInt64>(cp.observed_height);
        item["observed_block_hash"] = cp.observed_block_hash;
        item["observed_prev_hash"] = cp.observed_prev_hash;
        item["observed_chainwork"] = cp.observed_chainwork;
        item["observed_confirmations"] = static_cast<Json::UInt64>(cp.observed_confirmations);
        item["required_confirmations"] = static_cast<Json::UInt64>(cp.required_confirmations);
        item["quarantine_reason"] = cp.quarantine_reason;
        cps.append(item);
    }
    root["checkpoints"] = cps;

    Json::Value rbs(Json::arrayValue);
    for (const auto& rb : rollbacks_) {
        Json::Value item(Json::objectValue);
        item["rollback_seq"] = static_cast<Json::UInt64>(rb.rollback_seq);
        item["checkpoint_id"] = rb.checkpoint_id;
        item["previous_state"] = to_string(rb.previous_state);
        item["restored_state"] = to_string(rb.restored_state);
        item["orphaned_block_hash"] = rb.orphaned_block_hash;
        item["orphaned_height"] = static_cast<Json::UInt64>(rb.orphaned_height);
        item["new_tip_hash"] = rb.new_tip_hash;
        item["new_tip_height"] = static_cast<Json::UInt64>(rb.new_tip_height);
        item["fast_tick"] = static_cast<Json::UInt64>(rb.fast_tick);
        item["reason"] = rb.reason;
        rbs.append(item);
    }
    root["rollbacks"] = rbs;

    Json::StreamWriterBuilder digest_writer;
    digest_writer["indentation"] = "";
    root["state_digest"] = sha256_hex("AILEE_CKPT_SM_V1|" + Json::writeString(digest_writer, root));

    const std::filesystem::path target(path);
    if (target.has_parent_path()) {
        std::error_code ec;
        std::filesystem::create_directories(target.parent_path(), ec);
    }

    const std::string tmp = path + ".tmp";
    {
        std::ofstream out(tmp, std::ios::trunc);
        if (!out.is_open()) {
            if (err) *err = "Failed to open temporary checkpoint state machine file";
            return false;
        }
        Json::StreamWriterBuilder writer;
        out << Json::writeString(writer, root) << "\n";
        out.flush();
        if (!out.good()) {
            if (err) *err = "Failed writing checkpoint state machine file";
            return false;
        }
    }
    std::error_code rename_ec;
    std::filesystem::rename(tmp, path, rename_ec);
    if (rename_ec) {
        if (err) *err = "Atomic rename failed: " + rename_ec.message();
        return false;
    }
    return true;
}

bool CheckpointStateMachine::load_from_file(const std::string& path, CheckpointStateMachine& out, std::string* err) {
    std::ifstream in(path);
    if (!in.is_open()) {
        if (err) *err = "Failed to open checkpoint state machine file: " + path;
        return false;
    }
    return load_from_stream(in, out, err);
}

bool CheckpointStateMachine::load_from_stream(std::istream& in, CheckpointStateMachine& out, std::string* err) {
    Json::Value root;
    Json::CharReaderBuilder builder;
    builder["rejectDupKeys"] = true;
    std::string errs;
    if (!Json::parseFromStream(builder, in, &root, &errs)) {
        if (err) *err = "Failed parsing checkpoint state machine: " + errs;
        return false;
    }
    if (!root.isObject() || !root["format"].isString() ||
        root["format"].asString() != "AILEE_CKPT_SM_V1" ||
        !root["state_digest"].isString() ||
        !root["required_confirmations"].isUInt64() || root["required_confirmations"].asUInt64() == 0 ||
        !root["next_seq"].isUInt64() || !root["next_rollback_seq"].isUInt64() ||
        !root["checkpoints"].isArray() || !root["rollbacks"].isArray()) {
        if (err) *err = "Invalid operational checkpoint state or missing state_digest";
        return false;
    }
    const std::string claimed = root["state_digest"].asString();
    Json::Value check = root;
    check.removeMember("state_digest");
    Json::StreamWriterBuilder digest_writer;
    digest_writer["indentation"] = "";
    const std::string expected = sha256_hex("AILEE_CKPT_SM_V1|" + Json::writeString(digest_writer, check));
    if (claimed != expected) {
        if (err) *err = "Checkpoint state machine state_digest verification failed";
        return false;
    }

    CheckpointStateMachine parsed(root["required_confirmations"].asUInt64());
    parsed.next_seq_ = root["next_seq"].asUInt64();
    parsed.next_rollback_seq_ = root["next_rollback_seq"].asUInt64();

    for (const auto& item : root["checkpoints"]) {
        DualClockCheckpoint cp;
        cp.checkpoint_id = item["checkpoint_id"].asString();
        cp.fast_tick_index = item["fast_tick_index"].asUInt64();
        cp.local_epoch_id = item["local_epoch_id"].asUInt64();
        cp.local_state_root = item["local_state_root"].asString();
        cp.local_anchor_commitment = item["local_anchor_commitment"].asString();
        if (!parse_checkpoint_state(item["state"].asString(), cp.state)) {
            return false;
        }
        cp.on_chain_settled = item["on_chain_settled"].asBool();
        cp.anchor_inclusion_verified = item["anchor_inclusion_verified"].asBool();
        cp.settlement_txid = item["settlement_txid"].asString();
        cp.settlement_block_hash = item["settlement_block_hash"].asString();
        if (cp.on_chain_settled != (cp.state == CheckpointState::CONFIRMATION_QUALIFIED) ||
            (cp.on_chain_settled && !cp.anchor_inclusion_verified) ||
            (cp.anchor_inclusion_verified &&
             (!is_hex_64(cp.settlement_txid) || !is_hex_64(cp.settlement_block_hash)))) {
            if (err) *err = "Corrupt checkpoint settlement state";
            return false;
        }
        cp.observed_height = item["observed_height"].asUInt64();
        cp.observed_block_hash = item["observed_block_hash"].asString();
        cp.observed_prev_hash = item["observed_prev_hash"].asString();
        cp.observed_chainwork = item["observed_chainwork"].asString();
        cp.observed_confirmations = item["observed_confirmations"].asUInt64();
        cp.required_confirmations = item["required_confirmations"].asUInt64();
        cp.quarantine_reason = item["quarantine_reason"].asString();
        // A disk checksum establishes consistency, not fresh chain authority.
        if (cp.anchor_inclusion_verified || cp.on_chain_settled) {
            cp.anchor_inclusion_verified = false;
            cp.on_chain_settled = false;
            cp.settlement_txid.clear();
            cp.settlement_block_hash.clear();
            if (cp.state == CheckpointState::CONFIRMATION_QUALIFIED) {
                cp.state = CheckpointState::EXTERNALLY_OBSERVED;
            }
        }
        parsed.checkpoints_.push_back(std::move(cp));
    }

    for (const auto& item : root["rollbacks"]) {
        CheckpointRollbackRecord rb;
        rb.rollback_seq = item["rollback_seq"].asUInt64();
        rb.checkpoint_id = item["checkpoint_id"].asString();
        if (!parse_checkpoint_state(item["previous_state"].asString(), rb.previous_state) ||
            !parse_checkpoint_state(item["restored_state"].asString(), rb.restored_state)) {
            return false;
        }
        rb.orphaned_block_hash = item["orphaned_block_hash"].asString();
        rb.orphaned_height = item["orphaned_height"].asUInt64();
        rb.new_tip_hash = item["new_tip_hash"].asString();
        rb.new_tip_height = item["new_tip_height"].asUInt64();
        rb.fast_tick = item["fast_tick"].asUInt64();
        rb.reason = item["reason"].asString();
        parsed.rollbacks_.push_back(std::move(rb));
    }

    out = std::move(parsed);
    return true;
}

} // namespace ailee::dual_clock
