#include "ailee/dual_clock/ObservationJournal.hpp"
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <json/json.h>
#include <locale>
#include <sstream>

namespace ailee::dual_clock {

std::string ObservationJournal::genesis_entry_hash() {
    return sha256_hex("AILEE_DUAL_CLOCK_JOURNAL_GENESIS_V39B");
}

std::string ObservationJournal::compute_entry_hash(const ObservationJournalEntry& e) {
    std::ostringstream oss;
    oss.imbue(std::locale::classic());
    oss << "AILEE_OBS_V1|"
        << e.prev_entry_hash << "|"
        << e.journal_seq << "|"
        << to_string(e.source) << "|"
        << e.source_seq << "|"
        << e.observed_at_fast_tick << "|"
        << e.block.height << "|"
        << e.block.block_hash << "|"
        << e.block.prev_block_hash << "|"
        << e.block.chainwork << "|"
        << e.block.confirmations << "|"
        << e.block.chain_name << "|"
        << (e.block.connected ? 1 : 0) << "|"
        << to_string(e.validation_status) << "|"
        << to_string(e.freshness) << "|"
        << e.detail;
    return sha256_hex(oss.str());
}

void ObservationJournal::append_entry(
    ObservationSource source,
    uint64_t source_seq,
    uint64_t fast_tick,
    const ExternalBlockObservation& block,
    ValidationStatus status,
    FreshnessStatus freshness,
    const std::string& detail
) {
    ObservationJournalEntry entry;
    entry.journal_seq = entries_.size() + 1;
    entry.source = source;
    entry.source_seq = source_seq;
    entry.observed_at_fast_tick = fast_tick;
    entry.block = block;
    entry.validation_status = status;
    entry.freshness = freshness;
    entry.detail = detail;
    entry.prev_entry_hash = entries_.empty() ? genesis_entry_hash() : entries_.back().entry_hash;
    entry.entry_hash = compute_entry_hash(entry);
    entries_.push_back(std::move(entry));
}

ZmqIngestResult ObservationJournal::record_zmq_hint(const ZmqBlockHint& hint, const std::string& expected_chain) {
    ZmqIngestResult res;
    const std::string norm_hash = normalize_hex_64(hint.block_hash);

    ExternalBlockObservation hint_obs;
    hint_obs.block_hash = norm_hash;
    hint_obs.chain_name = expected_chain;
    hint_obs.connected = false;

    if (!is_hex_64(norm_hash)) {
        res.contradictory = true;
        quarantined_ = true;
        append_entry(
            ObservationSource::ZMQ_NOTIFICATION,
            hint.sequence,
            hint.observed_fast_tick,
            hint_obs,
            ValidationStatus::CONTRADICTORY,
            FreshnessStatus::UNVERIFIED_HINT,
            "Malformed ZMQ block hash rejected and quarantined"
        );
        return res;
    }

    const auto key = std::make_pair(norm_hash, hint.sequence);
    if (seen_zmq_hints_.count(key) > 0) {
        res.is_duplicate = true;
        duplicate_count_++;
        append_entry(
            ObservationSource::ZMQ_NOTIFICATION,
            hint.sequence,
            hint.observed_fast_tick,
            hint_obs,
            ValidationStatus::DUPLICATE,
            FreshnessStatus::DELAYED,
            "Duplicate ZMQ notification ignored idempotently"
        );
        return res;
    }
    seen_zmq_hints_.insert(key);

    if (has_last_zmq_seq_) {
        if (hint.sequence > last_zmq_seq_ + 1) {
            res.missing_sequence_detected = true;
            res.expected_next_seq = last_zmq_seq_ + 1;
            missing_sequence_count_ += (hint.sequence - (last_zmq_seq_ + 1));
            last_zmq_seq_ = hint.sequence;
        } else if (hint.sequence <= last_zmq_seq_) {
            res.accepted = true;
            res.needs_rpc_reconciliation = true;
            pending_reconciliation_ = true;
            append_entry(
                ObservationSource::ZMQ_NOTIFICATION,
                hint.sequence,
                hint.observed_fast_tick,
                hint_obs,
                ValidationStatus::PENDING_RECONCILIATION,
                FreshnessStatus::DELAYED,
                "Out-of-order or delayed ZMQ notification queued for RPC reconciliation"
            );
            return res;
        } else {
            last_zmq_seq_ = hint.sequence;
        }
    } else {
        has_last_zmq_seq_ = true;
        last_zmq_seq_ = hint.sequence;
    }

    res.accepted = true;
    res.needs_rpc_reconciliation = true;
    pending_reconciliation_ = true;
    append_entry(
        ObservationSource::ZMQ_NOTIFICATION,
        hint.sequence,
        hint.observed_fast_tick,
        hint_obs,
        ValidationStatus::PENDING_RECONCILIATION,
        FreshnessStatus::UNVERIFIED_HINT,
        res.missing_sequence_detected
            ? "ZMQ notification sequence gap detected; requires RPC backfill"
            : "ZMQ notification recorded as unverified hint pending RPC reconciliation"
    );
    return res;
}

bool ObservationJournal::reconcile_authoritative_branch(
    ObservationSource source,
    uint64_t source_seq,
    uint64_t fast_tick,
    const std::vector<ExternalBlockObservation>& branch_segment,
    std::vector<ExternalBlockObservation>& out_detached_blocks,
    std::string* err
) {
    out_detached_blocks.clear();
    if (branch_segment.empty()) {
        if (err) *err = "Empty branch segment";
        return false;
    }

    for (size_t i = 0; i < branch_segment.size(); ++i) {
        const auto& blk = branch_segment[i];
        if (!blk.valid_format()) {
            quarantined_ = true;
            record_contradiction(source, source_seq, fast_tick, blk, "Invalid block observation format");
            if (err) *err = "Invalid block observation format";
            return false;
        }
        if (i > 0) {
            const auto& parent = branch_segment[i - 1];
            if (blk.height != parent.height + 1 ||
                normalize_hex_64(blk.prev_block_hash) != normalize_hex_64(parent.block_hash) ||
                compare_chainwork_hex(blk.chainwork, parent.chainwork) <= 0) {
                quarantined_ = true;
                record_contradiction(source, source_seq, fast_tick, blk, "Broken ancestry or non-monotonic chainwork in reconciled branch");
                if (err) *err = "Broken ancestry or chainwork in reconciled branch";
                return false;
            }
        }
    }

    const auto& base = branch_segment.front();
    if (!active_chain_by_height_.empty() && base.height > 0) {
        auto parent_it = active_chain_by_height_.find(base.height - 1);
        if (parent_it != active_chain_by_height_.end()) {
            if (normalize_hex_64(parent_it->second.block_hash) != normalize_hex_64(base.prev_block_hash)) {
                quarantined_ = true;
                record_contradiction(source, source_seq, fast_tick, base, "Branch base does not connect to common ancestor");
                if (err) *err = "Branch base does not connect to common ancestor";
                return false;
            }
        }
    }

    uint64_t detach_from_height = branch_segment.back().height + 1;
    bool hash_mismatch_seen = false;
    for (const auto& blk : branch_segment) {
        auto existing = active_chain_by_height_.find(blk.height);
        if (existing != active_chain_by_height_.end() &&
            normalize_hex_64(existing->second.block_hash) != normalize_hex_64(blk.block_hash)) {
            detach_from_height = blk.height;
            hash_mismatch_seen = true;
            break;
        }
    }
    const bool retracted_tip = best_tip_.has_value() && branch_segment.back().height < best_tip_->height;
    if (retracted_tip && !hash_mismatch_seen) {
        detach_from_height = branch_segment.back().height + 1;
    }

    if (hash_mismatch_seen || retracted_tip) {
        std::vector<uint64_t> to_erase;
        for (const auto& [h, old_blk] : active_chain_by_height_) {
            if (h >= detach_from_height) {
                to_erase.push_back(h);
                out_detached_blocks.push_back(old_blk);
            }
        }
        for (uint64_t h : to_erase) {
            auto old_blk = active_chain_by_height_[h];
            old_blk.confirmations = 0;
            old_blk.connected = false;
            active_chain_by_height_.erase(h);
            append_entry(
                source,
                source_seq,
                fast_tick,
                old_blk,
                ValidationStatus::ORPHANED,
                FreshnessStatus::STALE,
                "Block detached during authoritative Bitcoin reorganization"
            );
        }
        if (!out_detached_blocks.empty()) {
            reorg_count_++;
        }
    }

    const uint64_t new_tip_height = branch_segment.back().height;
    for (auto blk : branch_segment) {
        blk.block_hash = normalize_hex_64(blk.block_hash);
        blk.prev_block_hash = normalize_hex_64(blk.prev_block_hash);
        blk.chainwork = normalize_hex_64(blk.chainwork);
        blk.connected = true;
        blk.confirmations = (new_tip_height - blk.height) + 1;

        auto existing = active_chain_by_height_.find(blk.height);
        const bool is_new_block = (existing == active_chain_by_height_.end() ||
                                   existing->second.block_hash != blk.block_hash);

        active_chain_by_height_[blk.height] = blk;
        seen_validated_hashes_.insert(blk.block_hash);

        if (is_new_block) {
            append_entry(
                source,
                source_seq,
                fast_tick,
                blk,
                ValidationStatus::VALIDATED,
                FreshnessStatus::FRESH,
                "Reconciled authoritative Bitcoin block observation"
            );
        }
    }

    for (auto& [h, blk] : active_chain_by_height_) {
        if (h <= new_tip_height) {
            blk.confirmations = (new_tip_height - h) + 1;
            blk.connected = true;
        }
    }

    best_tip_ = active_chain_by_height_.at(new_tip_height);
    pending_reconciliation_ = false;
    return true;
}

ValidationStatus ObservationJournal::ingest_direct_observation(
    ObservationSource source,
    uint64_t source_seq,
    uint64_t fast_tick,
    const ExternalBlockObservation& raw_obs
) {
    ExternalBlockObservation obs = raw_obs;
    obs.block_hash = normalize_hex_64(obs.block_hash);
    obs.prev_block_hash = normalize_hex_64(obs.prev_block_hash);
    obs.chainwork = normalize_hex_64(obs.chainwork);

    if (!obs.valid_format() || !obs.connected) {
        quarantined_ = true;
        append_entry(
            source, source_seq, fast_tick, obs,
            ValidationStatus::CONTRADICTORY, FreshnessStatus::STALE,
            "Malformed or disconnected direct observation quarantined"
        );
        return ValidationStatus::CONTRADICTORY;
    }

    auto at_h = active_chain_by_height_.find(obs.height);
    if (at_h != active_chain_by_height_.end() && at_h->second.block_hash == obs.block_hash) {
        duplicate_count_++;
        append_entry(
            source, source_seq, fast_tick, obs,
            ValidationStatus::DUPLICATE, FreshnessStatus::DELAYED,
            "Duplicate block observation ignored idempotently"
        );
        return ValidationStatus::DUPLICATE;
    }

    if (best_tip_.has_value()) {
        if (obs.height < best_tip_->height &&
            compare_chainwork_hex(obs.chainwork, best_tip_->chainwork) < 0) {
            stale_count_++;
            append_entry(
                source, source_seq, fast_tick, obs,
                ValidationStatus::STALE, FreshnessStatus::STALE,
                "Stale observation below active tip height and chainwork ignored"
            );
            return ValidationStatus::STALE;
        }
    }

    if (at_h != active_chain_by_height_.end() && at_h->second.block_hash != obs.block_hash) {
        if (!best_tip_.has_value() || compare_chainwork_hex(obs.chainwork, best_tip_->chainwork) <= 0) {
            quarantined_ = true;
            append_entry(
                source, source_seq, fast_tick, obs,
                ValidationStatus::CONTRADICTORY, FreshnessStatus::STALE,
                "Contradictory block hash at existing height without superior chainwork"
            );
            return ValidationStatus::CONTRADICTORY;
        }
    }

    if (best_tip_.has_value()) {
        if (obs.height <= best_tip_->height &&
            compare_chainwork_hex(obs.chainwork, best_tip_->chainwork) <= 0) {
            stale_count_++;
            append_entry(
                source, source_seq, fast_tick, obs,
                ValidationStatus::STALE, FreshnessStatus::STALE,
                "Stale observation below active tip chainwork ignored"
            );
            return ValidationStatus::STALE;
        }

        if (obs.height == best_tip_->height + 1 && obs.prev_block_hash != best_tip_->block_hash) {
            quarantined_ = true;
            append_entry(
                source, source_seq, fast_tick, obs,
                ValidationStatus::CONTRADICTORY, FreshnessStatus::STALE,
                "Next-height block prev_block_hash mismatches active tip"
            );
            return ValidationStatus::CONTRADICTORY;
        }
        if (compare_chainwork_hex(obs.chainwork, best_tip_->chainwork) <= 0) {
            quarantined_ = true;
            append_entry(
                source, source_seq, fast_tick, obs,
                ValidationStatus::CONTRADICTORY, FreshnessStatus::STALE,
                "Higher-height block has non-increasing chainwork"
            );
            return ValidationStatus::CONTRADICTORY;
        }
    }

    active_chain_by_height_[obs.height] = obs;
    for (auto& [h, blk] : active_chain_by_height_) {
        if (h <= obs.height) {
            blk.confirmations = (obs.height - h) + 1;
        }
    }
    best_tip_ = active_chain_by_height_.at(obs.height);
    seen_validated_hashes_.insert(obs.block_hash);
    append_entry(
        source, source_seq, fast_tick, best_tip_.value(),
        ValidationStatus::VALIDATED, FreshnessStatus::FRESH,
        "Validated direct external observation"
    );
    return ValidationStatus::VALIDATED;
}

void ObservationJournal::record_unavailable(
    ObservationSource source,
    uint64_t source_seq,
    uint64_t fast_tick,
    const std::string& detail
) {
    ExternalBlockObservation empty;
    if (best_tip_.has_value()) {
        empty = *best_tip_;
    }
    empty.connected = false;
    append_entry(
        source,
        source_seq,
        fast_tick,
        empty,
        ValidationStatus::UNAVAILABLE,
        FreshnessStatus::NODE_UNAVAILABLE,
        detail
    );
}

void ObservationJournal::record_contradiction(
    ObservationSource source,
    uint64_t source_seq,
    uint64_t fast_tick,
    const ExternalBlockObservation& obs,
    const std::string& detail
) {
    quarantined_ = true;
    append_entry(
        source,
        source_seq,
        fast_tick,
        obs,
        ValidationStatus::CONTRADICTORY,
        FreshnessStatus::STALE,
        detail
    );
}

std::optional<ExternalBlockObservation> ObservationJournal::block_at_height(uint64_t height) const {
    auto it = active_chain_by_height_.find(height);
    if (it == active_chain_by_height_.end()) {
        return std::nullopt;
    }
    return it->second;
}

bool ObservationJournal::verify_integrity() const {
    std::string expected_prev = genesis_entry_hash();
    for (size_t i = 0; i < entries_.size(); ++i) {
        const auto& e = entries_[i];
        if (e.journal_seq != i + 1) {
            return false;
        }
        if (e.prev_entry_hash != expected_prev) {
            return false;
        }
        if (e.entry_hash != compute_entry_hash(e)) {
            return false;
        }
        expected_prev = e.entry_hash;
    }
    return true;
}

bool ObservationJournal::save_to_file(const std::string& path, std::string* err) const {
    Json::Value root(Json::objectValue);
    root["format"] = "AILEE_OBS_JOURNAL_V1";
    root["has_last_zmq_seq"] = has_last_zmq_seq_;
    root["last_zmq_seq"] = static_cast<Json::UInt64>(last_zmq_seq_);
    root["pending_reconciliation"] = pending_reconciliation_;
    root["quarantined"] = quarantined_;
    root["missing_sequence_count"] = static_cast<Json::UInt64>(missing_sequence_count_);
    root["duplicate_count"] = static_cast<Json::UInt64>(duplicate_count_);
    root["stale_count"] = static_cast<Json::UInt64>(stale_count_);
    root["reorg_count"] = static_cast<Json::UInt64>(reorg_count_);

    Json::Value seen_zmq(Json::arrayValue);
    for (const auto& [h, seq] : seen_zmq_hints_) {
        Json::Value item(Json::objectValue);
        item["hash"] = h;
        item["seq"] = static_cast<Json::UInt64>(seq);
        seen_zmq.append(item);
    }
    root["seen_zmq_hints"] = seen_zmq;

    Json::Value chain_arr(Json::arrayValue);
    for (const auto& [h, blk] : active_chain_by_height_) {
        Json::Value item(Json::objectValue);
        item["height"] = static_cast<Json::UInt64>(h);
        item["block_hash"] = blk.block_hash;
        item["prev_block_hash"] = blk.prev_block_hash;
        item["chainwork"] = blk.chainwork;
        item["confirmations"] = static_cast<Json::UInt64>(blk.confirmations);
        item["chain_name"] = blk.chain_name;
        item["informational_block_time"] = static_cast<Json::UInt64>(blk.informational_block_time);
        item["connected"] = blk.connected;
        chain_arr.append(item);
    }
    root["active_chain"] = chain_arr;

    Json::Value entries_arr(Json::arrayValue);
    for (const auto& e : entries_) {
        Json::Value item(Json::objectValue);
        item["journal_seq"] = static_cast<Json::UInt64>(e.journal_seq);
        item["source"] = to_string(e.source);
        item["source_seq"] = static_cast<Json::UInt64>(e.source_seq);
        item["observed_at_fast_tick"] = static_cast<Json::UInt64>(e.observed_at_fast_tick);
        item["height"] = static_cast<Json::UInt64>(e.block.height);
        item["block_hash"] = e.block.block_hash;
        item["prev_block_hash"] = e.block.prev_block_hash;
        item["chainwork"] = e.block.chainwork;
        item["confirmations"] = static_cast<Json::UInt64>(e.block.confirmations);
        item["chain_name"] = e.block.chain_name;
        item["connected"] = e.block.connected;
        item["validation_status"] = to_string(e.validation_status);
        item["freshness"] = to_string(e.freshness);
        item["detail"] = e.detail;
        item["prev_entry_hash"] = e.prev_entry_hash;
        item["entry_hash"] = e.entry_hash;
        entries_arr.append(item);
    }
    root["entries"] = entries_arr;

    const std::filesystem::path target(path);
    if (target.has_parent_path()) {
        std::error_code ec;
        std::filesystem::create_directories(target.parent_path(), ec);
    }

    const std::string tmp = path + ".tmp";
    {
        std::ofstream out(tmp, std::ios::trunc);
        if (!out.is_open()) {
            if (err) *err = "Failed to open temporary journal file: " + tmp;
            return false;
        }
        Json::StreamWriterBuilder writer;
        out << Json::writeString(writer, root) << "\n";
        out.flush();
        if (!out.good()) {
            if (err) *err = "Failed writing journal file";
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

bool ObservationJournal::load_from_file(const std::string& path, ObservationJournal& out, std::string* err) {
    std::ifstream in(path);
    if (!in.is_open()) {
        if (err) *err = "Failed to open journal file: " + path;
        return false;
    }
    return load_from_stream(in, out, err);
}

bool ObservationJournal::load_from_stream(std::istream& in, ObservationJournal& out, std::string* err) {
    Json::Value root;
    Json::CharReaderBuilder builder;
    std::string errs;
    if (!Json::parseFromStream(builder, in, &root, &errs)) {
        if (err) *err = "Failed parsing journal file: " + errs;
        return false;
    }
    if (!root.isObject() || root["format"].asString() != "AILEE_OBS_JOURNAL_V1") {
        if (err) *err = "Unexpected journal format";
        return false;
    }

    ObservationJournal parsed;
    parsed.has_last_zmq_seq_ = root["has_last_zmq_seq"].asBool();
    parsed.last_zmq_seq_ = root["last_zmq_seq"].asUInt64();
    parsed.pending_reconciliation_ = root["pending_reconciliation"].asBool();
    parsed.quarantined_ = root["quarantined"].asBool();
    parsed.missing_sequence_count_ = root["missing_sequence_count"].asUInt64();
    parsed.duplicate_count_ = root["duplicate_count"].asUInt64();
    parsed.stale_count_ = root["stale_count"].asUInt64();
    parsed.reorg_count_ = root["reorg_count"].asUInt64();

    for (const auto& item : root["seen_zmq_hints"]) {
        parsed.seen_zmq_hints_.insert({
            item["hash"].asString(),
            item["seq"].asUInt64()
        });
    }

    for (const auto& item : root["active_chain"]) {
        ExternalBlockObservation blk;
        blk.height = item["height"].asUInt64();
        blk.block_hash = item["block_hash"].asString();
        blk.prev_block_hash = item["prev_block_hash"].asString();
        blk.chainwork = item["chainwork"].asString();
        blk.confirmations = item["confirmations"].asUInt64();
        blk.chain_name = item["chain_name"].asString();
        blk.informational_block_time = item.isMember("informational_block_time") ? item["informational_block_time"].asUInt64() : 0;
        blk.connected = item["connected"].asBool();
        parsed.active_chain_by_height_[blk.height] = blk;
        parsed.seen_validated_hashes_.insert(blk.block_hash);
    }
    if (!parsed.active_chain_by_height_.empty()) {
        parsed.best_tip_ = parsed.active_chain_by_height_.rbegin()->second;
    }

    for (const auto& item : root["entries"]) {
        ObservationJournalEntry e;
        e.journal_seq = item["journal_seq"].asUInt64();
        if (!parse_observation_source(item["source"].asString(), e.source)) {
            return false;
        }
        e.source_seq = item["source_seq"].asUInt64();
        e.observed_at_fast_tick = item["observed_at_fast_tick"].asUInt64();
        e.block.height = item["height"].asUInt64();
        e.block.block_hash = item["block_hash"].asString();
        e.block.prev_block_hash = item["prev_block_hash"].asString();
        e.block.chainwork = item["chainwork"].asString();
        e.block.confirmations = item["confirmations"].asUInt64();
        e.block.chain_name = item["chain_name"].asString();
        e.block.connected = item["connected"].asBool();
        if (!parse_validation_status(item["validation_status"].asString(), e.validation_status) ||
            !parse_freshness_status(item["freshness"].asString(), e.freshness)) {
            return false;
        }
        e.detail = item["detail"].asString();
        e.prev_entry_hash = item["prev_entry_hash"].asString();
        e.entry_hash = item["entry_hash"].asString();
        parsed.entries_.push_back(std::move(e));
    }

    if (!parsed.verify_integrity()) {
        if (err) *err = "Loaded observation journal failed hash-chain integrity check";
        return false;
    }

    out = std::move(parsed);
    return true;
}

} // namespace ailee::dual_clock
