#pragma once

#include "ailee/dual_clock/DualClockTypes.hpp"
#include <cstdint>
#include <istream>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace ailee::dual_clock {

struct ZmqIngestResult {
    bool accepted{false};
    bool is_duplicate{false};
    bool missing_sequence_detected{false};
    bool needs_rpc_reconciliation{false};
    bool contradictory{false};
    uint64_t expected_next_seq{0};
};

class ObservationJournal {
public:
    ObservationJournal() = default;

    static std::string genesis_entry_hash();

    // Records an untrusted ZMQ notification as a hint requiring RPC reconciliation.
    ZmqIngestResult record_zmq_hint(const ZmqBlockHint& hint, const std::string& expected_chain);

    // Reconciles an authoritative contiguous branch segment from common_ancestor_height..tip_height.
    // Populates out_detached_blocks on reorganization.
    bool reconcile_authoritative_branch(
        ObservationSource source,
        uint64_t source_seq,
        uint64_t fast_tick,
        const std::vector<ExternalBlockObservation>& branch_segment,
        std::vector<ExternalBlockObservation>& out_detached_blocks,
        std::string* err = nullptr
    );

    // Ingests a direct block observation (e.g. from replay or adversarial feed) with strict
    // validation, deduplication, staleness detection, and contradiction quarantine.
    ValidationStatus ingest_direct_observation(
        ObservationSource source,
        uint64_t source_seq,
        uint64_t fast_tick,
        const ExternalBlockObservation& obs
    );

    void record_unavailable(ObservationSource source, uint64_t source_seq, uint64_t fast_tick, const std::string& detail);
    void record_contradiction(ObservationSource source, uint64_t source_seq, uint64_t fast_tick, const ExternalBlockObservation& obs, const std::string& detail);

    bool verify_integrity() const;
    void clear_quarantine() { quarantined_ = false; }
    bool is_quarantined() const { return quarantined_; }
    bool has_pending_reconciliation() const { return pending_reconciliation_; }
    void mark_reconciled() { pending_reconciliation_ = false; }

    std::optional<ExternalBlockObservation> best_tip() const { return best_tip_; }
    std::optional<ExternalBlockObservation> block_at_height(uint64_t height) const;
    const std::map<uint64_t, ExternalBlockObservation>& active_chain() const { return active_chain_by_height_; }
    const std::vector<ObservationJournalEntry>& entries() const { return entries_; }
    uint64_t missing_sequence_count() const { return missing_sequence_count_; }
    uint64_t duplicate_count() const { return duplicate_count_; }
    uint64_t stale_count() const { return stale_count_; }
    uint64_t reorg_count() const { return reorg_count_; }

    bool save_to_file(const std::string& path, std::string* err = nullptr) const;
    static bool load_from_file(const std::string& path, ObservationJournal& out, std::string* err = nullptr);
    static bool load_from_stream(std::istream& in, ObservationJournal& out, std::string* err = nullptr);

private:
    std::vector<ObservationJournalEntry> entries_;
    std::map<uint64_t, ExternalBlockObservation> active_chain_by_height_;
    std::optional<ExternalBlockObservation> best_tip_;

    bool has_last_zmq_seq_{false};
    uint64_t last_zmq_seq_{0};
    std::set<std::pair<std::string, uint64_t>> seen_zmq_hints_;
    std::set<std::string> seen_validated_hashes_;

    bool pending_reconciliation_{false};
    bool quarantined_{false};
    uint64_t missing_sequence_count_{0};
    uint64_t duplicate_count_{0};
    uint64_t stale_count_{0};
    uint64_t reorg_count_{0};

    void append_entry(
        ObservationSource source,
        uint64_t source_seq,
        uint64_t fast_tick,
        const ExternalBlockObservation& block,
        ValidationStatus status,
        FreshnessStatus freshness,
        const std::string& detail
    );

    static std::string compute_entry_hash(const ObservationJournalEntry& entry);
};

} // namespace ailee::dual_clock
