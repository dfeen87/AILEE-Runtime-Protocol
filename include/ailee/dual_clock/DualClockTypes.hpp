#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace ailee::dual_clock {

enum class OperatingMode {
    SIMULATED = 0,
    REGTEST_OBSERVATION = 1,
    MAINNET_READ_ONLY = 2
};

enum class CheckpointState {
    PROVISIONAL = 0,
    LOCALLY_COMMITTED = 1,
    EXTERNALLY_OBSERVED = 2,
    CONFIRMATION_QUALIFIED = 3,
    ORPHANED = 4,
    QUARANTINED = 5
};

enum class ObservationSource {
    SIMULATED_FEED = 0,
    ZMQ_NOTIFICATION = 1,
    RPC_POLL = 2,
    RPC_RECONCILE = 3,
    REPLAY_INPUT = 4
};

enum class ValidationStatus {
    VALIDATED = 0,
    PENDING_RECONCILIATION = 1,
    DUPLICATE = 2,
    STALE = 3,
    CONTRADICTORY = 4,
    ORPHANED = 5,
    UNAVAILABLE = 6
};

enum class FreshnessStatus {
    FRESH = 0,
    DELAYED = 1,
    STALE = 2,
    UNVERIFIED_HINT = 3,
    NODE_UNAVAILABLE = 4
};

std::string to_string(OperatingMode mode);
std::string to_string(CheckpointState state);
std::string to_string(ObservationSource source);
std::string to_string(ValidationStatus status);
std::string to_string(FreshnessStatus freshness);

bool parse_operating_mode(const std::string& raw, OperatingMode& out);
bool parse_checkpoint_state(const std::string& raw, CheckpointState& out);
bool parse_observation_source(const std::string& raw, ObservationSource& out);
bool parse_validation_status(const std::string& raw, ValidationStatus& out);
bool parse_freshness_status(const std::string& raw, FreshnessStatus& out);

bool is_hex_64(const std::string& value);
std::string normalize_hex_64(const std::string& value);
int compare_chainwork_hex(const std::string& lhs, const std::string& rhs);
std::string sha256_hex(const std::string& input);

struct ExternalBlockObservation {
    uint64_t height{0};
    std::string block_hash;
    std::string prev_block_hash;
    std::string chainwork;
    uint64_t confirmations{0};
    std::string chain_name;
    // Informational block header timestamp ONLY; never used as an authoritative clock.
    uint64_t informational_block_time{0};
    bool connected{false};

    bool valid_format() const;
};

struct ZmqBlockHint {
    std::string block_hash;
    uint64_t sequence{0};
    uint64_t observed_fast_tick{0};
};

struct ObservationJournalEntry {
    uint64_t journal_seq{0};
    ObservationSource source{ObservationSource::SIMULATED_FEED};
    uint64_t source_seq{0};
    uint64_t observed_at_fast_tick{0};
    ExternalBlockObservation block;
    ValidationStatus validation_status{ValidationStatus::PENDING_RECONCILIATION};
    FreshnessStatus freshness{FreshnessStatus::FRESH};
    std::string detail;
    std::string prev_entry_hash;
    std::string entry_hash;

    std::string to_json_line() const;
};

struct CheckpointRollbackRecord {
    uint64_t rollback_seq{0};
    std::string checkpoint_id;
    CheckpointState previous_state{CheckpointState::PROVISIONAL};
    CheckpointState restored_state{CheckpointState::LOCALLY_COMMITTED};
    std::string orphaned_block_hash;
    uint64_t orphaned_height{0};
    std::string new_tip_hash;
    uint64_t new_tip_height{0};
    uint64_t fast_tick{0};
    std::string reason;
};

struct AnchorSettlementEvidence {
    std::string anchor_txid;
    std::string commitment_hash;
    std::string block_hash;
    bool inclusion_verified{false};

    bool valid_format() const;
};

struct DualClockCheckpoint {
    std::string checkpoint_id;
    uint64_t fast_tick_index{0};
    uint64_t local_epoch_id{0};
    std::string local_state_root;
    std::string local_anchor_commitment{"none"};
    CheckpointState state{CheckpointState::PROVISIONAL};
    // True ONLY when BOTH verified anchor inclusion evidence in a block AND
    // confirmations >= required_confirmations hold on the active chain.
    bool on_chain_settled{false};
    bool anchor_inclusion_verified{false};
    std::string settlement_txid;
    std::string settlement_block_hash;
    uint64_t observed_height{0};
    std::string observed_block_hash;
    std::string observed_prev_hash;
    std::string observed_chainwork;
    uint64_t observed_confirmations{0};
    uint64_t required_confirmations{6};
    std::string quarantine_reason;

    std::string to_json_line() const;
};

} // namespace ailee::dual_clock
