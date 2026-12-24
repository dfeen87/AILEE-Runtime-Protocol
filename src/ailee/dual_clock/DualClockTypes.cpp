#include "ailee/dual_clock/DualClockTypes.hpp"
#include <algorithm>
#include <cctype>
#include <iomanip>
#include <locale>
#include <openssl/sha.h>
#include <sstream>

namespace ailee::dual_clock {

namespace {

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

std::string to_string(OperatingMode mode) {
    switch (mode) {
        case OperatingMode::SIMULATED: return "SIMULATED";
        case OperatingMode::REGTEST_OBSERVATION: return "REGTEST_OBSERVATION";
        case OperatingMode::MAINNET_READ_ONLY: return "MAINNET_READ_ONLY";
    }
    return "UNKNOWN";
}

std::string to_string(CheckpointState state) {
    switch (state) {
        case CheckpointState::PROVISIONAL: return "PROVISIONAL";
        case CheckpointState::LOCALLY_COMMITTED: return "LOCALLY_COMMITTED";
        case CheckpointState::EXTERNALLY_OBSERVED: return "EXTERNALLY_OBSERVED";
        case CheckpointState::CONFIRMATION_QUALIFIED: return "CONFIRMATION_QUALIFIED";
        case CheckpointState::ORPHANED: return "ORPHANED";
        case CheckpointState::QUARANTINED: return "QUARANTINED";
    }
    return "UNKNOWN";
}

std::string to_string(ObservationSource source) {
    switch (source) {
        case ObservationSource::SIMULATED_FEED: return "SIMULATED_FEED";
        case ObservationSource::ZMQ_NOTIFICATION: return "ZMQ_NOTIFICATION";
        case ObservationSource::RPC_POLL: return "RPC_POLL";
        case ObservationSource::RPC_RECONCILE: return "RPC_RECONCILE";
        case ObservationSource::REPLAY_INPUT: return "REPLAY_INPUT";
    }
    return "UNKNOWN";
}

std::string to_string(ValidationStatus status) {
    switch (status) {
        case ValidationStatus::VALIDATED: return "VALIDATED";
        case ValidationStatus::PENDING_RECONCILIATION: return "PENDING_RECONCILIATION";
        case ValidationStatus::DUPLICATE: return "DUPLICATE";
        case ValidationStatus::STALE: return "STALE";
        case ValidationStatus::CONTRADICTORY: return "CONTRADICTORY";
        case ValidationStatus::ORPHANED: return "ORPHANED";
        case ValidationStatus::UNAVAILABLE: return "UNAVAILABLE";
    }
    return "UNKNOWN";
}

std::string to_string(FreshnessStatus freshness) {
    switch (freshness) {
        case FreshnessStatus::FRESH: return "FRESH";
        case FreshnessStatus::DELAYED: return "DELAYED";
        case FreshnessStatus::STALE: return "STALE";
        case FreshnessStatus::UNVERIFIED_HINT: return "UNVERIFIED_HINT";
        case FreshnessStatus::NODE_UNAVAILABLE: return "NODE_UNAVAILABLE";
    }
    return "UNKNOWN";
}

bool parse_operating_mode(const std::string& raw, OperatingMode& out) {
    if (raw == "SIMULATED" || raw == "simulated") {
        out = OperatingMode::SIMULATED;
        return true;
    }
    if (raw == "REGTEST_OBSERVATION" || raw == "regtest" || raw == "regtest_observation") {
        out = OperatingMode::REGTEST_OBSERVATION;
        return true;
    }
    if (raw == "MAINNET_READ_ONLY" || raw == "mainnet_read_only" || raw == "mainnet-read-only") {
        out = OperatingMode::MAINNET_READ_ONLY;
        return true;
    }
    return false;
}

bool parse_checkpoint_state(const std::string& raw, CheckpointState& out) {
    if (raw == "PROVISIONAL") { out = CheckpointState::PROVISIONAL; return true; }
    if (raw == "LOCALLY_COMMITTED") { out = CheckpointState::LOCALLY_COMMITTED; return true; }
    if (raw == "EXTERNALLY_OBSERVED") { out = CheckpointState::EXTERNALLY_OBSERVED; return true; }
    if (raw == "CONFIRMATION_QUALIFIED") { out = CheckpointState::CONFIRMATION_QUALIFIED; return true; }
    if (raw == "ORPHANED") { out = CheckpointState::ORPHANED; return true; }
    if (raw == "QUARANTINED") { out = CheckpointState::QUARANTINED; return true; }
    return false;
}

bool parse_observation_source(const std::string& raw, ObservationSource& out) {
    if (raw == "SIMULATED_FEED") { out = ObservationSource::SIMULATED_FEED; return true; }
    if (raw == "ZMQ_NOTIFICATION") { out = ObservationSource::ZMQ_NOTIFICATION; return true; }
    if (raw == "RPC_POLL") { out = ObservationSource::RPC_POLL; return true; }
    if (raw == "RPC_RECONCILE") { out = ObservationSource::RPC_RECONCILE; return true; }
    if (raw == "REPLAY_INPUT") { out = ObservationSource::REPLAY_INPUT; return true; }
    return false;
}

bool parse_validation_status(const std::string& raw, ValidationStatus& out) {
    if (raw == "VALIDATED") { out = ValidationStatus::VALIDATED; return true; }
    if (raw == "PENDING_RECONCILIATION") { out = ValidationStatus::PENDING_RECONCILIATION; return true; }
    if (raw == "DUPLICATE") { out = ValidationStatus::DUPLICATE; return true; }
    if (raw == "STALE") { out = ValidationStatus::STALE; return true; }
    if (raw == "CONTRADICTORY") { out = ValidationStatus::CONTRADICTORY; return true; }
    if (raw == "ORPHANED") { out = ValidationStatus::ORPHANED; return true; }
    if (raw == "UNAVAILABLE") { out = ValidationStatus::UNAVAILABLE; return true; }
    return false;
}

bool parse_freshness_status(const std::string& raw, FreshnessStatus& out) {
    if (raw == "FRESH") { out = FreshnessStatus::FRESH; return true; }
    if (raw == "DELAYED") { out = FreshnessStatus::DELAYED; return true; }
    if (raw == "STALE") { out = FreshnessStatus::STALE; return true; }
    if (raw == "UNVERIFIED_HINT") { out = FreshnessStatus::UNVERIFIED_HINT; return true; }
    if (raw == "NODE_UNAVAILABLE") { out = FreshnessStatus::NODE_UNAVAILABLE; return true; }
    return false;
}

bool is_hex_64(const std::string& value) {
    if (value.size() != 64) {
        return false;
    }
    return std::all_of(value.begin(), value.end(), [](unsigned char ch) {
        return std::isxdigit(ch) != 0;
    });
}

std::string normalize_hex_64(const std::string& value) {
    std::string trimmed = value;
    if (trimmed.rfind("0x", 0) == 0 || trimmed.rfind("0X", 0) == 0) {
        trimmed = trimmed.substr(2);
    }
    std::string out;
    out.reserve(trimmed.size());
    for (unsigned char ch : trimmed) {
        out.push_back(static_cast<char>(std::tolower(ch)));
    }
    if (out.size() < 64 && std::all_of(out.begin(), out.end(), [](unsigned char c) { return std::isxdigit(c) != 0; })) {
        return std::string(64 - out.size(), '0') + out;
    }
    return out;
}

int compare_chainwork_hex(const std::string& lhs, const std::string& rhs) {
    const std::string a = normalize_hex_64(lhs);
    const std::string b = normalize_hex_64(rhs);
    if (!is_hex_64(a) || !is_hex_64(b)) {
        return 0;
    }
    if (a < b) return -1;
    if (a > b) return 1;
    return 0;
}

std::string sha256_hex(const std::string& input) {
    unsigned char digest[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char*>(input.data()), input.size(), digest);
    std::ostringstream oss;
    oss.imbue(std::locale::classic());
    for (unsigned char b : digest) {
        oss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(b);
    }
    return oss.str();
}

bool ExternalBlockObservation::valid_format() const {
    if (!is_hex_64(normalize_hex_64(block_hash))) {
        return false;
    }
    if (height > 0 && !is_hex_64(normalize_hex_64(prev_block_hash))) {
        return false;
    }
    if (!is_hex_64(normalize_hex_64(chainwork))) {
        return false;
    }
    return !chain_name.empty();
}

bool AnchorSettlementEvidence::valid_format() const {
    return inclusion_verified &&
           is_hex_64(normalize_hex_64(anchor_txid)) &&
           is_hex_64(normalize_hex_64(commitment_hash)) &&
           is_hex_64(normalize_hex_64(block_hash));
}

std::string ObservationJournalEntry::to_json_line() const {
    std::ostringstream oss;
    oss.imbue(std::locale::classic());
    oss << "{\"journal_seq\":" << journal_seq
        << ",\"source\":\"" << to_string(source) << "\""
        << ",\"source_seq\":" << source_seq
        << ",\"observed_at_fast_tick\":" << observed_at_fast_tick
        << ",\"height\":" << block.height
        << ",\"block_hash\":\"" << json_escape(block.block_hash) << "\""
        << ",\"prev_block_hash\":\"" << json_escape(block.prev_block_hash) << "\""
        << ",\"chainwork\":\"" << json_escape(block.chainwork) << "\""
        << ",\"confirmations\":" << block.confirmations
        << ",\"chain_name\":\"" << json_escape(block.chain_name) << "\""
        << ",\"connected\":" << (block.connected ? "true" : "false")
        << ",\"validation_status\":\"" << to_string(validation_status) << "\""
        << ",\"freshness\":\"" << to_string(freshness) << "\""
        << ",\"detail\":\"" << json_escape(detail) << "\""
        << ",\"prev_entry_hash\":\"" << json_escape(prev_entry_hash) << "\""
        << ",\"entry_hash\":\"" << json_escape(entry_hash) << "\""
        << "}";
    return oss.str();
}

std::string DualClockCheckpoint::to_json_line() const {
    std::ostringstream oss;
    oss.imbue(std::locale::classic());
    oss << "{\"checkpoint_id\":\"" << json_escape(checkpoint_id) << "\""
        << ",\"fast_tick_index\":" << fast_tick_index
        << ",\"local_epoch_id\":" << local_epoch_id
        << ",\"local_state_root\":\"" << json_escape(local_state_root) << "\""
        << ",\"local_anchor_commitment\":\"" << json_escape(local_anchor_commitment) << "\""
        << ",\"state\":\"" << to_string(state) << "\""
        << ",\"on_chain_settled\":" << (on_chain_settled ? "true" : "false")
        << ",\"anchor_inclusion_verified\":" << (anchor_inclusion_verified ? "true" : "false")
        << ",\"settlement_txid\":\"" << json_escape(settlement_txid) << "\""
        << ",\"settlement_block_hash\":\"" << json_escape(settlement_block_hash) << "\""
        << ",\"observed_height\":" << observed_height
        << ",\"observed_block_hash\":\"" << json_escape(observed_block_hash) << "\""
        << ",\"observed_prev_hash\":\"" << json_escape(observed_prev_hash) << "\""
        << ",\"observed_chainwork\":\"" << json_escape(observed_chainwork) << "\""
        << ",\"observed_confirmations\":" << observed_confirmations
        << ",\"required_confirmations\":" << required_confirmations
        << ",\"quarantine_reason\":\"" << json_escape(quarantine_reason) << "\""
        << "}";
    return oss.str();
}

} // namespace ailee::dual_clock
