#pragma once

#include "ailee/dual_clock/DualClockTypes.hpp"
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace ailee::dual_clock {

struct BitcoinRpcEndpointConfig {
    OperatingMode mode{OperatingMode::SIMULATED};
    std::string rpc_url;
    // External credentials only; never hardcode in source.
    std::string rpc_user;
    std::string rpc_password;
    std::string cookie_file_path;
    bool opt_in_mainnet_read_only{false};
    uint32_t timeout_seconds{5};
};

class IExternalChainObserver {
public:
    virtual ~IExternalChainObserver() = default;

    virtual OperatingMode mode() const = 0;
    virtual bool is_method_allowed(const std::string& method) const = 0;
    virtual bool get_chain_info(
        std::string& out_chain,
        uint64_t& out_height,
        std::string& out_best_hash,
        std::string* err = nullptr
    ) = 0;
    virtual bool get_block_by_height(
        uint64_t height,
        ExternalBlockObservation& out_block,
        std::string* err = nullptr
    ) = 0;
    virtual bool get_block_by_hash(
        const std::string& block_hash,
        ExternalBlockObservation& out_block,
        std::string* err = nullptr
    ) = 0;
    virtual bool verify_commitment_in_block(
        const std::string& block_hash,
        const std::string& commitment_hex,
        std::string& out_txid,
        std::string* err = nullptr
    ) {
        (void)block_hash;
        (void)commitment_hex;
        (void)out_txid;
        (void)err;
        return false;
    }
};

// Deterministic synthetic chain observer for SIMULATED mode.
class SimulatedChainObserver : public IExternalChainObserver {
public:
    SimulatedChainObserver();

    OperatingMode mode() const override { return OperatingMode::SIMULATED; }
    bool is_method_allowed(const std::string& method) const override;

    void set_available(bool available) { available_ = available; }
    bool is_available() const { return available_; }

    // Appends the next deterministic block on top of current tip (or specified parent).
    ExternalBlockObservation mine_next_block(uint64_t work_increment = 2);

    // Executes a controlled chain reorganization starting from fork_height.
    // Replaces blocks > fork_height with `new_branch_length` blocks having higher chainwork.
    std::vector<ExternalBlockObservation> trigger_reorg(
        uint64_t fork_height,
        uint64_t new_branch_length,
        uint64_t work_per_block = 4
    );

    bool get_chain_info(
        std::string& out_chain,
        uint64_t& out_height,
        std::string& out_best_hash,
        std::string* err = nullptr
    ) override;
    bool get_block_by_height(
        uint64_t height,
        ExternalBlockObservation& out_block,
        std::string* err = nullptr
    ) override;
    bool get_block_by_hash(
        const std::string& block_hash,
        ExternalBlockObservation& out_block,
        std::string* err = nullptr
    ) override;
    bool verify_commitment_in_block(
        const std::string& block_hash,
        const std::string& commitment_hex,
        std::string& out_txid,
        std::string* err = nullptr
    ) override;

    // Attaches a simulated OP_RETURN anchor settlement commitment record inside a block (never creates a live spendable tx).
    bool record_commitment_in_block(
        const std::string& block_hash,
        const std::string& commitment_hex,
        const std::string& txid_hex = ""
    );

private:
    bool available_{true};
    uint64_t tip_height_{0};
    uint64_t tip_work_{0};
    uint64_t branch_nonce_{0};
    std::vector<std::string> active_hashes_;
    std::map<std::string, ExternalBlockObservation> blocks_by_hash_;
    std::map<std::string, std::map<std::string, std::string>> block_commitments_; // block_hash -> (commitment_hex -> txid)

    static std::string format_work_hex(uint64_t work_units);
    static std::string make_block_hash(uint64_t height, const std::string& prev_hash, uint64_t nonce);
};

// Strictly read-only Bitcoin Core JSON-RPC observer for REGTEST_OBSERVATION and MAINNET_READ_ONLY.
class BitcoinCoreRpcObserver : public IExternalChainObserver {
public:
    explicit BitcoinCoreRpcObserver(const BitcoinRpcEndpointConfig& config);

    OperatingMode mode() const override { return config_.mode; }
    bool is_method_allowed(const std::string& method) const override;
    bool validate_config(std::string* err = nullptr) const;

    bool get_chain_info(
        std::string& out_chain,
        uint64_t& out_height,
        std::string& out_best_hash,
        std::string* err = nullptr
    ) override;
    bool get_block_by_height(
        uint64_t height,
        ExternalBlockObservation& out_block,
        std::string* err = nullptr
    ) override;
    bool get_block_by_hash(
        const std::string& block_hash,
        ExternalBlockObservation& out_block,
        std::string* err = nullptr
    ) override;
    bool verify_commitment_in_block(
        const std::string& block_hash,
        const std::string& commitment_hex,
        std::string& out_txid,
        std::string* err = nullptr
    ) override;

    // Exposed for explicit read-only boundary testing.
    bool call_read_only_rpc(
        const std::string& method,
        const std::string& params_json,
        std::string& out_result_json,
        std::string* err = nullptr
    );

private:
    BitcoinRpcEndpointConfig config_;

    bool resolve_credentials(std::string& out_user, std::string& out_pass, std::string* err) const;
    bool verify_chain_matches_mode(const std::string& chain_name, std::string* err) const;
};

} // namespace ailee::dual_clock
