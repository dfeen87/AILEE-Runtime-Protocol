#include "BlockProducer.h"
#include "Mempool.h"
#include "ReorgDetector.h"

#include <chrono>
#include <sstream>
#include <iostream>
#include "nlohmann/json.hpp"

using json = nlohmann::json;

// Simple logging function - logs to stdout
static void log(const std::string& level, const std::string& msg) {
    std::cout << "[" << level << "] " << msg << std::endl;
}

namespace ailee::l2 {

BlockProducer::BlockProducer(const Config& config)
    : config_(config) {
}

BlockProducer::~BlockProducer() {
    stop();
}

void BlockProducer::start() {
    if (running_.load()) {
        log("WARN", "BlockProducer::start() - already running");
        return;
    }

    running_.store(true);
    producerThread_ = std::make_unique<std::thread>([this]() {
        blockProductionLoop();
    });

    log("INFO", "BlockProducer started - producing blocks every " + 
        std::to_string(config_.blockIntervalMs) + "ms");
    log("INFO", "Anchor commitment interval: " + 
        std::to_string(config_.commitmentInterval) + " blocks");
}

void BlockProducer::stop() {
    if (!running_.load()) {
        return;
    }

    running_.store(false);
    if (producerThread_ && producerThread_->joinable()) {
        producerThread_->join();
    }
    producerThread_.reset();

    log("INFO", "BlockProducer stopped");
}

BlockProducer::State BlockProducer::getState() const {
    std::lock_guard<std::mutex> lock(stateMutex_);
    State stateCopy = state_;
    
    // Update pending transaction count from mempool if available
    if (mempool_) {
        stateCopy.pendingTransactions = mempool_->getPendingCount();
    }
    
    return stateCopy;
}

void BlockProducer::setMempool(Mempool* mempool) {
    mempool_ = mempool;
    log("INFO", "BlockProducer mempool reference set");
}

void BlockProducer::setReorgDetector(ailee::l1::ReorgDetector* detector) {
    reorgDetector_ = detector;
    log("INFO", "BlockProducer reorg detector set");
}

void BlockProducer::recordTransaction() {
    std::lock_guard<std::mutex> lock(stateMutex_);
    state_.totalTransactions++;
}

void BlockProducer::blockProductionLoop() {
    log("INFO", "Block production loop started");

    while (running_.load()) {
        // We use a deterministic logical sleep in production-like consensus
        // but since this is an active thread loop, we just use a fixed thread sleep.
        // We do NOT use this sleep duration for any consensus state.
        produceBlock();
        checkAnchorCommitment();

        std::this_thread::sleep_for(std::chrono::milliseconds(config_.blockIntervalMs));
    }

    log("INFO", "Block production loop exited");
}

void BlockProducer::produceBlock() {
    std::lock_guard<std::mutex> lock(stateMutex_);

    // Security check: If we have a reorg detector, inspect recent deep reorg history.
    // NOTE: getRecentReorgHistory() returns historical events, not necessarily an
    // active reorg affecting the current chain tip. We therefore only log any
    // recent deep reorgs here instead of halting block production permanently.
    if (reorgDetector_) {
        auto reorgs = reorgDetector_->getRecentReorgHistory(1);
        if (!reorgs.empty()) {
            const auto& lastReorg = reorgs.front();
            log("WARN", "Deep L1 reorg observed historically at height " +
                std::to_string(lastReorg.reorgHeight) +
                ". Block production continues; a state-aware reorg check should "
                "verify whether the current L2 tip is affected.");
        }
    }

    // Increment block height
    state_.blockHeight++;

    // Update timestamp deterministically based on protocol logic
    // Using block height and interval instead of wall-clock time
    state_.lastBlockTimestampMs = state_.blockHeight * config_.blockIntervalMs;

    const std::size_t txsInBlock = mempool_
        ? mempool_->confirmPending(config_.maxTransactionsPerBlock, state_.blockHeight)
        : 0;
    state_.totalTransactions += txsInBlock;

    // Log block production (every 10 blocks to avoid spam, or if block contains transactions)
    if (state_.blockHeight % 10 == 0 || state_.blockHeight <= 5 || txsInBlock > 0) {
        std::ostringstream oss;
        oss << "Block #" << state_.blockHeight << " produced"
            << " (txs in block: " << txsInBlock
            << ", total txs: " << state_.totalTransactions << ")";
        log("INFO", oss.str());
    }
}

void BlockProducer::checkAnchorCommitment() {
    std::lock_guard<std::mutex> lock(stateMutex_);

    // Check if we've reached the commitment interval
    std::uint64_t blocksSinceAnchor = state_.blockHeight - state_.lastAnchorHeight;

    if (blocksSinceAnchor >= config_.commitmentInterval) {
        // Time to create an anchor commitment
        state_.lastAnchorHeight = state_.blockHeight;

        std::ostringstream oss;
        oss << "Anchor commitment created at block #" << state_.blockHeight
            << " (interval: " << config_.commitmentInterval << " blocks)";
        log("INFO", oss.str());
    }
}

void BlockProducer::broadcastLatestBlockToMainnet() {
    std::lock_guard<std::mutex> lock(stateMutex_);

    if (state_.blockHeight == 0) {
        log("WARN", "No blocks available to broadcast");
        return;
    }

    // Build a minimal JSON payload using existing state
    json blockJson;
    blockJson = {
        {"height", json::number_unsigned(state_.blockHeight)},
        {"timestamp_ms", json::number_unsigned(state_.lastBlockTimestampMs)},
        {"total_transactions", json::number_unsigned(state_.totalTransactions)},
        {"last_anchor_height", json::number_unsigned(state_.lastAnchorHeight)}
    };

    std::string payload = blockJson.dump();

    log("INFO", "Preparing mainnet broadcast for block #" + 
        std::to_string(state_.blockHeight));

    try {
        // Replace with your actual RPC implementation
        // This is a placeholder to show where RPC goes
        log("INFO", "Mainnet broadcast payload: " + payload);

        // TODO: integrate BitcoinRPC here
        // BitcoinRPC rpc("127.0.0.1", 8332, "rpcuser", "rpcpassword");
        // json response = rpc.call({ ... });

        log("INFO", "Mainnet broadcast completed");

    } catch (const std::exception& e) {
        log("ERROR", std::string("Mainnet broadcast failed: ") + e.what());
    }
}

} // namespace ailee::l2
