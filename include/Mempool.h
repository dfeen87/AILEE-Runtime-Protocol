#pragma once

#include <cstdint>
#include <deque>
#include <map>
#include <mutex>
#include <string>
#include <unordered_set>
#include <vector>

namespace ailee::l2 {

/** AILEE L2 transaction envelope. v1 uses compressed secp256k1 addresses. */
struct Transaction {
    std::string txHash; // Set by the mempool after verification.
    std::string fromAddress;
    std::string toAddress;
    std::uint64_t amount{0};
    std::string data;
    std::uint64_t timestampMs{0};
    std::string nonce;
    std::uint64_t version{0};
    std::string signature;
    std::string status;
    std::uint64_t blockHeight{0};
};

class Mempool {
public:
    enum class Admission { Accepted, Invalid, Replay, Full };

    // Writes the authoritatively computed ID to tx on acceptance.
    Admission addTransaction(Transaction& tx);
    std::size_t confirmPending(std::size_t maxCount, std::uint64_t blockHeight);
    std::size_t getPendingCount() const;
    std::vector<Transaction> getAllTransactions() const;

private:
    std::uint64_t updateClockAndExpire();

    mutable std::mutex mutex_;
    std::deque<Transaction> pendingTransactions_;
    std::deque<Transaction> confirmedTransactions_;
    std::unordered_set<std::string> seenHashes_;
    std::multimap<std::uint64_t, std::string> hashExpirations_;
    std::uint64_t clockMs_{0};
};

} // namespace ailee::l2
