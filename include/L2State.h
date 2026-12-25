#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>
#include <nlohmann/json.hpp>

namespace ailee {
class SidechainBridge;
}

namespace ailee::econ {
class ILedger;
}

namespace ailee::sched {
class Engine;
struct TaskPayload;
}

namespace ailee::l2 {

struct LedgerBalanceSnapshot {
    std::string peerId;
    std::uint64_t balance{0};
};

struct LedgerEscrowSnapshot {
    std::string taskId;
    std::string clientPeerId;
    std::uint64_t amount{0};
    bool locked{false};
    std::uint64_t createdAt{0};
};

struct LedgerSnapshot {
    std::vector<LedgerBalanceSnapshot> balances;
    std::vector<LedgerEscrowSnapshot> escrows;
};

struct PegInSnapshot {
    std::string pegId;
    std::string btcTxId;
    std::uint32_t vout{0};
    std::uint64_t btcAmount{0};
    std::string btcSource;
    std::string aileeDest;
    std::uint64_t confirmations{0};
    std::uint64_t initiatedTime{0};
    std::uint64_t completedTime{0};
    int status{0};
};

struct PegOutSnapshot {
    std::string pegId;
    std::string aileeSource;
    std::string btcDest;
    std::uint64_t aileeBurnAmount{0};
    std::uint64_t btcReleaseAmount{0};
    std::uint64_t initiatedTime{0};
    std::uint64_t completedTime{0};
    int status{0};
    std::string anchorCommitmentHash;
};

struct BridgeSnapshot {
    std::vector<PegInSnapshot> pegins;
    std::vector<PegOutSnapshot> pegouts;
};

struct TaskSnapshot {
    std::string taskId;
    int taskType{0};
    int priority{0};
    std::string submitterId;
    std::uint64_t submittedAtMs{0};
    std::string payloadHash;
    std::string anchorCommitmentHash;
};

struct OrchestrationSnapshot {
    std::vector<TaskSnapshot> tasks;
};

struct AnchorSnapshot {
    std::string l2StateRoot;
    std::uint64_t timestampMs{0};
    std::string recoveryMetadata;
    std::string payload;
    std::string hash;
};

struct L2StateSnapshot {
    std::uint64_t snapshotTimestampMs{0};
    LedgerSnapshot ledger;
    BridgeSnapshot bridge;
    OrchestrationSnapshot orchestration;
    std::optional<AnchorSnapshot> anchor;
};

// Reserved transport envelope for a future authenticated L2 transition.
struct L2StateDiff {
    std::uint64_t height = 0;
    std::string priorStateRoot;
    std::string newStateRoot;
    std::vector<uint8_t> serializedChanges;
    std::vector<std::string> proofRefs;
    std::uint64_t timestampMs = 0;

    // Reports unavailable until an authenticated transition verifier exists.
    bool verifyDiff(const std::string& zkProofData, std::string* err = nullptr) const;

    nlohmann::json toJson() const;
    static L2StateDiff fromJson(const nlohmann::json& j);
};

std::string computeL2StateRoot(const L2StateSnapshot& snapshot);

// Computes snapshot roots and metadata only. No change payload is generated.
L2StateDiff calculateStateDiff(const L2StateSnapshot& oldState, const L2StateSnapshot& newState, std::uint64_t height);

// Reports unavailable and leaves the snapshot untouched.
bool applyStateDiff(L2StateSnapshot& currentState, const L2StateDiff& diff, std::string* err = nullptr);


bool validateAnchorCommitment(const AnchorSnapshot& anchor,
                              const std::string& expectedStateRoot,
                              std::string* err);

bool appendSnapshotToFile(const L2StateSnapshot& snapshot,
                          const std::string& path,
                          std::string* err);

std::optional<L2StateSnapshot> loadLatestSnapshotFromFile(const std::string& path,
                                                          std::string* err);

L2StateSnapshot captureSnapshot(const ailee::econ::ILedger& ledger,
                                const ailee::SidechainBridge& bridge,
                                const ailee::sched::Engine& engine,
                                const std::optional<AnchorSnapshot>& anchor,
                                std::uint64_t timestampMs);

} // namespace ailee::l2

