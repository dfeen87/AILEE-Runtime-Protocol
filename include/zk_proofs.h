// Licensed under the MIT License
// Proof capability interfaces and public qualification commitments.

#pragma once
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace ailee::zk {

// Shared SHA-256 utility for deterministic commitments.
std::string sha256Hex(const std::string& input);

// A public digest for explicit qualification fixtures.
std::string qualificationCommitment(const std::string& taskId, const std::string& computationHash);

enum class ProofStatus {
    Unavailable,
    InvalidArgument,
    Rejected,
    Verified
};

struct Proof {
    std::string proofData;
    std::string publicInput;
    std::optional<std::string> anchorCommitmentHash;
    bool verified = false;
    std::vector<uint8_t> commitmentBytes;
    ProofStatus status = ProofStatus::Unavailable;
};

class ZKEngine {
public:
    // Compatibility entry points for real proof operations.
    Proof generateProof(const std::string& taskId, const std::string& computationHash);
    bool verifyProof(const Proof& proof);
    bool batchVerify(const std::vector<Proof>& proofs);

    Proof generateHalo2Proof(const std::string& taskId, const std::string& computationHash);
    ProofStatus checkHalo2Proof(const Proof& proof);
    bool verifyHalo2Proof(const Proof& proof);
};

} // namespace ailee::zk
