#include "zk_proofs.h"
#include "ailee_rust_ffi.h"

#include <openssl/sha.h>

namespace ailee::zk {

std::string sha256Hex(const std::string& input) {
    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char*>(input.data()), input.size(), hash);
    std::string out;
    out.reserve(2 * SHA256_DIGEST_LENGTH);
    static const char* kHex = "0123456789abcdef";
    for (int i = 0; i < SHA256_DIGEST_LENGTH; ++i) {
        out.push_back(kHex[hash[i] >> 4]);
        out.push_back(kHex[hash[i] & 0x0F]);
    }
    return out;
}

std::string qualificationCommitment(const std::string& taskId, const std::string& computationHash) {
    return sha256Hex("MOCK_ZK_PROOF:" + taskId + ":" + computationHash);
}

Proof ZKEngine::generateProof(const std::string& taskId, const std::string& computationHash) {
    return generateHalo2Proof(taskId, computationHash);
}

Proof ZKEngine::generateHalo2Proof(const std::string& taskId, const std::string& computationHash) {
    Proof proof;
    proof.publicInput = computationHash;

    if (taskId.empty() || computationHash.empty() ||
        taskId.find('\0') != std::string::npos || computationHash.find('\0') != std::string::npos) {
        proof.status = ProofStatus::InvalidArgument;
        return proof;
    }

    Halo2ProofOutput* output = nullptr;
    const int status = generate_halo2_proof_ffi(taskId.c_str(), computationHash.c_str(), &output);
    free_halo2_proof_ffi(output);
    if (status == AILEE_HALO2_INVALID_ARGUMENT) {
        proof.status = ProofStatus::InvalidArgument;
    }
    return proof;
}

ProofStatus ZKEngine::checkHalo2Proof(const Proof& proof) {
    if (proof.proofData.empty() || proof.publicInput.empty() ||
        proof.publicInput.find('\0') != std::string::npos) {
        return ProofStatus::InvalidArgument;
    }
    const int status = verify_halo2_proof_ffi(
        reinterpret_cast<const unsigned char*>(proof.proofData.data()),
        proof.proofData.size(), proof.publicInput.c_str());
    switch (status) {
    case AILEE_HALO2_VERIFIED:
        return ProofStatus::Verified;
    case AILEE_HALO2_REJECTED:
        return ProofStatus::Rejected;
    case AILEE_HALO2_INVALID_ARGUMENT:
        return ProofStatus::InvalidArgument;
    default:
        return ProofStatus::Unavailable;
    }
}

bool ZKEngine::verifyProof(const Proof& proof) {
    return verifyHalo2Proof(proof);
}

bool ZKEngine::verifyHalo2Proof(const Proof& proof) {
    return checkHalo2Proof(proof) == ProofStatus::Verified;
}

bool ZKEngine::batchVerify(const std::vector<Proof>& proofs) {
    if (proofs.empty()) return false;
    for (const auto& proof : proofs) {
        if (!verifyProof(proof)) return false;
    }
    return true;
}

} // namespace ailee::zk
