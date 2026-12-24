#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace ailee::auth {

enum class SignatureAlgorithm {
    SECP256K1_ECDSA_SHA256 = 0,
    ED25519 = 1,
    ML_DSA_65 = 2,
    UNSUPPORTED_PQ = 3
};

enum class KeyRole {
    OPERATOR = 0,
    VALIDATOR = 1,
    SYSTEM = 2,
    RECOVERY_AUTHORITY = 3
};

std::string to_string(SignatureAlgorithm alg);
std::string to_string(KeyRole role);
bool is_post_quantum(SignatureAlgorithm alg);

struct TrustedKeyRecord {
    std::string key_id;
    std::string signer_id;
    KeyRole role{KeyRole::VALIDATOR};
    SignatureAlgorithm algorithm{SignatureAlgorithm::ED25519};
    std::string public_key_hex;
    std::string allowed_network_id;
    uint64_t valid_from_epoch{1};
    uint64_t valid_until_epoch{0}; // 0 means open until revoked
    bool revoked{false};
    std::vector<std::string> allowed_operations; // empty allows any governed op
};

struct SignedApproval {
    std::string key_id;
    std::string signer_id;
    SignatureAlgorithm algorithm{SignatureAlgorithm::ED25519};
    std::string signature_hex;
    std::string bound_envelope_digest;
};

struct CapabilityReport {
    bool supported{false};
    std::string algorithm_name;
    std::string backend_name;
    std::string detail;
};

enum class VerificationStatus {
    VALID = 0,
    INVALID_SIGNATURE = 1,
    MALFORMED_INPUT = 2,
    UNSUPPORTED_CAPABILITY = 3
};

struct VerificationResult {
    bool verified{false};
    VerificationStatus status{VerificationStatus::MALFORMED_INPUT};
    std::string detail;
};

class TrustedKeyRegistry {
public:
    // Registers a genesis/bootstrap key BEFORE bootstrap is sealed (fails once bootstrap_sealed_ is true).
    bool register_key(const TrustedKeyRecord& record, std::string* err = nullptr);

    // Seals unauthenticated bootstrap enrollment; subsequent key additions require governed enrollment.
    void seal_bootstrap() { bootstrap_sealed_ = true; }
    bool bootstrap_sealed() const { return bootstrap_sealed_; }

    // Governed post-bootstrap key insertion (caller must have already verified ENROLL_TRUSTED_KEY authorization
    // or durably recovered a committed WAL enrollment record).
    bool insert_governed_key(const TrustedKeyRecord& record, std::string* err = nullptr);

    bool revoke_key(const std::string& key_id);

    std::optional<TrustedKeyRecord> lookup_eligible_key(
        const std::string& key_id,
        const std::string& signer_id,
        const std::string& network_id,
        uint64_t key_epoch,
        const std::string& operation,
        std::string* rejection_reason = nullptr
    ) const;

    const std::map<std::string, TrustedKeyRecord>& keys() const { return keys_; }
    size_t size() const { return keys_.size(); }

    static std::string canonical_key_enrollment_digest(const TrustedKeyRecord& record);
    static bool validate_public_key_encoding(
        SignatureAlgorithm alg,
        const std::string& public_key_hex,
        std::string* err = nullptr
    );

private:
    bool bootstrap_sealed_{false};
    std::map<std::string, TrustedKeyRecord> keys_;
};

class CryptographicVerifier {
public:
    static CapabilityReport query_capability(SignatureAlgorithm alg);

    static VerificationResult verify_signature(
        const TrustedKeyRecord& key,
        const std::string& canonical_message,
        const std::string& signature_hex
    );

    // Helper for generating test/fixture keypairs and signatures using vetted backends.
    static bool generate_keypair(
        SignatureAlgorithm alg,
        std::string& out_public_key_hex,
        std::string& out_private_key_hex,
        std::string* err = nullptr
    );

    static bool sign_message(
        SignatureAlgorithm alg,
        const std::string& private_key_hex,
        const std::string& canonical_message,
        std::string& out_signature_hex,
        std::string* err = nullptr
    );
};

} // namespace ailee::auth
