#pragma once

#include <cstdint>
#include <set>
#include <string>
#include <tuple>

namespace ailee::auth {

struct AuthorizationEnvelope {
    std::string principal_id;
    std::string operation;
    std::string payload_digest;      // 0x + 64 hex
    std::string policy_version;
    std::string policy_digest;       // 0x + 64 hex
    std::string runtime_network_id;
    uint64_t key_epoch{0};
    uint64_t expiry_tick{0};
    std::string replay_nonce;

    bool validate(std::string* reason = nullptr) const;
    std::string canonical_signing_bytes() const;
    std::string envelope_digest() const;
};

class ReplayNonceRegistry {
public:
    bool has_seen(
        const std::string& runtime_network_id,
        uint64_t key_epoch,
        const std::string& principal_id,
        const std::string& replay_nonce
    ) const;

    bool record_nonce(
        const std::string& runtime_network_id,
        uint64_t key_epoch,
        const std::string& principal_id,
        const std::string& replay_nonce
    );

    size_t size() const { return seen_nonces_.size(); }

private:
    using NonceKey = std::tuple<std::string, uint64_t, std::string, std::string>;
    std::set<NonceKey> seen_nonces_;
};

bool is_prefixed_hex_64(const std::string& value);
std::string sha256_prefixed(const std::string& input);

} // namespace ailee::auth
