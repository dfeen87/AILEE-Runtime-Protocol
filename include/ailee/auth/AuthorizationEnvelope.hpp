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
    using NonceKey = std::tuple<std::string, uint64_t, std::string, std::string>;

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

    const std::set<NonceKey>& nonces() const { return seen_nonces_; }
    void restore_nonces(std::set<NonceKey> nonces) { seen_nonces_ = std::move(nonces); }
    void clear() { seen_nonces_.clear(); }
    size_t size() const { return seen_nonces_.size(); }

private:
    std::set<NonceKey> seen_nonces_;
};

bool is_prefixed_hex_64(const std::string& value);
std::string sha256_prefixed(const std::string& input);

/// Cryptographically binds ALL transition parameters (operation, context, action digest, duration, target epoch)
/// into the signed envelope payload_digest so callers cannot mutate parameters after signing.
std::string canonical_transition_payload_digest(
    const std::string& operation,
    const std::string& transition_context,
    const std::string& base_payload_digest,
    uint64_t duration_ticks = 0,
    uint64_t target_epoch = 0
);

std::string canonical_revocation_payload_digest(
    uint64_t epoch_id,
    const std::string& key_id,
    const std::string& reason
);

} // namespace ailee::auth
