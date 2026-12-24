#include "ailee/auth/AuthorizationEnvelope.hpp"
#include <algorithm>
#include <cctype>
#include <iomanip>
#include <locale>
#include <openssl/sha.h>
#include <sstream>

namespace ailee::auth {

namespace {

bool is_clean_token(const std::string& s) {
    if (s.empty() || s.size() > 256) {
        return false;
    }
    for (unsigned char ch : s) {
        if (ch == '|' || ch == '\n' || ch == '\r' || ch == '\0') {
            return false;
        }
    }
    return true;
}

std::string to_lower_hex_prefixed(const std::string& value) {
    std::string out = "0x";
    for (size_t i = 2; i < value.size(); ++i) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(value[i]))));
    }
    return out;
}

} // namespace

bool is_prefixed_hex_64(const std::string& value) {
    if (value.size() != 66 || value[0] != '0' || (value[1] != 'x' && value[1] != 'X')) {
        return false;
    }
    return std::all_of(value.begin() + 2, value.end(), [](unsigned char ch) {
        return std::isxdigit(ch) != 0;
    });
}

std::string sha256_prefixed(const std::string& input) {
    unsigned char digest[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char*>(input.data()), input.size(), digest);
    std::ostringstream oss;
    oss.imbue(std::locale::classic());
    oss << "0x";
    for (unsigned char b : digest) {
        oss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(b);
    }
    return oss.str();
}

bool AuthorizationEnvelope::validate(std::string* reason) const {
    auto fail = [reason](const char* msg) {
        if (reason) *reason = msg;
        return false;
    };
    if (!is_clean_token(principal_id)) return fail("Invalid or empty principal_id");
    if (!is_clean_token(operation)) return fail("Invalid or empty operation");
    if (!is_prefixed_hex_64(payload_digest)) return fail("Invalid payload_digest (expected 0x + 64 hex)");
    if (!is_clean_token(policy_version)) return fail("Invalid or empty policy_version");
    if (!is_prefixed_hex_64(policy_digest)) return fail("Invalid policy_digest (expected 0x + 64 hex)");
    if (!is_clean_token(runtime_network_id)) return fail("Invalid or empty runtime_network_id");
    if (key_epoch == 0) return fail("Invalid key_epoch (must be >= 1)");
    if (expiry_tick == 0) return fail("Invalid expiry_tick (must be > 0)");
    if (!is_clean_token(replay_nonce)) return fail("Invalid or empty replay_nonce");
    return true;
}

std::string AuthorizationEnvelope::canonical_signing_bytes() const {
    std::ostringstream oss;
    oss.imbue(std::locale::classic());
    oss << "AILEE_AUTH_ENVELOPE_V1|"
        << principal_id << "|"
        << operation << "|"
        << to_lower_hex_prefixed(payload_digest) << "|"
        << policy_version << "|"
        << to_lower_hex_prefixed(policy_digest) << "|"
        << runtime_network_id << "|"
        << key_epoch << "|"
        << expiry_tick << "|"
        << replay_nonce;
    return oss.str();
}

std::string AuthorizationEnvelope::envelope_digest() const {
    return sha256_prefixed(canonical_signing_bytes());
}

bool ReplayNonceRegistry::has_seen(
    const std::string& runtime_network_id,
    uint64_t key_epoch,
    const std::string& principal_id,
    const std::string& replay_nonce
) const {
    return seen_nonces_.count(std::make_tuple(runtime_network_id, key_epoch, principal_id, replay_nonce)) > 0;
}

bool ReplayNonceRegistry::record_nonce(
    const std::string& runtime_network_id,
    uint64_t key_epoch,
    const std::string& principal_id,
    const std::string& replay_nonce
) {
    auto key = std::make_tuple(runtime_network_id, key_epoch, principal_id, replay_nonce);
    return seen_nonces_.insert(std::move(key)).second;
}

std::string canonical_transition_payload_digest(
    const std::string& operation,
    const std::string& transition_context,
    const std::string& base_payload_digest,
    uint64_t duration_ticks,
    uint64_t target_epoch
) {
    const std::string norm_base = is_prefixed_hex_64(base_payload_digest)
        ? to_lower_hex_prefixed(base_payload_digest)
        : base_payload_digest;
    std::ostringstream oss;
    oss.imbue(std::locale::classic());
    oss << "AILEE_TRANSITION_V1|"
        << operation << "|"
        << transition_context << "|"
        << norm_base << "|"
        << duration_ticks << "|"
        << target_epoch;
    return sha256_prefixed(oss.str());
}

std::string canonical_revocation_payload_digest(
    uint64_t epoch_id,
    const std::string& key_id,
    const std::string& reason
) {
    std::ostringstream oss;
    oss.imbue(std::locale::classic());
    oss << "AILEE_REVOKE_V1|" << epoch_id << "|" << key_id << "|" << reason;
    return sha256_prefixed(oss.str());
}

} // namespace ailee::auth
