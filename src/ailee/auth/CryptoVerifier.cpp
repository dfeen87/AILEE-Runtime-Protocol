#include "ailee/auth/CryptoVerifier.hpp"
#include <algorithm>
#include <cctype>
#include <iomanip>
#include <locale>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/sha.h>
#include <secp256k1.h>
#include <sstream>

namespace ailee::auth {

namespace {

bool hex_to_bytes(const std::string& hex_in, std::vector<uint8_t>& out) {
    out.clear();
    std::string hex = hex_in;
    if (hex.rfind("0x", 0) == 0 || hex.rfind("0X", 0) == 0) {
        hex = hex.substr(2);
    }
    if (hex.empty() || hex.size() % 2 != 0) {
        return false;
    }
    for (unsigned char ch : hex) {
        if (!std::isxdigit(ch)) {
            return false;
        }
    }
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        const std::string byte_str = hex.substr(i, 2);
        out.push_back(static_cast<uint8_t>(std::stoul(byte_str, nullptr, 16)));
    }
    return true;
}

std::string bytes_to_hex(const uint8_t* data, size_t len) {
    std::ostringstream oss;
    oss.imbue(std::locale::classic());
    oss << std::hex << std::setfill('0');
    for (size_t i = 0; i < len; ++i) {
        oss << std::setw(2) << static_cast<int>(data[i]);
    }
    return oss.str();
}

secp256k1_context* secp_context() {
    static secp256k1_context* ctx = secp256k1_context_create(SECP256K1_CONTEXT_VERIFY | SECP256K1_CONTEXT_SIGN);
    return ctx;
}

bool probe_openssl_sig(const char* alg_name) {
    EVP_SIGNATURE* sig = EVP_SIGNATURE_fetch(nullptr, alg_name, nullptr);
    if (!sig) {
        return false;
    }
    EVP_SIGNATURE_free(sig);
    return true;
}

} // namespace

std::string to_string(SignatureAlgorithm alg) {
    switch (alg) {
        case SignatureAlgorithm::SECP256K1_ECDSA_SHA256: return "SECP256K1_ECDSA_SHA256";
        case SignatureAlgorithm::ED25519: return "ED25519";
        case SignatureAlgorithm::ML_DSA_65: return "ML_DSA_65";
        case SignatureAlgorithm::UNSUPPORTED_PQ: return "UNSUPPORTED_PQ";
    }
    return "UNKNOWN";
}

std::string to_string(KeyRole role) {
    switch (role) {
        case KeyRole::OPERATOR: return "OPERATOR";
        case KeyRole::VALIDATOR: return "VALIDATOR";
        case KeyRole::SYSTEM: return "SYSTEM";
        case KeyRole::RECOVERY_AUTHORITY: return "RECOVERY_AUTHORITY";
    }
    return "UNKNOWN";
}

bool is_post_quantum(SignatureAlgorithm alg) {
    return alg == SignatureAlgorithm::ML_DSA_65 || alg == SignatureAlgorithm::UNSUPPORTED_PQ;
}

// ---------------------------------------------------------------------------
// TrustedKeyRegistry
// ---------------------------------------------------------------------------

bool TrustedKeyRegistry::validate_public_key_encoding(
    SignatureAlgorithm alg,
    const std::string& public_key_hex,
    std::string* err
) {
    std::vector<uint8_t> pub;
    if (!hex_to_bytes(public_key_hex, pub) || pub.empty()) {
        if (err) *err = "Malformed public_key_hex";
        return false;
    }
    if (alg == SignatureAlgorithm::ED25519) {
        if (pub.size() != 32) {
            if (err) *err = "Ed25519 public key must be 32 raw bytes";
            return false;
        }
        EVP_PKEY* pkey = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, pub.data(), pub.size());
        if (!pkey) {
            if (err) *err = "Invalid Ed25519 public key bytes";
            return false;
        }
        EVP_PKEY_free(pkey);
        return true;
    }
    if (alg == SignatureAlgorithm::SECP256K1_ECDSA_SHA256) {
        secp256k1_context* ctx = secp_context();
        secp256k1_pubkey pk;
        if (!ctx || secp256k1_ec_pubkey_parse(ctx, &pk, pub.data(), pub.size()) != 1) {
            if (err) *err = "Invalid secp256k1 public key point";
            return false;
        }
        return true;
    }
    if (alg == SignatureAlgorithm::ML_DSA_65) {
        if (!CryptographicVerifier::query_capability(alg).supported) {
            if (err) *err = "UNSUPPORTED_CAPABILITY: ML-DSA-65 backend not available";
            return false;
        }
        EVP_PKEY* pkey = EVP_PKEY_new_raw_public_key_ex(nullptr, "ML-DSA-65", nullptr, pub.data(), pub.size());
        if (!pkey) {
            if (err) *err = "Invalid ML-DSA-65 public key encoding";
            return false;
        }
        EVP_PKEY_free(pkey);
        return true;
    }
    if (alg == SignatureAlgorithm::UNSUPPORTED_PQ) {
        // Explicit negative-test sentinel: registration stores bytes only,
        // while verify_signature() unconditionally fails with UNSUPPORTED_CAPABILITY.
        return true;
    }
    if (err) *err = "Unknown signature algorithm";
    return false;
}

std::string TrustedKeyRegistry::canonical_key_enrollment_digest(const TrustedKeyRecord& record) {
    std::vector<std::string> ops = record.allowed_operations;
    std::sort(ops.begin(), ops.end());
    std::ostringstream ops_ss;
    for (size_t i = 0; i < ops.size(); ++i) {
        if (i > 0) ops_ss << ",";
        ops_ss << ops[i];
    }
    std::vector<uint8_t> pub;
    std::string norm_pub = record.public_key_hex;
    if (hex_to_bytes(record.public_key_hex, pub)) {
        norm_pub = bytes_to_hex(pub.data(), pub.size());
    }
    std::ostringstream oss;
    oss.imbue(std::locale::classic());
    oss << "AILEE_KEY_ENROLL_V1|"
        << record.key_id << "|"
        << record.signer_id << "|"
        << to_string(record.role) << "|"
        << to_string(record.algorithm) << "|"
        << norm_pub << "|"
        << record.allowed_network_id << "|"
        << record.valid_from_epoch << "|"
        << record.valid_until_epoch << "|"
        << ops_ss.str();
    unsigned char hash[SHA256_DIGEST_LENGTH];
    const std::string raw = oss.str();
    SHA256(reinterpret_cast<const unsigned char*>(raw.data()), raw.size(), hash);
    return "0x" + bytes_to_hex(hash, SHA256_DIGEST_LENGTH);
}

bool TrustedKeyRegistry::insert_governed_key(const TrustedKeyRecord& record, std::string* err) {
    if (record.key_id.empty() || record.signer_id.empty() || record.allowed_network_id.empty()) {
        if (err) *err = "key_id, signer_id, and allowed_network_id must be non-empty";
        return false;
    }
    if (keys_.find(record.key_id) != keys_.end()) {
        if (err) *err = "Duplicate key_id: " + record.key_id;
        return false;
    }
    if (!validate_public_key_encoding(record.algorithm, record.public_key_hex, err)) {
        return false;
    }
    std::vector<uint8_t> pub_bytes;
    if (!hex_to_bytes(record.public_key_hex, pub_bytes)) {
        if (err) *err = "Malformed public_key_hex";
        return false;
    }
    const std::string norm_pub = bytes_to_hex(pub_bytes.data(), pub_bytes.size());
    for (const auto& [existing_id, existing_rec] : keys_) {
        std::vector<uint8_t> existing_bytes;
        if (hex_to_bytes(existing_rec.public_key_hex, existing_bytes)) {
            if (bytes_to_hex(existing_bytes.data(), existing_bytes.size()) == norm_pub) {
                if (err) *err = "Duplicate raw public key already registered under key_id: " + existing_id;
                return false;
            }
        }
    }
    if (record.valid_until_epoch != 0 && record.valid_until_epoch < record.valid_from_epoch) {
        if (err) *err = "valid_until_epoch precedes valid_from_epoch";
        return false;
    }
    keys_[record.key_id] = record;
    return true;
}

bool TrustedKeyRegistry::register_key(const TrustedKeyRecord& record, std::string* err) {
    if (bootstrap_sealed_) {
        if (err) *err = "Bootstrap registry is sealed; unauthenticated key enrollment forbidden";
        return false;
    }
    return insert_governed_key(record, err);
}

bool TrustedKeyRegistry::revoke_key(const std::string& key_id) {
    auto it = keys_.find(key_id);
    if (it == keys_.end()) {
        return false;
    }
    it->second.revoked = true;
    return true;
}

std::optional<TrustedKeyRecord> TrustedKeyRegistry::lookup_eligible_key(
    const std::string& key_id,
    const std::string& signer_id,
    const std::string& network_id,
    uint64_t key_epoch,
    const std::string& operation,
    std::string* rejection_reason
) const {
    auto fail = [rejection_reason](const std::string& msg) -> std::optional<TrustedKeyRecord> {
        if (rejection_reason) *rejection_reason = msg;
        return std::nullopt;
    };

    auto it = keys_.find(key_id);
    if (it == keys_.end()) {
        return fail("Untrusted or unknown key_id: " + key_id);
    }
    const auto& key = it->second;
    if (key.revoked) {
        return fail("Key is revoked: " + key_id);
    }
    if (key.signer_id != signer_id) {
        return fail("Key signer_id mismatch for key_id: " + key_id);
    }
    if (key.allowed_network_id != network_id) {
        return fail("Key network mismatch for key_id: " + key_id);
    }
    if (key_epoch < key.valid_from_epoch ||
        (key.valid_until_epoch != 0 && key_epoch > key.valid_until_epoch)) {
        return fail("Key outside valid epoch range for key_id: " + key_id);
    }
    if (!key.allowed_operations.empty()) {
        const bool op_ok = std::find(
            key.allowed_operations.begin(), key.allowed_operations.end(), operation
        ) != key.allowed_operations.end();
        if (!op_ok) {
            return fail("Key not authorized for operation '" + operation + "'");
        }
    }
    return key;
}

// ---------------------------------------------------------------------------
// CryptographicVerifier
// ---------------------------------------------------------------------------

CapabilityReport CryptographicVerifier::query_capability(SignatureAlgorithm alg) {
    switch (alg) {
        case SignatureAlgorithm::SECP256K1_ECDSA_SHA256:
            return {true, "SECP256K1_ECDSA_SHA256", "libsecp256k1", "Classical ECDSA over secp256k1 with SHA-256"};
        case SignatureAlgorithm::ED25519:
            return {true, "ED25519", "OpenSSL EVP ED25519", "Classical Ed25519 signature verifier"};
        case SignatureAlgorithm::ML_DSA_65: {
            if (probe_openssl_sig("ML-DSA-65")) {
                return {true, "ML-DSA-65", "OpenSSL EVP ML-DSA-65", "NIST FIPS 204 ML-DSA-65 post-quantum verifier"};
            }
            return {false, "ML-DSA-65", "none", "UNSUPPORTED_CAPABILITY: ML-DSA-65 backend unavailable in linked OpenSSL"};
        }
        case SignatureAlgorithm::UNSUPPORTED_PQ:
            return {false, "UNSUPPORTED_PQ", "none", "UNSUPPORTED_CAPABILITY: No validated backend registered"};
    }
    return {false, "UNKNOWN", "none", "UNSUPPORTED_CAPABILITY"};
}

VerificationResult CryptographicVerifier::verify_signature(
    const TrustedKeyRecord& key,
    const std::string& canonical_message,
    const std::string& signature_hex
) {
    const auto cap = query_capability(key.algorithm);
    if (!cap.supported) {
        return {false, VerificationStatus::UNSUPPORTED_CAPABILITY, cap.detail};
    }

    std::vector<uint8_t> pub_bytes;
    std::vector<uint8_t> sig_bytes;
    if (!hex_to_bytes(key.public_key_hex, pub_bytes) || !hex_to_bytes(signature_hex, sig_bytes)) {
        return {false, VerificationStatus::MALFORMED_INPUT, "Malformed hex in public key or signature"};
    }

    if (key.algorithm == SignatureAlgorithm::SECP256K1_ECDSA_SHA256) {
        secp256k1_context* ctx = secp_context();
        if (!ctx) {
            return {false, VerificationStatus::UNSUPPORTED_CAPABILITY, "secp256k1 context unavailable"};
        }
        secp256k1_pubkey pubkey;
        if (secp256k1_ec_pubkey_parse(ctx, &pubkey, pub_bytes.data(), pub_bytes.size()) != 1) {
            return {false, VerificationStatus::MALFORMED_INPUT, "Invalid secp256k1 public key"};
        }
        secp256k1_ecdsa_signature sig;
        const int parsed = (sig_bytes.size() == 64)
            ? secp256k1_ecdsa_signature_parse_compact(ctx, &sig, sig_bytes.data())
            : secp256k1_ecdsa_signature_parse_der(ctx, &sig, sig_bytes.data(), sig_bytes.size());
        if (parsed != 1) {
            return {false, VerificationStatus::MALFORMED_INPUT, "Invalid secp256k1 signature"};
        }
        secp256k1_ecdsa_signature norm;
        secp256k1_ecdsa_signature_normalize(ctx, &norm, &sig);

        uint8_t digest[SHA256_DIGEST_LENGTH];
        SHA256(reinterpret_cast<const uint8_t*>(canonical_message.data()), canonical_message.size(), digest);
        if (secp256k1_ecdsa_verify(ctx, &norm, digest, &pubkey) == 1) {
            return {true, VerificationStatus::VALID, "secp256k1 ECDSA verified"};
        }
        return {false, VerificationStatus::INVALID_SIGNATURE, "secp256k1 ECDSA verification failed"};
    }

    if (key.algorithm == SignatureAlgorithm::ED25519) {
        EVP_PKEY* pkey = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, pub_bytes.data(), pub_bytes.size());
        if (!pkey) {
            return {false, VerificationStatus::MALFORMED_INPUT, "Invalid Ed25519 public key"};
        }
        EVP_MD_CTX* mdctx = EVP_MD_CTX_new();
        int ok = 0;
        if (mdctx && EVP_DigestVerifyInit(mdctx, nullptr, nullptr, nullptr, pkey) == 1) {
            ok = EVP_DigestVerify(
                mdctx,
                sig_bytes.data(),
                sig_bytes.size(),
                reinterpret_cast<const uint8_t*>(canonical_message.data()),
                canonical_message.size()
            );
        }
        if (mdctx) EVP_MD_CTX_free(mdctx);
        EVP_PKEY_free(pkey);
        if (ok == 1) {
            return {true, VerificationStatus::VALID, "Ed25519 verified"};
        }
        return {false, VerificationStatus::INVALID_SIGNATURE, "Ed25519 verification failed"};
    }

    if (key.algorithm == SignatureAlgorithm::ML_DSA_65) {
        EVP_PKEY* pkey = EVP_PKEY_new_raw_public_key_ex(nullptr, "ML-DSA-65", nullptr, pub_bytes.data(), pub_bytes.size());
        if (!pkey) {
            return {false, VerificationStatus::MALFORMED_INPUT, "Invalid ML-DSA-65 public key"};
        }
        EVP_MD_CTX* mdctx = EVP_MD_CTX_new();
        int ok = 0;
        if (mdctx && EVP_DigestVerifyInit_ex(mdctx, nullptr, nullptr, nullptr, nullptr, pkey, nullptr) == 1) {
            ok = EVP_DigestVerify(
                mdctx,
                sig_bytes.data(),
                sig_bytes.size(),
                reinterpret_cast<const uint8_t*>(canonical_message.data()),
                canonical_message.size()
            );
        }
        if (mdctx) EVP_MD_CTX_free(mdctx);
        EVP_PKEY_free(pkey);
        if (ok == 1) {
            return {true, VerificationStatus::VALID, "ML-DSA-65 verified"};
        }
        return {false, VerificationStatus::INVALID_SIGNATURE, "ML-DSA-65 verification failed"};
    }

    return {false, VerificationStatus::UNSUPPORTED_CAPABILITY, "Unsupported signature algorithm"};
}

bool CryptographicVerifier::generate_keypair(
    SignatureAlgorithm alg,
    std::string& out_public_key_hex,
    std::string& out_private_key_hex,
    std::string* err
) {
    const auto cap = query_capability(alg);
    if (!cap.supported) {
        if (err) *err = cap.detail;
        return false;
    }

    if (alg == SignatureAlgorithm::SECP256K1_ECDSA_SHA256) {
        // Use OpenSSL CSPRNG for 32-byte secp256k1 private key generation via EVP EC keygen.
        EVP_PKEY_CTX* kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
        EVP_PKEY* pkey = nullptr;
        if (!kctx || EVP_PKEY_keygen_init(kctx) != 1 ||
            EVP_PKEY_CTX_set_ec_paramgen_curve_nid(kctx, NID_secp256k1) != 1 ||
            EVP_PKEY_keygen(kctx, &pkey) != 1) {
            if (kctx) EVP_PKEY_CTX_free(kctx);
            if (err) *err = "Failed generating secp256k1 keypair";
            return false;
        }
        BIGNUM* bn = nullptr;
        if (EVP_PKEY_get_bn_param(pkey, "priv", &bn) != 1 || !bn) {
            EVP_PKEY_free(pkey);
            EVP_PKEY_CTX_free(kctx);
            if (err) *err = "Failed extracting secp256k1 private scalar";
            return false;
        }
        std::vector<uint8_t> priv(32, 0);
        BN_bn2binpad(bn, priv.data(), 32);
        BN_clear_free(bn);
        EVP_PKEY_free(pkey);
        EVP_PKEY_CTX_free(kctx);

        secp256k1_context* ctx = secp_context();
        secp256k1_pubkey pubkey;
        if (!ctx || secp256k1_ec_pubkey_create(ctx, &pubkey, priv.data()) != 1) {
            if (err) *err = "Failed deriving secp256k1 public key";
            return false;
        }
        uint8_t pub_compressed[33];
        size_t pub_len = sizeof(pub_compressed);
        secp256k1_ec_pubkey_serialize(ctx, pub_compressed, &pub_len, &pubkey, SECP256K1_EC_COMPRESSED);
        out_public_key_hex = bytes_to_hex(pub_compressed, pub_len);
        out_private_key_hex = bytes_to_hex(priv.data(), priv.size());
        return true;
    }

    const char* name = (alg == SignatureAlgorithm::ED25519) ? "ED25519" : "ML-DSA-65";
    EVP_PKEY_CTX* kctx = EVP_PKEY_CTX_new_from_name(nullptr, name, nullptr);
    EVP_PKEY* pkey = nullptr;
    if (!kctx || EVP_PKEY_keygen_init(kctx) != 1 || EVP_PKEY_generate(kctx, &pkey) != 1) {
        if (kctx) EVP_PKEY_CTX_free(kctx);
        if (err) *err = std::string("Failed generating keypair for ") + name;
        return false;
    }
    size_t pub_len = 0;
    size_t priv_len = 0;
    EVP_PKEY_get_raw_public_key(pkey, nullptr, &pub_len);
    EVP_PKEY_get_raw_private_key(pkey, nullptr, &priv_len);
    std::vector<uint8_t> pub(pub_len);
    std::vector<uint8_t> priv(priv_len);
    if (EVP_PKEY_get_raw_public_key(pkey, pub.data(), &pub_len) != 1 ||
        EVP_PKEY_get_raw_private_key(pkey, priv.data(), &priv_len) != 1) {
        EVP_PKEY_free(pkey);
        EVP_PKEY_CTX_free(kctx);
        if (err) *err = std::string("Failed exporting raw keys for ") + name;
        return false;
    }
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(kctx);

    out_public_key_hex = bytes_to_hex(pub.data(), pub_len);
    out_private_key_hex = bytes_to_hex(priv.data(), priv_len);
    return true;
}

bool CryptographicVerifier::sign_message(
    SignatureAlgorithm alg,
    const std::string& private_key_hex,
    const std::string& canonical_message,
    std::string& out_signature_hex,
    std::string* err
) {
    const auto cap = query_capability(alg);
    if (!cap.supported) {
        if (err) *err = cap.detail;
        return false;
    }
    std::vector<uint8_t> priv;
    if (!hex_to_bytes(private_key_hex, priv)) {
        if (err) *err = "Invalid private_key_hex";
        return false;
    }

    if (alg == SignatureAlgorithm::SECP256K1_ECDSA_SHA256) {
        if (priv.size() != 32) {
            if (err) *err = "secp256k1 private key must be 32 bytes";
            return false;
        }
        secp256k1_context* ctx = secp_context();
        uint8_t digest[SHA256_DIGEST_LENGTH];
        SHA256(reinterpret_cast<const uint8_t*>(canonical_message.data()), canonical_message.size(), digest);
        secp256k1_ecdsa_signature sig;
        if (!ctx || secp256k1_ecdsa_sign(ctx, &sig, digest, priv.data(), nullptr, nullptr) != 1) {
            if (err) *err = "secp256k1 signing failed";
            return false;
        }
        uint8_t der[72];
        size_t der_len = sizeof(der);
        secp256k1_ecdsa_signature_serialize_der(ctx, der, &der_len, &sig);
        out_signature_hex = bytes_to_hex(der, der_len);
        return true;
    }

    const char* name = (alg == SignatureAlgorithm::ED25519) ? "ED25519" : "ML-DSA-65";
    EVP_PKEY* pkey = EVP_PKEY_new_raw_private_key_ex(nullptr, name, nullptr, priv.data(), priv.size());
    if (!pkey) {
        if (err) *err = std::string("Invalid private key for ") + name;
        return false;
    }
    EVP_MD_CTX* sctx = EVP_MD_CTX_new();
    size_t sig_len = 0;
    std::vector<uint8_t> sig;
    bool ok = false;
    if (sctx &&
        EVP_DigestSignInit_ex(sctx, nullptr, nullptr, nullptr, nullptr, pkey, nullptr) == 1 &&
        EVP_DigestSign(sctx, nullptr, &sig_len,
                       reinterpret_cast<const uint8_t*>(canonical_message.data()),
                       canonical_message.size()) == 1) {
        sig.resize(sig_len);
        if (EVP_DigestSign(sctx, sig.data(), &sig_len,
                           reinterpret_cast<const uint8_t*>(canonical_message.data()),
                           canonical_message.size()) == 1) {
            sig.resize(sig_len);
            ok = true;
        }
    }
    if (sctx) EVP_MD_CTX_free(sctx);
    EVP_PKEY_free(pkey);
    if (!ok) {
        if (err) *err = std::string("Signing failed for ") + name;
        return false;
    }
    out_signature_hex = bytes_to_hex(sig.data(), sig.size());
    return true;
}

} // namespace ailee::auth
