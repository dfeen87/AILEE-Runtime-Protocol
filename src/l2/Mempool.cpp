#include "Mempool.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <memory>
#include <openssl/sha.h>
#include <secp256k1.h>

namespace ailee::l2 {
namespace {

constexpr char TRANSACTION_DOMAIN[] = "AILEE/L2/Transaction/v1";
constexpr std::uint64_t MAX_AMOUNT = 2'100'000'000'000'000;
constexpr std::uint64_t MAX_AGE_MS = 300'000;
constexpr std::uint64_t MAX_FUTURE_MS = 15'000;
constexpr std::size_t MAX_MEMO_BYTES = 1'000;
constexpr std::size_t MAX_PENDING = 10'000;
constexpr std::size_t MAX_SEEN = 100'000;
constexpr std::size_t MAX_CONFIRMED_HISTORY = 1'000;

int hexDigit(char ch) {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    return -1;
}

template <std::size_t Size>
bool decodeHex(const std::string& hex, std::array<unsigned char, Size>& bytes) {
    if (hex.size() != 2 * Size) return false;
    for (std::size_t i = 0; i < Size; ++i) {
        const int high = hexDigit(hex[2 * i]);
        const int low = hexDigit(hex[2 * i + 1]);
        if (high < 0 || low < 0) return false;
        bytes[i] = static_cast<unsigned char>(high * 16 + low);
    }
    return true;
}

void appendBigEndian(std::string& out, std::uint64_t value, int byteCount) {
    for (int offset = byteCount - 1; offset >= 0; --offset) {
        out.push_back(static_cast<char>((value >> (8 * offset)) & 0xff));
    }
}

bool validUtf8(const std::string& text) {
    for (std::size_t i = 0; i < text.size();) {
        const auto lead = static_cast<unsigned char>(text[i++]);
        if (lead < 0x80) continue;
        if (lead < 0xc2 || lead > 0xf4) return false;
        const std::size_t length = lead < 0xe0 ? 1 : (lead < 0xf0 ? 2 : 3);
        if (text.size() - i < length) return false;
        const auto first = static_cast<unsigned char>(text[i]);
        if ((lead == 0xe0 && first < 0xa0) || (lead == 0xed && first >= 0xa0) ||
            (lead == 0xf0 && first < 0x90) || (lead == 0xf4 && first >= 0x90)) {
            return false;
        }
        for (std::size_t j = 0; j < length; ++j) {
            if ((static_cast<unsigned char>(text[i++]) & 0xc0) != 0x80) return false;
        }
    }
    return true;
}

bool verifyEnvelope(const Transaction& tx, std::string& hash) {
    if (tx.version != 1 || tx.amount == 0 || tx.amount > MAX_AMOUNT || tx.timestampMs == 0 ||
        tx.data.size() > MAX_MEMO_BYTES || tx.fromAddress == tx.toAddress) {
        return false;
    }
    if (!validUtf8(tx.data)) return false;

    std::array<unsigned char, 33> from, to;
    std::array<unsigned char, 16> nonce;
    std::array<unsigned char, 64> signature;
    if (!decodeHex(tx.fromAddress, from) || !decodeHex(tx.toAddress, to) ||
        !decodeHex(tx.nonce, nonce) || !decodeHex(tx.signature, signature)) {
        return false;
    }
    static const std::unique_ptr<secp256k1_context, decltype(&secp256k1_context_destroy)>
        ctx(secp256k1_context_create(SECP256K1_CONTEXT_VERIFY), secp256k1_context_destroy);
    secp256k1_pubkey signer, recipient;
    if (!ctx || secp256k1_ec_pubkey_parse(ctx.get(), &signer, from.data(), from.size()) != 1 ||
        secp256k1_ec_pubkey_parse(ctx.get(), &recipient, to.data(), to.size()) != 1) {
        return false;
    }

    std::string envelope(TRANSACTION_DOMAIN, sizeof(TRANSACTION_DOMAIN)); // Includes the terminating NUL.
    envelope.append(from.begin(), from.end());
    envelope.append(to.begin(), to.end());
    appendBigEndian(envelope, tx.amount, 8);
    appendBigEndian(envelope, tx.timestampMs, 8);
    envelope.append(nonce.begin(), nonce.end());
    appendBigEndian(envelope, tx.data.size(), 2);
    envelope.append(tx.data);

    std::array<unsigned char, SHA256_DIGEST_LENGTH> digest;
    if (!SHA256(reinterpret_cast<const unsigned char*>(envelope.data()), envelope.size(), digest.data())) {
        return false;
    }
    secp256k1_ecdsa_signature sig;
    if (secp256k1_ecdsa_signature_parse_compact(ctx.get(), &sig, signature.data()) != 1 ||
        secp256k1_ecdsa_verify(ctx.get(), &sig, digest.data(), &signer) != 1) {
        return false; // libsecp256k1 also requires low-S.
    }
    constexpr char hex[] = "0123456789abcdef";
    hash.clear();
    hash.reserve(2 * digest.size());
    for (unsigned char byte : digest) {
        hash.push_back(hex[byte >> 4]);
        hash.push_back(hex[byte & 15]);
    }
    return true;
}

} // namespace

std::uint64_t Mempool::updateClockAndExpire() {
    const auto wallMs = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    if (wallMs > 0) {
        clockMs_ = std::max(clockMs_, static_cast<std::uint64_t>(wallMs));
    }
    while (!hashExpirations_.empty() && hashExpirations_.begin()->first < clockMs_) {
        seenHashes_.erase(hashExpirations_.begin()->second);
        hashExpirations_.erase(hashExpirations_.begin());
    }
    return clockMs_;
}

Mempool::Admission Mempool::addTransaction(Transaction& tx) {
    std::string hash;
    if (!verifyEnvelope(tx, hash)) return Admission::Invalid;

    std::lock_guard<std::mutex> lock(mutex_);
    const auto now = updateClockAndExpire();
    if (tx.timestampMs > now + MAX_FUTURE_MS ||
        (tx.timestampMs < now && now - tx.timestampMs > MAX_AGE_MS)) {
        return Admission::Invalid;
    }
    if (seenHashes_.count(hash)) return Admission::Replay;
    if (pendingTransactions_.size() >= MAX_PENDING || seenHashes_.size() >= MAX_SEEN) {
        return Admission::Full;
    }

    tx.txHash = hash;
    tx.status = "pending";
    tx.blockHeight = 0;
    hashExpirations_.emplace(tx.timestampMs + MAX_AGE_MS, hash);
    seenHashes_.insert(hash);
    pendingTransactions_.push_back(tx);
    return Admission::Accepted;
}

std::size_t Mempool::confirmPending(std::size_t maxCount, std::uint64_t blockHeight) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto now = updateClockAndExpire();
    std::size_t confirmedCount = 0;
    while (confirmedCount < maxCount && !pendingTransactions_.empty()) {
        auto& tx = pendingTransactions_.front();
        // The queue holds immutable copies of verified envelopes.
        if (tx.timestampMs + MAX_AGE_MS >= now) {
            tx.status = "confirmed";
            tx.blockHeight = blockHeight;
            confirmedTransactions_.push_back(std::move(tx));
            ++confirmedCount;
        }
        pendingTransactions_.pop_front();
    }
    while (confirmedTransactions_.size() > MAX_CONFIRMED_HISTORY) {
        confirmedTransactions_.pop_front();
    }
    return confirmedCount;
}

std::size_t Mempool::getPendingCount() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return pendingTransactions_.size();
}

std::vector<Transaction> Mempool::getAllTransactions() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<Transaction> result(pendingTransactions_.begin(), pendingTransactions_.end());
    result.insert(result.end(), confirmedTransactions_.begin(), confirmedTransactions_.end());
    return result;
}

} // namespace ailee::l2
