#include <cstdint>
#include <cstring>
#include <array>
#include <vector>
#include <algorithm>
#include "ambient_ai_taproot_anchor.hpp"
#include "ambient_ai_epoch.hpp"
#include <openssl/sha.h>
#include <secp256k1.h>
#include <secp256k1_extrakeys.h>

namespace ailee {
namespace anchoring {

namespace {

void bip340_tagged_hash(const char* tag, const std::vector<uint8_t>& msg, std::array<uint8_t, 32>& out) {
    std::array<uint8_t, 32> tag_hash{};
    SHA256(reinterpret_cast<const unsigned char*>(tag), std::strlen(tag), tag_hash.data());
    std::vector<uint8_t> buf;
    buf.reserve(64 + msg.size());
    buf.insert(buf.end(), tag_hash.begin(), tag_hash.end());
    buf.insert(buf.end(), tag_hash.begin(), tag_hash.end());
    buf.insert(buf.end(), msg.begin(), msg.end());
    SHA256(buf.data(), buf.size(), out.data());
}

bool compute_tweaked_pubkey_and_parity(
    const std::array<uint8_t, 32>& internal_key,
    const std::array<uint8_t, 32>& leaf_hash,
    std::array<uint8_t, 32>& out_tweaked,
    int& out_parity
) {
    secp256k1_context* ctx = secp256k1_context_create(SECP256K1_CONTEXT_VERIFY);
    if (!ctx) return false;

    secp256k1_xonly_pubkey internal_xonly;
    if (secp256k1_xonly_pubkey_parse(ctx, &internal_xonly, internal_key.data()) != 1) {
        secp256k1_context_destroy(ctx);
        return false;
    }

    std::vector<uint8_t> tweak_msg;
    tweak_msg.reserve(64);
    tweak_msg.insert(tweak_msg.end(), internal_key.begin(), internal_key.end());
    tweak_msg.insert(tweak_msg.end(), leaf_hash.begin(), leaf_hash.end());

    std::array<uint8_t, 32> tweak{};
    bip340_tagged_hash("TapTweak", tweak_msg, tweak);

    secp256k1_pubkey tweaked_full;
    if (secp256k1_xonly_pubkey_tweak_add(ctx, &tweaked_full, &internal_xonly, tweak.data()) != 1) {
        secp256k1_context_destroy(ctx);
        return false;
    }

    secp256k1_xonly_pubkey tweaked_xonly;
    if (secp256k1_xonly_pubkey_from_pubkey(ctx, &tweaked_xonly, &out_parity, &tweaked_full) != 1) {
        secp256k1_context_destroy(ctx);
        return false;
    }

    secp256k1_xonly_pubkey_serialize(ctx, out_tweaked.data(), &tweaked_xonly);
    secp256k1_context_destroy(ctx);
    return true;
}

} // namespace

TaprootAnchor::TapTreeState TaprootAnchor::buildEpochCommitment(
    const protocol::AmbientAIAnchoringEpoch& epoch
) const {
    TapTreeState state;
    state.tweakedPubKey.fill(0);

    auto commit = epoch.computeEpochCommitment();
    // Script: OP_FALSE OP_IF <32_BYTE_EPOCH_COMMITMENT> OP_ENDIF
    state.script.push_back(0x00);
    state.script.push_back(0x63);
    state.script.push_back(0x20); // PUSH 32 bytes
    state.script.insert(state.script.end(), commit.begin(), commit.end());
    state.script.push_back(0x68);

    // BIP342 TapLeaf tagged hash: leaf_version (0xC0) || compact_size(script) || script
    std::vector<uint8_t> leaf_msg;
    leaf_msg.reserve(2 + state.script.size());
    leaf_msg.push_back(0xc0);
    leaf_msg.push_back(static_cast<uint8_t>(state.script.size()));
    leaf_msg.insert(leaf_msg.end(), state.script.begin(), state.script.end());

    std::array<uint8_t, 32> leaf_hash{};
    bip340_tagged_hash("TapLeaf", leaf_msg, leaf_hash);

    int parity = 0;
    if (!compute_tweaked_pubkey_and_parity(internalPubKey, leaf_hash, state.tweakedPubKey, parity)) {
        state.tweakedPubKey.fill(0);
        return state;
    }

    // BIP341 control block: (0xC0 | (parity & 1)) || internalPubKey
    state.controlBlock.reserve(33);
    state.controlBlock.push_back(static_cast<uint8_t>(0xc0 | (parity & 1)));
    state.controlBlock.insert(state.controlBlock.end(), internalPubKey.begin(), internalPubKey.end());

    return state;
}

bool TaprootAnchor::verifyCommitment(
    const std::array<uint8_t, 32>& outputPubKey,
    const protocol::AmbientAIAnchoringEpoch& expectedEpoch
) const {
    const TapTreeState expected = buildEpochCommitment(expectedEpoch);
    if (expected.controlBlock.empty()) {
        return false;
    }
    return expected.tweakedPubKey == outputPubKey;
}

}
}
