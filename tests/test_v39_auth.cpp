#include "ailee/protocol/RuntimeProtocol.hpp"
#include "ailee/auth/AuthorizationEnvelope.hpp"
#include "ailee/auth/CryptoVerifier.hpp"
#include <gtest/gtest.h>
#include <string>
#include <vector>

using namespace ailee;

namespace {

const std::string kValidRoot = "0x123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0";
const std::string kPayloadDigest = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

struct GeneratedSigner {
    std::string key_id;
    std::string signer_id;
    auth::KeyRole role;
    auth::SignatureAlgorithm alg;
    std::string pub_hex;
    std::string priv_hex;
};

GeneratedSigner make_signer(
    const std::string& key_id,
    const std::string& signer_id,
    auth::KeyRole role,
    auth::SignatureAlgorithm alg,
    auth::TrustedKeyRegistry& reg,
    const std::string& network = "ailee-v39-sim",
    uint64_t valid_from = 1,
    uint64_t valid_until = 0,
    std::vector<std::string> allowed_ops = {}
) {
    GeneratedSigner s;
    s.key_id = key_id;
    s.signer_id = signer_id;
    s.role = role;
    s.alg = alg;
    std::string err;
    EXPECT_TRUE(auth::CryptographicVerifier::generate_keypair(alg, s.pub_hex, s.priv_hex, &err));

    auth::TrustedKeyRecord rec;
    rec.key_id = key_id;
    rec.signer_id = signer_id;
    rec.role = role;
    rec.algorithm = alg;
    rec.public_key_hex = s.pub_hex;
    rec.allowed_network_id = network;
    rec.valid_from_epoch = valid_from;
    rec.valid_until_epoch = valid_until;
    rec.allowed_operations = std::move(allowed_ops);
    EXPECT_TRUE(reg.register_key(rec, &err));
    return s;
}

auth::SignedApproval sign_env(
    const GeneratedSigner& s,
    const auth::AuthorizationEnvelope& env,
    const std::string& override_digest = ""
) {
    auth::SignedApproval app;
    app.key_id = s.key_id;
    app.signer_id = s.signer_id;
    app.algorithm = s.alg;
    app.bound_envelope_digest = override_digest.empty() ? env.envelope_digest() : override_digest;
    std::string err;
    EXPECT_TRUE(auth::CryptographicVerifier::sign_message(
        s.alg, s.priv_hex, env.canonical_signing_bytes(), app.signature_hex, &err
    ));
    return app;
}

posture::PostureEvaluationInput healthy_telemetry() {
    posture::PostureEvaluationInput p;
    p.current_fee_rate = 20.0;
    p.high_fee_band = 50.0;
    p.recent_volatility = 0.2;
    p.block_interval_avg = 600;
    p.time_since_last_block = 300;
    p.daily_change_pct = 1.0;
    p.signal_coherence = 0.95;
    return p;
}

} // namespace

TEST(V39AuthTest, LegacyBooleanFactorsAreStrictlyAdvisoryAndNeverQualified) {
    ailee::protocol::RuntimeProtocol protocol;
    protocol.set_active_epoch(5);

    ailee::approval::ApprovalFactors factors;
    factors.quorum_count = 4;
    factors.total_validators = 5;
    factors.operator_signature_valid = true;
    factors.system_signature_valid = true;
    factors.zk_state_consistent = true;
    factors.posture_score = 1.0;
    factors.temporal_coherence_index = 0.95;
    factors.zk_recursion_root = kValidRoot;

    const auto state = protocol.evaluate_and_record(healthy_telemetry(), factors, "op-1", "sig-claim");
    EXPECT_TRUE(state.last_gate_decision.approved);
    EXPECT_TRUE(state.last_gate_decision.advisory_only);
    EXPECT_FALSE(state.last_gate_decision.qualified_authorization);
    EXPECT_FALSE(state.last_ledger_entry.qualified_authorization);
    EXPECT_EQ(state.last_ledger_entry.epoch_id, 5u);
}

TEST(V39AuthTest, ContextBoundAuthorizationSucceedsWithMixedClassicalBackendsAndDynamicEpoch) {
    governance::ConstitutionRules rules;
    rules.min_quorum_threshold = 3;
    governance::GovernanceConstitution constitution(rules);
    protocol::RuntimeProtocol protocol(constitution);
    protocol.set_active_epoch(42);

    auth::TrustedKeyRegistry registry;
    auto op = make_signer("k-op", "alice", auth::KeyRole::OPERATOR, auth::SignatureAlgorithm::SECP256K1_ECDSA_SHA256, registry);
    auto sys = make_signer("k-sys", "bob", auth::KeyRole::SYSTEM, auth::SignatureAlgorithm::ED25519, registry);
    auto val = make_signer("k-val", "carol", auth::KeyRole::VALIDATOR, auth::SignatureAlgorithm::SECP256K1_ECDSA_SHA256, registry);

    auth::AuthorizationEnvelope env;
    env.principal_id = "alice";
    env.operation = "EPOCH_TRANSITION";
    env.payload_digest = kPayloadDigest;
    env.policy_version = rules.policy_version;
    env.policy_digest = constitution.policy_digest();
    env.runtime_network_id = rules.runtime_network_id;
    env.key_epoch = 42;
    env.expiry_tick = 1000;
    env.replay_nonce = "nonce-001";

    std::vector<auth::SignedApproval> approvals = {
        sign_env(op, env),
        sign_env(sys, env),
        sign_env(val, env)
    };

    auth::ReplayNonceRegistry replay_cache;
    const auto state = protocol.authorize_and_record(
        healthy_telemetry(), env, approvals, registry, replay_cache, 500, kValidRoot, true
    );

    EXPECT_TRUE(state.last_gate_decision.approved);
    EXPECT_TRUE(state.last_gate_decision.qualified_authorization);
    EXPECT_FALSE(state.last_gate_decision.advisory_only);
    EXPECT_EQ(state.last_gate_decision.distinct_verified_signers, 3u);
    EXPECT_TRUE(state.healthy);
    EXPECT_EQ(protocol.ledger().size(), 1u);
    EXPECT_EQ(state.last_ledger_entry.epoch_id, 42u);
    EXPECT_EQ(state.last_ledger_entry.policy_digest, constitution.policy_digest());
    EXPECT_EQ(state.last_ledger_entry.envelope_digest, env.envelope_digest());
    EXPECT_TRUE(state.last_ledger_entry.qualified_authorization);
    EXPECT_TRUE(protocol.ledger().verify_chain());
}

TEST(V39AuthTest, RejectsWrongActionEpochKeyPolicyExpiredDuplicateMixedReplayAndInsufficient) {
    governance::ConstitutionRules rules;
    rules.min_quorum_threshold = 3;
    governance::GovernanceConstitution constitution(rules);
    protocol::RuntimeProtocol protocol(constitution);
    protocol.set_active_epoch(10);

    auth::TrustedKeyRegistry registry;
    auto op = make_signer("k-op", "alice", auth::KeyRole::OPERATOR, auth::SignatureAlgorithm::ED25519, registry, rules.runtime_network_id, 5, 20, {"EPOCH_TRANSITION"});
    auto op_dup = make_signer("k-op-2", "alice", auth::KeyRole::VALIDATOR, auth::SignatureAlgorithm::ED25519, registry);
    auto sys = make_signer("k-sys", "bob", auth::KeyRole::SYSTEM, auth::SignatureAlgorithm::SECP256K1_ECDSA_SHA256, registry);
    auto val = make_signer("k-val", "carol", auth::KeyRole::VALIDATOR, auth::SignatureAlgorithm::ED25519, registry);

    auto make_base_env = [&](const std::string& nonce) {
        auth::AuthorizationEnvelope e;
        e.principal_id = "alice";
        e.operation = "EPOCH_TRANSITION";
        e.payload_digest = kPayloadDigest;
        e.policy_version = rules.policy_version;
        e.policy_digest = constitution.policy_digest();
        e.runtime_network_id = rules.runtime_network_id;
        e.key_epoch = 10;
        e.expiry_tick = 1000;
        e.replay_nonce = nonce;
        return e;
    };

    auth::ReplayNonceRegistry replay_cache;

    // 1. Wrong-action (key scoped only to EPOCH_TRANSITION used on GOVERNED_RECOVERY)
    {
        auto e = make_base_env("n-action");
        e.operation = "GOVERNED_RECOVERY";
        auto res = protocol.authorize_and_record(
            healthy_telemetry(), e, {sign_env(op, e), sign_env(sys, e), sign_env(val, e)},
            registry, replay_cache, 100, kValidRoot, true
        );
        EXPECT_FALSE(res.last_gate_decision.approved);
        EXPECT_FALSE(res.last_gate_decision.qualified_authorization);
    }

    // 2. Wrong-epoch
    {
        auto e = make_base_env("n-epoch");
        e.key_epoch = 9;
        auto res = protocol.authorize_and_record(
            healthy_telemetry(), e, {sign_env(op, e), sign_env(sys, e), sign_env(val, e)},
            registry, replay_cache, 100, kValidRoot, true
        );
        EXPECT_FALSE(res.last_gate_decision.approved);
    }

    // 3. Stale policy
    {
        auto e = make_base_env("n-policy");
        e.policy_version = "v38.0.0";
        auto res = protocol.authorize_and_record(
            healthy_telemetry(), e, {sign_env(op, e), sign_env(sys, e), sign_env(val, e)},
            registry, replay_cache, 100, kValidRoot, true
        );
        EXPECT_FALSE(res.last_gate_decision.approved);
    }

    // 4. Expired
    {
        auto e = make_base_env("n-expired");
        e.expiry_tick = 50;
        auto res = protocol.authorize_and_record(
            healthy_telemetry(), e, {sign_env(op, e), sign_env(sys, e), sign_env(val, e)},
            registry, replay_cache, 100, kValidRoot, true
        );
        EXPECT_FALSE(res.last_gate_decision.approved);
    }

    // 5. Duplicate signer across two different key_ids (alice x2 + bob = 2 distinct signers < 3)
    {
        auto e = make_base_env("n-dup-signer");
        auto res = protocol.authorize_and_record(
            healthy_telemetry(), e, {sign_env(op, e), sign_env(op_dup, e), sign_env(sys, e)},
            registry, replay_cache, 100, kValidRoot, true
        );
        EXPECT_FALSE(res.last_gate_decision.approved);
        EXPECT_EQ(res.last_gate_decision.distinct_verified_signers, 2u);
    }

    // 6. Mixed-context approval (carol signed different payload_digest)
    {
        auto e = make_base_env("n-mixed");
        auto e_other = e;
        e_other.payload_digest = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        auto res = protocol.authorize_and_record(
            healthy_telemetry(), e, {sign_env(op, e), sign_env(sys, e), sign_env(val, e_other)},
            registry, replay_cache, 100, kValidRoot, true
        );
        EXPECT_FALSE(res.last_gate_decision.approved);
    }

    // 7. Malformed signature
    {
        auto e = make_base_env("n-malformed");
        auto bad_app = sign_env(val, e);
        bad_app.signature_hex[0] = (bad_app.signature_hex[0] == 'a') ? 'b' : 'a';
        auto res = protocol.authorize_and_record(
            healthy_telemetry(), e, {sign_env(op, e), sign_env(sys, e), bad_app},
            registry, replay_cache, 100, kValidRoot, true
        );
        EXPECT_FALSE(res.last_gate_decision.approved);
    }

    // 8. Insufficient approvals
    {
        auto e = make_base_env("n-insuff");
        auto res = protocol.authorize_and_record(
            healthy_telemetry(), e, {sign_env(op, e), sign_env(sys, e)},
            registry, replay_cache, 100, kValidRoot, true
        );
        EXPECT_FALSE(res.last_gate_decision.approved);
    }

    // Ledger must remain untouched (0 entries) across all rejected attempts!
    EXPECT_EQ(protocol.ledger().size(), 0u);
    EXPECT_EQ(replay_cache.size(), 0u);

    // 9. Valid execution succeeds once, then replay with same nonce is rejected!
    {
        auto e = make_base_env("n-valid-once");
        auto ok = protocol.authorize_and_record(
            healthy_telemetry(), e, {sign_env(op, e), sign_env(sys, e), sign_env(val, e)},
            registry, replay_cache, 100, kValidRoot, true
        );
        EXPECT_TRUE(ok.last_gate_decision.approved);
        EXPECT_EQ(protocol.ledger().size(), 1u);

        auto replayed = protocol.authorize_and_record(
            healthy_telemetry(), e, {sign_env(op, e), sign_env(sys, e), sign_env(val, e)},
            registry, replay_cache, 100, kValidRoot, true
        );
        EXPECT_FALSE(replayed.last_gate_decision.approved);
        EXPECT_EQ(protocol.ledger().size(), 1u);
    }

    // 10. Wrong-key: revoked key cannot authorize subsequent transitions
    {
        EXPECT_TRUE(registry.revoke_key("k-val"));
        auto e = make_base_env("n-revoked");
        auto rev = protocol.authorize_and_record(
            healthy_telemetry(), e, {sign_env(op, e), sign_env(sys, e), sign_env(val, e)},
            registry, replay_cache, 100, kValidRoot, true
        );
        EXPECT_FALSE(rev.last_gate_decision.approved);
    }
}

TEST(V39AuthTest, PostQuantumBackendReportsExplicitCapabilityAndNeverSilentlyDowngrades) {
    governance::ConstitutionRules rules;
    rules.min_quorum_threshold = 2;
    rules.require_system_signature = false;
    rules.require_post_quantum_approval = true;
    governance::GovernanceConstitution constitution(rules);
    protocol::RuntimeProtocol protocol(constitution);
    protocol.set_active_epoch(3);

    auth::TrustedKeyRegistry registry;
    auto op = make_signer("k-op", "alice", auth::KeyRole::OPERATOR, auth::SignatureAlgorithm::ED25519, registry);
    auto val = make_signer("k-val", "bob", auth::KeyRole::VALIDATOR, auth::SignatureAlgorithm::ED25519, registry);

    auth::AuthorizationEnvelope env;
    env.principal_id = "alice";
    env.operation = "EPOCH_TRANSITION";
    env.payload_digest = kPayloadDigest;
    env.policy_version = rules.policy_version;
    env.policy_digest = constitution.policy_digest();
    env.runtime_network_id = rules.runtime_network_id;
    env.key_epoch = 3;
    env.expiry_tick = 1000;
    env.replay_nonce = "pq-nonce-1";

    // Classical-only signatures when require_post_quantum_approval=true must FAIL (no downgrade!)
    auth::ReplayNonceRegistry replay_cache;
    const auto classical_only = protocol.authorize_and_record(
        healthy_telemetry(), env, {sign_env(op, env), sign_env(val, env)},
        registry, replay_cache, 10, kValidRoot, true
    );
    EXPECT_FALSE(classical_only.last_gate_decision.approved);

    // Unsupported PQ algorithm must explicitly report UNSUPPORTED_CAPABILITY
    const auto unsupported_cap = auth::CryptographicVerifier::query_capability(auth::SignatureAlgorithm::UNSUPPORTED_PQ);
    EXPECT_FALSE(unsupported_cap.supported);

    auth::TrustedKeyRecord fake_pq;
    fake_pq.key_id = "k-unsupported-pq";
    fake_pq.signer_id = "carol";
    fake_pq.role = auth::KeyRole::VALIDATOR;
    fake_pq.algorithm = auth::SignatureAlgorithm::UNSUPPORTED_PQ;
    fake_pq.public_key_hex = "aabbccdd";
    fake_pq.allowed_network_id = rules.runtime_network_id;
    EXPECT_TRUE(registry.register_key(fake_pq));
    const auto ver_res = auth::CryptographicVerifier::verify_signature(fake_pq, env.canonical_signing_bytes(), "11223344");
    EXPECT_FALSE(ver_res.verified);
    EXPECT_EQ(ver_res.status, auth::VerificationStatus::UNSUPPORTED_CAPABILITY);

    // If linked OpenSSL supports ML-DSA-65, verify real PQ signature succeeds!
    const auto mldsa_cap = auth::CryptographicVerifier::query_capability(auth::SignatureAlgorithm::ML_DSA_65);
    if (mldsa_cap.supported) {
        auto pq_signer = make_signer(
            "k-mldsa", "pq-carol", auth::KeyRole::VALIDATOR, auth::SignatureAlgorithm::ML_DSA_65, registry
        );
        env.replay_nonce = "pq-nonce-2";
        const auto pq_ok = protocol.authorize_and_record(
            healthy_telemetry(), env, {sign_env(op, env), sign_env(pq_signer, env)},
            registry, replay_cache, 10, kValidRoot, true
        );
        EXPECT_TRUE(pq_ok.last_gate_decision.approved);
        EXPECT_TRUE(pq_ok.last_gate_decision.qualified_authorization);
    }
}
