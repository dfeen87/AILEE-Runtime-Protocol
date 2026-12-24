#include "ailee/protocol/EpochLifecycleManager.hpp"
#include "ailee/auth/CryptoVerifier.hpp"
#include "ailee/dual_clock/CheckpointStateMachine.hpp"
#include <gtest/gtest.h>
#include <filesystem>
#include <fstream>
#include <map>
#include <string>
#include <unistd.h>
#include <vector>

namespace fs = std::filesystem;
using namespace ailee;

namespace {

const std::string kValidRoot = "0x123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0";
const std::string kPayload = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

struct TestSigner {
    std::string key_id;
    std::string signer_id;
    auth::KeyRole role;
    auth::SignatureAlgorithm alg;
    std::string pub_hex;
    std::string priv_hex;
};

TestSigner register_signer(
    const std::string& key_id,
    const std::string& signer_id,
    auth::KeyRole role,
    auth::SignatureAlgorithm alg,
    auth::TrustedKeyRegistry& reg,
    uint64_t from_epoch = 1,
    uint64_t until_epoch = 0
) {
    TestSigner s{key_id, signer_id, role, alg, "", ""};
    std::string err;
    EXPECT_TRUE(auth::CryptographicVerifier::generate_keypair(alg, s.pub_hex, s.priv_hex, &err));
    EXPECT_TRUE(reg.register_key({
        key_id, signer_id, role, alg, s.pub_hex, "ailee-v39-sim", from_epoch, until_epoch, false, {}
    }, &err));
    return s;
}

auth::SignedApproval make_approval(const TestSigner& s, const auth::AuthorizationEnvelope& env) {
    auth::SignedApproval app;
    app.key_id = s.key_id;
    app.signer_id = s.signer_id;
    app.algorithm = s.alg;
    app.bound_envelope_digest = env.envelope_digest();
    std::string err;
    EXPECT_TRUE(auth::CryptographicVerifier::sign_message(
        s.alg, s.priv_hex, env.canonical_signing_bytes(), app.signature_hex, &err
    ));
    return app;
}

posture::PostureEvaluationInput healthy_telemetry() {
    posture::PostureEvaluationInput p;
    p.current_fee_rate = 25.0;
    p.high_fee_band = 50.0;
    p.recent_volatility = 0.2;
    p.block_interval_avg = 600;
    p.time_since_last_block = 300;
    p.daily_change_pct = 1.0;
    p.signal_coherence = 0.95;
    return p;
}

auth::AuthorizationEnvelope make_env(
    const governance::GovernanceConstitution& con,
    const std::string& op,
    uint64_t epoch,
    uint64_t expiry_tick,
    const std::string& nonce,
    const std::string& transition_context = "governed-operation",
    uint64_t duration_ticks = 0,
    uint64_t target_epoch = 0
) {
    auth::AuthorizationEnvelope env;
    env.principal_id = "operator:alice";
    env.operation = op;
    env.payload_digest = auth::canonical_transition_payload_digest(
        op, transition_context, kPayload, duration_ticks, target_epoch
    );
    env.policy_version = con.rules().policy_version;
    env.policy_digest = con.policy_digest();
    env.runtime_network_id = con.rules().runtime_network_id;
    env.key_epoch = epoch;
    env.expiry_tick = expiry_tick;
    env.replay_nonce = nonce;
    return env;
}

struct TempDir {
    fs::path path;
    explicit TempDir(const std::string& prefix) {
        path = fs::temp_directory_path() / (prefix + "_" + std::to_string(::getpid()));
        fs::remove_all(path);
        fs::create_directories(path);
    }
    ~TempDir() { fs::remove_all(path); }
};

} // namespace

TEST(V39EpochRecoveryTest, ActivationExpiryRenewalIsolationAndNoCrossEpochPooling) {
    governance::GovernanceConstitution con;
    protocol::EpochLifecycleManager mgr(con);
    auth::TrustedKeyRegistry reg;
    auth::ReplayNonceRegistry replay;

    auto op = register_signer("k-op", "alice", auth::KeyRole::OPERATOR, auth::SignatureAlgorithm::ED25519, reg);
    auto sys = register_signer("k-sys", "bob", auth::KeyRole::SYSTEM, auth::SignatureAlgorithm::SECP256K1_ECDSA_SHA256, reg);
    auto val = register_signer("k-val", "carol", auth::KeyRole::VALIDATOR, auth::SignatureAlgorithm::ED25519, reg);
    auto rec1 = register_signer("k-rec1", "rec-one", auth::KeyRole::RECOVERY_AUTHORITY, auth::SignatureAlgorithm::ED25519, reg);
    auto rec2 = register_signer("k-rec2", "rec-two", auth::KeyRole::RECOVERY_AUTHORITY, auth::SignatureAlgorithm::SECP256K1_ECDSA_SHA256, reg);

    // 1. Valid transition in Epoch 1 checks actual epoch_id, policy_digest, and transition_context on ledger.
    auto env1 = make_env(con, "ANCHOR_STATE", 1, 500, "e1-op-1", "epoch-1-commit", 0, 1);
    auto out1 = mgr.execute_governed_operation(
        healthy_telemetry(), env1, kPayload,
        {make_approval(op, env1), make_approval(sys, env1), make_approval(val, env1)},
        {1, 1, 1}, reg, replay, "epoch-1-commit"
    );
    ASSERT_TRUE(out1.accepted);
    ASSERT_EQ(mgr.accepted_ledger().size(), 1u);
    const auto le1 = mgr.accepted_ledger().get_latest_entry();
    EXPECT_EQ(le1.epoch_id, 1u);
    EXPECT_EQ(le1.policy_digest, con.policy_digest());
    EXPECT_EQ(le1.transition_context, "epoch-1-commit");

    // 2. Governed renewal from epoch 1 -> epoch 2
    auto env_ren = make_env(con, "RENEW_AUTHORIZATION_EPOCH", 1, 500, "e1-renew", "governed-epoch-renewal", 200, 2);
    auto out_ren = mgr.renew_epoch(
        healthy_telemetry(), env_ren, kPayload,
        {make_approval(op, env_ren), make_approval(sys, env_ren), make_approval(val, env_ren)},
        reg, replay, 200
    );
    ASSERT_TRUE(out_ren.accepted);
    EXPECT_EQ(mgr.active_epoch_id(), 2u);
    EXPECT_EQ(mgr.epochs().at(1).status, protocol::EpochLifecycleStatus::RENEWED);
    EXPECT_EQ(mgr.epochs().at(2).status, protocol::EpochLifecycleStatus::ACTIVE);

    // 3. Cross-epoch pooling rejection: earlier-epoch approval (claimed epoch 1) mixed with epoch 2 MUST FAIL
    //    and be recorded in separated rejection evidence + tombstone when signed authentically.
    const size_t accepted_before = mgr.accepted_ledger().size();
    auto env_pool = make_env(con, "ANCHOR_STATE", 2, 500, "e2-pool", "governed-operation", 0, 2);
    auto out_pool = mgr.execute_governed_operation(
        healthy_telemetry(), env_pool, kPayload,
        {make_approval(op, env_pool), make_approval(sys, env_pool), make_approval(val, env_pool)},
        {1, 2, 2}, reg, replay
    );
    EXPECT_TRUE(!out_pool.accepted);
    EXPECT_EQ(mgr.accepted_ledger().size(), accepted_before);
    EXPECT_TRUE(!mgr.rejection_evidence().empty());
    EXPECT_TRUE(mgr.is_approval_tombstoned(env_pool.envelope_digest()));

    // Attempting to resurrect the previously rejected envelope digest also fails even with valid epochs!
    auto out_resurrect = mgr.execute_governed_operation(
        healthy_telemetry(), env_pool, kPayload,
        {make_approval(op, env_pool), make_approval(sys, env_pool), make_approval(val, env_pool)},
        {2, 2, 2}, reg, replay
    );
    EXPECT_TRUE(!out_resurrect.accepted);

    // 4. Epoch expiry blocks operations past expires_tick (1 + 200 = 201), and requires governed recovery.
    mgr.advance_tick(250);
    EXPECT_EQ(mgr.epochs().at(2).status, protocol::EpochLifecycleStatus::EXPIRED);
    auto env_exp = make_env(con, "ANCHOR_STATE", 2, 500, "e2-after-exp", "governed-operation", 0, 2);
    auto out_exp = mgr.execute_governed_operation(
        healthy_telemetry(), env_exp, kPayload,
        {make_approval(op, env_exp), make_approval(sys, env_exp), make_approval(val, env_exp)},
        {2, 2, 2}, reg, replay
    );
    EXPECT_TRUE(!out_exp.accepted);

    // Recovery cannot bypass cryptographic authorization (1 non-recovery signer fails).
    auto env_bad_rec = make_env(con, "GOVERNED_EPOCH_RECOVERY", 2, 500, "e2-bad-rec", "governed-recovery-local-only", 500, 3);
    auto out_bad_rec = mgr.recover_governed(
        healthy_telemetry(), env_bad_rec, kPayload,
        {make_approval(op, env_bad_rec), make_approval(rec1, env_bad_rec)},
        reg, replay, 500
    );
    EXPECT_TRUE(!out_bad_rec.accepted);

    // Proper governed recovery with 2 distinct RECOVERY_AUTHORITY signers (policy-enforced threshold) succeeds locally,
    // NEVER claims Bitcoin consensus restoration.
    auto env_rec = make_env(con, "GOVERNED_EPOCH_RECOVERY", 2, 500, "e2-good-rec", "governed-recovery-local-only", 500, 3);
    auto out_rec = mgr.recover_governed(
        healthy_telemetry(), env_rec, kPayload,
        {make_approval(rec1, env_rec), make_approval(rec2, env_rec)},
        reg, replay, 500
    );
    ASSERT_TRUE(out_rec.accepted);
    EXPECT_TRUE(out_rec.local_recovery_valid);
    EXPECT_TRUE(!out_rec.bitcoin_consensus_restored);
    EXPECT_EQ(mgr.active_epoch_id(), 3u);
    EXPECT_EQ(mgr.accepted_ledger().get_latest_entry().transition_context, "governed-recovery-local-only");
}

TEST(V39EpochRecoveryTest, ReorgPreservesRevocationsAndTombstonesWhileReconcilingOrphans) {
    governance::GovernanceConstitution con;
    protocol::EpochLifecycleManager mgr(con);
    auth::TrustedKeyRegistry reg;
    auth::ReplayNonceRegistry replay;

    auto op = register_signer("k-op", "alice", auth::KeyRole::OPERATOR, auth::SignatureAlgorithm::ED25519, reg);
    auto sys = register_signer("k-sys", "bob", auth::KeyRole::SYSTEM, auth::SignatureAlgorithm::ED25519, reg);
    auto val = register_signer("k-val", "carol", auth::KeyRole::VALIDATOR, auth::SignatureAlgorithm::ED25519, reg);

    // Reject a bad envelope (quorum failure) first, then revoke k-val and ensure revoked key usage creates permanent tombstone.
    auto env_unauth = make_env(con, "ANCHOR_STATE", 1, 500, "rej-unauth-no-poison", "governed-operation", 0, 1);
    auto rej_unauth = mgr.execute_governed_operation(
        healthy_telemetry(), env_unauth, kPayload, {}, {}, reg, replay
    );
    EXPECT_TRUE(!rej_unauth.accepted);
    EXPECT_TRUE(!mgr.is_approval_tombstoned(env_unauth.envelope_digest()));

    auto rev = mgr.revoke_authority_internal(1, "k-val", "Compromised validator key", &reg);
    ASSERT_TRUE(rev.accepted);
    ASSERT_TRUE(mgr.is_key_permanently_revoked("k-val"));
    ASSERT_TRUE(mgr.is_epoch_revoked(1));

    // Authentic attempt in revoked epoch creates durable tombstone
    auto env_bad = make_env(con, "ANCHOR_STATE", 1, 500, "rej-before-reorg", "governed-operation", 0, 1);
    auto rej = mgr.execute_governed_operation(
        healthy_telemetry(), env_bad, kPayload, {make_approval(op, env_bad)}, {1}, reg, replay
    );
    EXPECT_TRUE(!rej.accepted);
    const std::string tomb = env_bad.envelope_digest();
    ASSERT_TRUE(mgr.is_approval_tombstoned(tomb));

    // Attach external checkpoint and trigger a Bitcoin chain reorg.
    dual_clock::CheckpointStateMachine sm(2);
    const std::string cpid = sm.begin_provisional(10, 1);
    ASSERT_TRUE(sm.commit_locally(cpid, 10, 1, "0x" + std::string(64, 'a'), "0x" + std::string(64, 'b')));
    dual_clock::ExternalBlockObservation blk1_a;
    blk1_a.height = 1;
    blk1_a.block_hash = std::string(64, '1');
    blk1_a.prev_block_hash = std::string(64, '0');
    blk1_a.chainwork = std::string(64, '2');
    blk1_a.confirmations = 1;
    blk1_a.chain_name = "regtest";
    blk1_a.connected = true;
    ASSERT_TRUE(sm.observe_external(cpid, blk1_a));

    std::map<uint64_t, dual_clock::ExternalBlockObservation> competing_chain;
    dual_clock::ExternalBlockObservation blk1_b;
    blk1_b.height = 1;
    blk1_b.block_hash = std::string(64, '9');
    blk1_b.prev_block_hash = std::string(64, '0');
    blk1_b.chainwork = std::string(64, '4');
    blk1_b.confirmations = 1;
    blk1_b.chain_name = "regtest";
    blk1_b.connected = true;
    competing_chain[1] = blk1_b;

    auto reorg_out = mgr.reconcile_external_reorg(sm, 1, competing_chain, "Reorg orphaned block 1-A");
    ASSERT_TRUE(reorg_out.accepted);
    EXPECT_TRUE(reorg_out.local_recovery_valid);
    EXPECT_TRUE(!reorg_out.bitcoin_consensus_restored);

    // Checkpoint was rolled back to LOCALLY_COMMITTED for re-anchoring, NOT settled.
    auto cp = sm.get_checkpoint(cpid);
    ASSERT_TRUE(cp.has_value());
    EXPECT_EQ(cp->state, dual_clock::CheckpointState::LOCALLY_COMMITTED);
    EXPECT_TRUE(!cp->on_chain_settled);

    // Critical invariant: reorg MUST NOT restore revoked key/epoch or clear rejected approval tombstone!
    EXPECT_TRUE(mgr.is_key_permanently_revoked("k-val"));
    EXPECT_TRUE(mgr.is_epoch_revoked(1));
    EXPECT_TRUE(mgr.is_approval_tombstoned(tomb));

    auto env_retry = make_env(con, "ANCHOR_STATE", 1, 500, "retry-after-reorg", "governed-operation", 0, 1);
    auto retry_out = mgr.execute_governed_operation(
        healthy_telemetry(), env_retry, kPayload,
        {make_approval(op, env_retry), make_approval(sys, env_retry), make_approval(val, env_retry)},
        {1, 1, 1}, reg, replay
    );
    EXPECT_TRUE(!retry_out.accepted);
}

TEST(V39EpochRecoveryTest, DurablePersistenceCrashPartialTailCorruptRootDuplicateAndStaleSnapshot) {
    TempDir dir("ailee_39e_test");
    governance::GovernanceConstitution con;
    auth::TrustedKeyRegistry reg;
    auth::ReplayNonceRegistry replay;

    auto op = register_signer("k-op", "alice", auth::KeyRole::OPERATOR, auth::SignatureAlgorithm::ED25519, reg);
    auto sys = register_signer("k-sys", "bob", auth::KeyRole::SYSTEM, auth::SignatureAlgorithm::ED25519, reg);
    auto val = register_signer("k-val", "carol", auth::KeyRole::VALIDATOR, auth::SignatureAlgorithm::ED25519, reg);

    std::string expected_state_root;
    {
        protocol::EpochLifecycleManager mgr(con, dir.path.string());

        // Commit tx1, save snapshot (so snapshot is at seq 1 -> intentionally STALE relative to WAL later!)
        auto env1 = make_env(con, "ANCHOR_STATE", 1, 500, "dur-1", "governed-operation", 0, 1);
        ASSERT_TRUE(mgr.execute_governed_operation(
            healthy_telemetry(), env1, kPayload,
            {make_approval(op, env1), make_approval(sys, env1), make_approval(val, env1)},
            {1, 1, 1}, reg, replay
        ).accepted);
        ASSERT_TRUE(mgr.save_snapshot_atomic());

        // Renew to epoch 2 and revoke k-val AFTER snapshot (written ONLY to WAL, simulating crash before next snapshot!)
        auto env_ren = make_env(con, "RENEW_AUTHORIZATION_EPOCH", 1, 500, "dur-ren", "governed-epoch-renewal", 500, 2);
        ASSERT_TRUE(mgr.renew_epoch(
            healthy_telemetry(), env_ren, kPayload,
            {make_approval(op, env_ren), make_approval(sys, env_ren), make_approval(val, env_ren)},
            reg, replay, 500
        ).accepted);
        ASSERT_TRUE(mgr.revoke_authority_internal(1, "k-val", "Post-snapshot compromise", &reg).accepted);
        expected_state_root = mgr.compute_state_root();
    }

    // Inject crash interruption: partial truncated JSON line at EOF of accepted_journal.jsonl
    {
        std::ofstream wf(dir.path / "accepted_journal.jsonl", std::ios::app);
        wf << "{\"seq\":99,\"event_type\":\"AUTHORIZED_TRANSITION\",\"payload\":{\"truncated\":";
    }

    {
        protocol::EpochLifecycleManager recovered(con, dir.path.string());
        auth::TrustedKeyRegistry reg2;
        auth::ReplayNonceRegistry replay2;
        register_signer("k-op", "alice", auth::KeyRole::OPERATOR, auth::SignatureAlgorithm::ED25519, reg2);
        register_signer("k-sys", "bob", auth::KeyRole::SYSTEM, auth::SignatureAlgorithm::ED25519, reg2);
        register_signer("k-val", "carol", auth::KeyRole::VALIDATOR, auth::SignatureAlgorithm::ED25519, reg2);

        const auto rep = recovered.recover_from_persistence(&reg2, &replay2, false);
        ASSERT_TRUE(rep.ok);
        EXPECT_TRUE(rep.snapshot_loaded);
        EXPECT_TRUE(rep.stale_snapshot_detected);
        EXPECT_TRUE(rep.partial_journal_tail_discarded);
        EXPECT_EQ(rep.ignored_duplicate_records, 1u);
        EXPECT_EQ(recovered.active_epoch_id(), 2u);
        EXPECT_TRUE(recovered.is_key_permanently_revoked("k-val"));
        EXPECT_EQ(recovered.compute_state_root(), expected_state_root);
        EXPECT_TRUE(recovered.accepted_ledger().verify_chain());
        EXPECT_TRUE(replay2.has_seen(con.rules().runtime_network_id, 1, "operator:alice", "dur-1"));
        EXPECT_TRUE(replay2.has_seen(con.rules().runtime_network_id, 1, "operator:alice", "dur-ren"));
        EXPECT_TRUE(reg2.bootstrap_sealed());

        const auto rollback_rep = recovered.recover_from_persistence(nullptr, nullptr, true);
        EXPECT_TRUE(!rollback_rep.ok);
        EXPECT_TRUE(rollback_rep.stale_snapshot_detected);
    }

    {
        std::ofstream sf(dir.path / "state.json", std::ios::app);
        sf << "TAMPERED";
        sf.close();

        protocol::EpochLifecycleManager strict_mgr(con, dir.path.string());
        const auto strict_rep = strict_mgr.recover_from_persistence(nullptr, nullptr, true);
        EXPECT_TRUE(!strict_rep.ok);
        EXPECT_TRUE(strict_rep.snapshot_root_corrupt);

        protocol::EpochLifecycleManager wal_mgr(con, dir.path.string());
        const auto wal_rep = wal_mgr.recover_from_persistence(nullptr, nullptr, false);
        ASSERT_TRUE(wal_rep.ok);
        EXPECT_TRUE(wal_rep.snapshot_root_corrupt);
        EXPECT_EQ(wal_mgr.active_epoch_id(), 2u);
        EXPECT_EQ(wal_mgr.compute_state_root(), expected_state_root);
    }

    {
        std::ifstream in(dir.path / "accepted_journal.jsonl");
        std::string first_line;
        std::getline(in, first_line);
        std::string content((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        in.close();

        std::ofstream out(dir.path / "accepted_journal.jsonl", std::ios::trunc);
        out << "{\"seq\":1,\"event_type\":\"TAMPERED_MID_FILE\",\"event_digest\":\"0x1\",\"record_digest\":\"0xbad\",\"payload\":{}}\n";
        out << content;
        out.close();

        protocol::EpochLifecycleManager fail_mgr(con, dir.path.string());
        const auto fail_rep = fail_mgr.recover_from_persistence(nullptr, nullptr, false);
        EXPECT_TRUE(!fail_rep.ok);
    }
}

TEST(V39EpochRecoveryTest, Phase39INonPoisoningParameterBindingPolicyQuorumAndAtomicWalFailure) {
    TempDir dir("ailee_39i_wal_atomicity");
    governance::GovernanceConstitution con;
    protocol::EpochLifecycleManager mgr(con, dir.path.string());
    auth::TrustedKeyRegistry reg;
    auth::ReplayNonceRegistry replay;

    auto op = register_signer("k-op", "alice", auth::KeyRole::OPERATOR, auth::SignatureAlgorithm::ED25519, reg);
    auto sys = register_signer("k-sys", "bob", auth::KeyRole::SYSTEM, auth::SignatureAlgorithm::SECP256K1_ECDSA_SHA256, reg);
    auto val = register_signer("k-val", "carol", auth::KeyRole::VALIDATOR, auth::SignatureAlgorithm::ED25519, reg);
    auto rec1 = register_signer("k-rec1", "rec-one", auth::KeyRole::RECOVERY_AUTHORITY, auth::SignatureAlgorithm::ED25519, reg);
    auto rec2 = register_signer("k-rec2", "rec-two", auth::KeyRole::RECOVERY_AUTHORITY, auth::SignatureAlgorithm::SECP256K1_ECDSA_SHA256, reg);

    // 1. Unauthenticated rejection MUST NOT pre-poison valid envelope digest
    auto env_target = make_env(con, "ANCHOR_STATE", 1, 500, "non-poison-1", "commit-target", 0, 1);
    auto unauth_attempt = mgr.execute_governed_operation(
        healthy_telemetry(), env_target, kPayload, {}, {}, reg, replay, "commit-target"
    );
    EXPECT_TRUE(!unauth_attempt.accepted);
    EXPECT_TRUE(!mgr.is_approval_tombstoned(env_target.envelope_digest()));

    // Subsequent valid quorum for the IDENTICAL envelope succeeds
    auto auth_ok = mgr.execute_governed_operation(
        healthy_telemetry(), env_target, kPayload,
        {make_approval(op, env_target), make_approval(sys, env_target), make_approval(val, env_target)},
        {1, 1, 1}, reg, replay, "commit-target"
    );
    EXPECT_TRUE(auth_ok.accepted);

    // 2. Unbound transition parameter / tampered duration fails cleanly without consuming nonce
    auto env_tamper = make_env(con, "RENEW_AUTHORIZATION_EPOCH", 1, 500, "unbound-dur-1", "governed-epoch-renewal", 200, 2);
    auto bad_dur = mgr.renew_epoch(
        healthy_telemetry(), env_tamper, kPayload,
        {make_approval(op, env_tamper), make_approval(sys, env_tamper), make_approval(val, env_tamper)},
        reg, replay, 999
    );
    EXPECT_TRUE(!bad_dur.accepted);
    EXPECT_TRUE(!replay.has_seen(con.rules().runtime_network_id, 1, "operator:alice", "unbound-dur-1"));

    // Out-of-bounds duration also fails even if digest matches
    auto env_oob = make_env(con, "RENEW_AUTHORIZATION_EPOCH", 1, 500, "oob-dur-1", "governed-epoch-renewal", 0, 2);
    auto oob_res = mgr.renew_epoch(
        healthy_telemetry(), env_oob, kPayload,
        {make_approval(op, env_oob), make_approval(sys, env_oob), make_approval(val, env_oob)},
        reg, replay, 0
    );
    EXPECT_TRUE(!oob_res.accepted);

    // 3. Injected WAL write failure aborts atomically without committing ledger or consuming nonce
    auto env_wal = make_env(con, "ANCHOR_STATE", 1, 500, "wal-fail-nonce", "wal-commit", 0, 1);
    const size_t entries_before = mgr.accepted_ledger().size();
    const std::string root_before = mgr.compute_state_root();
    mgr.inject_write_failure_for_test(true, false);
    auto fail_wal = mgr.execute_governed_operation(
        healthy_telemetry(), env_wal, kPayload,
        {make_approval(op, env_wal), make_approval(sys, env_wal), make_approval(val, env_wal)},
        {1, 1, 1}, reg, replay, "wal-commit"
    );
    EXPECT_TRUE(!fail_wal.accepted);
    EXPECT_TRUE(fail_wal.durable_write_failed);
    EXPECT_EQ(mgr.accepted_ledger().size(), entries_before);
    EXPECT_EQ(mgr.compute_state_root(), root_before);
    EXPECT_TRUE(!replay.has_seen(con.rules().runtime_network_id, 1, "operator:alice", "wal-fail-nonce"));

    // Once I/O recovers, exact same envelope + nonce succeeds
    mgr.inject_write_failure_for_test(false, false);
    auto retry_wal = mgr.execute_governed_operation(
        healthy_telemetry(), env_wal, kPayload,
        {make_approval(op, env_wal), make_approval(sys, env_wal), make_approval(val, env_wal)},
        {1, 1, 1}, reg, replay, "wal-commit"
    );
    EXPECT_TRUE(retry_wal.accepted);
    EXPECT_EQ(mgr.accepted_ledger().size(), entries_before + 1);

    // 4. Policy-enforced recovery quorum (1 recovery key fails; 2 RECOVERY_AUTHORITY keys succeed)
    mgr.advance_tick(20000);
    auto env_1rec = make_env(con, "GOVERNED_EPOCH_RECOVERY", 1, 25000, "rec-single", "governed-recovery-local-only", 500, 2);
    auto res_1rec = mgr.recover_governed(
        healthy_telemetry(), env_1rec, kPayload, {make_approval(rec1, env_1rec)}, reg, replay, 500
    );
    EXPECT_TRUE(!res_1rec.accepted);

    auto env_2rec = make_env(con, "GOVERNED_EPOCH_RECOVERY", 1, 25000, "rec-two", "governed-recovery-local-only", 500, 2);
    auto res_2rec = mgr.recover_governed(
        healthy_telemetry(), env_2rec, kPayload,
        {make_approval(rec1, env_2rec), make_approval(rec2, env_2rec)}, reg, replay, 500
    );
    EXPECT_TRUE(res_2rec.accepted);
    EXPECT_TRUE(!res_2rec.bitcoin_consensus_restored);
}
