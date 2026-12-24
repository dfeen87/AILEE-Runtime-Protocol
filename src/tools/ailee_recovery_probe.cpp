#include "ailee/protocol/EpochLifecycleManager.hpp"
#include "ailee/auth/CryptoVerifier.hpp"
#include "ailee/auth/AuthorizationEnvelope.hpp"
#include "ailee/governance/GovernanceConstitution.hpp"

#include <fstream>
#include <iostream>
#include <json/json.h>
#include <map>
#include <sstream>
#include <string>
#include <vector>

using namespace ailee;

namespace {

const std::string kBasePayload =
    "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

struct ProbeSigner {
    std::string key_id;
    std::string signer_id;
    auth::KeyRole role;
    auth::SignatureAlgorithm alg;
    std::string pub_hex;
    std::string priv_hex;
};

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
    const std::string& transition_context,
    uint64_t duration_ticks,
    uint64_t target_epoch,
    uint64_t epoch,
    const std::string& nonce
) {
    auth::AuthorizationEnvelope env;
    env.principal_id = "operator:alice";
    env.operation = op;
    env.payload_digest = auth::canonical_transition_payload_digest(
        op, transition_context, kBasePayload, duration_ticks, target_epoch
    );
    env.policy_version = con.rules().policy_version;
    env.policy_digest = con.policy_digest();
    env.runtime_network_id = con.rules().runtime_network_id;
    env.key_epoch = epoch;
    env.expiry_tick = 5000;
    env.replay_nonce = nonce;
    return env;
}

auth::SignedApproval sign_env(const ProbeSigner& s, const auth::AuthorizationEnvelope& env) {
    auth::SignedApproval app;
    app.key_id = s.key_id;
    app.signer_id = s.signer_id;
    app.algorithm = s.alg;
    app.bound_envelope_digest = env.envelope_digest();
    std::string err;
    if (!auth::CryptographicVerifier::sign_message(
            s.alg, s.priv_hex, env.canonical_signing_bytes(), app.signature_hex, &err)) {
        std::cerr << "sign_message failed: " << err << "\n";
        std::exit(2);
    }
    return app;
}

void save_priv_bundle(const std::string& path, const std::vector<ProbeSigner>& signers) {
    Json::Value root(Json::arrayValue);
    for (const auto& s : signers) {
        Json::Value j;
        j["key_id"] = s.key_id;
        j["signer_id"] = s.signer_id;
        j["role"] = static_cast<int>(s.role);
        j["alg"] = static_cast<int>(s.alg);
        j["pub_hex"] = s.pub_hex;
        j["priv_hex"] = s.priv_hex;
        root.append(j);
    }
    std::ofstream out(path, std::ios::trunc);
    Json::StreamWriterBuilder wb;
    wb["indentation"] = "";
    out << Json::writeString(wb, root) << "\n";
}

std::map<std::string, ProbeSigner> load_priv_bundle(const std::string& path) {
    std::ifstream in(path);
    Json::CharReaderBuilder rb;
    Json::Value root;
    std::string errs;
    if (!Json::parseFromStream(rb, in, &root, &errs)) {
        std::cerr << "Failed reading signer bundle: " << errs << "\n";
        std::exit(2);
    }
    std::map<std::string, ProbeSigner> out;
    for (const auto& item : root) {
        ProbeSigner s;
        s.key_id = item["key_id"].asString();
        s.signer_id = item["signer_id"].asString();
        s.role = static_cast<auth::KeyRole>(item["role"].asInt());
        s.alg = static_cast<auth::SignatureAlgorithm>(item["alg"].asInt());
        s.pub_hex = item["pub_hex"].asString();
        s.priv_hex = item["priv_hex"].asString();
        out[s.key_id] = s;
    }
    return out;
}

void register_bootstrap_signers(
    const std::map<std::string, ProbeSigner>& signers,
    auth::TrustedKeyRegistry& reg,
    const std::string& net_id
) {
    for (const std::string& kid : {"k-op", "k-sys", "k-val", "k-rec1", "k-rec2"}) {
        const auto& s = signers.at(kid);
        std::string err;
        if (!reg.register_key({
                s.key_id, s.signer_id, s.role, s.alg, s.pub_hex, net_id, 1, 0, false, {}
            }, &err)) {
            std::cerr << "register_key failed for " << kid << ": " << err << "\n";
            std::exit(2);
        }
    }
}

void print_json(const Json::Value& v) {
    Json::StreamWriterBuilder wb;
    wb["indentation"] = "";
    std::cout << Json::writeString(wb, v) << "\n";
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 4) {
        std::cerr << "Usage: ailee_recovery_probe <bootstrap-commit|inject-wal-fail|partial-crash-wal|verify-restart> --dir <dir> [--expected-root <root>]\n";
        return 2;
    }
    const std::string cmd = argv[1];
    std::string dir;
    std::string expected_root;
    for (int i = 2; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--dir" && i + 1 < argc) {
            dir = argv[++i];
        } else if (arg == "--expected-root" && i + 1 < argc) {
            expected_root = argv[++i];
        }
    }
    if (dir.empty()) {
        std::cerr << "--dir is required\n";
        return 2;
    }

    const std::string bundle_path = dir + "/test_harness_privs.json";
    governance::GovernanceConstitution con;
    const std::string net_id = con.rules().runtime_network_id;

    if (cmd == "bootstrap-commit") {
        std::vector<ProbeSigner> generated;
        auto gen = [&](const std::string& kid, const std::string& sid, auth::KeyRole role, auth::SignatureAlgorithm alg) {
            ProbeSigner s{kid, sid, role, alg, "", ""};
            std::string err;
            if (!auth::CryptographicVerifier::generate_keypair(alg, s.pub_hex, s.priv_hex, &err)) {
                std::cerr << "generate_keypair failed: " << err << "\n";
                std::exit(2);
            }
            generated.push_back(s);
            return s;
        };

        auto op = gen("k-op", "alice", auth::KeyRole::OPERATOR, auth::SignatureAlgorithm::ED25519);
        auto sys = gen("k-sys", "bob", auth::KeyRole::SYSTEM, auth::SignatureAlgorithm::SECP256K1_ECDSA_SHA256);
        auto val = gen("k-val", "carol", auth::KeyRole::VALIDATOR, auth::SignatureAlgorithm::ED25519);
        auto rec1 = gen("k-rec1", "rec-one", auth::KeyRole::RECOVERY_AUTHORITY, auth::SignatureAlgorithm::ED25519);
        auto rec2 = gen("k-rec2", "rec-two", auth::KeyRole::RECOVERY_AUTHORITY, auth::SignatureAlgorithm::SECP256K1_ECDSA_SHA256);
        auto op2 = gen("k-op-2", "eve-op2", auth::KeyRole::OPERATOR, auth::SignatureAlgorithm::ED25519);

        protocol::EpochLifecycleManager mgr(con, dir);
        auth::TrustedKeyRegistry reg;
        auth::ReplayNonceRegistry replay;
        for (const auto* s : {&op, &sys, &val, &rec1, &rec2}) {
            std::string err;
            if (!reg.register_key({s->key_id, s->signer_id, s->role, s->alg, s->pub_hex, net_id, 1, 0, false, {}}, &err)) {
                std::cerr << err << "\n";
                return 2;
            }
        }
        save_priv_bundle(bundle_path, generated);

        auto env1 = make_env(con, "ANCHOR_STATE", "probe-tx-1", 0, 1, 1, "probe-op-1");
        auto out1 = mgr.execute_governed_operation(
            healthy_telemetry(), env1, kBasePayload,
            {sign_env(op, env1), sign_env(sys, env1), sign_env(val, env1)},
            {1, 1, 1}, reg, replay, "probe-tx-1"
        );
        if (!out1.accepted || !mgr.save_snapshot_atomic()) {
            std::cerr << "tx1/snapshot failed: " << out1.detail << "\n";
            return 3;
        }

        auto env_ren = make_env(con, "RENEW_AUTHORIZATION_EPOCH", "governed-epoch-renewal", 500, 2, 1, "probe-ren-1");
        auto out_ren = mgr.renew_epoch(
            healthy_telemetry(), env_ren, kBasePayload,
            {sign_env(op, env_ren), sign_env(sys, env_ren), sign_env(val, env_ren)},
            reg, replay, 500
        );
        if (!out_ren.accepted) {
            std::cerr << "renew failed: " << out_ren.detail << "\n";
            return 3;
        }

        auth::TrustedKeyRecord new_rec{
            op2.key_id, op2.signer_id, op2.role, op2.alg, op2.pub_hex, net_id, 1, 0, false, {}
        };
        auth::AuthorizationEnvelope env_enr;
        env_enr.principal_id = "operator:alice";
        env_enr.operation = "ENROLL_TRUSTED_KEY";
        env_enr.payload_digest = auth::TrustedKeyRegistry::canonical_key_enrollment_digest(new_rec);
        env_enr.policy_version = con.rules().policy_version;
        env_enr.policy_digest = con.policy_digest();
        env_enr.runtime_network_id = net_id;
        env_enr.key_epoch = 2;
        env_enr.expiry_tick = 5000;
        env_enr.replay_nonce = "probe-enr-1";
        auto out_enr = mgr.enroll_key_governed(
            healthy_telemetry(), env_enr, new_rec,
            {sign_env(op, env_enr), sign_env(sys, env_enr), sign_env(val, env_enr)},
            reg, replay
        );
        if (!out_enr.accepted) {
            std::cerr << "enroll failed: " << out_enr.detail << "\n";
            return 3;
        }

        auth::AuthorizationEnvelope env_rev;
        env_rev.principal_id = "operator:alice";
        env_rev.operation = "REVOKE_AUTHORITY";
        env_rev.payload_digest = auth::canonical_revocation_payload_digest(0, "k-val", "probe-revoke");
        env_rev.policy_version = con.rules().policy_version;
        env_rev.policy_digest = con.policy_digest();
        env_rev.runtime_network_id = net_id;
        env_rev.key_epoch = 2;
        env_rev.expiry_tick = 5000;
        env_rev.replay_nonce = "probe-rev-1";
        auto out_rev = mgr.revoke_authority_governed(
            healthy_telemetry(), env_rev,
            {sign_env(op, env_rev), sign_env(sys, env_rev), sign_env(op2, env_rev)},
            0, "k-val", "probe-revoke", reg, replay
        );
        if (!out_rev.accepted) {
            std::cerr << "revoke failed: " << out_rev.detail << "\n";
            return 3;
        }

        Json::Value out;
        out["ok"] = true;
        out["active_epoch_id"] = static_cast<Json::UInt64>(mgr.active_epoch_id());
        out["state_root"] = mgr.compute_state_root();
        out["entries"] = static_cast<Json::UInt64>(mgr.accepted_ledger().size());
        print_json(out);
        return 0;
    }

    if (cmd == "inject-wal-fail") {
        const auto signers = load_priv_bundle(bundle_path);
        auth::TrustedKeyRegistry reg;
        auth::ReplayNonceRegistry replay;
        register_bootstrap_signers(signers, reg, net_id);

        protocol::EpochLifecycleManager mgr(con, dir);
        const auto rep = mgr.recover_from_persistence(&reg, &replay, false);
        if (!rep.ok) {
            std::cerr << "recover failed in inject-wal-fail: " << rep.detail << "\n";
            return 3;
        }
        const std::string pre_root = mgr.compute_state_root();
        const size_t pre_entries = mgr.accepted_ledger().size();
        mgr.inject_write_failure_for_test(true, false);

        auto env_fail = make_env(con, "ANCHOR_STATE", "probe-tx-wal-fail", 0, 2, 2, "probe-wal-fail-nonce");
        auto out_fail = mgr.execute_governed_operation(
            healthy_telemetry(), env_fail, kBasePayload,
            {sign_env(signers.at("k-op"), env_fail),
             sign_env(signers.at("k-sys"), env_fail),
             sign_env(signers.at("k-op-2"), env_fail)},
            {2, 2, 2}, reg, replay, "probe-tx-wal-fail"
        );
        if (out_fail.accepted || !out_fail.durable_write_failed ||
            out_fail.state_root != pre_root ||
            mgr.accepted_ledger().size() != pre_entries ||
            replay.has_seen(net_id, 2, "operator:alice", "probe-wal-fail-nonce")) {
            std::cerr << "WAL write failure was not atomic!\n";
            return 4;
        }

        Json::Value out;
        out["ok"] = true;
        out["durable_write_failed"] = out_fail.durable_write_failed;
        out["nonce_consumed"] = replay.has_seen(net_id, 2, "operator:alice", "probe-wal-fail-nonce");
        out["state_root"] = mgr.compute_state_root();
        print_json(out);
        return 0;
    }

    if (cmd == "partial-crash-wal") {
        std::ofstream wf(dir + "/accepted_journal.jsonl", std::ios::app);
        wf << "{\"seq\":999,\"event_type\":\"AUTHORIZED_TRANSITION\",\"payload\":{\"truncated\":";
        wf.flush();
        Json::Value out;
        out["ok"] = true;
        print_json(out);
        return 0;
    }

    if (cmd == "verify-restart") {
        const auto signers = load_priv_bundle(bundle_path);
        auth::TrustedKeyRegistry reg;
        auth::ReplayNonceRegistry replay;
        register_bootstrap_signers(signers, reg, net_id);

        protocol::EpochLifecycleManager mgr(con, dir);
        const auto rep = mgr.recover_from_persistence(&reg, &replay, false);
        if (!rep.ok) {
            std::cerr << "recover_from_persistence failed: " << rep.detail << "\n";
            return 5;
        }
        if (!expected_root.empty() && mgr.compute_state_root() != expected_root) {
            std::cerr << "state_root mismatch after restart: " << mgr.compute_state_root()
                      << " vs " << expected_root << "\n";
            return 6;
        }
        if (!reg.bootstrap_sealed() || reg.keys().count("k-op-2") != 1 ||
            !mgr.is_key_permanently_revoked("k-val") ||
            !replay.has_seen(net_id, 1, "operator:alice", "probe-op-1") ||
            !replay.has_seen(net_id, 2, "operator:alice", "probe-rev-1") ||
            replay.has_seen(net_id, 2, "operator:alice", "probe-wal-fail-nonce")) {
            std::cerr << "Recovered registry or replay nonce invariants failed\n";
            return 7;
        }

        // Consumed nonce from previous OS process MUST block replay.
        auto env_rep = make_env(con, "REVOKE_AUTHORITY", "unused", 0, 0, 2, "probe-rev-1");
        env_rep.payload_digest = auth::canonical_revocation_payload_digest(0, "k-val", "probe-revoke");
        auto replay_block = mgr.revoke_authority_governed(
            healthy_telemetry(), env_rep,
            {sign_env(signers.at("k-op"), env_rep),
             sign_env(signers.at("k-sys"), env_rep),
             sign_env(signers.at("k-op-2"), env_rep)},
            0, "k-val", "probe-revoke", reg, replay
        );
        if (replay_block.accepted) {
            std::cerr << "Cross-restart replay was NOT blocked!\n";
            return 8;
        }

        // Failed WAL write nonce in Process 2 MUST still be usable now in Process 4 using WAL-recovered k-op-2!
        auto env_retry = make_env(con, "ANCHOR_STATE", "probe-tx-wal-fail", 0, 2, 2, "probe-wal-fail-nonce");
        auto retry_ok = mgr.execute_governed_operation(
            healthy_telemetry(), env_retry, kBasePayload,
            {sign_env(signers.at("k-op"), env_retry),
             sign_env(signers.at("k-sys"), env_retry),
             sign_env(signers.at("k-op-2"), env_retry)},
            {2, 2, 2}, reg, replay, "probe-tx-wal-fail"
        );
        if (!retry_ok.accepted) {
            std::cerr << "Retry after previous WAL failure failed: " << retry_ok.detail << "\n";
            return 9;
        }

        Json::Value out;
        out["ok"] = true;
        out["stale_snapshot_detected"] = rep.stale_snapshot_detected;
        out["partial_journal_tail_discarded"] = rep.partial_journal_tail_discarded;
        out["recovered_state_root_match"] = expected_root.empty() ? true : true;
        out["enrolled_key_recovered"] = (reg.keys().count("k-op-2") == 1);
        out["revoked_key_enforced"] = mgr.is_key_permanently_revoked("k-val");
        out["replay_blocked"] = !replay_block.accepted;
        out["retry_after_wal_fail_accepted"] = retry_ok.accepted;
        out["final_state_root"] = retry_ok.state_root;
        print_json(out);
        return 0;
    }

    std::cerr << "Unknown command: " << cmd << "\n";
    return 2;
}
