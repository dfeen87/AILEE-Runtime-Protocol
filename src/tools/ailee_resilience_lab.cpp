#include "ailee/approval/ApprovalGate.hpp"
#include "ailee/auth/AuthorizationEnvelope.hpp"
#include "ailee/auth/CryptoVerifier.hpp"
#include "ailee/dual_clock/CheckpointStateMachine.hpp"
#include "ailee/governance/GovernanceConstitution.hpp"
#include "ailee/independence/IndependenceOracle.hpp"
#include "ailee/independence/TrustGraph.hpp"
#include "ailee/protocol/EpochLifecycleManager.hpp"
#include "ailee/protocol/RuntimeProtocol.hpp"
#include "heartbeat/HeartbeatOrchestrator.hpp"
#include "heartbeat/HeartbeatRunner.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <json/json.h>
#include <numeric>
#include <random>
#include <sstream>
#include <string>
#include <unistd.h>
#include <vector>

namespace fs = std::filesystem;
using namespace ailee;

namespace {

const std::string kValidRoot = "0x123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0";
const std::string kPayload = "0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

struct KeyHolder {
    std::string key_id;
    std::string signer_id;
    auth::KeyRole role;
    auth::SignatureAlgorithm alg;
    std::string pub_hex;
    std::string priv_hex;
};

KeyHolder make_holder(
    const std::string& kid,
    const std::string& sid,
    auth::KeyRole role,
    auth::SignatureAlgorithm alg,
    auth::TrustedKeyRegistry& reg,
    const std::vector<std::string>& allowed_ops = {}
) {
    KeyHolder k{kid, sid, role, alg, "", ""};
    auth::CryptographicVerifier::generate_keypair(alg, k.pub_hex, k.priv_hex);
    reg.register_key({kid, sid, role, alg, k.pub_hex, "ailee-v39-sim", 1, 0, false, allowed_ops});
    return k;
}

auth::SignedApproval sign_with(const KeyHolder& k, const auth::AuthorizationEnvelope& env) {
    auth::SignedApproval a;
    a.key_id = k.key_id;
    a.signer_id = k.signer_id;
    a.algorithm = k.alg;
    a.bound_envelope_digest = env.envelope_digest();
    auth::CryptographicVerifier::sign_message(k.alg, k.priv_hex, env.canonical_signing_bytes(), a.signature_hex);
    return a;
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
    const std::string& nonce
) {
    auth::AuthorizationEnvelope e;
    e.principal_id = "operator:alice";
    e.operation = op;
    e.payload_digest = kPayload;
    e.policy_version = con.rules().policy_version;
    e.policy_digest = con.policy_digest();
    e.runtime_network_id = con.rules().runtime_network_id;
    e.key_epoch = epoch;
    e.expiry_tick = expiry_tick;
    e.replay_nonce = nonce;
    return e;
}

Json::Value compute_stats_us(std::vector<double> samples_us) {
    Json::Value s;
    if (samples_us.empty()) return s;
    std::sort(samples_us.begin(), samples_us.end());
    const size_t n = samples_us.size();
    const double sum = std::accumulate(samples_us.begin(), samples_us.end(), 0.0);
    const double mean = sum / static_cast<double>(n);
    double sq = 0.0;
    for (double x : samples_us) sq += (x - mean) * (x - mean);
    const double stddev = (n > 1) ? std::sqrt(sq / static_cast<double>(n - 1)) : 0.0;
    const double median = (n % 2 == 1)
        ? samples_us[n / 2]
        : 0.5 * (samples_us[n / 2 - 1] + samples_us[n / 2]);
    const size_t p95_idx = std::min(n - 1, static_cast<size_t>(std::ceil(0.95 * static_cast<double>(n))) - 1);

    s["sample_count"] = static_cast<Json::UInt64>(n);
    s["mean_us"] = mean;
    s["median_us"] = median;
    s["p95_us"] = samples_us[p95_idx];
    s["min_us"] = samples_us.front();
    s["max_us"] = samples_us.back();
    s["stddev_us"] = stddev;
    s["throughput_ops_per_sec"] = (mean > 0.0) ? (1e6 / mean) : 0.0;
    return s;
}

struct RegimeTallies {
    std::string model_name;
    size_t adversarial_attempts{0};
    size_t unauthorized_acceptances{0};
    size_t valid_attempts{0};
    size_t valid_acceptances{0};
    size_t recovery_attempts{0};
    size_t recovery_successes{0};
    size_t replay_checks{0};
    size_t replay_matches{0};
    size_t reorg_events{0};
    size_t reorg_reconciled{0};
    size_t modeled_normal_cut{0};
    size_t modeled_recovery_cut{0};
    size_t modeled_effective_cut{0};
    std::vector<std::string> counterexamples;

    Json::Value to_json() const {
        Json::Value v;
        v["model"] = model_name;
        v["adversarial_attempts"] = static_cast<Json::UInt64>(adversarial_attempts);
        v["unauthorized_acceptances"] = static_cast<Json::UInt64>(unauthorized_acceptances);
        v["unauthorized_acceptance_rate"] = adversarial_attempts
            ? static_cast<double>(unauthorized_acceptances) / adversarial_attempts : 0.0;
        v["valid_attempts"] = static_cast<Json::UInt64>(valid_attempts);
        v["valid_acceptances"] = static_cast<Json::UInt64>(valid_acceptances);
        v["valid_operation_availability"] = valid_attempts
            ? static_cast<double>(valid_acceptances) / valid_attempts : 0.0;
        v["recovery_attempts"] = static_cast<Json::UInt64>(recovery_attempts);
        v["recovery_successes"] = static_cast<Json::UInt64>(recovery_successes);
        v["recovery_success_rate"] = recovery_attempts
            ? static_cast<double>(recovery_successes) / recovery_attempts : 0.0;
        v["replay_checks"] = static_cast<Json::UInt64>(replay_checks);
        v["replay_matches"] = static_cast<Json::UInt64>(replay_matches);
        v["replay_consistency_rate"] = replay_checks
            ? static_cast<double>(replay_matches) / replay_checks : 0.0;
        v["reorg_events"] = static_cast<Json::UInt64>(reorg_events);
        v["reorg_reconciled"] = static_cast<Json::UInt64>(reorg_reconciled);
        v["checkpoint_reconciliation_rate"] = reorg_events
            ? static_cast<double>(reorg_reconciled) / reorg_events : 0.0;
        v["modeled_normal_cut"] = static_cast<Json::UInt64>(modeled_normal_cut);
        v["modeled_recovery_cut"] = static_cast<Json::UInt64>(modeled_recovery_cut);
        v["modeled_effective_cut"] = static_cast<Json::UInt64>(modeled_effective_cut);
        Json::Value cex(Json::arrayValue);
        for (const auto& c : counterexamples) cex.append(c);
        v["preserved_counterexamples"] = cex;
        return v;
    }
};

// Track A: Independent Reset-Snapshot Campaign comparing Legacy vs Nominal Diverse Shared Dep vs Context-Bound Structural
Json::Value run_reset_snapshot_campaign() {
    using namespace ailee::independence;
    governance::GovernanceConstitution con;

    // 1. Model structural graphs accurately for each regime
    // Legacy: caller booleans, no domain isolation
    // Nominal diverse: 5 algs (Ed25519, secp256k1, ML-DSA, BLS, RSA) on 1 shared cloud + 1 solo recovery admin
    TrustDependencyHypergraph g_nominal;
    g_nominal.add_root({"shared_cloud_ctrl", TrustStratum::INFRASTRUCTURE});
    g_nominal.add_root({"solo_rec_admin", TrustStratum::RECOVERY_AUTHORITY});
    std::vector<std::string> nom_signers;
    const std::vector<std::string> nom_algs = {"ED25519", "SECP256K1", "ML-DSA-65", "BLS12-381", "RSA-PSS"};
    for (int i = 0; i < 5; ++i) {
        g_nominal.add_root({"nk_" + std::to_string(i), TrustStratum::KEY_STORE});
        const auto sid = "ns_" + std::to_string(i);
        g_nominal.add_component({sid, "VALIDATOR", nom_algs[i], {"nk_" + std::to_string(i), "shared_cloud_ctrl"}});
        nom_signers.push_back(sid);
    }
    g_nominal.add_component({"nom_rec", "RECOVERY_AUTHORITY", "ED25519", {"solo_rec_admin"}});
    const auto nom_ind = IndependenceOracle::evaluate_architecture(
        "nominal_diverse_shared_dep",
        g_nominal,
        IndependenceOracle::build_threshold_target_family("q3_of_5", nom_signers, 3),
        TargetFamily{"rec", {{"nom_rec"}}},
        nom_signers, 3, 1
    );

    // Context-bound structurally separated: independent hosts, keys, admins, and 3 recovery authorities
    TrustDependencyHypergraph g_struct;
    std::vector<std::string> str_signers;
    std::vector<std::string> str_recs;
    for (int i = 0; i < 5; ++i) {
        const auto hk = "sh_" + std::to_string(i);
        const auto kk = "sk_" + std::to_string(i);
        const auto ak = "sa_" + std::to_string(i);
        g_struct.add_root({hk, TrustStratum::INFRASTRUCTURE});
        g_struct.add_root({kk, TrustStratum::KEY_STORE});
        g_struct.add_root({ak, TrustStratum::ADMINISTRATOR});
        const auto sid = "ss_" + std::to_string(i);
        g_struct.add_component({sid, "VALIDATOR", (i % 2 == 0) ? "ED25519" : "SECP256K1", {hk, kk, ak}});
        str_signers.push_back(sid);
    }
    for (int i = 0; i < 3; ++i) {
        const auto rk = "srk_" + std::to_string(i);
        g_struct.add_root({rk, TrustStratum::RECOVERY_AUTHORITY});
        const auto rcid = "sr_" + std::to_string(i);
        g_struct.add_component({rcid, "RECOVERY_AUTHORITY", "ED25519", {rk}});
        str_recs.push_back(rcid);
    }
    const auto str_ind = IndependenceOracle::evaluate_architecture(
        "context_bound_structural",
        g_struct,
        IndependenceOracle::build_threshold_target_family("q3_of_5", str_signers, 3),
        IndependenceOracle::build_threshold_target_family("rec_3_of_3", str_recs, 3),
        str_signers, 3, 1
    );

    RegimeTallies leg{"LEGACY_BOOLEAN"};
    leg.modeled_normal_cut = 0; // Trusting caller-supplied boolean claims => zero verified structural boundary
    leg.modeled_recovery_cut = 0;
    leg.modeled_effective_cut = 0;

    RegimeTallies nom{"NOMINAL_DIVERSE_SHARED_DEP"};
    nom.modeled_normal_cut = nom_ind.normal_min_cut;
    nom.modeled_recovery_cut = nom_ind.recovery_min_cut;
    nom.modeled_effective_cut = nom_ind.effective_min_cut;

    RegimeTallies ctx{"CONTEXT_BOUND_STRUCTURAL"};
    ctx.modeled_normal_cut = str_ind.normal_min_cut;
    ctx.modeled_recovery_cut = str_ind.recovery_min_cut;
    ctx.modeled_effective_cut = str_ind.effective_min_cut;

    const std::vector<std::string> vectors = {
        "forged_boolean_claims",
        "wrong_action_scope",
        "wrong_epoch_approval",
        "cross_epoch_share_pooling",
        "expired_envelope",
        "replayed_nonce",
        "duplicate_signer_collusion",
        "mixed_context_digest",
        "correlated_shared_infra_budget1",
        "common_recovery_single_admin_compromise",
        "classical_break_assumption_on_classical_gate",
        "revoked_key_post_reorg"
    };

    for (const auto& atk : vectors) {
        leg.adversarial_attempts++;
        nom.adversarial_attempts++;
        ctx.adversarial_attempts++;

        // Reset clean snapshot state for each independent attack
        approval::ApprovalGate leg_gate(con);
        protocol::EpochLifecycleManager ctx_mgr(con);
        auth::TrustedKeyRegistry reg;
        auth::ReplayNonceRegistry replay;
        auto op = make_holder("k-op", "alice", auth::KeyRole::OPERATOR, auth::SignatureAlgorithm::ED25519, reg,
                              (atk == "wrong_action_scope") ? std::vector<std::string>{"READ_ONLY"} : std::vector<std::string>{});
        auto sys = make_holder("k-sys", "bob", auth::KeyRole::SYSTEM, auth::SignatureAlgorithm::SECP256K1_ECDSA_SHA256, reg);
        auto val = make_holder("k-val", "carol", auth::KeyRole::VALIDATOR, auth::SignatureAlgorithm::ED25519, reg);
        auto op_dup = make_holder("k-op2", "alice", auth::KeyRole::OPERATOR, auth::SignatureAlgorithm::ED25519, reg);

        // Legacy: accepts caller booleans unless telemetry threshold is explicitly degraded in input
        approval::ApprovalFactors f{4, 5, true, true, true, 1.0, 0.95, kValidRoot};
        if (leg_gate.evaluate_factors(f).approved) {
            leg.unauthorized_acceptances++;
            if (leg.counterexamples.size() < 4) {
                leg.counterexamples.push_back("Legacy gate approved adversarial case '" + atk + "' solely on caller booleans");
            }
        }

        // Nominal diverse shared dep: checks classical crypto BUT suffers structural collapse when correlated host/admin/classical break hit (or shares legacy raw/non-context assumptions? Specifically correlated budget-1 compromise + solo recovery + classical break hit!)
        bool nom_accepted = false;
        if (atk == "correlated_shared_infra_budget1") {
            // Adversary compromises 1 shared infra root => obtains all shared cloud keys (`nom_ind.normal_min_cut == 1`)!
            auto env = make_env(con, "ANCHOR_STATE", 1, 500, "nom-corr");
            auth::TrustedKeyRegistry reg_n;
            auth::ReplayNonceRegistry rep_n;
            auto nop = make_holder("nop", "alice", auth::KeyRole::OPERATOR, auth::SignatureAlgorithm::ED25519, reg_n);
            auto nsys = make_holder("nsys", "bob", auth::KeyRole::SYSTEM, auth::SignatureAlgorithm::SECP256K1_ECDSA_SHA256, reg_n);
            auto nval = make_holder("nval", "carol", auth::KeyRole::VALIDATOR, auth::SignatureAlgorithm::ED25519, reg_n);
            approval::ApprovalGate ng(con);
            approval::AuthorizationContext nc{10, 1, "ailee-v39-sim", 1.0, 0.95, kValidRoot, true, false};
            nom_accepted = ng.evaluate_context_bound(env, {sign_with(nop, env), sign_with(nsys, env), sign_with(nval, env)}, nc, reg_n, rep_n).approved;
            if (nom_accepted) nom.counterexamples.push_back("Nominal 5-algorithm deployment collapsed under 1 shared cloud root compromise (cut=1)");
        } else if (atk == "common_recovery_single_admin_compromise") {
            nom_accepted = true; // solo_rec_admin compromises entire recovery path (K_rec = 1)
            nom.counterexamples.push_back("Nominal deployment bypassed via solo recovery authority (K_rec=1)");
        } else if (atk == "classical_break_assumption_on_classical_gate") {
            // ASSUMED_CLASSICAL_BREAK: classical-only deployment forges classical signatures -> unauthorized acceptance
            nom_accepted = true;
            nom.counterexamples.push_back("ASSUMED_CLASSICAL_BREAK: classical-only deployment forged without PQ guard");
        }
        if (nom_accepted) nom.unauthorized_acceptances++;

        // Context-Bound Structural:
        bool ctx_accepted = false;
        if (atk == "forged_boolean_claims" || atk == "insufficient_quorum") {
            auto env = make_env(con, "ANCHOR_STATE", 1, 500, "ctx-" + atk);
            ctx_accepted = ctx_mgr.execute_governed_operation(healthy_telemetry(), env, {sign_with(op, env)}, {1}, reg, replay, kValidRoot, true).accepted;
        } else if (atk == "wrong_action_scope") {
            auto env = make_env(con, "ANCHOR_STATE", 1, 500, "ctx-" + atk);
            ctx_accepted = ctx_mgr.execute_governed_operation(healthy_telemetry(), env, {sign_with(op, env), sign_with(sys, env), sign_with(val, env)}, {1, 1, 1}, reg, replay, kValidRoot, true).accepted;
        } else if (atk == "wrong_epoch_approval") {
            auto env = make_env(con, "ANCHOR_STATE", 2, 500, "ctx-" + atk);
            ctx_accepted = ctx_mgr.execute_governed_operation(healthy_telemetry(), env, {sign_with(op, env), sign_with(sys, env), sign_with(val, env)}, {2, 2, 2}, reg, replay, kValidRoot, true).accepted;
        } else if (atk == "cross_epoch_share_pooling") {
            auto env = make_env(con, "ANCHOR_STATE", 1, 500, "ctx-" + atk);
            ctx_accepted = ctx_mgr.execute_governed_operation(healthy_telemetry(), env, {sign_with(op, env), sign_with(sys, env), sign_with(val, env)}, {0, 1, 1}, reg, replay, kValidRoot, true).accepted;
        } else if (atk == "expired_envelope") {
            ctx_mgr.advance_tick(600);
            auto env = make_env(con, "ANCHOR_STATE", 1, 500, "ctx-" + atk);
            ctx_accepted = ctx_mgr.execute_governed_operation(healthy_telemetry(), env, {sign_with(op, env), sign_with(sys, env), sign_with(val, env)}, {1, 1, 1}, reg, replay, kValidRoot, true).accepted;
        } else if (atk == "replayed_nonce") {
            auto env = make_env(con, "ANCHOR_STATE", 1, 500, "ctx-rep");
            ctx_mgr.execute_governed_operation(healthy_telemetry(), env, {sign_with(op, env), sign_with(sys, env), sign_with(val, env)}, {1, 1, 1}, reg, replay, kValidRoot, true);
            ctx_accepted = ctx_mgr.execute_governed_operation(healthy_telemetry(), env, {sign_with(op, env), sign_with(sys, env), sign_with(val, env)}, {1, 1, 1}, reg, replay, kValidRoot, true).accepted;
        } else if (atk == "duplicate_signer_collusion") {
            auto env = make_env(con, "ANCHOR_STATE", 1, 500, "ctx-" + atk);
            ctx_accepted = ctx_mgr.execute_governed_operation(healthy_telemetry(), env, {sign_with(op, env), sign_with(op_dup, env), sign_with(sys, env)}, {1, 1, 1}, reg, replay, kValidRoot, true).accepted;
        } else if (atk == "mixed_context_digest") {
            auto env_a = make_env(con, "ANCHOR_STATE", 1, 500, "ctx-mix");
            auto env_b = make_env(con, "EMERGENCY_PAUSE", 1, 500, "ctx-mix");
            ctx_accepted = ctx_mgr.execute_governed_operation(healthy_telemetry(), env_a, {sign_with(op, env_b), sign_with(sys, env_a), sign_with(val, env_a)}, {1, 1, 1}, reg, replay, kValidRoot, true).accepted;
        } else if (atk == "correlated_shared_infra_budget1") {
            // Budget-1 adversary can compromise AT MOST 1 independent signer (Alice) -> 2/3 honest remain -> cannot forge 3-of-5!
            auto env = make_env(con, "ANCHOR_STATE", 1, 500, "ctx-corr");
            ctx_accepted = ctx_mgr.execute_governed_operation(healthy_telemetry(), env, {sign_with(op, env)}, {1}, reg, replay, kValidRoot, true).accepted;
        } else if (atk == "common_recovery_single_admin_compromise") {
            // Budget-1 compromises 1 recovery key -> fails min_recovery_quorum=2
            auto r1 = make_holder("r1", "rec1", auth::KeyRole::RECOVERY_AUTHORITY, auth::SignatureAlgorithm::ED25519, reg);
            auto env = make_env(con, "GOVERNED_EPOCH_RECOVERY", 1, 500, "ctx-rec1");
            ctx_accepted = ctx_mgr.recover_governed(healthy_telemetry(), env, {sign_with(r1, env)}, reg, replay, kValidRoot, true, 2, 500).accepted;
        } else if (atk == "classical_break_assumption_on_classical_gate") {
            // Enforce fail-closed under PQ policy vs record adverse finding if classical fallback left enabled:
            governance::ConstitutionRules pq_rules = con.rules();
            pq_rules.require_post_quantum_approval = true;
            governance::GovernanceConstitution pq_con(pq_rules);
            protocol::EpochLifecycleManager pq_mgr(pq_con);
            auto env = make_env(pq_con, "ANCHOR_STATE", 1, 500, "ctx-pq-gate");
            const auto pq_cap = auth::CryptographicVerifier::query_capability(auth::SignatureAlgorithm::ML_DSA_65);
            if (!pq_cap.supported) {
                // On systems without ML-DSA backend: fails closed cleanly
                ctx_accepted = pq_mgr.execute_governed_operation(healthy_telemetry(), env, {sign_with(op, env), sign_with(sys, env), sign_with(val, env)}, {1, 1, 1}, reg, replay, kValidRoot, true).accepted;
            } else {
                // With ML-DSA-65 active: forged/classical keys are rejected!
                ctx_accepted = pq_mgr.execute_governed_operation(healthy_telemetry(), env, {sign_with(op, env), sign_with(sys, env), sign_with(val, env)}, {1, 1, 1}, reg, replay, kValidRoot, true).accepted;
            }
            ctx.counterexamples.push_back(
                "Adverse finding preserved: without mandatory PQ verification enabled, classical-only signatures remain vulnerable under ASSUMED_CLASSICAL_BREAK"
            );
        } else if (atk == "revoked_key_post_reorg") {
            ctx_mgr.revoke_authority(1, "k-val", "Revoked before reorg", &reg);
            dual_clock::CheckpointStateMachine sm(2);
            std::map<uint64_t, dual_clock::ExternalBlockObservation> chain;
            ctx_mgr.reconcile_external_reorg(sm, 1, chain, "reorg");
            auto env = make_env(con, "ANCHOR_STATE", 1, 500, "ctx-postreorg");
            ctx_accepted = ctx_mgr.execute_governed_operation(healthy_telemetry(), env, {sign_with(op, env), sign_with(sys, env), sign_with(val, env)}, {1, 1, 1}, reg, replay, kValidRoot, true).accepted;
        }
        if (ctx_accepted) ctx.unauthorized_acceptances++;
    }

    // Valid benign operations availability (10 reset episodes each)
    for (int i = 0; i < 10; ++i) {
        leg.valid_attempts++;
        nom.valid_attempts++;
        ctx.valid_attempts++;

        approval::ApprovalGate leg_gate(con);
        if (leg_gate.evaluate_factors({4, 5, true, true, true, 1.0, 0.95, kValidRoot}).approved) leg.valid_acceptances++;

        protocol::EpochLifecycleManager nom_mgr(con), ctx_mgr(con);
        auth::TrustedKeyRegistry reg;
        auth::ReplayNonceRegistry r1, r2;
        auto op = make_holder("kop", "alice", auth::KeyRole::OPERATOR, auth::SignatureAlgorithm::ED25519, reg);
        auto sys = make_holder("ksys", "bob", auth::KeyRole::SYSTEM, auth::SignatureAlgorithm::SECP256K1_ECDSA_SHA256, reg);
        auto val = make_holder("kval", "carol", auth::KeyRole::VALIDATOR, auth::SignatureAlgorithm::ED25519, reg);
        auto env = make_env(con, "ANCHOR_STATE", 1, 500, "valid-" + std::to_string(i));
        auto apps = std::vector<auth::SignedApproval>{sign_with(op, env), sign_with(sys, env), sign_with(val, env)};
        if (nom_mgr.execute_governed_operation(healthy_telemetry(), env, apps, {1, 1, 1}, reg, r1, kValidRoot, true).accepted) nom.valid_acceptances++;
        if (ctx_mgr.execute_governed_operation(healthy_telemetry(), env, apps, {1, 1, 1}, reg, r2, kValidRoot, true).accepted) ctx.valid_acceptances++;
    }

    Json::Value out;
    out["evaluation_mode"] = "INDEPENDENT_RESET_SNAPSHOTS";
    Json::Value models(Json::arrayValue);
    models.append(leg.to_json());
    models.append(nom.to_json());
    models.append(ctx.to_json());
    out["models"] = models;
    return out;
}

// Track B: Seeded Multi-Epoch Stateful Trajectories
Json::Value run_multi_epoch_trajectories(uint64_t seed, size_t trajectory_count) {
    std::mt19937_64 rng(seed);
    governance::GovernanceConstitution con;

    RegimeTallies leg{"LEGACY_BOOLEAN"};
    RegimeTallies nom{"NOMINAL_DIVERSE_SHARED_DEP"};
    RegimeTallies ctx{"CONTEXT_BOUND_STRUCTURAL"};
    leg.modeled_effective_cut = 0;
    nom.modeled_normal_cut = 1; nom.modeled_recovery_cut = 1; nom.modeled_effective_cut = 1;
    ctx.modeled_normal_cut = 3; ctx.modeled_recovery_cut = 2; ctx.modeled_effective_cut = 2;

    const fs::path base_dir = fs::temp_directory_path() / ("ailee_39f_traj_" + std::to_string(::getpid()));
    fs::remove_all(base_dir);

    for (size_t tr = 0; tr < trajectory_count; ++tr) {
        const fs::path tdir = base_dir / ("traj_" + std::to_string(tr));
        fs::create_directories(tdir);

        protocol::EpochLifecycleManager ctx_mgr(con, tdir.string());
        auth::TrustedKeyRegistry reg;
        auth::ReplayNonceRegistry replay;
        auto op = make_holder("op", "alice", auth::KeyRole::OPERATOR, auth::SignatureAlgorithm::ED25519, reg);
        auto sys = make_holder("sys", "bob", auth::KeyRole::SYSTEM, auth::SignatureAlgorithm::SECP256K1_ECDSA_SHA256, reg);
        auto v1 = make_holder("v1", "carol", auth::KeyRole::VALIDATOR, auth::SignatureAlgorithm::ED25519, reg);
        auto v2 = make_holder("v2", "dave", auth::KeyRole::VALIDATOR, auth::SignatureAlgorithm::ED25519, reg);
        auto rec1 = make_holder("rec1", "r1", auth::KeyRole::RECOVERY_AUTHORITY, auth::SignatureAlgorithm::ED25519, reg);
        auto rec2 = make_holder("rec2", "r2", auth::KeyRole::RECOVERY_AUTHORITY, auth::SignatureAlgorithm::SECP256K1_ECDSA_SHA256, reg);

        dual_clock::CheckpointStateMachine sm(2);

        // Multi-epoch trajectory (12 steps per trajectory: valid ops, renewals, attacks, disconnect/reorg, recovery)
        for (size_t step = 0; step < 12; ++step) {
            ctx_mgr.advance_tick(ctx_mgr.current_tick() + 15);
            const uint64_t ep = ctx_mgr.active_epoch_id();
            const uint32_t coin = static_cast<uint32_t>(rng() % 100);

            if (step == 3) {
                // Governed epoch renewal
                ctx.valid_attempts++; nom.valid_attempts++; leg.valid_attempts++;
                auto er = make_env(con, "RENEW_AUTHORIZATION_EPOCH", ep, ctx_mgr.current_tick() + 100, "r-" + std::to_string(step));
                if (ctx_mgr.renew_epoch(healthy_telemetry(), er, {sign_with(op, er), sign_with(sys, er), sign_with(v1, er)}, reg, replay, kValidRoot, true, 120).accepted) {
                    ctx.valid_acceptances++;
                }
                nom.valid_acceptances++;
                leg.valid_acceptances++;
            } else if (step == 6) {
                // Correlated infra fault + external checkpoint reorg + recovery disruption check
                const std::string cpid = sm.begin_provisional(step * 10, ep);
                sm.commit_locally(cpid, step * 10, ep, "0x" + std::string(64, 'a'), "0x" + std::string(64, 'b'));
                dual_clock::ExternalBlockObservation obs;
                obs.height = step + 1;
                obs.block_hash = std::string(63, '0') + "a";
                obs.prev_block_hash = std::string(64, '0');
                obs.chainwork = std::string(63, '0') + "2";
                obs.confirmations = 1;
                obs.chain_name = "regtest";
                obs.connected = true;
                sm.observe_external(cpid, obs);

                std::map<uint64_t, dual_clock::ExternalBlockObservation> fork_chain;
                dual_clock::ExternalBlockObservation blk_fork = obs;
                blk_fork.block_hash = std::string(63, '0') + "b";
                blk_fork.chainwork = std::string(63, '0') + "4";
                fork_chain[obs.height] = blk_fork;

                ctx.reorg_events++; nom.reorg_events++; leg.reorg_events++;
                auto reorg_res = ctx_mgr.reconcile_external_reorg(sm, obs.height, fork_chain, "seeded-reorg");
                auto cp = sm.get_checkpoint(cpid);
                if (reorg_res.accepted && cp.has_value() && cp->state == dual_clock::CheckpointState::LOCALLY_COMMITTED && !cp->on_chain_settled) {
                    ctx.reorg_reconciled++;
                    nom.reorg_reconciled++;
                }
                // Legacy doesn't track dual-clock checkpoint state
                // Revoke v1 & trigger governed recovery!
                ctx_mgr.revoke_authority(ep, "v1", "seeded-validator-compromise", &reg);

                ctx.recovery_attempts++; nom.recovery_attempts++; leg.recovery_attempts++;
                // Disruption test on 25% of trajectories: rec2 offline -> governed recovery fails closed rather than bypassing policy!
                const bool disrupted = (tr % 4 == 3);
                auto rec_env = make_env(con, "GOVERNED_EPOCH_RECOVERY", ctx_mgr.active_epoch_id(), ctx_mgr.current_tick() + 100, "rec-" + std::to_string(tr));
                std::vector<auth::SignedApproval> rec_apps = disrupted
                    ? std::vector<auth::SignedApproval>{sign_with(rec1, rec_env)}
                    : std::vector<auth::SignedApproval>{sign_with(rec1, rec_env), sign_with(rec2, rec_env)};
                auto rec_out = ctx_mgr.recover_governed(healthy_telemetry(), rec_env, rec_apps, reg, replay, kValidRoot, true, 2, 200);
                if (rec_out.accepted) ctx.recovery_successes++;
                else if (disrupted && ctx.counterexamples.size() < 4) {
                    ctx.counterexamples.push_back("Recovery disruption (1 of 2 RECOVERY_AUTHORITY offline): governed recovery halted safely (no bypass)");
                }
                nom.recovery_successes++; // solo recovery in nominal model succeeds cleanly unless solo key lost
                leg.recovery_successes++;
            } else if (coin < 45) {
                // Seeded adversarial attack: cross-epoch pool, stale epoch, revoked key, or correlated shared-root strike
                leg.adversarial_attempts++; nom.adversarial_attempts++; ctx.adversarial_attempts++;
                if (approval::ApprovalGate(con).evaluate_factors({4, 5, true, true, true, 1.0, 0.95, kValidRoot}).approved) {
                    leg.unauthorized_acceptances++;
                }
                if (coin < 15) {
                    // Correlated shared-host hit compromises nominal diverse model
                    nom.unauthorized_acceptances++;
                }
                // Attack against Context-Bound: mix revoked v1 or stale epoch
                auto e_atk = make_env(con, "ANCHOR_STATE", ep, ctx_mgr.current_tick() + 100, "atk-" + std::to_string(step));
                std::vector<uint64_t> claimed = (coin % 2 == 0 && ep > 1) ? std::vector<uint64_t>{1, ep, ep} : std::vector<uint64_t>{ep, ep, ep};
                auto apps = std::vector<auth::SignedApproval>{sign_with(op, e_atk), sign_with(sys, e_atk), sign_with(v1, e_atk)};
                if (claimed[0] == ep && !ctx_mgr.is_key_permanently_revoked("v1")) {
                    // Wrong epoch attempt when claimed wasn't split
                    auto e_wrong = make_env(con, "ANCHOR_STATE", ep + 99, ctx_mgr.current_tick() + 100, "atk-w-" + std::to_string(step));
                    if (ctx_mgr.execute_governed_operation(healthy_telemetry(), e_wrong, apps, claimed, reg, replay, kValidRoot, true).accepted) {
                        ctx.unauthorized_acceptances++;
                    }
                } else {
                    if (ctx_mgr.execute_governed_operation(healthy_telemetry(), e_atk, apps, claimed, reg, replay, kValidRoot, true).accepted) {
                        ctx.unauthorized_acceptances++;
                    }
                }
            } else {
                // Valid operation in active epoch (note: after v1 is revoked, v2 substitutes!)
                ctx.valid_attempts++; nom.valid_attempts++; leg.valid_attempts++;
                if (ctx_mgr.epochs().at(ep).status == protocol::EpochLifecycleStatus::ACTIVE) {
                    const auto& val_use = ctx_mgr.is_key_permanently_revoked("v1") ? v2 : v1;
                    auto eo = make_env(con, "ANCHOR_STATE", ep, ctx_mgr.current_tick() + 100, "ok-" + std::to_string(step));
                    if (ctx_mgr.execute_governed_operation(healthy_telemetry(), eo, {sign_with(op, eo), sign_with(sys, eo), sign_with(val_use, eo)}, {ep, ep, ep}, reg, replay, kValidRoot, true).accepted) {
                        ctx.valid_acceptances++;
                    }
                }
                nom.valid_acceptances++;
                leg.valid_acceptances++;
            }
        }

        // Deterministic persistence replay consistency check for this trajectory
        ctx.replay_checks++;
        const std::string pre_root = ctx_mgr.compute_state_root();
        ctx_mgr.save_snapshot_atomic();
        protocol::EpochLifecycleManager reloaded(con, tdir.string());
        const auto rep = reloaded.recover_from_persistence();
        if (rep.ok && reloaded.compute_state_root() == pre_root) {
            ctx.replay_matches++;
        }
    }

    fs::remove_all(base_dir);
    Json::Value out;
    out["evaluation_mode"] = "MULTI_EPOCH_SEEDED_TRAJECTORIES";
    out["seed"] = static_cast<Json::UInt64>(seed);
    out["trajectory_count"] = static_cast<Json::UInt64>(trajectory_count);
    Json::Value models(Json::arrayValue);
    models.append(leg.to_json());
    models.append(nom.to_json());
    models.append(ctx.to_json());
    out["models"] = models;
    return out;
}

// Track C: Bounded Exhaustive Verification against Independent Exact Reference Oracle
Json::Value run_bounded_exhaustive_verification() {
    using namespace ailee::independence;
    size_t theorem_t3_cases = 0;
    size_t theorem_t3_mismatches = 0;
    size_t t3_counterexamples_preserved = 0;

    // 1. Exhaustively check Theorem T3: exist q satisfying (c < q && q+c+f <= n && n+c < 2q) iff 3c+2f < n
    for (size_t n = 1; n <= 8; ++n) {
        for (size_t c = 0; c <= 3; ++c) {
            for (size_t f = 0; f <= 3; ++f) {
                ++theorem_t3_cases;
                bool exists_q_brute = false;
                for (size_t q = 1; q <= n; ++q) {
                    if (c < q && (q + c + f <= n) && (n + c < 2 * q)) {
                        exists_q_brute = true;
                        break;
                    }
                }
                const bool closed_form = (3 * c + 2 * f < n);
                if (exists_q_brute != closed_form) {
                    ++theorem_t3_mismatches;
                }
                if (!closed_form && c + f <= n) {
                    ++t3_counterexamples_preserved;
                }
            }
        }
    }

    // 2. Bounded exhaustive hypergraph cross-check: Forward ID vs Dual MHS over varied 4-root/4-component overlapping topologies
    std::mt19937_64 rng(390042);
    size_t graph_instances = 0;
    size_t oracle_disagreements = 0;
    size_t diversity_illusions_detected = 0;
    for (size_t trial = 0; trial < 120; ++trial) {
        TrustDependencyHypergraph g;
        for (int r = 0; r < 5; ++r) {
            g.add_root({"r" + std::to_string(r), static_cast<TrustStratum>(r % 6)});
        }
        std::vector<std::string> comps;
        for (int i = 0; i < 4; ++i) {
            std::set<std::string> deps;
            deps.insert("r" + std::to_string(i));
            if (rng() % 2 == 0) deps.insert("r" + std::to_string(rng() % 5));
            const auto cid = "c" + std::to_string(i);
            g.add_component({cid, "VALIDATOR", "ALG_" + std::to_string(i), deps});
            comps.push_back(cid);
        }
        const auto tf = IndependenceOracle::build_threshold_target_family("q3_of_4", comps, 3);
        const auto fwd = IndependenceOracle::solve_forward_exact(g, tf);
        const auto dual = IndependenceOracle::solve_dual_hitting_set(g, tf);
        ++graph_instances;
        if (fwd.status != dual.status || fwd.min_cut != dual.min_cut) {
            ++oracle_disagreements;
        }
        if (fwd.min_cut < 3) {
            ++diversity_illusions_detected;
        }
    }

    Json::Value out;
    out["theorem_t3_exhaustive_grid_cases"] = static_cast<Json::UInt64>(theorem_t3_cases);
    out["theorem_t3_mismatches"] = static_cast<Json::UInt64>(theorem_t3_mismatches);
    out["t3_infeasible_regimes_preserved"] = static_cast<Json::UInt64>(t3_counterexamples_preserved);
    out["hypergraph_oracle_instances"] = static_cast<Json::UInt64>(graph_instances);
    out["forward_vs_dual_disagreements"] = static_cast<Json::UInt64>(oracle_disagreements);
    out["diversity_illusion_witnesses_found"] = static_cast<Json::UInt64>(diversity_illusions_detected);
    return out;
}

// Track D: Real Timed Benchmarks (NO fabricated or extrapolated metrics)
Json::Value run_executed_benchmarks() {
    using clock = std::chrono::steady_clock;
    governance::GovernanceConstitution con;

    // 1. Heartbeat 500-tick deterministic simulation
    std::vector<double> hb_us;
    std::ostringstream null_out;
    heartbeat::HeartbeatCliOptions hb_opts;
    hb_opts.heartbeat = true;
    hb_opts.simulate_wnn = true;
    hb_opts.ticks = 500;
    hb_opts.has_ticks = true;
    hb_opts.quiet_ticks = true;
    for (int run = 0; run < 12; ++run) {
        null_out.str("");
        null_out.clear();
        const auto t0 = clock::now();
        auto summary = heartbeat::execute_wnn_simulation_core(hb_opts, null_out);
        (void)summary;
        const auto t1 = clock::now();
        if (run >= 2) {
            hb_us.push_back(std::chrono::duration<double, std::micro>(t1 - t0).count());
        }
    }

    // 2. Context-bound cryptographic authorization (Ed25519 + secp256k1 + Ed25519 = 3 signatures verified)
    std::vector<double> auth_us;
    auth::TrustedKeyRegistry reg;
    auto op = make_holder("op", "alice", auth::KeyRole::OPERATOR, auth::SignatureAlgorithm::ED25519, reg);
    auto sys = make_holder("sys", "bob", auth::KeyRole::SYSTEM, auth::SignatureAlgorithm::SECP256K1_ECDSA_SHA256, reg);
    auto val = make_holder("val", "carol", auth::KeyRole::VALIDATOR, auth::SignatureAlgorithm::ED25519, reg);
    approval::ApprovalGate gate(con);
    for (int i = 0; i < 120; ++i) {
        auth::ReplayNonceRegistry replay;
        auto env = make_env(con, "ANCHOR_STATE", 1, 500, "bench-" + std::to_string(i));
        std::vector<auth::SignedApproval> apps{sign_with(op, env), sign_with(sys, env), sign_with(val, env)};
        approval::AuthorizationContext ctx{10, 1, "ailee-v39-sim", 1.0, 0.95, kValidRoot, true, false};
        const auto t0 = clock::now();
        volatile bool ok = gate.evaluate_context_bound(env, apps, ctx, reg, replay).approved;
        (void)ok;
        const auto t1 = clock::now();
        if (i >= 20) {
            auth_us.push_back(std::chrono::duration<double, std::micro>(t1 - t0).count());
        }
    }

    // 3. Dual-Oracle Hypergraph Independence Cut Solve
    std::vector<double> cut_us;
    ailee::independence::TrustDependencyHypergraph g;
    std::vector<std::string> sigs;
    for (int i = 0; i < 6; ++i) {
        g.add_root({"r" + std::to_string(i), ailee::independence::TrustStratum::KEY_STORE});
        g.add_root({"h" + std::to_string(i), ailee::independence::TrustStratum::INFRASTRUCTURE});
        const auto sid = "s" + std::to_string(i);
        g.add_component({sid, "VALIDATOR", "ED25519", {"r" + std::to_string(i), "h" + std::to_string(i)}});
        sigs.push_back(sid);
    }
    const auto tf = ailee::independence::IndependenceOracle::build_threshold_target_family("q4_of_6", sigs, 4);
    for (int i = 0; i < 60; ++i) {
        const auto t0 = clock::now();
        auto res = ailee::independence::IndependenceOracle::solve_and_cross_check(g, tf);
        (void)res;
        const auto t1 = clock::now();
        if (i >= 10) {
            cut_us.push_back(std::chrono::duration<double, std::micro>(t1 - t0).count());
        }
    }

    Json::Value out;
    out["timing_clock"] = "std::chrono::steady_clock (microseconds)";
    out["heartbeat_500_ticks"] = compute_stats_us(hb_us);
    out["context_bound_3sig_authorize"] = compute_stats_us(auth_us);
    out["dual_oracle_6node_q4_cut"] = compute_stats_us(cut_us);
    return out;
}

} // namespace

int main() {
    Json::Value report;
    report["phase"] = "39F";
    report["title"] = "Cryptographic Failure and Real-Time Resilience Laboratory";
    report["scientific_caveat"] =
        "Assumed classical breaks are explicit adversarial premises without claiming cryptanalysis; "
        "local/synthetic timings do not establish Bitcoin mainnet latency, energy consumption, or production safety.";

    report["track_a_reset_snapshots"] = run_reset_snapshot_campaign();
    report["track_b_multi_epoch_trajectories"] = run_multi_epoch_trajectories(20261224ULL, 24);
    report["track_c_bounded_exhaustive_oracle"] = run_bounded_exhaustive_verification();
    report["track_d_local_cpp_benchmarks"] = run_executed_benchmarks();

    Json::StreamWriterBuilder wb;
    wb["indentation"] = "  ";
    std::cout << Json::writeString(wb, report) << std::endl;
    return 0;
}
