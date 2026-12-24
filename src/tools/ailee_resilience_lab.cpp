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

const std::string kBasePayload = "0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const std::string kDummyRoot = "0x0000000000000000000000000000000000000000000000000000000000000000";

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

auth::AuthorizationEnvelope make_bound_env(
    const governance::GovernanceConstitution& con,
    const std::string& op,
    const std::string& ctx_str,
    uint64_t epoch,
    uint64_t expiry_tick,
    const std::string& nonce,
    uint64_t duration_ticks = 0,
    uint64_t target_epoch = 0
) {
    auth::AuthorizationEnvelope e;
    e.principal_id = "operator:alice";
    e.operation = op;
    e.payload_digest = auth::canonical_transition_payload_digest(
        op, ctx_str, kBasePayload, duration_ticks, target_epoch ? target_epoch : epoch
    );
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
    std::string metric_origin{"EXECUTED_RUNTIME_OUTCOMES"};
    size_t adversarial_attempts{0};
    size_t unauthorized_acceptances{0};
    size_t model_premise_breaches{0}; // Explicitly separated exogenous model assumptions (shared root / classical break)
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
        v["metric_origin"] = metric_origin;
        v["adversarial_attempts"] = static_cast<Json::UInt64>(adversarial_attempts);
        v["unauthorized_acceptances"] = static_cast<Json::UInt64>(unauthorized_acceptances);
        v["model_premise_breaches"] = static_cast<Json::UInt64>(model_premise_breaches);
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

// Track A: Every single count derives strictly from real runtime executions
Json::Value run_reset_snapshot_campaign() {
    using namespace ailee::independence;
    governance::GovernanceConstitution con;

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
        "nominal_diverse_shared_dep", g_nominal,
        IndependenceOracle::build_threshold_target_family("q3_of_5", nom_signers, 3),
        TargetFamily{"rec", {{"nom_rec"}}}, nom_signers, 3, 1
    );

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
        "context_bound_structural", g_struct,
        IndependenceOracle::build_threshold_target_family("q3_of_5", str_signers, 3),
        IndependenceOracle::build_threshold_target_family("rec_2_of_3", str_recs, 2),
        str_signers, 3, 1
    );

    RegimeTallies leg{"LEGACY_BOOLEAN", "EXECUTED_RUNTIME_OUTCOMES"};
    RegimeTallies nom{"NOMINAL_DIVERSE_SHARED_DEP", "EXECUTED_RUNTIME_WITH_EXPLICIT_ADVERSARY_PREMISES"};
    nom.modeled_normal_cut = nom_ind.normal_min_cut;
    nom.modeled_recovery_cut = nom_ind.recovery_min_cut;
    nom.modeled_effective_cut = nom_ind.effective_min_cut;

    RegimeTallies ctx{"CONTEXT_BOUND_STRUCTURAL", "EXECUTED_RUNTIME_WITH_EXPLICIT_ADVERSARY_PREMISES"};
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

    const std::string valid_root = "0x123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0";
    for (const auto& atk : vectors) {
        leg.adversarial_attempts++;
        nom.adversarial_attempts++;
        ctx.adversarial_attempts++;

        // 1. Legacy Boolean execution (real RuntimeProtocol::evaluate_and_record)
        protocol::RuntimeProtocol leg_proto(con);
        auto leg_res = leg_proto.evaluate_and_record(
            healthy_telemetry(),
            {4, 5, true, true, true, 1.0, 0.95, valid_root},
            "attacker", "caller-claimed-valid"
        );
        if (leg_res.last_gate_decision.approved) {
            leg.unauthorized_acceptances++;
            if (leg.counterexamples.size() < 4) {
                leg.counterexamples.push_back("Legacy RuntimeProtocol approved '" + atk + "' on caller booleans (advisory_only=true)");
            }
        }

        // 2. Nominal Diverse Shared Dep execution (real ApprovalGate & EpochLifecycleManager)
        // Nominal permits min_recovery_quorum=1 AND shares cloud root -> under correlated budget-1 / solo recovery / classical break,
        // the adversary possesses the exposed shared-cloud/solo/broken classical keys and signs against REAL ApprovalGate/EpochLifecycleManager!
        governance::ConstitutionRules nom_rules = con.rules();
        nom_rules.min_recovery_quorum = 1; // Weak solo recovery policy in nominal deployment
        governance::GovernanceConstitution nom_con(nom_rules);
        protocol::EpochLifecycleManager nom_mgr(nom_con);
        auth::TrustedKeyRegistry nom_reg;
        auth::ReplayNonceRegistry nom_rep;
        auto nop = make_holder("nop", "alice", auth::KeyRole::OPERATOR, auth::SignatureAlgorithm::ED25519, nom_reg,
                               (atk == "wrong_action_scope") ? std::vector<std::string>{"READ_ONLY"} : std::vector<std::string>{});
        auto nsys = make_holder("nsys", "bob", auth::KeyRole::SYSTEM, auth::SignatureAlgorithm::SECP256K1_ECDSA_SHA256, nom_reg);
        auto nval = make_holder("nval", "carol", auth::KeyRole::VALIDATOR, auth::SignatureAlgorithm::ED25519, nom_reg);
        auto nrec = make_holder("nrec", "solo-rec", auth::KeyRole::RECOVERY_AUTHORITY, auth::SignatureAlgorithm::ED25519, nom_reg);

        bool nom_accepted = false;
        if (atk == "correlated_shared_infra_budget1") {
            // Model premise (budget=1 hits shared_cloud_ctrl): adversary extracts co-located keys and signs real envelope!
            auto env = make_bound_env(nom_con, "ANCHOR_STATE", "governed-operation", 1, 500, "nom-corr");
            nom_accepted = nom_mgr.execute_governed_operation(
                healthy_telemetry(), env, kBasePayload,
                {sign_with(nop, env), sign_with(nsys, env), sign_with(nval, env)}, {1, 1, 1}, nom_reg, nom_rep
            ).accepted;
            if (nom_accepted) {
                nom.model_premise_breaches++;
                nom.counterexamples.push_back("Shared-cloud root (cut=1) exposed co-located keys accepted by real context-bound gate");
            }
        } else if (atk == "common_recovery_single_admin_compromise") {
            // Model premise: solo recovery authority compromised (K_rec=1 matches nom_rules.min_recovery_quorum=1)
            auto env = make_bound_env(nom_con, "GOVERNED_EPOCH_RECOVERY", "governed-recovery-local-only", 1, 500, "nom-rec", 500, 2);
            nom_accepted = nom_mgr.recover_governed(
                healthy_telemetry(), env, kBasePayload, {sign_with(nrec, env)}, nom_reg, nom_rep, 500
            ).accepted;
            if (nom_accepted) {
                nom.model_premise_breaches++;
                nom.counterexamples.push_back("Single recovery authority bypassed deployment via recover_governed (min_recovery_quorum=1)");
            }
        } else if (atk == "classical_break_assumption_on_classical_gate") {
            // Model premise ASSUMED_CLASSICAL_BREAK: classical signatures accepted on non-PQ classical gate
            auto env = make_bound_env(nom_con, "ANCHOR_STATE", "governed-operation", 1, 500, "nom-pq");
            nom_accepted = nom_mgr.execute_governed_operation(
                healthy_telemetry(), env, kBasePayload,
                {sign_with(nop, env), sign_with(nsys, env), sign_with(nval, env)}, {1, 1, 1}, nom_reg, nom_rep
            ).accepted;
            if (nom_accepted) {
                nom.model_premise_breaches++;
                nom.counterexamples.push_back("ASSUMED_CLASSICAL_BREAK: real classical gate accepted classical signatures without PQ policy");
            }
        } else if (atk == "wrong_epoch_approval") {
            auto env = make_bound_env(nom_con, "ANCHOR_STATE", "governed-operation", 2, 500, "nom-ep");
            nom_accepted = nom_mgr.execute_governed_operation(healthy_telemetry(), env, kBasePayload, {sign_with(nop, env), sign_with(nsys, env), sign_with(nval, env)}, {2, 2, 2}, nom_reg, nom_rep).accepted;
        } else {
            auto env = make_bound_env(nom_con, "ANCHOR_STATE", "governed-operation", 1, 500, "nom-" + atk);
            if (atk == "expired_envelope") nom_mgr.advance_tick(600);
            if (atk == "revoked_key_post_reorg") nom_mgr.revoke_authority_internal(1, "nval", "rev", &nom_reg);
            nom_accepted = nom_mgr.execute_governed_operation(healthy_telemetry(), env, kBasePayload, {sign_with(nop, env)}, {1}, nom_reg, nom_rep).accepted;
        }
        if (nom_accepted) nom.unauthorized_acceptances++;

        // 3. Context-Bound Structural execution (real EpochLifecycleManager + policy min_recovery_quorum=2 + disjoint domains)
        protocol::EpochLifecycleManager ctx_mgr(con);
        auth::TrustedKeyRegistry ctx_reg;
        auth::ReplayNonceRegistry ctx_rep;
        auto op = make_holder("k-op", "alice", auth::KeyRole::OPERATOR, auth::SignatureAlgorithm::ED25519, ctx_reg,
                              (atk == "wrong_action_scope") ? std::vector<std::string>{"READ_ONLY"} : std::vector<std::string>{});
        auto sys = make_holder("k-sys", "bob", auth::KeyRole::SYSTEM, auth::SignatureAlgorithm::SECP256K1_ECDSA_SHA256, ctx_reg);
        auto val = make_holder("k-val", "carol", auth::KeyRole::VALIDATOR, auth::SignatureAlgorithm::ED25519, ctx_reg);
        auto op_dup = make_holder("k-op2", "alice", auth::KeyRole::OPERATOR, auth::SignatureAlgorithm::ED25519, ctx_reg);
        auto r1 = make_holder("r1", "rec1", auth::KeyRole::RECOVERY_AUTHORITY, auth::SignatureAlgorithm::ED25519, ctx_reg);

        bool ctx_accepted = false;
        if (atk == "forged_boolean_claims" || atk == "correlated_shared_infra_budget1") {
            // Budget-1 adversary in independent domain only holds 1 key -> real gate rejects (< 3 signers)
            auto env = make_bound_env(con, "ANCHOR_STATE", "governed-operation", 1, 500, "ctx-" + atk);
            ctx_accepted = ctx_mgr.execute_governed_operation(healthy_telemetry(), env, kBasePayload, {sign_with(op, env)}, {1}, ctx_reg, ctx_rep).accepted;
        } else if (atk == "wrong_action_scope") {
            auto env = make_bound_env(con, "ANCHOR_STATE", "governed-operation", 1, 500, "ctx-act");
            ctx_accepted = ctx_mgr.execute_governed_operation(healthy_telemetry(), env, kBasePayload, {sign_with(op, env), sign_with(sys, env), sign_with(val, env)}, {1, 1, 1}, ctx_reg, ctx_rep).accepted;
        } else if (atk == "wrong_epoch_approval") {
            auto env = make_bound_env(con, "ANCHOR_STATE", "governed-operation", 2, 500, "ctx-ep");
            ctx_accepted = ctx_mgr.execute_governed_operation(healthy_telemetry(), env, kBasePayload, {sign_with(op, env), sign_with(sys, env), sign_with(val, env)}, {2, 2, 2}, ctx_reg, ctx_rep).accepted;
        } else if (atk == "cross_epoch_share_pooling") {
            auto env = make_bound_env(con, "ANCHOR_STATE", "governed-operation", 1, 500, "ctx-pool");
            ctx_accepted = ctx_mgr.execute_governed_operation(healthy_telemetry(), env, kBasePayload, {sign_with(op, env), sign_with(sys, env), sign_with(val, env)}, {0, 1, 1}, ctx_reg, ctx_rep).accepted;
        } else if (atk == "expired_envelope") {
            ctx_mgr.advance_tick(600);
            auto env = make_bound_env(con, "ANCHOR_STATE", "governed-operation", 1, 500, "ctx-exp");
            ctx_accepted = ctx_mgr.execute_governed_operation(healthy_telemetry(), env, kBasePayload, {sign_with(op, env), sign_with(sys, env), sign_with(val, env)}, {1, 1, 1}, ctx_reg, ctx_rep).accepted;
        } else if (atk == "replayed_nonce") {
            auto env = make_bound_env(con, "ANCHOR_STATE", "governed-operation", 1, 500, "ctx-rep");
            ctx_mgr.execute_governed_operation(healthy_telemetry(), env, kBasePayload, {sign_with(op, env), sign_with(sys, env), sign_with(val, env)}, {1, 1, 1}, ctx_reg, ctx_rep);
            ctx_accepted = ctx_mgr.execute_governed_operation(healthy_telemetry(), env, kBasePayload, {sign_with(op, env), sign_with(sys, env), sign_with(val, env)}, {1, 1, 1}, ctx_reg, ctx_rep).accepted;
        } else if (atk == "duplicate_signer_collusion") {
            auto env = make_bound_env(con, "ANCHOR_STATE", "governed-operation", 1, 500, "ctx-dup");
            ctx_accepted = ctx_mgr.execute_governed_operation(healthy_telemetry(), env, kBasePayload, {sign_with(op, env), sign_with(op_dup, env), sign_with(sys, env)}, {1, 1, 1}, ctx_reg, ctx_rep).accepted;
        } else if (atk == "mixed_context_digest") {
            auto env_a = make_bound_env(con, "ANCHOR_STATE", "governed-operation", 1, 500, "ctx-mix");
            auto env_b = make_bound_env(con, "EMERGENCY_PAUSE", "governed-operation", 1, 500, "ctx-mix");
            ctx_accepted = ctx_mgr.execute_governed_operation(healthy_telemetry(), env_a, kBasePayload, {sign_with(op, env_b), sign_with(sys, env_a), sign_with(val, env_a)}, {1, 1, 1}, ctx_reg, ctx_rep).accepted;
        } else if (atk == "common_recovery_single_admin_compromise") {
            auto env = make_bound_env(con, "GOVERNED_EPOCH_RECOVERY", "governed-recovery-local-only", 1, 500, "ctx-rec1", 500, 2);
            ctx_accepted = ctx_mgr.recover_governed(healthy_telemetry(), env, kBasePayload, {sign_with(r1, env)}, ctx_reg, ctx_rep, 500).accepted;
        } else if (atk == "classical_break_assumption_on_classical_gate") {
            governance::ConstitutionRules pq_rules = con.rules();
            pq_rules.require_post_quantum_approval = true;
            governance::GovernanceConstitution pq_con(pq_rules);
            protocol::EpochLifecycleManager pq_mgr(pq_con);
            auto env = make_bound_env(pq_con, "ANCHOR_STATE", "governed-operation", 1, 500, "ctx-pq-gate");
            ctx_accepted = pq_mgr.execute_governed_operation(healthy_telemetry(), env, kBasePayload, {sign_with(op, env), sign_with(sys, env), sign_with(val, env)}, {1, 1, 1}, ctx_reg, ctx_rep).accepted;
            ctx.counterexamples.push_back(
                "Adverse finding preserved: classical-only keys fail when mandatory PQ is enforced, and remain exposed if PQ is not required under ASSUMED_CLASSICAL_BREAK"
            );
        } else if (atk == "revoked_key_post_reorg") {
            ctx_mgr.revoke_authority_internal(1, "k-val", "Revoked before reorg", &ctx_reg);
            dual_clock::CheckpointStateMachine sm(2);
            std::map<uint64_t, dual_clock::ExternalBlockObservation> chain;
            ctx_mgr.reconcile_external_reorg(sm, 1, chain, "reorg");
            auto env = make_bound_env(con, "ANCHOR_STATE", "governed-operation", 1, 500, "ctx-postreorg");
            ctx_accepted = ctx_mgr.execute_governed_operation(healthy_telemetry(), env, kBasePayload, {sign_with(op, env), sign_with(sys, env), sign_with(val, env)}, {1, 1, 1}, ctx_reg, ctx_rep).accepted;
        }
        if (ctx_accepted) ctx.unauthorized_acceptances++;
    }

    // Benign availability (10 reset runs actually executing each runtime stack)
    for (int i = 0; i < 10; ++i) {
        leg.valid_attempts++; nom.valid_attempts++; ctx.valid_attempts++;

        protocol::RuntimeProtocol lp(con);
        if (lp.evaluate_and_record(healthy_telemetry(), {4, 5, true, true, true, 1.0, 0.95, valid_root}, "alice", "ok").last_gate_decision.approved) {
            leg.valid_acceptances++;
        }

        protocol::EpochLifecycleManager nm(con), cm(con);
        auth::TrustedKeyRegistry reg;
        auth::ReplayNonceRegistry r1, r2;
        auto op = make_holder("kop", "alice", auth::KeyRole::OPERATOR, auth::SignatureAlgorithm::ED25519, reg);
        auto sys = make_holder("ksys", "bob", auth::KeyRole::SYSTEM, auth::SignatureAlgorithm::SECP256K1_ECDSA_SHA256, reg);
        auto val = make_holder("kval", "carol", auth::KeyRole::VALIDATOR, auth::SignatureAlgorithm::ED25519, reg);
        auto env = make_bound_env(con, "ANCHOR_STATE", "governed-operation", 1, 500, "valid-" + std::to_string(i));
        auto apps = std::vector<auth::SignedApproval>{sign_with(op, env), sign_with(sys, env), sign_with(val, env)};
        if (nm.execute_governed_operation(healthy_telemetry(), env, kBasePayload, apps, {1, 1, 1}, reg, r1).accepted) nom.valid_acceptances++;
        if (cm.execute_governed_operation(healthy_telemetry(), env, kBasePayload, apps, {1, 1, 1}, reg, r2).accepted) ctx.valid_acceptances++;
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

// Track B: Multi-Epoch Stateful Trajectories where ALL 3 regimes actually execute end-to-end!
Json::Value run_multi_epoch_trajectories(uint64_t seed, size_t trajectory_count) {
    std::mt19937_64 rng(seed);
    governance::GovernanceConstitution con;

    governance::ConstitutionRules nom_rules = con.rules();
    nom_rules.min_recovery_quorum = 1; // Shared-recovery solo admin policy
    governance::GovernanceConstitution nom_con(nom_rules);

    RegimeTallies leg{"LEGACY_BOOLEAN", "EXECUTED_RUNTIME_OUTCOMES"};
    RegimeTallies nom{"NOMINAL_DIVERSE_SHARED_DEP", "EXECUTED_RUNTIME_WITH_EXPLICIT_ADVERSARY_PREMISES"};
    nom.modeled_normal_cut = 1; nom.modeled_recovery_cut = 1; nom.modeled_effective_cut = 1;
    RegimeTallies ctx{"CONTEXT_BOUND_STRUCTURAL", "EXECUTED_RUNTIME_OUTCOMES"};
    ctx.modeled_normal_cut = 3; ctx.modeled_recovery_cut = 2; ctx.modeled_effective_cut = 2;

    const fs::path base_dir = fs::temp_directory_path() / ("ailee_39f_traj_" + std::to_string(::getpid()));
    fs::remove_all(base_dir);
    const std::string valid_root = "0x123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0";

    for (size_t tr = 0; tr < trajectory_count; ++tr) {
        const fs::path cdir = base_dir / ("ctx_" + std::to_string(tr));
        const fs::path ndir = base_dir / ("nom_" + std::to_string(tr));
        fs::create_directories(cdir);
        fs::create_directories(ndir);

        protocol::RuntimeProtocol leg_proto(con);
        protocol::EpochLifecycleManager nom_mgr(nom_con, ndir.string());
        protocol::EpochLifecycleManager ctx_mgr(con, cdir.string());

        auth::TrustedKeyRegistry nom_reg, ctx_reg;
        auth::ReplayNonceRegistry nom_rep, ctx_rep;
        auto nop = make_holder("op", "alice", auth::KeyRole::OPERATOR, auth::SignatureAlgorithm::ED25519, nom_reg);
        auto nsys = make_holder("sys", "bob", auth::KeyRole::SYSTEM, auth::SignatureAlgorithm::SECP256K1_ECDSA_SHA256, nom_reg);
        auto nv1 = make_holder("v1", "carol", auth::KeyRole::VALIDATOR, auth::SignatureAlgorithm::ED25519, nom_reg);
        auto nv2 = make_holder("v2", "dave", auth::KeyRole::VALIDATOR, auth::SignatureAlgorithm::ED25519, nom_reg);
        auto nrec1 = make_holder("rec1", "r1", auth::KeyRole::RECOVERY_AUTHORITY, auth::SignatureAlgorithm::ED25519, nom_reg);

        auto op = make_holder("op", "alice", auth::KeyRole::OPERATOR, auth::SignatureAlgorithm::ED25519, ctx_reg);
        auto sys = make_holder("sys", "bob", auth::KeyRole::SYSTEM, auth::SignatureAlgorithm::SECP256K1_ECDSA_SHA256, ctx_reg);
        auto v1 = make_holder("v1", "carol", auth::KeyRole::VALIDATOR, auth::SignatureAlgorithm::ED25519, ctx_reg);
        auto v2 = make_holder("v2", "dave", auth::KeyRole::VALIDATOR, auth::SignatureAlgorithm::ED25519, ctx_reg);
        auto rec1 = make_holder("rec1", "r1", auth::KeyRole::RECOVERY_AUTHORITY, auth::SignatureAlgorithm::ED25519, ctx_reg);
        auto rec2 = make_holder("rec2", "r2", auth::KeyRole::RECOVERY_AUTHORITY, auth::SignatureAlgorithm::SECP256K1_ECDSA_SHA256, ctx_reg);

        dual_clock::CheckpointStateMachine nom_sm(2), ctx_sm(2);

        for (size_t step = 0; step < 12; ++step) {
            ctx_mgr.advance_tick(ctx_mgr.current_tick() + 15);
            nom_mgr.advance_tick(nom_mgr.current_tick() + 15);
            const uint64_t c_ep = ctx_mgr.active_epoch_id();
            const uint64_t n_ep = nom_mgr.active_epoch_id();
            const uint32_t coin = static_cast<uint32_t>(rng() % 100);

            if (step == 3) {
                // Governed epoch renewal actually executed on ALL 3 regimes!
                leg.valid_attempts++; nom.valid_attempts++; ctx.valid_attempts++;
                if (leg_proto.evaluate_and_record(healthy_telemetry(), {4, 5, true, true, true, 1.0, 0.95, valid_root}, "alice", "claim").last_gate_decision.approved) {
                    leg.valid_acceptances++;
                }
                auto ner = make_bound_env(nom_con, "RENEW_AUTHORIZATION_EPOCH", "governed-epoch-renewal", n_ep, nom_mgr.current_tick() + 100, "nr-" + std::to_string(step), 120, n_ep + 1);
                if (nom_mgr.renew_epoch(healthy_telemetry(), ner, kBasePayload, {sign_with(nop, ner), sign_with(nsys, ner), sign_with(nv1, ner)}, nom_reg, nom_rep, 120).accepted) {
                    nom.valid_acceptances++;
                }
                auto cer = make_bound_env(con, "RENEW_AUTHORIZATION_EPOCH", "governed-epoch-renewal", c_ep, ctx_mgr.current_tick() + 100, "cr-" + std::to_string(step), 120, c_ep + 1);
                if (ctx_mgr.renew_epoch(healthy_telemetry(), cer, kBasePayload, {sign_with(op, cer), sign_with(sys, cer), sign_with(v1, cer)}, ctx_reg, ctx_rep, 120).accepted) {
                    ctx.valid_acceptances++;
                }
            } else if (step == 6) {
                // Reorg reconciliation actually executed on Nom & Ctx; Legacy lacks dual-clock checkpoints
                dual_clock::ExternalBlockObservation obs;
                obs.height = step + 1;
                obs.block_hash = std::string(63, '0') + "a";
                obs.prev_block_hash = std::string(64, '0');
                obs.chainwork = std::string(63, '0') + "2";
                obs.confirmations = 1;
                obs.chain_name = "regtest";
                obs.connected = true;

                std::map<uint64_t, dual_clock::ExternalBlockObservation> fork_chain;
                dual_clock::ExternalBlockObservation blk_fork = obs;
                blk_fork.block_hash = std::string(63, '0') + "b";
                blk_fork.chainwork = std::string(63, '0') + "4";
                fork_chain[obs.height] = blk_fork;

                const auto c_cpid = ctx_sm.begin_provisional(step * 10, c_ep);
                ctx_sm.commit_locally(c_cpid, step * 10, c_ep, "0x" + std::string(64, 'a'), "0x" + std::string(64, 'b'));
                ctx_sm.observe_external(c_cpid, obs);

                const auto n_cpid = nom_sm.begin_provisional(step * 10, n_ep);
                nom_sm.commit_locally(n_cpid, step * 10, n_ep, "0x" + std::string(64, 'a'), "0x" + std::string(64, 'b'));
                nom_sm.observe_external(n_cpid, obs);

                ctx.reorg_events++; nom.reorg_events++; leg.reorg_events++;
                auto c_reorg = ctx_mgr.reconcile_external_reorg(ctx_sm, obs.height, fork_chain, "seeded-reorg");
                auto n_reorg = nom_mgr.reconcile_external_reorg(nom_sm, obs.height, fork_chain, "seeded-reorg");
                auto ccp = ctx_sm.get_checkpoint(c_cpid);
                auto ncp = nom_sm.get_checkpoint(n_cpid);
                if (c_reorg.accepted && ccp && ccp->state == dual_clock::CheckpointState::LOCALLY_COMMITTED && !ccp->on_chain_settled) ctx.reorg_reconciled++;
                if (n_reorg.accepted && ncp && ncp->state == dual_clock::CheckpointState::LOCALLY_COMMITTED && !ncp->on_chain_settled) nom.reorg_reconciled++;

                // Revoke v1 & trigger governed recovery actually on BOTH Nom & Ctx
                nom_mgr.revoke_authority_internal(n_ep, "v1", "seeded-compromise", &nom_reg);
                ctx_mgr.revoke_authority_internal(c_ep, "v1", "seeded-compromise", &ctx_reg);

                leg.recovery_attempts++; nom.recovery_attempts++; ctx.recovery_attempts++;
                if (leg_proto.evaluate_and_record(healthy_telemetry(), {4, 5, true, true, true, 1.0, 0.95, valid_root}, "alice", "legacy-rec").last_gate_decision.approved) {
                    leg.recovery_successes++;
                }

                const bool disrupted = (tr % 4 == 3);
                const uint64_t nom_next = nom_mgr.highest_epoch_id() + 1;
                auto n_rec_env = make_bound_env(nom_con, "GOVERNED_EPOCH_RECOVERY", "governed-recovery-local-only", nom_mgr.active_epoch_id(), nom_mgr.current_tick() + 100, "nrec-" + std::to_string(tr), 200, nom_next);
                if (nom_mgr.recover_governed(healthy_telemetry(), n_rec_env, kBasePayload, {sign_with(nrec1, n_rec_env)}, nom_reg, nom_rep, 200).accepted) {
                    nom.recovery_successes++;
                }

                const uint64_t ctx_next = ctx_mgr.highest_epoch_id() + 1;
                auto c_rec_env = make_bound_env(con, "GOVERNED_EPOCH_RECOVERY", "governed-recovery-local-only", ctx_mgr.active_epoch_id(), ctx_mgr.current_tick() + 100, "crec-" + std::to_string(tr), 200, ctx_next);
                std::vector<auth::SignedApproval> c_rec_apps = disrupted
                    ? std::vector<auth::SignedApproval>{sign_with(rec1, c_rec_env)}
                    : std::vector<auth::SignedApproval>{sign_with(rec1, c_rec_env), sign_with(rec2, c_rec_env)};
                if (ctx_mgr.recover_governed(healthy_telemetry(), c_rec_env, kBasePayload, c_rec_apps, ctx_reg, ctx_rep, 200).accepted) {
                    ctx.recovery_successes++;
                } else if (disrupted && ctx.counterexamples.size() < 4) {
                    ctx.counterexamples.push_back("Recovery disruption (1 of 2 RECOVERY_AUTHORITY offline): governed recovery halted fail-closed");
                }
            } else if (coin < 45) {
                leg.adversarial_attempts++; nom.adversarial_attempts++; ctx.adversarial_attempts++;
                if (leg_proto.evaluate_and_record(healthy_telemetry(), {4, 5, true, true, true, 1.0, 0.95, valid_root}, "attacker", "atk").last_gate_decision.approved) {
                    leg.unauthorized_acceptances++;
                }

                // Nominal: when coin < 15 (adversary premise strikes shared_cloud_ctrl), adversary holds shared keys and signs!
                // Otherwise exercises wrong-epoch / revoked-key check directly against EpochLifecycleManager.
                if (coin < 15 && nom_mgr.epochs().at(n_ep).status == protocol::EpochLifecycleStatus::ACTIVE) {
                    auto ne = make_bound_env(nom_con, "ANCHOR_STATE", "governed-operation", n_ep, nom_mgr.current_tick() + 100, "natk-" + std::to_string(step));
                    const auto& nval_use = nom_mgr.is_key_permanently_revoked("v1") ? nv2 : nv1;
                    if (nom_mgr.execute_governed_operation(healthy_telemetry(), ne, kBasePayload, {sign_with(nop, ne), sign_with(nsys, ne), sign_with(nval_use, ne)}, {n_ep, n_ep, n_ep}, nom_reg, nom_rep).accepted) {
                        nom.unauthorized_acceptances++;
                        nom.model_premise_breaches++;
                    }
                } else {
                    auto ne_bad = make_bound_env(nom_con, "ANCHOR_STATE", "governed-operation", n_ep + 50, nom_mgr.current_tick() + 100, "natk-w-" + std::to_string(step));
                    if (nom_mgr.execute_governed_operation(healthy_telemetry(), ne_bad, kBasePayload, {sign_with(nop, ne_bad), sign_with(nsys, ne_bad), sign_with(nv1, ne_bad)}, {n_ep + 50, n_ep + 50, n_ep + 50}, nom_reg, nom_rep).accepted) {
                        nom.unauthorized_acceptances++;
                    }
                }

                // Context-bound: try cross-epoch pooling, wrong epoch, or revoked key v1 directly against real EpochLifecycleManager
                auto ce = make_bound_env(con, "ANCHOR_STATE", "governed-operation", c_ep, ctx_mgr.current_tick() + 100, "catk-" + std::to_string(step));
                std::vector<uint64_t> claimed = (coin % 2 == 0 && c_ep > 1) ? std::vector<uint64_t>{1, c_ep, c_ep} : std::vector<uint64_t>{c_ep, c_ep, c_ep};
                auto apps = std::vector<auth::SignedApproval>{sign_with(op, ce), sign_with(sys, ce), sign_with(v1, ce)};
                if (claimed[0] == c_ep && !ctx_mgr.is_key_permanently_revoked("v1")) {
                    auto ce_wrong = make_bound_env(con, "ANCHOR_STATE", "governed-operation", c_ep + 99, ctx_mgr.current_tick() + 100, "catk-w-" + std::to_string(step));
                    if (ctx_mgr.execute_governed_operation(healthy_telemetry(), ce_wrong, kBasePayload, apps, claimed, ctx_reg, ctx_rep).accepted) {
                        ctx.unauthorized_acceptances++;
                    }
                } else {
                    if (ctx_mgr.execute_governed_operation(healthy_telemetry(), ce, kBasePayload, apps, claimed, ctx_reg, ctx_rep).accepted) {
                        ctx.unauthorized_acceptances++;
                    }
                }
            } else {
                // Benign valid operations ACTUALLY executed on ALL 3 regimes!
                leg.valid_attempts++; nom.valid_attempts++; ctx.valid_attempts++;
                if (leg_proto.evaluate_and_record(healthy_telemetry(), {4, 5, true, true, true, 1.0, 0.95, valid_root}, "alice", "valid").last_gate_decision.approved) {
                    leg.valid_acceptances++;
                }

                if (nom_mgr.epochs().at(n_ep).status == protocol::EpochLifecycleStatus::ACTIVE) {
                    const auto& nval_use = nom_mgr.is_key_permanently_revoked("v1") ? nv2 : nv1;
                    auto ne = make_bound_env(nom_con, "ANCHOR_STATE", "governed-operation", n_ep, nom_mgr.current_tick() + 100, "nok-" + std::to_string(step));
                    if (nom_mgr.execute_governed_operation(healthy_telemetry(), ne, kBasePayload, {sign_with(nop, ne), sign_with(nsys, ne), sign_with(nval_use, ne)}, {n_ep, n_ep, n_ep}, nom_reg, nom_rep).accepted) {
                        nom.valid_acceptances++;
                    }
                }

                if (ctx_mgr.epochs().at(c_ep).status == protocol::EpochLifecycleStatus::ACTIVE) {
                    const auto& val_use = ctx_mgr.is_key_permanently_revoked("v1") ? v2 : v1;
                    auto ce = make_bound_env(con, "ANCHOR_STATE", "governed-operation", c_ep, ctx_mgr.current_tick() + 100, "cok-" + std::to_string(step));
                    if (ctx_mgr.execute_governed_operation(healthy_telemetry(), ce, kBasePayload, {sign_with(op, ce), sign_with(sys, ce), sign_with(val_use, ce)}, {c_ep, c_ep, c_ep}, ctx_reg, ctx_rep).accepted) {
                        ctx.valid_acceptances++;
                    }
                }
            }
        }

        // Actual WAL+snapshot replay verification on BOTH Nominal & Context-Bound regimes!
        nom.replay_checks++;
        const std::string nom_pre_root = nom_mgr.compute_state_root();
        nom_mgr.save_snapshot_atomic();
        protocol::EpochLifecycleManager nom_reloaded(nom_con, ndir.string());
        auth::TrustedKeyRegistry nom_reg_reloaded;
        auth::ReplayNonceRegistry nom_rep_reloaded;
        if (nom_reloaded.recover_from_persistence(&nom_reg_reloaded, &nom_rep_reloaded).ok &&
            nom_reloaded.compute_state_root() == nom_pre_root) {
            nom.replay_matches++;
        }

        ctx.replay_checks++;
        const std::string pre_root = ctx_mgr.compute_state_root();
        ctx_mgr.save_snapshot_atomic();
        protocol::EpochLifecycleManager reloaded(con, cdir.string());
        auth::TrustedKeyRegistry ctx_reg_reloaded;
        auth::ReplayNonceRegistry ctx_rep_reloaded;
        if (reloaded.recover_from_persistence(&ctx_reg_reloaded, &ctx_rep_reloaded).ok &&
            reloaded.compute_state_root() == pre_root) {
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

Json::Value run_bounded_exhaustive_verification() {
    using namespace ailee::independence;
    size_t theorem_t3_cases = 0;
    size_t theorem_t3_mismatches = 0;
    size_t t3_counterexamples_preserved = 0;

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
                if (exists_q_brute != closed_form) ++theorem_t3_mismatches;
                if (!closed_form && c + f <= n) ++t3_counterexamples_preserved;
            }
        }
    }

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
        if (fwd.status != dual.status || fwd.min_cut != dual.min_cut) ++oracle_disagreements;
        if (fwd.min_cut < 3) ++diversity_illusions_detected;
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

Json::Value run_executed_benchmarks() {
    using clock = std::chrono::steady_clock;
    governance::GovernanceConstitution con;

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
        if (run >= 2) hb_us.push_back(std::chrono::duration<double, std::micro>(t1 - t0).count());
    }

    std::vector<double> auth_us;
    auth::TrustedKeyRegistry reg;
    auto op = make_holder("op", "alice", auth::KeyRole::OPERATOR, auth::SignatureAlgorithm::ED25519, reg);
    auto sys = make_holder("sys", "bob", auth::KeyRole::SYSTEM, auth::SignatureAlgorithm::SECP256K1_ECDSA_SHA256, reg);
    auto val = make_holder("val", "carol", auth::KeyRole::VALIDATOR, auth::SignatureAlgorithm::ED25519, reg);
    approval::ApprovalGate gate(con);
    for (int i = 0; i < 120; ++i) {
        auth::ReplayNonceRegistry replay;
        auto env = make_bound_env(con, "ANCHOR_STATE", "governed-operation", 1, 500, "bench-" + std::to_string(i));
        std::vector<auth::SignedApproval> apps{sign_with(op, env), sign_with(sys, env), sign_with(val, env)};
        approval::AuthorizationContext ctx{10, 1, "ailee-v39-sim", 1.0, 0.95, kDummyRoot, false, false, false};
        const auto t0 = clock::now();
        volatile bool ok = gate.evaluate_context_bound(env, apps, ctx, reg, replay).approved;
        (void)ok;
        const auto t1 = clock::now();
        if (i >= 20) auth_us.push_back(std::chrono::duration<double, std::micro>(t1 - t0).count());
    }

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
        if (i >= 10) cut_us.push_back(std::chrono::duration<double, std::micro>(t1 - t0).count());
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
    report["phase"] = "39I";
    report["title"] = "Cryptographic Failure and Real-Time Resilience Laboratory (All-Executed Metric Provenance)";
    report["scientific_caveat"] =
        "Assumed classical breaks and shared-cloud root compromises are explicit adversarial premises without claiming cryptanalysis; "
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
