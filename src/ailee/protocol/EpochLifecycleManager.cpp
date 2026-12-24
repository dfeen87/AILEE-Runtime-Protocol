#include "ailee/protocol/EpochLifecycleManager.hpp"

#include <algorithm>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <json/json.h>
#include <locale>
#include <sstream>
#include <unistd.h>

namespace fs = std::filesystem;

namespace ailee::protocol {

namespace {

std::string sha256_prefixed_str(const std::string& data) {
    return auth::sha256_prefixed(data);
}

bool write_file_atomic(const std::string& target_path, const std::string& content, std::string* err) {
    try {
        const fs::path target(target_path);
        if (target.has_parent_path()) {
            fs::create_directories(target.parent_path());
        }
        const std::string tmp_path = target_path + ".tmp." + std::to_string(::getpid());
        const int fd = ::open(tmp_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (fd < 0) {
            if (err) *err = "Failed opening temporary snapshot file";
            return false;
        }
        size_t total = 0;
        while (total < content.size()) {
            const ssize_t n = ::write(fd, content.data() + total, content.size() - total);
            if (n <= 0) {
                ::close(fd);
                fs::remove(tmp_path);
                if (err) *err = "Failed writing temporary snapshot file";
                return false;
            }
            total += static_cast<size_t>(n);
        }
        if (::fsync(fd) != 0) {
            ::close(fd);
            fs::remove(tmp_path);
            if (err) *err = "Failed fsync on temporary snapshot file";
            return false;
        }
        ::close(fd);
        if (::rename(tmp_path.c_str(), target_path.c_str()) != 0) {
            fs::remove(tmp_path);
            if (err) *err = "Failed atomic rename of snapshot file";
            return false;
        }
        return true;
    } catch (const std::exception& ex) {
        if (err) *err = ex.what();
        return false;
    }
}

bool append_line_fsync(const std::string& path, const std::string& line) {
    try {
        const fs::path p(path);
        if (p.has_parent_path()) {
            fs::create_directories(p.parent_path());
        }
        const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_APPEND, 0600);
        if (fd < 0) return false;
        const std::string full = line + "\n";
        size_t total = 0;
        while (total < full.size()) {
            const ssize_t n = ::write(fd, full.data() + total, full.size() - total);
            if (n <= 0) {
                ::close(fd);
                return false;
            }
            total += static_cast<size_t>(n);
        }
        if (::fsync(fd) != 0) {
            ::close(fd);
            return false;
        }
        ::close(fd);
        return true;
    } catch (...) {
        return false;
    }
}

std::string json_compact(const Json::Value& v) {
    Json::StreamWriterBuilder wb;
    wb["indentation"] = "";
    wb["commentStyle"] = "None";
    return Json::writeString(wb, v);
}

bool parse_json(const std::string& s, Json::Value& out) {
    Json::CharReaderBuilder rb;
    Json::CharReaderBuilder::strictMode(&rb.settings_);
    rb["allowComments"] = false;
    std::string errs;
    std::istringstream iss(s);
    return Json::parseFromStream(rb, iss, &out, &errs);
}

Json::Value entry_to_json(const ledger::AlcoaEntry& e) {
    Json::Value v;
    v["entry_id"] = e.entry_id;
    v["parent_entry_id"] = e.parent_entry_id;
    v["operator_id"] = e.operator_id;
    v["system_id"] = e.system_id;
    v["operator_signature"] = e.operator_signature;
    v["human_readable_summary"] = e.human_readable_summary;
    v["regime_label"] = e.regime_label;
    v["compartment_label"] = e.compartment_label;
    v["timestamp_utc"] = static_cast<Json::UInt64>(e.timestamp_utc);
    v["epoch_id"] = static_cast<Json::UInt64>(e.epoch_id);
    v["epoch_hash"] = e.epoch_hash;
    v["source_system"] = e.source_system;
    v["posture_regime_id"] = e.posture_regime_id;
    v["posture_score"] = e.posture_score;
    v["zk_recursion_root"] = e.zk_recursion_root;
    v["temporal_coherence_index"] = e.temporal_coherence_index;
    v["signal_energy"] = e.signal_energy;
    v["coherence_score"] = e.coherence_score;
    v["policy_version"] = e.policy_version;
    v["policy_digest"] = e.policy_digest;
    v["envelope_digest"] = e.envelope_digest;
    v["runtime_network_id"] = e.runtime_network_id;
    v["transition_context"] = e.transition_context;
    v["qualified_authorization"] = e.qualified_authorization;
    v["distinct_verified_signers"] = static_cast<Json::UInt64>(e.distinct_verified_signers);
    return v;
}

ledger::AlcoaEntry json_to_entry(const Json::Value& v) {
    ledger::AlcoaEntry e;
    e.entry_id = v["entry_id"].asString();
    e.parent_entry_id = v["parent_entry_id"].asString();
    e.operator_id = v["operator_id"].asString();
    e.system_id = v["system_id"].asString();
    e.operator_signature = v["operator_signature"].asString();
    e.human_readable_summary = v["human_readable_summary"].asString();
    e.regime_label = v["regime_label"].asString();
    e.compartment_label = v["compartment_label"].asString();
    e.timestamp_utc = v["timestamp_utc"].asUInt64();
    e.epoch_id = v["epoch_id"].asUInt64();
    e.epoch_hash = v["epoch_hash"].asString();
    e.source_system = v["source_system"].asString();
    e.posture_regime_id = v["posture_regime_id"].asString();
    e.posture_score = v["posture_score"].asDouble();
    e.zk_recursion_root = v["zk_recursion_root"].asString();
    e.temporal_coherence_index = v["temporal_coherence_index"].asDouble();
    e.signal_energy = v["signal_energy"].asDouble();
    e.coherence_score = v["coherence_score"].asDouble();
    e.policy_version = v["policy_version"].asString();
    e.policy_digest = v["policy_digest"].asString();
    e.envelope_digest = v["envelope_digest"].asString();
    e.runtime_network_id = v["runtime_network_id"].asString();
    e.transition_context = v["transition_context"].asString();
    e.qualified_authorization = v["qualified_authorization"].asBool();
    e.distinct_verified_signers = static_cast<uint32_t>(v["distinct_verified_signers"].asUInt64());
    return e;
}

Json::Value key_to_json(const auth::TrustedKeyRecord& k) {
    Json::Value v;
    v["key_id"] = k.key_id;
    v["signer_id"] = k.signer_id;
    v["role"] = static_cast<int>(k.role);
    v["algorithm"] = static_cast<int>(k.algorithm);
    v["public_key_hex"] = k.public_key_hex;
    v["allowed_network_id"] = k.allowed_network_id;
    v["valid_from_epoch"] = static_cast<Json::UInt64>(k.valid_from_epoch);
    v["valid_until_epoch"] = static_cast<Json::UInt64>(k.valid_until_epoch);
    v["revoked"] = k.revoked;
    Json::Value ops(Json::arrayValue);
    for (const auto& op : k.allowed_operations) ops.append(op);
    v["allowed_operations"] = ops;
    return v;
}

auth::TrustedKeyRecord json_to_key(const Json::Value& v) {
    auth::TrustedKeyRecord k;
    k.key_id = v["key_id"].asString();
    k.signer_id = v["signer_id"].asString();
    k.role = static_cast<auth::KeyRole>(v["role"].asInt());
    k.algorithm = static_cast<auth::SignatureAlgorithm>(v["algorithm"].asInt());
    k.public_key_hex = v["public_key_hex"].asString();
    k.allowed_network_id = v["allowed_network_id"].asString();
    k.valid_from_epoch = v["valid_from_epoch"].asUInt64();
    k.valid_until_epoch = v["valid_until_epoch"].asUInt64();
    k.revoked = v["revoked"].asBool();
    for (const auto& op : v["allowed_operations"]) k.allowed_operations.push_back(op.asString());
    return k;
}

Json::Value nonce_to_json(const auth::ReplayNonceRegistry::NonceKey& nk) {
    Json::Value v;
    v["network"] = std::get<0>(nk);
    v["epoch"] = static_cast<Json::UInt64>(std::get<1>(nk));
    v["principal"] = std::get<2>(nk);
    v["nonce"] = std::get<3>(nk);
    return v;
}

auth::ReplayNonceRegistry::NonceKey json_to_nonce(const Json::Value& v) {
    return std::make_tuple(
        v["network"].asString(),
        v["epoch"].asUInt64(),
        v["principal"].asString(),
        v["nonce"].asString()
    );
}

EpochLifecycleStatus status_from_string(const std::string& s) {
    if (s == "ACTIVE") return EpochLifecycleStatus::ACTIVE;
    if (s == "EXPIRED") return EpochLifecycleStatus::EXPIRED;
    if (s == "RENEWED") return EpochLifecycleStatus::RENEWED;
    if (s == "REVOKED") return EpochLifecycleStatus::REVOKED;
    return EpochLifecycleStatus::RECOVERED_LOCAL_ONLY;
}

bool has_any_authentic_signature_ignoring_revocation(
    const auth::AuthorizationEnvelope& env,
    const std::vector<auth::SignedApproval>& approvals,
    const auth::TrustedKeyRegistry& registry
) {
    const std::string expected_digest = env.envelope_digest();
    const std::string msg = env.canonical_signing_bytes();
    for (const auto& app : approvals) {
        if (app.bound_envelope_digest != expected_digest) continue;
        auto it = registry.keys().find(app.key_id);
        if (it == registry.keys().end()) continue;
        const auto& key = it->second;
        if (key.signer_id != app.signer_id || key.algorithm != app.algorithm) continue;
        const auto vr = auth::CryptographicVerifier::verify_signature(key, msg, app.signature_hex);
        if (vr.verified) return true;
    }
    return false;
}

} // namespace

std::string epoch_status_to_string(EpochLifecycleStatus status) {
    switch (status) {
        case EpochLifecycleStatus::ACTIVE: return "ACTIVE";
        case EpochLifecycleStatus::EXPIRED: return "EXPIRED";
        case EpochLifecycleStatus::RENEWED: return "RENEWED";
        case EpochLifecycleStatus::REVOKED: return "REVOKED";
        case EpochLifecycleStatus::RECOVERED_LOCAL_ONLY: return "RECOVERED_LOCAL_ONLY";
    }
    return "REVOKED";
}

EpochLifecycleManager::EpochLifecycleManager(
    const governance::GovernanceConstitution& constitution,
    std::string journal_dir
)
    : constitution_(constitution),
      approval_gate_(constitution),
      journal_dir_(std::move(journal_dir)) {
    EpochStateRecord genesis;
    genesis.epoch_id = 1;
    genesis.parent_epoch_id = 0;
    genesis.epoch_hash = sha256_prefixed_str("AILEE_EPOCH_1");
    genesis.policy_version = constitution_.rules().policy_version;
    genesis.policy_digest = constitution_.policy_digest();
    genesis.transition_context = "genesis-activation";
    genesis.activated_tick = 1;
    genesis.expires_tick = constitution_.rules().max_epoch_duration_ticks;
    genesis.status = EpochLifecycleStatus::ACTIVE;
    epochs_[1] = genesis;
}

void EpochLifecycleManager::configure_persistence(const std::string& journal_dir) {
    journal_dir_ = journal_dir;
}

void EpochLifecycleManager::inject_write_failure_for_test(bool fail_wal_write, bool fail_snapshot_write) {
    fail_wal_write_for_test_ = fail_wal_write;
    fail_snapshot_write_for_test_ = fail_snapshot_write;
}

void EpochLifecycleManager::sync_expiry_locked() {
    auto it = epochs_.find(active_epoch_id_);
    if (it != epochs_.end() && it->second.status == EpochLifecycleStatus::ACTIVE &&
        current_tick_ > it->second.expires_tick) {
        it->second.status = EpochLifecycleStatus::EXPIRED;
        it->second.status_reason = "Epoch TTL expired at tick " + std::to_string(current_tick_);
    }
}

void EpochLifecycleManager::advance_tick(uint64_t new_tick) {
    if (new_tick >= current_tick_) {
        current_tick_ = new_tick;
    }
    sync_expiry_locked();
}

bool EpochLifecycleManager::is_key_permanently_revoked(const std::string& key_id) const {
    return revoked_key_ids_.count(key_id) > 0;
}

bool EpochLifecycleManager::is_epoch_revoked(uint64_t epoch_id) const {
    return revoked_epoch_ids_.count(epoch_id) > 0;
}

bool EpochLifecycleManager::is_approval_tombstoned(const std::string& envelope_digest) const {
    return rejected_envelope_digests_.count(envelope_digest) > 0;
}

std::string EpochLifecycleManager::compute_state_root() const {
    std::ostringstream oss;
    oss.imbue(std::locale::classic());
    oss << "AILEE_EPOCH_STATE_V2|" << active_epoch_id_ << "|" << highest_epoch_id_ << "|"
        << current_tick_ << "|" << last_applied_seq_ << "|" << last_journal_digest_ << "|"
        << accepted_ledger_.get_latest_entry().entry_id << "|" << accepted_ledger_.size() << "|"
        << durably_consumed_nonces_.size() << "|" << durably_enrolled_keys_.size() << "|";
    for (const auto& [eid, rec] : epochs_) {
        oss << eid << ":" << epoch_status_to_string(rec.status) << ":" << rec.expires_tick << ":" << rec.policy_digest << ",";
    }
    oss << "|REV_K:";
    for (const auto& k : revoked_key_ids_) oss << k << ",";
    oss << "|REV_E:";
    for (const auto& e : revoked_epoch_ids_) oss << e << ",";
    oss << "|TOMB:";
    for (const auto& t : rejected_envelope_digests_) oss << t << ",";
    return sha256_prefixed_str(oss.str());
}

void EpochLifecycleManager::record_rejection(
    uint64_t epoch_id,
    const std::string& operation,
    const std::string& envelope_digest,
    const std::string& policy_digest,
    const std::string& reason,
    bool authenticated_revoked_tombstone
) {
    // CRITICAL NON-POISONING INVARIANT:
    // Only cryptographically authenticated attempts signed under a revoked/expired key or epoch
    // can add `envelope_digest` to `rejected_envelope_digests_`. Unauthenticated or forged
    // rejections record separated audit evidence ONLY without blocking future legitimate approvals!
    if (authenticated_revoked_tombstone && !envelope_digest.empty()) {
        rejected_envelope_digests_.insert(envelope_digest);
    }
    RejectionEvidenceRecord ev;
    ev.sequence = rejection_evidence_.size() + 1;
    ev.tick = current_tick_;
    ev.epoch_id = epoch_id;
    ev.operation = operation;
    ev.envelope_digest = envelope_digest;
    ev.policy_digest = policy_digest;
    ev.reason = reason;
    ev.evidence_digest = sha256_prefixed_str(
        "REJ|" + std::to_string(ev.sequence) + "|" + std::to_string(ev.tick) + "|" +
        std::to_string(ev.epoch_id) + "|" + operation + "|" + envelope_digest + "|" + reason
    );
    rejection_evidence_.push_back(ev);

    if (!journal_dir_.empty()) {
        Json::Value j;
        j["sequence"] = static_cast<Json::UInt64>(ev.sequence);
        j["tick"] = static_cast<Json::UInt64>(ev.tick);
        j["epoch_id"] = static_cast<Json::UInt64>(ev.epoch_id);
        j["operation"] = ev.operation;
        j["envelope_digest"] = ev.envelope_digest;
        j["policy_digest"] = ev.policy_digest;
        j["reason"] = ev.reason;
        j["authenticated_revoked_tombstone"] = authenticated_revoked_tombstone;
        j["evidence_digest"] = ev.evidence_digest;
        append_line_fsync(journal_dir_ + "/rejection_evidence.jsonl", json_compact(j));
    }
}

bool EpochLifecycleManager::append_accepted_journal_atomic(
    const std::string& event_type,
    const std::string& payload_json_str,
    const std::string& event_digest,
    uint64_t& out_new_seq,
    std::string& out_new_digest
) const {
    if (applied_event_digests_.count(event_digest) > 0) {
        out_new_seq = last_applied_seq_;
        out_new_digest = last_journal_digest_;
        return true;
    }
    Json::Value payload_val;
    if (!parse_json(payload_json_str, payload_val)) {
        return false;
    }
    const std::string canon_payload = json_compact(payload_val);
    const uint64_t next_seq = last_applied_seq_ + 1;
    const std::string prev = last_journal_digest_;
    const std::string record_digest = sha256_prefixed_str(
        "WAL_V1|" + std::to_string(next_seq) + "|" + event_type + "|" +
        prev + "|" + event_digest + "|" + canon_payload
    );

    if (!journal_dir_.empty()) {
        if (fail_wal_write_for_test_) {
            return false;
        }
        Json::Value row;
        row["seq"] = static_cast<Json::UInt64>(next_seq);
        row["event_type"] = event_type;
        row["prev_digest"] = prev;
        row["event_digest"] = event_digest;
        row["record_digest"] = record_digest;
        row["payload"] = payload_val;
        if (!append_line_fsync(journal_dir_ + "/accepted_journal.jsonl", json_compact(row))) {
            return false;
        }
    }

    out_new_seq = next_seq;
    out_new_digest = record_digest;
    return true;
}

EpochTransitionOutcome EpochLifecycleManager::execute_governed_operation(
    const posture::PostureEvaluationInput& telemetry,
    const auth::AuthorizationEnvelope& envelope,
    const std::string& base_payload_digest,
    const std::vector<auth::SignedApproval>& approvals,
    const std::vector<uint64_t>& approval_claimed_epochs,
    auth::TrustedKeyRegistry& registry,
    auth::ReplayNonceRegistry& replay_cache,
    const std::string& transition_context
) {
    registry.seal_bootstrap();
    sync_expiry_locked();
    const std::string env_digest = envelope.envelope_digest();
    const std::string pol_digest = constitution_.policy_digest();

    auto fail = [&](const std::string& reason, bool tombstone = false) -> EpochTransitionOutcome {
        record_rejection(active_epoch_id_, envelope.operation, env_digest, pol_digest, reason, tombstone);
        EpochTransitionOutcome out;
        out.accepted = false;
        out.active_epoch_id = active_epoch_id_;
        out.rejection_evidence_digest = rejection_evidence_.back().evidence_digest;
        out.state_root = compute_state_root();
        out.detail = reason;
        return out;
    };

    if (rejected_envelope_digests_.count(env_digest) > 0) {
        return fail("Tombstoned revoked-authority approval cannot be resurrected", false);
    }

    const std::string expected_bound_digest = auth::canonical_transition_payload_digest(
        envelope.operation, transition_context, base_payload_digest, 0, active_epoch_id_
    );
    if (envelope.payload_digest != expected_bound_digest) {
        return fail("Unbound transition parameter: envelope.payload_digest does not bind transition_context/payload", false);
    }

    auto ep_it = epochs_.find(active_epoch_id_);
    const bool auth_signed = has_any_authentic_signature_ignoring_revocation(envelope, approvals, registry);
    if (ep_it == epochs_.end() || ep_it->second.status != EpochLifecycleStatus::ACTIVE ||
        revoked_epoch_ids_.count(active_epoch_id_) > 0) {
        return fail("Active epoch is not valid/active (expired or revoked)", auth_signed);
    }

    if (!approval_claimed_epochs.empty()) {
        if (approval_claimed_epochs.size() != approvals.size()) {
            return fail("Malformed claimed epoch vector length", false);
        }
        for (uint64_t ce : approval_claimed_epochs) {
            if (ce != active_epoch_id_) {
                return fail("Cross-epoch approval pooling rejected: approval epoch mismatch", auth_signed);
            }
        }
    }

    for (const auto& app : approvals) {
        if (revoked_key_ids_.count(app.key_id) > 0) {
            return fail("Permanently revoked key cannot be reused: " + app.key_id, auth_signed);
        }
    }

    const auto posture = posture_engine_.evaluate(telemetry);
    if (!posture.canonical_signal_energy.has_value()) {
        return fail("Non-finite telemetry input rejected", false);
    }

    approval::AuthorizationContext ctx;
    ctx.current_tick = current_tick_;
    ctx.current_epoch = active_epoch_id_;
    ctx.runtime_network_id = constitution_.rules().runtime_network_id;
    ctx.authoritative_posture_score = posture.risk_score;
    ctx.authoritative_temporal_coherence = posture.temporal_coherence_index;
    ctx.require_post_quantum = constitution_.rules().require_post_quantum_approval;
    ctx.require_verified_zk_proof = constitution_.rules().require_verified_zk_proof;

    // Evaluate read-only WITHOUT consuming replay nonce until durable WAL fsync succeeds!
    const auto decision = approval_gate_.evaluate_context_bound(
        envelope, approvals, ctx, registry, replay_cache, /*consume_replay_nonce=*/false
    );
    if (!decision.approved || !decision.qualified_authorization) {
        return fail(decision.rejection_reason, false);
    }

    ledger::AlcoaEntry entry;
    entry.operator_id = envelope.principal_id;
    entry.system_id = "ailee-v39-epoch-runtime";
    entry.operator_signature = decision.envelope_digest;
    entry.human_readable_summary = "Epoch " + std::to_string(active_epoch_id_) + " " + envelope.operation;
    entry.regime_label = posture.regime_id;
    entry.compartment_label = "epoch-governance";
    entry.epoch_id = active_epoch_id_;
    entry.epoch_hash = ep_it->second.epoch_hash;
    entry.source_system = "AILEE-Runtime-Protocol";
    entry.posture_regime_id = posture.regime_id;
    entry.posture_score = posture.risk_score;
    entry.zk_recursion_root = "0x0000000000000000000000000000000000000000000000000000000000000000";
    entry.temporal_coherence_index = posture.temporal_coherence_index;
    entry.signal_energy = *posture.canonical_signal_energy;
    entry.coherence_score = posture.temporal_coherence_index;
    entry.policy_version = envelope.policy_version;
    entry.policy_digest = envelope.policy_digest;
    entry.envelope_digest = decision.envelope_digest;
    entry.runtime_network_id = envelope.runtime_network_id;
    entry.transition_context = transition_context;
    entry.qualified_authorization = true;
    entry.distinct_verified_signers = decision.distinct_verified_signers;

    ledger::AlcoaLedger staged_ledger = accepted_ledger_;
    const std::string entry_id = staged_ledger.record_entry(entry);
    const auto nonce_key = std::make_tuple(
        envelope.runtime_network_id, envelope.key_epoch, envelope.principal_id, envelope.replay_nonce
    );

    Json::Value payload;
    payload["entry"] = entry_to_json(staged_ledger.get_latest_entry());
    payload["tick"] = static_cast<Json::UInt64>(current_tick_);
    payload["replay_key"] = nonce_to_json(nonce_key);

    uint64_t new_seq = 0;
    std::string new_digest;
    if (!append_accepted_journal_atomic("AUTHORIZED_TRANSITION", json_compact(payload), decision.envelope_digest, new_seq, new_digest)) {
        auto res = fail("Durable WAL append failed; transition aborted atomically without committing state or replay nonce", false);
        res.durable_write_failed = true;
        return res;
    }

    // Commit in-memory state ONLY after durable WAL fsync succeeded!
    accepted_ledger_ = std::move(staged_ledger);
    replay_cache.record_nonce(envelope.runtime_network_id, envelope.key_epoch, envelope.principal_id, envelope.replay_nonce);
    durably_consumed_nonces_.insert(nonce_key);
    last_applied_seq_ = new_seq;
    last_journal_digest_ = new_digest;
    applied_event_digests_.insert(decision.envelope_digest);

    EpochTransitionOutcome ok;
    ok.accepted = true;
    ok.active_epoch_id = active_epoch_id_;
    ok.ledger_entry_id = entry_id;
    ok.state_root = compute_state_root();
    ok.detail = "Committed governed transition in epoch " + std::to_string(active_epoch_id_);
    return ok;
}

EpochTransitionOutcome EpochLifecycleManager::renew_epoch(
    const posture::PostureEvaluationInput& telemetry,
    const auth::AuthorizationEnvelope& envelope,
    const std::string& base_payload_digest,
    const std::vector<auth::SignedApproval>& approvals,
    auth::TrustedKeyRegistry& registry,
    auth::ReplayNonceRegistry& replay_cache,
    uint64_t new_epoch_duration_ticks
) {
    registry.seal_bootstrap();
    sync_expiry_locked();
    const std::string env_dig = envelope.envelope_digest();
    const std::string pol_dig = constitution_.policy_digest();

    auto fail = [&](const std::string& reason, bool wal_err = false) -> EpochTransitionOutcome {
        record_rejection(active_epoch_id_, envelope.operation, env_dig, pol_dig, reason, false);
        return {false, false, false, false, wal_err, active_epoch_id_, "", rejection_evidence_.back().evidence_digest, compute_state_root(), reason};
    };

    if (envelope.operation != "RENEW_AUTHORIZATION_EPOCH") {
        return fail("Renewal requires operation RENEW_AUTHORIZATION_EPOCH");
    }
    const auto& rules = constitution_.rules();
    if (new_epoch_duration_ticks < rules.min_epoch_duration_ticks ||
        new_epoch_duration_ticks > rules.max_epoch_duration_ticks) {
        return fail("Renewal duration outside policy bounds");
    }

    const uint64_t next_id = highest_epoch_id_ + 1;
    const std::string expected_bound = auth::canonical_transition_payload_digest(
        "RENEW_AUTHORIZATION_EPOCH", "governed-epoch-renewal", base_payload_digest, new_epoch_duration_ticks, next_id
    );
    if (envelope.payload_digest != expected_bound) {
        return fail("Renewal envelope.payload_digest does not bind duration/target epoch");
    }

    auto ep_it = epochs_.find(active_epoch_id_);
    if (ep_it == epochs_.end() || ep_it->second.status != EpochLifecycleStatus::ACTIVE ||
        revoked_epoch_ids_.count(active_epoch_id_) > 0) {
        return fail("Active epoch is not renewable (expired or revoked)");
    }

    const auto posture = posture_engine_.evaluate(telemetry);
    if (!posture.canonical_signal_energy.has_value()) {
        return fail("Non-finite telemetry input rejected");
    }

    approval::AuthorizationContext ctx;
    ctx.current_tick = current_tick_;
    ctx.current_epoch = active_epoch_id_;
    ctx.runtime_network_id = rules.runtime_network_id;
    ctx.authoritative_posture_score = posture.risk_score;
    ctx.authoritative_temporal_coherence = posture.temporal_coherence_index;
    ctx.require_post_quantum = rules.require_post_quantum_approval;
    ctx.require_verified_zk_proof = rules.require_verified_zk_proof;

    const auto decision = approval_gate_.evaluate_context_bound(
        envelope, approvals, ctx, registry, replay_cache, /*consume_replay_nonce=*/false
    );
    if (!decision.approved || !decision.qualified_authorization) {
        return fail(decision.rejection_reason);
    }

    ledger::AlcoaEntry entry;
    entry.operator_id = envelope.principal_id;
    entry.system_id = "ailee-v39-epoch-runtime";
    entry.operator_signature = env_dig;
    entry.human_readable_summary = "Renew epoch " + std::to_string(active_epoch_id_) + " -> " + std::to_string(next_id);
    entry.regime_label = posture.regime_id;
    entry.compartment_label = "epoch-governance";
    entry.epoch_id = active_epoch_id_;
    entry.epoch_hash = ep_it->second.epoch_hash;
    entry.source_system = "AILEE-Runtime-Protocol";
    entry.posture_regime_id = posture.regime_id;
    entry.posture_score = posture.risk_score;
    entry.zk_recursion_root = "0x0000000000000000000000000000000000000000000000000000000000000000";
    entry.temporal_coherence_index = posture.temporal_coherence_index;
    entry.signal_energy = *posture.canonical_signal_energy;
    entry.coherence_score = posture.temporal_coherence_index;
    entry.policy_version = envelope.policy_version;
    entry.policy_digest = envelope.policy_digest;
    entry.envelope_digest = env_dig;
    entry.runtime_network_id = envelope.runtime_network_id;
    entry.transition_context = "governed-epoch-renewal";
    entry.qualified_authorization = true;
    entry.distinct_verified_signers = decision.distinct_verified_signers;

    ledger::AlcoaLedger staged_ledger = accepted_ledger_;
    const std::string entry_id = staged_ledger.record_entry(entry);

    EpochStateRecord next;
    next.epoch_id = next_id;
    next.parent_epoch_id = active_epoch_id_;
    next.epoch_hash = sha256_prefixed_str("AILEE_EPOCH_" + std::to_string(next_id) + "|" + entry_id);
    next.policy_version = rules.policy_version;
    next.policy_digest = pol_dig;
    next.transition_context = "governed-epoch-renewal";
    next.activated_tick = current_tick_;
    next.expires_tick = current_tick_ + new_epoch_duration_ticks;
    next.status = EpochLifecycleStatus::ACTIVE;

    const auto nonce_key = std::make_tuple(
        envelope.runtime_network_id, envelope.key_epoch, envelope.principal_id, envelope.replay_nonce
    );
    Json::Value p;
    p["old_epoch_id"] = static_cast<Json::UInt64>(next.parent_epoch_id);
    p["new_epoch_id"] = static_cast<Json::UInt64>(next.epoch_id);
    p["epoch_hash"] = next.epoch_hash;
    p["policy_version"] = next.policy_version;
    p["policy_digest"] = next.policy_digest;
    p["activated_tick"] = static_cast<Json::UInt64>(next.activated_tick);
    p["expires_tick"] = static_cast<Json::UInt64>(next.expires_tick);
    p["entry"] = entry_to_json(staged_ledger.get_latest_entry());
    p["replay_key"] = nonce_to_json(nonce_key);

    uint64_t new_seq = 0;
    std::string new_digest;
    if (!append_accepted_journal_atomic("EPOCH_RENEW", json_compact(p), env_dig, new_seq, new_digest)) {
        return fail("Durable WAL append failed during epoch renewal; aborted atomically", true);
    }

    accepted_ledger_ = std::move(staged_ledger);
    replay_cache.record_nonce(envelope.runtime_network_id, envelope.key_epoch, envelope.principal_id, envelope.replay_nonce);
    durably_consumed_nonces_.insert(nonce_key);
    epochs_[active_epoch_id_].status = EpochLifecycleStatus::RENEWED;
    epochs_[active_epoch_id_].status_reason = "Renewed into epoch " + std::to_string(next_id);
    epochs_[next_id] = next;
    active_epoch_id_ = next_id;
    highest_epoch_id_ = next_id;
    last_applied_seq_ = new_seq;
    last_journal_digest_ = new_digest;
    applied_event_digests_.insert(env_dig);

    return {true, false, false, false, false, active_epoch_id_, entry_id, "", compute_state_root(), "Epoch renewed cleanly"};
}

EpochTransitionOutcome EpochLifecycleManager::enroll_key_governed(
    const posture::PostureEvaluationInput& telemetry,
    const auth::AuthorizationEnvelope& envelope,
    const auth::TrustedKeyRecord& new_key,
    const std::vector<auth::SignedApproval>& approvals,
    auth::TrustedKeyRegistry& registry,
    auth::ReplayNonceRegistry& replay_cache
) {
    registry.seal_bootstrap();
    sync_expiry_locked();
    const std::string env_dig = envelope.envelope_digest();
    const std::string pol_dig = constitution_.policy_digest();

    auto fail = [&](const std::string& reason, bool wal_err = false) -> EpochTransitionOutcome {
        record_rejection(active_epoch_id_, envelope.operation, env_dig, pol_dig, reason, false);
        return {false, false, false, false, wal_err, active_epoch_id_, "", rejection_evidence_.back().evidence_digest, compute_state_root(), reason};
    };

    if (envelope.operation != "ENROLL_TRUSTED_KEY") {
        return fail("Key enrollment requires operation ENROLL_TRUSTED_KEY");
    }
    if (envelope.payload_digest != auth::TrustedKeyRegistry::canonical_key_enrollment_digest(new_key)) {
        return fail("Enrollment envelope payload_digest does not bind key specification");
    }
    std::string pk_err;
    if (!auth::TrustedKeyRegistry::validate_public_key_encoding(new_key.algorithm, new_key.public_key_hex, &pk_err)) {
        return fail(pk_err);
    }

    auto ep_it = epochs_.find(active_epoch_id_);
    if (ep_it == epochs_.end() || ep_it->second.status != EpochLifecycleStatus::ACTIVE) {
        return fail("Active epoch required for key enrollment");
    }
    const auto posture = posture_engine_.evaluate(telemetry);
    if (!posture.canonical_signal_energy.has_value()) return fail("Non-finite telemetry");

    approval::AuthorizationContext ctx;
    ctx.current_tick = current_tick_;
    ctx.current_epoch = active_epoch_id_;
    ctx.runtime_network_id = constitution_.rules().runtime_network_id;
    ctx.authoritative_posture_score = posture.risk_score;
    ctx.authoritative_temporal_coherence = posture.temporal_coherence_index;
    ctx.require_post_quantum = constitution_.rules().require_post_quantum_approval;
    ctx.require_verified_zk_proof = constitution_.rules().require_verified_zk_proof;

    const auto decision = approval_gate_.evaluate_context_bound(
        envelope, approvals, ctx, registry, replay_cache, /*consume_replay_nonce=*/false
    );
    if (!decision.approved || !decision.qualified_authorization) return fail(decision.rejection_reason);

    const auto nonce_key = std::make_tuple(
        envelope.runtime_network_id, envelope.key_epoch, envelope.principal_id, envelope.replay_nonce
    );
    Json::Value p;
    p["key"] = key_to_json(new_key);
    p["tick"] = static_cast<Json::UInt64>(current_tick_);
    p["replay_key"] = nonce_to_json(nonce_key);

    uint64_t new_seq = 0;
    std::string new_digest;
    if (!append_accepted_journal_atomic("KEY_ENROLL", json_compact(p), env_dig, new_seq, new_digest)) {
        return fail("Durable WAL append failed during key enrollment", true);
    }
    std::string ins_err;
    if (!registry.insert_governed_key(new_key, &ins_err)) {
        return fail(ins_err);
    }

    replay_cache.record_nonce(envelope.runtime_network_id, envelope.key_epoch, envelope.principal_id, envelope.replay_nonce);
    durably_consumed_nonces_.insert(nonce_key);
    durably_enrolled_keys_[new_key.key_id] = new_key;
    last_applied_seq_ = new_seq;
    last_journal_digest_ = new_digest;
    applied_event_digests_.insert(env_dig);

    return {true, false, false, false, false, active_epoch_id_, "", "", compute_state_root(), "Enrolled trusted key cleanly"};
}

EpochTransitionOutcome EpochLifecycleManager::revoke_authority_governed(
    const posture::PostureEvaluationInput& telemetry,
    const auth::AuthorizationEnvelope& envelope,
    const std::vector<auth::SignedApproval>& approvals,
    uint64_t target_epoch_id,
    const std::string& target_key_id,
    const std::string& reason,
    auth::TrustedKeyRegistry& registry,
    auth::ReplayNonceRegistry& replay_cache
) {
    registry.seal_bootstrap();
    sync_expiry_locked();
    const std::string env_dig = envelope.envelope_digest();
    const std::string pol_dig = constitution_.policy_digest();

    auto fail = [&](const std::string& msg, bool wal_err = false) -> EpochTransitionOutcome {
        record_rejection(active_epoch_id_, envelope.operation, env_dig, pol_dig, msg, false);
        return {false, false, false, false, wal_err, active_epoch_id_, "", rejection_evidence_.back().evidence_digest, compute_state_root(), msg};
    };

    if (envelope.operation != "REVOKE_AUTHORITY") {
        return fail("Revocation requires operation REVOKE_AUTHORITY");
    }
    if (envelope.payload_digest != auth::canonical_revocation_payload_digest(target_epoch_id, target_key_id, reason)) {
        return fail("Revocation envelope payload_digest does not bind revocation target");
    }
    const auto posture = posture_engine_.evaluate(telemetry);
    if (!posture.canonical_signal_energy.has_value()) return fail("Non-finite telemetry");

    approval::AuthorizationContext ctx;
    ctx.current_tick = current_tick_;
    ctx.current_epoch = active_epoch_id_;
    ctx.runtime_network_id = constitution_.rules().runtime_network_id;
    ctx.authoritative_posture_score = posture.risk_score;
    ctx.authoritative_temporal_coherence = posture.temporal_coherence_index;
    ctx.require_post_quantum = constitution_.rules().require_post_quantum_approval;
    ctx.require_verified_zk_proof = constitution_.rules().require_verified_zk_proof;

    const auto decision = approval_gate_.evaluate_context_bound(
        envelope, approvals, ctx, registry, replay_cache, /*consume_replay_nonce=*/false
    );
    if (!decision.approved || !decision.qualified_authorization) return fail(decision.rejection_reason);

    const auto nonce_key = std::make_tuple(
        envelope.runtime_network_id, envelope.key_epoch, envelope.principal_id, envelope.replay_nonce
    );
    Json::Value p;
    p["epoch_id"] = static_cast<Json::UInt64>(target_epoch_id);
    p["key_id"] = target_key_id;
    p["reason"] = reason;
    p["tick"] = static_cast<Json::UInt64>(current_tick_);
    p["replay_key"] = nonce_to_json(nonce_key);

    uint64_t new_seq = 0;
    std::string new_digest;
    if (!append_accepted_journal_atomic("AUTHORITY_REVOKE", json_compact(p), env_dig, new_seq, new_digest)) {
        return fail("Durable WAL append failed during revocation", true);
    }

    replay_cache.record_nonce(envelope.runtime_network_id, envelope.key_epoch, envelope.principal_id, envelope.replay_nonce);
    durably_consumed_nonces_.insert(nonce_key);
    if (!target_key_id.empty()) {
        revoked_key_ids_.insert(target_key_id);
        registry.revoke_key(target_key_id);
        if (durably_enrolled_keys_.count(target_key_id) > 0) durably_enrolled_keys_[target_key_id].revoked = true;
    }
    if (target_epoch_id > 0 && epochs_.count(target_epoch_id) > 0) {
        revoked_epoch_ids_.insert(target_epoch_id);
        epochs_[target_epoch_id].status = EpochLifecycleStatus::REVOKED;
        epochs_[target_epoch_id].revoked_tick = current_tick_;
        epochs_[target_epoch_id].status_reason = reason;
    }
    last_applied_seq_ = new_seq;
    last_journal_digest_ = new_digest;
    applied_event_digests_.insert(env_dig);

    return {true, false, false, false, false, active_epoch_id_, "", "", compute_state_root(), "Authority monotonically revoked"};
}

EpochTransitionOutcome EpochLifecycleManager::revoke_authority_internal(
    uint64_t epoch_id,
    const std::string& key_id,
    const std::string& reason,
    auth::TrustedKeyRegistry* registry
) {
    Json::Value p;
    p["epoch_id"] = static_cast<Json::UInt64>(epoch_id);
    p["key_id"] = key_id;
    p["reason"] = reason;
    p["tick"] = static_cast<Json::UInt64>(current_tick_);
    const std::string ev_dig = sha256_prefixed_str("REVOKE|" + std::to_string(epoch_id) + "|" + key_id + "|" + std::to_string(current_tick_));

    uint64_t new_seq = 0;
    std::string new_digest;
    if (!append_accepted_journal_atomic("AUTHORITY_REVOKE", json_compact(p), ev_dig, new_seq, new_digest)) {
        return {false, false, false, false, true, active_epoch_id_, "", "", compute_state_root(), "Durable WAL write failed"};
    }

    if (!key_id.empty()) {
        revoked_key_ids_.insert(key_id);
        if (registry) registry->revoke_key(key_id);
        if (durably_enrolled_keys_.count(key_id) > 0) durably_enrolled_keys_[key_id].revoked = true;
    }
    if (epoch_id > 0 && epochs_.count(epoch_id) > 0) {
        revoked_epoch_ids_.insert(epoch_id);
        epochs_[epoch_id].status = EpochLifecycleStatus::REVOKED;
        epochs_[epoch_id].revoked_tick = current_tick_;
        epochs_[epoch_id].status_reason = reason;
    }
    last_applied_seq_ = new_seq;
    last_journal_digest_ = new_digest;
    applied_event_digests_.insert(ev_dig);

    return {true, false, false, false, false, active_epoch_id_, "", "", compute_state_root(), "Authority monotonically revoked"};
}

EpochTransitionOutcome EpochLifecycleManager::recover_governed(
    const posture::PostureEvaluationInput& telemetry,
    const auth::AuthorizationEnvelope& envelope,
    const std::string& base_payload_digest,
    const std::vector<auth::SignedApproval>& recovery_approvals,
    auth::TrustedKeyRegistry& registry,
    auth::ReplayNonceRegistry& replay_cache,
    uint64_t recovered_epoch_duration_ticks
) {
    registry.seal_bootstrap();
    sync_expiry_locked();
    const std::string env_dig = envelope.envelope_digest();
    const std::string pol_dig = constitution_.policy_digest();
    const auto& rules = constitution_.rules();

    auto fail = [&](const std::string& reason, bool tombstone = false, bool wal_err = false) -> EpochTransitionOutcome {
        record_rejection(active_epoch_id_, envelope.operation, env_dig, pol_dig, reason, tombstone);
        return {false, false, false, false, wal_err, active_epoch_id_, "", rejection_evidence_.back().evidence_digest, compute_state_root(), reason};
    };

    if (envelope.operation != "GOVERNED_EPOCH_RECOVERY") {
        return fail("Recovery requires explicit GOVERNED_EPOCH_RECOVERY operation");
    }
    if (rejected_envelope_digests_.count(env_dig) > 0) {
        return fail("Tombstoned recovery approval cannot be resurrected");
    }
    if (recovered_epoch_duration_ticks < rules.min_epoch_duration_ticks ||
        recovered_epoch_duration_ticks > rules.max_epoch_duration_ticks) {
        return fail("Recovered epoch duration outside policy bounds");
    }

    const uint64_t next_id = highest_epoch_id_ + 1;
    const std::string expected_bound = auth::canonical_transition_payload_digest(
        "GOVERNED_EPOCH_RECOVERY", "governed-recovery-local-only", base_payload_digest, recovered_epoch_duration_ticks, next_id
    );
    if (envelope.payload_digest != expected_bound) {
        return fail("Recovery envelope.payload_digest does not bind recovered duration and target epoch");
    }

    std::string env_err;
    if (!envelope.validate(&env_err)) {
        return fail(env_err);
    }
    if (envelope.runtime_network_id != rules.runtime_network_id) {
        return fail("Recovery network identity mismatch");
    }
    if (envelope.key_epoch != active_epoch_id_) {
        return fail("Recovery envelope must bind to current epoch boundary");
    }
    if (envelope.policy_version != rules.policy_version || envelope.policy_digest != pol_dig) {
        return fail("Recovery policy digest mismatch");
    }
    if (envelope.expiry_tick < current_tick_) {
        return fail("Recovery envelope expired");
    }
    if (replay_cache.has_seen(envelope.runtime_network_id, envelope.key_epoch, envelope.principal_id, envelope.replay_nonce)) {
        return fail("Recovery replay nonce already consumed");
    }
    if (rules.require_post_quantum_approval) {
        if (!auth::CryptographicVerifier::query_capability(auth::SignatureAlgorithm::ML_DSA_65).supported) {
            return fail("UNSUPPORTED_CAPABILITY: PQ recovery required but unavailable");
        }
    }
    if (rules.require_verified_zk_proof) {
        return fail("UNSUPPORTED_CAPABILITY: Verified ZK SNARK backend unavailable");
    }

    const auto posture = posture_engine_.evaluate(telemetry);
    if (!posture.canonical_signal_energy.has_value() ||
        posture.risk_score > rules.max_allowable_posture_score ||
        posture.temporal_coherence_index < rules.min_temporal_coherence) {
        return fail("Recovery blocked by policy posture or coherence threshold");
    }

    const std::string canonical_msg = envelope.canonical_signing_bytes();
    std::set<std::string> verified_recovery_signers;
    bool used_revoked_recovery_key = false;
    std::string last_err;

    for (const auto& app : recovery_approvals) {
        if (app.bound_envelope_digest != env_dig) {
            last_err = "Mixed-context recovery approval";
            continue;
        }
        if (revoked_key_ids_.count(app.key_id) > 0) {
            used_revoked_recovery_key = has_any_authentic_signature_ignoring_revocation(envelope, {app}, registry);
            last_err = "Revoked recovery key rejected: " + app.key_id;
            continue;
        }
        std::string lookup_err;
        auto rec_key = registry.lookup_eligible_key(
            app.key_id, app.signer_id, envelope.runtime_network_id,
            envelope.key_epoch, envelope.operation, &lookup_err
        );
        if (!rec_key.has_value()) {
            last_err = lookup_err;
            continue;
        }
        if (rec_key->role != auth::KeyRole::RECOVERY_AUTHORITY) {
            last_err = "Recovery requires RECOVERY_AUTHORITY key role";
            continue;
        }
        if (rec_key->algorithm != app.algorithm) {
            last_err = "Algorithm mismatch in recovery approval";
            continue;
        }
        if (rules.require_post_quantum_approval && !auth::is_post_quantum(rec_key->algorithm)) {
            last_err = "Non-PQ key cannot satisfy mandatory PQ recovery policy";
            continue;
        }
        const auto vres = auth::CryptographicVerifier::verify_signature(*rec_key, canonical_msg, app.signature_hex);
        if (!vres.verified) {
            last_err = vres.detail;
            continue;
        }
        verified_recovery_signers.insert(rec_key->signer_id);
    }

    if (verified_recovery_signers.size() < rules.min_recovery_quorum) {
        return fail(
            "Insufficient governed recovery signers (" + std::to_string(verified_recovery_signers.size()) +
            "/" + std::to_string(rules.min_recovery_quorum) + "): " + last_err,
            used_revoked_recovery_key
        );
    }

    EpochStateRecord recovered;
    recovered.epoch_id = next_id;
    recovered.parent_epoch_id = active_epoch_id_;
    recovered.epoch_hash = sha256_prefixed_str("AILEE_RECOVERED_EPOCH_" + std::to_string(next_id) + "|" + env_dig);
    recovered.policy_version = rules.policy_version;
    recovered.policy_digest = pol_dig;
    recovered.transition_context = "governed-recovery-local-only";
    recovered.activated_tick = current_tick_;
    recovered.expires_tick = current_tick_ + recovered_epoch_duration_ticks;
    recovered.status = EpochLifecycleStatus::ACTIVE;

    ledger::AlcoaEntry entry;
    entry.operator_id = envelope.principal_id;
    entry.system_id = "ailee-v39-governed-recovery";
    entry.operator_signature = env_dig;
    entry.human_readable_summary = "Governed local recovery to epoch " + std::to_string(next_id);
    entry.regime_label = posture.regime_id;
    entry.compartment_label = "governed-recovery";
    entry.epoch_id = next_id;
    entry.epoch_hash = recovered.epoch_hash;
    entry.source_system = "AILEE-Runtime-Protocol";
    entry.posture_regime_id = posture.regime_id;
    entry.posture_score = posture.risk_score;
    entry.zk_recursion_root = "0x0000000000000000000000000000000000000000000000000000000000000000";
    entry.temporal_coherence_index = posture.temporal_coherence_index;
    entry.signal_energy = *posture.canonical_signal_energy;
    entry.coherence_score = posture.temporal_coherence_index;
    entry.policy_version = envelope.policy_version;
    entry.policy_digest = pol_dig;
    entry.envelope_digest = env_dig;
    entry.runtime_network_id = envelope.runtime_network_id;
    entry.transition_context = "governed-recovery-local-only";
    entry.qualified_authorization = true;
    entry.distinct_verified_signers = static_cast<uint32_t>(verified_recovery_signers.size());

    ledger::AlcoaLedger staged_ledger = accepted_ledger_;
    const std::string entry_id = staged_ledger.record_entry(entry);
    const auto nonce_key = std::make_tuple(
        envelope.runtime_network_id, envelope.key_epoch, envelope.principal_id, envelope.replay_nonce
    );

    Json::Value p;
    p["old_epoch_id"] = static_cast<Json::UInt64>(recovered.parent_epoch_id);
    p["new_epoch_id"] = static_cast<Json::UInt64>(recovered.epoch_id);
    p["epoch_hash"] = recovered.epoch_hash;
    p["policy_version"] = recovered.policy_version;
    p["policy_digest"] = recovered.policy_digest;
    p["activated_tick"] = static_cast<Json::UInt64>(recovered.activated_tick);
    p["expires_tick"] = static_cast<Json::UInt64>(recovered.expires_tick);
    p["entry"] = entry_to_json(staged_ledger.get_latest_entry());
    p["replay_key"] = nonce_to_json(nonce_key);

    uint64_t new_seq = 0;
    std::string new_digest;
    if (!append_accepted_journal_atomic("GOVERNED_RECOVERY", json_compact(p), env_dig, new_seq, new_digest)) {
        return fail("Durable WAL append failed during recovery; aborted atomically", false, true);
    }

    accepted_ledger_ = std::move(staged_ledger);
    replay_cache.record_nonce(envelope.runtime_network_id, envelope.key_epoch, envelope.principal_id, envelope.replay_nonce);
    durably_consumed_nonces_.insert(nonce_key);
    if (epochs_[active_epoch_id_].status != EpochLifecycleStatus::REVOKED) {
        epochs_[active_epoch_id_].status = EpochLifecycleStatus::RECOVERED_LOCAL_ONLY;
    }
    epochs_[next_id] = recovered;
    active_epoch_id_ = next_id;
    highest_epoch_id_ = next_id;
    last_applied_seq_ = new_seq;
    last_journal_digest_ = new_digest;
    applied_event_digests_.insert(env_dig);

    return {
        true,
        false,
        true,
        false,
        false,
        active_epoch_id_,
        entry_id,
        "",
        compute_state_root(),
        "Governed local recovery succeeded (does NOT restore external Bitcoin consensus settlement)"
    };
}

EpochTransitionOutcome EpochLifecycleManager::reconcile_external_reorg(
    dual_clock::CheckpointStateMachine& checkpoint_sm,
    uint64_t active_tip_height,
    const std::map<uint64_t, dual_clock::ExternalBlockObservation>& active_chain,
    const std::string& reason
) {
    const auto orphaned = checkpoint_sm.reconcile_against_active_chain(active_tip_height, active_chain, current_tick_);
    for (const auto& cid : orphaned) {
        checkpoint_sm.reconcile_orphaned(cid, current_tick_, reason);
    }

    Json::Value p;
    p["active_tip_height"] = static_cast<Json::UInt64>(active_tip_height);
    p["orphaned_count"] = static_cast<Json::UInt64>(orphaned.size());
    p["reason"] = reason;
    p["tick"] = static_cast<Json::UInt64>(current_tick_);
    const std::string ev_dig = sha256_prefixed_str(
        "REORG|" + std::to_string(active_tip_height) + "|" + std::to_string(orphaned.size()) + "|" + reason + "|" + std::to_string(current_tick_)
    );

    uint64_t new_seq = 0;
    std::string new_digest;
    if (!append_accepted_journal_atomic("CHECKPOINT_REORG_RECONCILE", json_compact(p), ev_dig, new_seq, new_digest)) {
        return {false, false, false, false, true, active_epoch_id_, "", "", compute_state_root(), "Durable WAL write failed"};
    }
    last_applied_seq_ = new_seq;
    last_journal_digest_ = new_digest;
    applied_event_digests_.insert(ev_dig);

    return {
        true,
        false,
        true,
        false,
        false,
        active_epoch_id_,
        "",
        "",
        compute_state_root(),
        "Reconciled " + std::to_string(orphaned.size()) +
            " orphaned checkpoints while preserving monotonic revocations and consumed replay nonces"
    };
}

bool EpochLifecycleManager::save_snapshot_atomic(std::string* err) const {
    if (journal_dir_.empty()) {
        if (err) *err = "No persistence directory configured";
        return false;
    }
    if (fail_snapshot_write_for_test_) {
        if (err) *err = "Injected snapshot write failure";
        return false;
    }

    Json::Value root;
    root["schema"] = "ailee_epoch_snapshot_v2";
    root["current_tick"] = static_cast<Json::UInt64>(current_tick_);
    root["active_epoch_id"] = static_cast<Json::UInt64>(active_epoch_id_);
    root["highest_epoch_id"] = static_cast<Json::UInt64>(highest_epoch_id_);
    root["last_applied_seq"] = static_cast<Json::UInt64>(last_applied_seq_);
    root["last_journal_digest"] = last_journal_digest_;

    Json::Value epochs_arr(Json::arrayValue);
    for (const auto& [_, rec] : epochs_) {
        Json::Value e;
        e["epoch_id"] = static_cast<Json::UInt64>(rec.epoch_id);
        e["parent_epoch_id"] = static_cast<Json::UInt64>(rec.parent_epoch_id);
        e["epoch_hash"] = rec.epoch_hash;
        e["policy_version"] = rec.policy_version;
        e["policy_digest"] = rec.policy_digest;
        e["transition_context"] = rec.transition_context;
        e["activated_tick"] = static_cast<Json::UInt64>(rec.activated_tick);
        e["expires_tick"] = static_cast<Json::UInt64>(rec.expires_tick);
        e["revoked_tick"] = static_cast<Json::UInt64>(rec.revoked_tick);
        e["status"] = epoch_status_to_string(rec.status);
        e["status_reason"] = rec.status_reason;
        epochs_arr.append(e);
    }
    root["epochs"] = epochs_arr;

    Json::Value rk(Json::arrayValue);
    for (const auto& k : revoked_key_ids_) rk.append(k);
    root["revoked_key_ids"] = rk;

    Json::Value re(Json::arrayValue);
    for (const auto& eid : revoked_epoch_ids_) re.append(static_cast<Json::UInt64>(eid));
    root["revoked_epoch_ids"] = re;

    Json::Value tombs(Json::arrayValue);
    for (const auto& td : rejected_envelope_digests_) tombs.append(td);
    root["rejected_envelope_digests"] = tombs;

    Json::Value applied(Json::arrayValue);
    for (const auto& ad : applied_event_digests_) applied.append(ad);
    root["applied_event_digests"] = applied;

    Json::Value nonces(Json::arrayValue);
    for (const auto& nk : durably_consumed_nonces_) nonces.append(nonce_to_json(nk));
    root["consumed_nonces"] = nonces;

    Json::Value ek(Json::arrayValue);
    for (const auto& [_, k] : durably_enrolled_keys_) ek.append(key_to_json(k));
    root["enrolled_keys"] = ek;

    Json::Value ledger_arr(Json::arrayValue);
    for (const auto& le : accepted_ledger_.entries()) ledger_arr.append(entry_to_json(le));
    root["accepted_ledger"] = ledger_arr;

    root["state_root"] = compute_state_root();
    const std::string body = json_compact(root);
    root["snapshot_root"] = sha256_prefixed_str("AILEE_SNAPSHOT_V2|" + body);

    return write_file_atomic(journal_dir_ + "/state.json", json_compact(root), err);
}

bool EpochLifecycleManager::apply_journal_event(const std::string& event_type, const std::string& payload_str) {
    Json::Value p;
    if (!parse_json(payload_str, p)) return false;

    if (p.isMember("replay_key")) {
        durably_consumed_nonces_.insert(json_to_nonce(p["replay_key"]));
    }

    if (event_type == "AUTHORIZED_TRANSITION") {
        auto e = json_to_entry(p["entry"]);
        std::vector<ledger::AlcoaEntry> updated = accepted_ledger_.entries();
        updated.push_back(e);
        if (!accepted_ledger_.restore_verified_entries(std::move(updated))) return false;
        current_tick_ = std::max(current_tick_, p["tick"].asUInt64());
        return true;
    }
    if (event_type == "EPOCH_RENEW") {
        auto e = json_to_entry(p["entry"]);
        std::vector<ledger::AlcoaEntry> updated = accepted_ledger_.entries();
        updated.push_back(e);
        if (!accepted_ledger_.restore_verified_entries(std::move(updated))) return false;

        const uint64_t old_id = p["old_epoch_id"].asUInt64();
        const uint64_t new_id = p["new_epoch_id"].asUInt64();
        if (epochs_.count(old_id) > 0) {
            epochs_[old_id].status = EpochLifecycleStatus::RENEWED;
        }
        EpochStateRecord next;
        next.epoch_id = new_id;
        next.parent_epoch_id = old_id;
        next.epoch_hash = p["epoch_hash"].asString();
        next.policy_version = p["policy_version"].asString();
        next.policy_digest = p["policy_digest"].asString();
        next.transition_context = "governed-epoch-renewal";
        next.activated_tick = p["activated_tick"].asUInt64();
        next.expires_tick = p["expires_tick"].asUInt64();
        next.status = EpochLifecycleStatus::ACTIVE;
        epochs_[new_id] = next;
        active_epoch_id_ = new_id;
        highest_epoch_id_ = std::max(highest_epoch_id_, new_id);
        return true;
    }
    if (event_type == "KEY_ENROLL") {
        auto k = json_to_key(p["key"]);
        durably_enrolled_keys_[k.key_id] = k;
        current_tick_ = std::max(current_tick_, p["tick"].asUInt64());
        return true;
    }
    if (event_type == "AUTHORITY_REVOKE") {
        const uint64_t eid = p["epoch_id"].asUInt64();
        const std::string kid = p["key_id"].asString();
        if (!kid.empty()) {
            revoked_key_ids_.insert(kid);
            if (durably_enrolled_keys_.count(kid) > 0) durably_enrolled_keys_[kid].revoked = true;
        }
        if (eid > 0 && epochs_.count(eid) > 0) {
            revoked_epoch_ids_.insert(eid);
            epochs_[eid].status = EpochLifecycleStatus::REVOKED;
            epochs_[eid].revoked_tick = p["tick"].asUInt64();
            epochs_[eid].status_reason = p["reason"].asString();
        }
        return true;
    }
    if (event_type == "GOVERNED_RECOVERY") {
        auto e = json_to_entry(p["entry"]);
        std::vector<ledger::AlcoaEntry> updated = accepted_ledger_.entries();
        updated.push_back(e);
        if (!accepted_ledger_.restore_verified_entries(std::move(updated))) return false;
        const uint64_t old_id = p["old_epoch_id"].asUInt64();
        const uint64_t new_id = p["new_epoch_id"].asUInt64();
        if (epochs_.count(old_id) > 0 && epochs_[old_id].status != EpochLifecycleStatus::REVOKED) {
            epochs_[old_id].status = EpochLifecycleStatus::RECOVERED_LOCAL_ONLY;
        }
        EpochStateRecord rec;
        rec.epoch_id = new_id;
        rec.parent_epoch_id = old_id;
        rec.epoch_hash = p["epoch_hash"].asString();
        rec.policy_version = p["policy_version"].asString();
        rec.policy_digest = p["policy_digest"].asString();
        rec.transition_context = "governed-recovery-local-only";
        rec.activated_tick = p["activated_tick"].asUInt64();
        rec.expires_tick = p["expires_tick"].asUInt64();
        rec.status = EpochLifecycleStatus::ACTIVE;
        epochs_[new_id] = rec;
        active_epoch_id_ = new_id;
        highest_epoch_id_ = std::max(highest_epoch_id_, new_id);
        return true;
    }
    if (event_type == "CHECKPOINT_REORG_RECONCILE") {
        current_tick_ = std::max(current_tick_, p["tick"].asUInt64());
        return true;
    }
    return false;
}

RecoveryLoadReport EpochLifecycleManager::recover_from_persistence(
    auth::TrustedKeyRegistry* registry_to_sync,
    auth::ReplayNonceRegistry* replay_to_sync,
    bool reject_corrupt_snapshot_fallback
) {
    RecoveryLoadReport rep;
    if (journal_dir_.empty()) {
        rep.detail = "No persistence directory configured";
        return rep;
    }

    auto reset_to_genesis = [&]() {
        current_tick_ = 1;
        active_epoch_id_ = 1;
        highest_epoch_id_ = 1;
        last_applied_seq_ = 0;
        last_journal_digest_.clear();
        epochs_.clear();
        revoked_key_ids_.clear();
        revoked_epoch_ids_.clear();
        rejected_envelope_digests_.clear();
        applied_event_digests_.clear();
        durably_consumed_nonces_.clear();
        durably_enrolled_keys_.clear();
        rejection_evidence_.clear();
        accepted_ledger_.restore_verified_entries({});
        EpochStateRecord genesis;
        genesis.epoch_id = 1;
        genesis.parent_epoch_id = 0;
        genesis.epoch_hash = sha256_prefixed_str("AILEE_EPOCH_1");
        genesis.policy_version = constitution_.rules().policy_version;
        genesis.policy_digest = constitution_.policy_digest();
        genesis.transition_context = "genesis-activation";
        genesis.activated_tick = 1;
        genesis.expires_tick = constitution_.rules().max_epoch_duration_ticks;
        genesis.status = EpochLifecycleStatus::ACTIVE;
        epochs_[1] = genesis;
    };

    const uint64_t previous_known_seq = last_applied_seq_;
    const std::string snap_path = journal_dir_ + "/state.json";
    if (fs::exists(snap_path)) {
        std::ifstream sf(snap_path);
        std::ostringstream sbuf;
        sbuf << sf.rdbuf();
        Json::Value root;
        if (!parse_json(sbuf.str(), root) || !root.isMember("snapshot_root") || !root.isMember("state_root")) {
            rep.snapshot_root_corrupt = true;
            if (reject_corrupt_snapshot_fallback) {
                rep.detail = "Corrupt snapshot JSON or missing root";
                return rep;
            }
            reset_to_genesis();
        } else {
            const std::string claimed_snap_root = root["snapshot_root"].asString();
            const std::string claimed_state_root = root["state_root"].asString();
            Json::Value check = root;
            check.removeMember("snapshot_root");
            const std::string expected_snap_root = sha256_prefixed_str("AILEE_SNAPSHOT_V2|" + json_compact(check));
            if (claimed_snap_root != expected_snap_root) {
                rep.snapshot_root_corrupt = true;
                if (reject_corrupt_snapshot_fallback) {
                    rep.detail = "Snapshot root SHA-256 verification failed";
                    return rep;
                }
                reset_to_genesis();
            } else {
                const uint64_t snap_seq = root["last_applied_seq"].asUInt64();
                if (snap_seq < previous_known_seq) {
                    rep.stale_snapshot_detected = true;
                    if (reject_corrupt_snapshot_fallback) {
                        rep.ok = false;
                        rep.detail = "Stale snapshot rollback rejected (snap_seq < committed_seq)";
                        return rep;
                    }
                }

                std::vector<ledger::AlcoaEntry> entries;
                for (const auto& lv : root["accepted_ledger"]) entries.push_back(json_to_entry(lv));
                std::string ledger_err;
                if (!accepted_ledger_.restore_verified_entries(std::move(entries), &ledger_err)) {
                    rep.snapshot_root_corrupt = true;
                    if (reject_corrupt_snapshot_fallback) {
                        rep.detail = ledger_err;
                        return rep;
                    }
                    reset_to_genesis();
                } else {
                    current_tick_ = root["current_tick"].asUInt64();
                    active_epoch_id_ = root["active_epoch_id"].asUInt64();
                    highest_epoch_id_ = root["highest_epoch_id"].asUInt64();
                    last_applied_seq_ = snap_seq;
                    last_journal_digest_ = root["last_journal_digest"].asString();

                    epochs_.clear();
                    for (const auto& ev : root["epochs"]) {
                        EpochStateRecord r;
                        r.epoch_id = ev["epoch_id"].asUInt64();
                        r.parent_epoch_id = ev["parent_epoch_id"].asUInt64();
                        r.epoch_hash = ev["epoch_hash"].asString();
                        r.policy_version = ev["policy_version"].asString();
                        r.policy_digest = ev["policy_digest"].asString();
                        r.transition_context = ev["transition_context"].asString();
                        r.activated_tick = ev["activated_tick"].asUInt64();
                        r.expires_tick = ev["expires_tick"].asUInt64();
                        r.revoked_tick = ev["revoked_tick"].asUInt64();
                        r.status = status_from_string(ev["status"].asString());
                        r.status_reason = ev["status_reason"].asString();
                        epochs_[r.epoch_id] = r;
                    }
                    revoked_key_ids_.clear();
                    for (const auto& k : root["revoked_key_ids"]) revoked_key_ids_.insert(k.asString());
                    revoked_epoch_ids_.clear();
                    for (const auto& eid : root["revoked_epoch_ids"]) revoked_epoch_ids_.insert(eid.asUInt64());
                    rejected_envelope_digests_.clear();
                    for (const auto& td : root["rejected_envelope_digests"]) rejected_envelope_digests_.insert(td.asString());
                    applied_event_digests_.clear();
                    for (const auto& ad : root["applied_event_digests"]) applied_event_digests_.insert(ad.asString());
                    durably_consumed_nonces_.clear();
                    for (const auto& nk : root["consumed_nonces"]) durably_consumed_nonces_.insert(json_to_nonce(nk));
                    durably_enrolled_keys_.clear();
                    for (const auto& ek : root["enrolled_keys"]) {
                        auto k = json_to_key(ek);
                        durably_enrolled_keys_[k.key_id] = k;
                    }

                    if (compute_state_root() != claimed_state_root) {
                        rep.snapshot_root_corrupt = true;
                        if (reject_corrupt_snapshot_fallback) {
                            rep.detail = "Snapshot state_root mismatch";
                            return rep;
                        }
                        reset_to_genesis();
                    } else {
                        rep.snapshot_loaded = true;
                    }
                }
            }
        }
    } else {
        reset_to_genesis();
    }

    const std::string wal_path = journal_dir_ + "/accepted_journal.jsonl";
    if (fs::exists(wal_path)) {
        std::ifstream jf(wal_path, std::ios::binary);
        std::string content((std::istreambuf_iterator<char>(jf)), std::istreambuf_iterator<char>());
        std::vector<std::string> raw_lines;
        std::istringstream iss(content);
        std::string ln;
        while (std::getline(iss, ln)) {
            if (!ln.empty() && ln.back() == '\r') ln.pop_back();
            raw_lines.push_back(ln);
        }

        std::string wal_prev_digest;
        for (size_t i = 0; i < raw_lines.size(); ++i) {
            const bool is_last_line = (i + 1 == raw_lines.size());
            const std::string& line = raw_lines[i];
            if (line.empty()) continue;

            Json::Value row;
            if (!parse_json(line, row) || !row.isMember("seq") || !row.isMember("event_type") ||
                !row.isMember("event_digest") || !row.isMember("record_digest") || !row.isMember("payload")) {
                if (is_last_line) {
                    rep.partial_journal_tail_discarded = true;
                    break;
                }
                rep.ok = false;
                rep.detail = "Corrupt mid-journal record at line " + std::to_string(i + 1);
                return rep;
            }

            const uint64_t seq = row["seq"].asUInt64();
            const std::string ev_type = row["event_type"].asString();
            const std::string ev_dig = row["event_digest"].asString();
            const std::string rec_dig = row["record_digest"].asString();
            const std::string payload_str = json_compact(row["payload"]);
            const std::string expected_dig = sha256_prefixed_str(
                "WAL_V1|" + std::to_string(seq) + "|" + ev_type + "|" +
                wal_prev_digest + "|" + ev_dig + "|" + payload_str
            );
            if (rec_dig != expected_dig) {
                if (is_last_line) {
                    rep.partial_journal_tail_discarded = true;
                    break;
                }
                rep.ok = false;
                rep.detail = "Journal record digest verification failed at seq " + std::to_string(seq);
                return rep;
            }
            wal_prev_digest = rec_dig;

            if (seq <= last_applied_seq_ || applied_event_digests_.count(ev_dig) > 0) {
                ++rep.ignored_duplicate_records;
                continue;
            }

            if (rep.snapshot_loaded && last_applied_seq_ > 0) {
                rep.stale_snapshot_detected = true;
            }

            if (!apply_journal_event(ev_type, payload_str)) {
                rep.ok = false;
                rep.detail = "Failed applying WAL event seq " + std::to_string(seq);
                return rep;
            }
            last_applied_seq_ = seq;
            last_journal_digest_ = rec_dig;
            applied_event_digests_.insert(ev_dig);
            ++rep.replayed_journal_records;
        }
    }

    const std::string rej_path = journal_dir_ + "/rejection_evidence.jsonl";
    if (fs::exists(rej_path)) {
        rejection_evidence_.clear();
        std::ifstream rf(rej_path);
        std::string rline;
        while (std::getline(rf, rline)) {
            if (rline.empty()) continue;
            Json::Value rv;
            if (!parse_json(rline, rv) || !rv.isMember("evidence_digest")) {
                break;
            }
            RejectionEvidenceRecord ev;
            ev.sequence = rv["sequence"].asUInt64();
            ev.tick = rv["tick"].asUInt64();
            ev.epoch_id = rv["epoch_id"].asUInt64();
            ev.operation = rv["operation"].asString();
            ev.envelope_digest = rv["envelope_digest"].asString();
            ev.policy_digest = rv["policy_digest"].asString();
            ev.reason = rv["reason"].asString();
            ev.evidence_digest = rv["evidence_digest"].asString();
            rejection_evidence_.push_back(ev);
            if (rv.isMember("authenticated_revoked_tombstone") &&
                rv["authenticated_revoked_tombstone"].asBool() &&
                !ev.envelope_digest.empty()) {
                rejected_envelope_digests_.insert(ev.envelope_digest);
            }
        }
    }

    if (registry_to_sync) {
        for (const auto& [_, ek] : durably_enrolled_keys_) {
            if (registry_to_sync->keys().count(ek.key_id) == 0) {
                std::string dummy_err;
                registry_to_sync->insert_governed_key(ek, &dummy_err);
            }
        }
        for (const auto& kid : revoked_key_ids_) {
            registry_to_sync->revoke_key(kid);
        }
        registry_to_sync->seal_bootstrap();
    }
    if (replay_to_sync) {
        auto merged = replay_to_sync->nonces();
        merged.insert(durably_consumed_nonces_.begin(), durably_consumed_nonces_.end());
        replay_to_sync->restore_nonces(std::move(merged));
    }

    rep.ok = true;
    rep.active_epoch_id = active_epoch_id_;
    rep.state_root = compute_state_root();
    rep.detail = "Deterministic recovery complete";
    return rep;
}

} // namespace ailee::protocol
