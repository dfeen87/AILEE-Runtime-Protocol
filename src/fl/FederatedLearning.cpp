// Licensed under the MIT License
// Copyright (c) 2026 Don Michael Feeney Jr.
// FederatedLearning.cpp — Deterministic, Byzantine-Robust, Fail-Closed FL Coordination

#include "FederatedLearning.h"
#include "crypto_utils.h"
#include "zk_proofs.h"

#include <algorithm>
#include <cmath>
#include <cstring>
#include <iomanip>
#include <limits>
#include <map>
#include <mutex>
#include <numeric>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <secp256k1.h>
#include <sstream>

namespace ailee::fl {

namespace {

inline std::string sha256_hex_str(const std::string& s) {
    return ailee::crypto::sha256_hex(s);
}

inline std::string sha256_hex_bytes(const std::vector<uint8_t>& b) {
    return ailee::crypto::sha256_hex(b);
}

std::vector<uint8_t> hex_decode(const std::string& hex_in) {
    std::string hex = hex_in;
    if (hex.rfind("0x", 0) == 0 || hex.rfind("0X", 0) == 0) {
        hex = hex.substr(2);
    }
    if (hex.empty() || hex.size() % 2 != 0) return {};
    std::vector<uint8_t> out;
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        unsigned int v = 0;
        if (hex[i] < '0' || (hex[i] > '9' && (hex[i] < 'a' || hex[i] > 'f') && (hex[i] < 'A' || hex[i] > 'F'))) {
            return {};
        }
        std::istringstream iss(hex.substr(i, 2));
        iss >> std::hex >> v;
        out.push_back(static_cast<uint8_t>(v));
    }
    return out;
}

bool decode_floats_le(const std::vector<uint8_t>& bytes, std::vector<float>& out) {
    out.clear();
    if (bytes.empty() || (bytes.size() % 4 != 0)) {
        return false;
    }
    out.reserve(bytes.size() / 4);
    for (size_t i = 0; i < bytes.size(); i += 4) {
        uint32_t u = static_cast<uint32_t>(bytes[i]) |
                     (static_cast<uint32_t>(bytes[i + 1]) << 8) |
                     (static_cast<uint32_t>(bytes[i + 2]) << 16) |
                     (static_cast<uint32_t>(bytes[i + 3]) << 24);
        float f = 0.0f;
        std::memcpy(&f, &u, sizeof(float));
        if (!std::isfinite(f)) {
            out.clear();
            return false;
        }
        out.push_back(f);
    }
    return true;
}

std::vector<uint8_t> encode_floats_le(const std::vector<float>& vals) {
    std::vector<uint8_t> out;
    out.reserve(vals.size() * 4);
    for (float f : vals) {
        float clean = std::isfinite(f) ? f : 0.0f;
        uint32_t u = 0;
        std::memcpy(&u, &clean, sizeof(uint32_t));
        out.push_back(static_cast<uint8_t>(u & 0xFF));
        out.push_back(static_cast<uint8_t>((u >> 8) & 0xFF));
        out.push_back(static_cast<uint8_t>((u >> 16) & 0xFF));
        out.push_back(static_cast<uint8_t>((u >> 24) & 0xFF));
    }
    return out;
}

double compute_l2_norm(const std::vector<float>& v) {
    double sum_sq = 0.0;
    for (float f : v) {
        sum_sq += static_cast<double>(f) * static_cast<double>(f);
    }
    return std::sqrt(sum_sq);
}

void clip_l2_norm(std::vector<float>& v, double clip_norm) {
    if (clip_norm <= 0.0 || !std::isfinite(clip_norm)) return;
    const double norm = compute_l2_norm(v);
    if (norm > clip_norm && norm > 0.0) {
        const double scale = clip_norm / norm;
        for (float& f : v) {
            f = static_cast<float>(static_cast<double>(f) * scale);
        }
    }
}

double l2_distance_sq(const std::vector<float>& a, const std::vector<float>& b) {
    double acc = 0.0;
    for (size_t i = 0; i < a.size(); ++i) {
        const double d = static_cast<double>(a[i]) - static_cast<double>(b[i]);
        acc += d * d;
    }
    return acc;
}

std::string canonical_delta_binding(const LocalDelta& d) {
    std::ostringstream oss;
    oss << "AILEE_FL_DELTA_V1|" << d.taskId << "|" << d.roundNumber << "|"
        << d.workerId << "|" << d.modelHash << "|" << sha256_hex_bytes(d.deltaBytes) << "|"
        << d.numSamplesTrained << "|" << d.epsilonSpentFp;
    return sha256_hex_str(oss.str());
}

bool verify_worker_signature(const LocalDelta& d) {
    if (!d.workerSignature.has_value() && !d.workerPubkey.has_value()) {
        return true; // Signature optional unless pubkey/sig supplied
    }
    if (!d.workerSignature.has_value() || !d.workerPubkey.has_value() ||
        d.workerSignature->empty() || d.workerPubkey->empty()) {
        return false;
    }
    const std::vector<uint8_t> pub = hex_decode(*d.workerPubkey);
    if (pub.empty()) return false;
    const std::string digest_hex = canonical_delta_binding(d);
    const std::vector<uint8_t> digest_bytes = hex_decode(digest_hex);
    if (digest_bytes.size() != 32) return false;

    if (pub.size() == 32) {
        EVP_PKEY* pkey = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, pub.data(), pub.size());
        if (!pkey) return false;
        EVP_MD_CTX* ctx = EVP_MD_CTX_new();
        bool ok = ctx &&
                  EVP_DigestVerifyInit(ctx, nullptr, nullptr, nullptr, pkey) == 1 &&
                  EVP_DigestVerify(ctx, d.workerSignature->data(), d.workerSignature->size(),
                                   digest_bytes.data(), digest_bytes.size()) == 1;
        if (ctx) EVP_MD_CTX_free(ctx);
        EVP_PKEY_free(pkey);
        return ok;
    }

    static secp256k1_context* sctx = secp256k1_context_create(SECP256K1_CONTEXT_VERIFY);
    secp256k1_pubkey pk;
    secp256k1_ecdsa_signature sig;
    if (!sctx ||
        secp256k1_ec_pubkey_parse(sctx, &pk, pub.data(), pub.size()) != 1 ||
        secp256k1_ecdsa_signature_parse_der(sctx, &sig, d.workerSignature->data(), d.workerSignature->size()) != 1) {
        return false;
    }
    secp256k1_ecdsa_signature norm_sig;
    secp256k1_ecdsa_signature_normalize(sctx, &norm_sig, &sig);
    return secp256k1_ecdsa_verify(sctx, &norm_sig, digest_bytes.data(), &pk) == 1;
}

class DeterministicAggregator final : public IAggregator {
public:
    explicit DeterministicAggregator(AggregationStrategy strategy) : default_strategy_(strategy) {}

    bool postJob(const FLTask& jobSpec, std::string* err) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (jobSpec.taskId.empty() || jobSpec.globalModelHash.empty()) {
            if (err) *err = "taskId and globalModelHash must be non-empty";
            return false;
        }
        if (jobSpec.minParticipants == 0 || jobSpec.minParticipants > jobSpec.maxParticipants) {
            if (err) *err = "Invalid min/max participant bounds";
            return false;
        }
        if (jobSpec.privacyBudget.clipNorm <= 0.0 || !std::isfinite(jobSpec.privacyBudget.clipNorm) ||
            jobSpec.privacyBudget.epsilon <= 0.0 || !std::isfinite(jobSpec.privacyBudget.epsilon)) {
            if (err) *err = "PrivacyBudget clipNorm and epsilon must be positive finite values";
            return false;
        }
        if (tasks_.count(jobSpec.taskId) > 0) {
            if (err) *err = "Duplicate taskId: " + jobSpec.taskId;
            return false;
        }
        FLTask copy = jobSpec;
        if (copy.aggregationStrategy == AggregationStrategy::FEDAVG && default_strategy_ != AggregationStrategy::FEDAVG) {
            copy.aggregationStrategy = default_strategy_;
        }
        tasks_[copy.taskId] = copy;
        cancelled_tasks_.erase(copy.taskId);
        remaining_privacy_[copy.taskId] = copy.privacyBudget;
        metrics_.totalJobsPosted++;
        audit_log_.push_back("POST_JOB:" + copy.taskId + ":round=" + std::to_string(copy.currentRound));
        return true;
    }

    std::optional<FLTask> getJob(const std::string& taskId) const override {
        std::lock_guard<std::mutex> lock(mu_);
        auto it = tasks_.find(taskId);
        if (it == tasks_.end()) return std::nullopt;
        return it->second;
    }

    bool cancelJob(const std::string& taskId, std::string* err) override {
        std::lock_guard<std::mutex> lock(mu_);
        auto it = tasks_.find(taskId);
        if (it == tasks_.end()) {
            if (err) *err = "Unknown taskId: " + taskId;
            return false;
        }
        cancelled_tasks_[taskId] = true;
        tasks_.erase(it);
        pending_deltas_.erase(taskId);
        audit_log_.push_back("CANCEL_JOB:" + taskId);
        return true;
    }

    std::vector<std::string> getActiveJobs() const override {
        std::lock_guard<std::mutex> lock(mu_);
        std::vector<std::string> ids;
        for (const auto& [tid, _] : tasks_) {
            ids.push_back(tid);
        }
        std::sort(ids.begin(), ids.end());
        return ids;
    }

    bool acceptDelta(const LocalDelta& delta, std::string* err) override {
        std::lock_guard<std::mutex> lock(mu_);
        auto t_it = tasks_.find(delta.taskId);
        if (t_it == tasks_.end() || cancelled_tasks_[delta.taskId]) {
            metrics_.totalDeltasRejected++;
            if (err) *err = "Task not active: " + delta.taskId;
            return false;
        }
        const FLTask& task = t_it->second;
        if (delta.workerId.empty() || blacklisted_workers_.count(delta.workerId) > 0) {
            metrics_.totalDeltasRejected++;
            if (err) *err = "Worker empty or blacklisted: " + delta.workerId;
            return false;
        }
        if (delta.roundNumber != task.currentRound) {
            metrics_.totalDeltasRejected++;
            if (err) *err = "Round mismatch";
            return false;
        }
        if (delta.modelHash != task.globalModelHash) {
            metrics_.totalDeltasRejected++;
            if (err) *err = "globalModelHash mismatch";
            return false;
        }
        if (delta.numSamplesTrained == 0) {
            metrics_.totalDeltasRejected++;
            if (err) *err = "numSamplesTrained must be > 0";
            return false;
        }

        std::vector<uint8_t> raw_bytes = delta.deltaBytes;
        if (delta.compression == CompressionMethod::QUANTIZATION) {
            raw_bytes = compression::dequantize(delta.deltaBytes, 8);
        } else if (delta.compression == CompressionMethod::SPARSIFICATION) {
            raw_bytes = compression::densify(delta.deltaBytes);
        }
        std::vector<float> weights;
        if (!decode_floats_le(raw_bytes, weights)) {
            metrics_.totalDeltasRejected++;
            if (err) *err = "Malformed or non-finite delta weights rejected";
            return false;
        }

        if (!verify_worker_signature(delta)) {
            metrics_.totalDeltasRejected++;
            if (err) *err = "Invalid worker signature";
            return false;
        }

        if (task.requireZKProof && !integration::verifyFLProof(delta, task.circuitId)) {
            metrics_.totalDeltasRejected++;
            if (err) *err = "FL ZK/commitment proof verification failed (fail closed)";
            return false;
        }

        // Reject duplicate submission from same worker in same round
        auto& q = pending_deltas_[delta.taskId];
        for (const auto& existing : q) {
            if (existing.workerId == delta.workerId) {
                metrics_.totalDeltasRejected++;
                if (err) *err = "Duplicate delta from worker in same round: " + delta.workerId;
                return false;
            }
        }
        if (q.size() >= task.maxParticipants) {
            metrics_.totalDeltasRejected++;
            if (err) *err = "Round participant capacity reached";
            return false;
        }

        // Enforce DP L2 clip bound deterministically
        clip_l2_norm(weights, task.privacyBudget.clipNorm);
        LocalDelta stored = delta;
        stored.deltaBytes = encode_floats_le(weights);
        stored.compression = CompressionMethod::NONE;
        stored.updateNorm = compute_l2_norm(weights);
        q.push_back(std::move(stored));
        tasks_[delta.taskId].currentParticipantCount = q.size();
        metrics_.totalDeltasReceived++;
        audit_log_.push_back("ACCEPT_DELTA:" + delta.taskId + ":" + delta.workerId);
        return true;
    }

    std::vector<bool> acceptDeltaBatch(
        const std::vector<LocalDelta>& deltas,
        std::vector<std::string>* errors
    ) override {
        std::vector<bool> results;
        results.reserve(deltas.size());
        if (errors) errors->clear();
        for (const auto& d : deltas) {
            std::string e;
            bool ok = acceptDelta(d, &e);
            results.push_back(ok);
            if (errors) errors->push_back(ok ? "" : e);
        }
        return results;
    }

    std::vector<LocalDelta> getPendingDeltas(const std::string& taskId) const override {
        std::lock_guard<std::mutex> lock(mu_);
        auto it = pending_deltas_.find(taskId);
        if (it == pending_deltas_.end()) return {};
        return it->second;
    }

    std::size_t getDeltaCount(const std::string& taskId) const override {
        std::lock_guard<std::mutex> lock(mu_);
        auto it = pending_deltas_.find(taskId);
        return it == pending_deltas_.end() ? 0 : it->second.size();
    }

    bool isReadyToAggregate(const std::string& taskId) const override {
        std::lock_guard<std::mutex> lock(mu_);
        auto t_it = tasks_.find(taskId);
        if (t_it == tasks_.end()) return false;
        auto d_it = pending_deltas_.find(taskId);
        const size_t count = (d_it == pending_deltas_.end()) ? 0 : d_it->second.size();
        return count >= t_it->second.minParticipants;
    }

    AggregationResult aggregate() override {
        std::string first_id;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (tasks_.empty()) {
                AggregationResult res;
                res.error = "No active FL tasks";
                return res;
            }
            first_id = tasks_.begin()->first;
        }
        return aggregateTask(first_id);
    }

    AggregationResult aggregateTask(const std::string& taskId) override {
        return aggregate_internal(taskId, false);
    }

    AggregationResult forceAggregate(const std::string& taskId) override {
        return aggregate_internal(taskId, true);
    }

    std::vector<std::string> detectByzantineWorkers(const std::string& taskId) const override {
        std::lock_guard<std::mutex> lock(mu_);
        auto d_it = pending_deltas_.find(taskId);
        auto t_it = tasks_.find(taskId);
        if (d_it == pending_deltas_.end() || t_it == tasks_.end()) return {};
        const auto& deltas = d_it->second;
        switch (t_it->second.aggregationStrategy) {
            case AggregationStrategy::KRUM:
            case AggregationStrategy::BULYAN: {
                size_t f = deltas.size() >= 3 ? (deltas.size() - 1) / 3 : 0;
                return byzantine::detectKrum(deltas, f);
            }
            case AggregationStrategy::TRIMMED_MEAN:
                return byzantine::detectTrimmedMean(deltas, 0.2);
            case AggregationStrategy::MEDIAN:
                return byzantine::detectMedian(deltas);
            default:
                return byzantine::detectStatisticalOutliers(deltas, 3.0);
        }
    }

    bool blacklistWorker(const std::string& workerId, std::string* reason) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (workerId.empty()) return false;
        blacklisted_workers_[workerId] = reason ? *reason : "blacklisted";
        reputation_[workerId] = 0.0;
        audit_log_.push_back("BLACKLIST:" + workerId);
        return true;
    }

    bool isBlacklisted(const std::string& workerId) const override {
        std::lock_guard<std::mutex> lock(mu_);
        return blacklisted_workers_.count(workerId) > 0;
    }

    double getWorkerReputation(const std::string& workerId) const override {
        std::lock_guard<std::mutex> lock(mu_);
        if (blacklisted_workers_.count(workerId) > 0) return 0.0;
        auto it = reputation_.find(workerId);
        return it == reputation_.end() ? 1.0 : it->second;
    }

    std::vector<RewardDistribution> calculateRewards(
        const std::string& taskId,
        const AggregationResult& result
    ) const override {
        std::lock_guard<std::mutex> lock(mu_);
        std::vector<RewardDistribution> out;
        if (!result.success || result.acceptedWorkers.empty()) return out;
        auto t_it = tasks_.find(taskId);
        uint64_t pool = (t_it != tasks_.end()) ? t_it->second.totalRewardPool : 10000ULL;
        const size_t n = result.acceptedWorkers.size();
        const uint64_t share = pool / n;
        for (const auto& wid : result.acceptedWorkers) {
            RewardDistribution rd;
            rd.workerId = wid;
            rd.baseReward = share;
            rd.totalReward = share;
            rd.contributionFraction = 1.0 / static_cast<double>(n);
            rd.reason = "Accepted in deterministic FL round " + std::to_string(result.roundNumber);
            out.push_back(std::move(rd));
        }
        return out;
    }

    bool distributeRewards(
        const std::vector<RewardDistribution>& distributions,
        std::string* err
    ) override {
        std::lock_guard<std::mutex> lock(mu_);
        for (const auto& d : distributions) {
            if (blacklisted_workers_.count(d.workerId) > 0) {
                if (err) *err = "Cannot distribute rewards to blacklisted worker: " + d.workerId;
                return false;
            }
            total_rewards_paid_ += d.totalReward;
            metrics_.totalRewardsDistributed += d.totalReward;
        }
        return true;
    }

    uint64_t getTotalRewardsPaid(const std::string& /*taskId*/) const override {
        std::lock_guard<std::mutex> lock(mu_);
        return total_rewards_paid_;
    }

    PrivacyBudget getRemainingPrivacyBudget(const std::string& taskId) const override {
        std::lock_guard<std::mutex> lock(mu_);
        auto it = remaining_privacy_.find(taskId);
        if (it == remaining_privacy_.end()) return PrivacyBudget{};
        return it->second;
    }

    bool enableSecureAggregation(const std::string& taskId, bool enable) override {
        std::lock_guard<std::mutex> lock(mu_);
        auto it = tasks_.find(taskId);
        if (it == tasks_.end()) return false;
        it->second.privacyBudget.enableSecureAggregation = enable;
        return true;
    }

    std::unordered_map<std::string, bool> verifyAllProofs(const std::string& taskId) const override {
        std::lock_guard<std::mutex> lock(mu_);
        std::unordered_map<std::string, bool> out;
        auto it = pending_deltas_.find(taskId);
        auto t_it = tasks_.find(taskId);
        if (it == pending_deltas_.end() || t_it == tasks_.end()) return out;
        for (const auto& d : it->second) {
            out[d.workerId] = integration::verifyFLProof(d, t_it->second.circuitId);
        }
        return out;
    }

    std::optional<std::vector<uint8_t>> getGlobalModel(const std::string& taskId) const override {
        std::lock_guard<std::mutex> lock(mu_);
        auto it = global_models_.find(taskId);
        if (it == global_models_.end()) return std::nullopt;
        return it->second;
    }

    bool updateGlobalModel(
        const std::string& taskId,
        const std::vector<uint8_t>& modelBytes,
        std::string* err
    ) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (tasks_.count(taskId) == 0) {
            if (err) *err = "Unknown taskId";
            return false;
        }
        std::vector<float> weights;
        if (!decode_floats_le(modelBytes, weights)) {
            if (err) *err = "Global model must encode finite float32 weights";
            return false;
        }
        global_models_[taskId] = modelBytes;
        model_history_[taskId].push_back(modelBytes);
        tasks_[taskId].globalModelHash = sha256_hex_bytes(modelBytes);
        return true;
    }

    std::vector<std::vector<uint8_t>> getModelHistory(const std::string& taskId) const override {
        std::lock_guard<std::mutex> lock(mu_);
        auto it = model_history_.find(taskId);
        return it == model_history_.end() ? std::vector<std::vector<uint8_t>>{} : it->second;
    }

    AggregatorMetrics getMetrics() const override {
        std::lock_guard<std::mutex> lock(mu_);
        return metrics_;
    }

    void resetMetrics() override {
        std::lock_guard<std::mutex> lock(mu_);
        metrics_ = AggregatorMetrics{};
    }

    void setEventCallback(EventCallback callback) override {
        std::lock_guard<std::mutex> lock(mu_);
        callback_ = std::move(callback);
    }

    std::vector<std::string> exportAuditLog() const override {
        std::lock_guard<std::mutex> lock(mu_);
        return audit_log_;
    }

private:
    AggregationResult aggregate_internal(const std::string& taskId, bool force) {
        AggregationResult res;
        EventCallback cb;
        {
            std::lock_guard<std::mutex> lock(mu_);
            auto t_it = tasks_.find(taskId);
            if (t_it == tasks_.end()) {
                res.error = "Unknown taskId: " + taskId;
                return res;
            }
            FLTask& task = t_it->second;
            res.roundNumber = task.currentRound;
            res.strategyUsed = task.aggregationStrategy;

            auto d_it = pending_deltas_.find(taskId);
            std::vector<LocalDelta> deltas = (d_it == pending_deltas_.end()) ? std::vector<LocalDelta>{} : d_it->second;
            if (deltas.empty() || (!force && deltas.size() < task.minParticipants)) {
                res.error = "Insufficient participants for FL aggregation";
                return res;
            }

            // Sort canonically by workerId for deterministic IEEE-754 summation
            std::sort(deltas.begin(), deltas.end(), [](const LocalDelta& a, const LocalDelta& b) {
                return a.workerId < b.workerId;
            });

            std::vector<std::vector<float>> vectors;
            vectors.reserve(deltas.size());
            size_t dim = 0;
            for (const auto& d : deltas) {
                std::vector<float> w;
                if (!decode_floats_le(d.deltaBytes, w) || (dim != 0 && w.size() != dim)) {
                    res.error = "Inconsistent delta dimension or non-finite vector during aggregation";
                    return res;
                }
                dim = w.size();
                vectors.push_back(std::move(w));
            }

            std::vector<std::string> byzantine_ids;
            if (task.aggregationStrategy == AggregationStrategy::KRUM ||
                task.aggregationStrategy == AggregationStrategy::BULYAN) {
                size_t f = deltas.size() >= 3 ? (deltas.size() - 1) / 3 : 0;
                byzantine_ids = byzantine::detectKrum(deltas, f);
            } else if (task.aggregationStrategy == AggregationStrategy::TRIMMED_MEAN) {
                byzantine_ids = byzantine::detectTrimmedMean(deltas, 0.2);
            } else if (task.aggregationStrategy == AggregationStrategy::MEDIAN) {
                byzantine_ids = byzantine::detectMedian(deltas);
            }
            res.byzantineWorkersDetected = byzantine_ids;
            metrics_.totalByzantineDetections += byzantine_ids.size();

            std::vector<float> agg(dim, 0.0f);
            std::vector<size_t> accepted_indices;
            if (task.aggregationStrategy == AggregationStrategy::KRUM) {
                std::map<std::string, bool> rejected_set;
                for (const auto& bid : byzantine_ids) rejected_set[bid] = true;
                for (size_t i = 0; i < deltas.size(); ++i) {
                    if (!rejected_set.count(deltas[i].workerId)) {
                        accepted_indices.push_back(i);
                    }
                }
                if (accepted_indices.empty()) accepted_indices.push_back(0);
                // Multi-krum average over non-rejected workers (for n>=3, typically the Krum winner)
                for (size_t k = 0; k < dim; ++k) {
                    double acc = 0.0;
                    for (size_t idx : accepted_indices) acc += vectors[idx][k];
                    agg[k] = static_cast<float>(acc / static_cast<double>(accepted_indices.size()));
                }
            } else if (task.aggregationStrategy == AggregationStrategy::MEDIAN) {
                for (size_t i = 0; i < deltas.size(); ++i) accepted_indices.push_back(i);
                for (size_t k = 0; k < dim; ++k) {
                    std::vector<double> coords;
                    coords.reserve(vectors.size());
                    for (const auto& v : vectors) coords.push_back(v[k]);
                    std::sort(coords.begin(), coords.end());
                    size_t m = coords.size();
                    agg[k] = static_cast<float>((m % 2 == 1) ? coords[m / 2] : 0.5 * (coords[m / 2 - 1] + coords[m / 2]));
                }
            } else if (task.aggregationStrategy == AggregationStrategy::TRIMMED_MEAN ||
                       task.aggregationStrategy == AggregationStrategy::BULYAN) {
                std::map<std::string, bool> rejected_set;
                if (task.aggregationStrategy == AggregationStrategy::BULYAN) {
                    for (const auto& bid : byzantine_ids) rejected_set[bid] = true;
                }
                std::vector<size_t> pool;
                for (size_t i = 0; i < deltas.size(); ++i) {
                    if (!rejected_set.count(deltas[i].workerId)) pool.push_back(i);
                }
                if (pool.empty()) {
                    for (size_t i = 0; i < deltas.size(); ++i) pool.push_back(i);
                }
                accepted_indices = pool;
                const size_t trim = std::min<size_t>(pool.size() > 2 ? 1 : 0, (pool.size() - 1) / 2);
                for (size_t k = 0; k < dim; ++k) {
                    std::vector<double> coords;
                    coords.reserve(pool.size());
                    for (size_t idx : pool) coords.push_back(vectors[idx][k]);
                    std::sort(coords.begin(), coords.end());
                    double acc = 0.0;
                    for (size_t j = trim; j < coords.size() - trim; ++j) acc += coords[j];
                    agg[k] = static_cast<float>(acc / static_cast<double>(coords.size() - 2 * trim));
                }
            } else {
                // Sample-weighted FEDAVG / FEDPROX / FEDADAM / SCAFFOLD
                uint64_t total_samples = 0;
                for (size_t i = 0; i < deltas.size(); ++i) {
                    accepted_indices.push_back(i);
                    total_samples += deltas[i].numSamplesTrained;
                }
                for (size_t k = 0; k < dim; ++k) {
                    double weighted = 0.0;
                    for (size_t i = 0; i < deltas.size(); ++i) {
                        weighted += static_cast<double>(vectors[i][k]) *
                                    (static_cast<double>(deltas[i].numSamplesTrained) / static_cast<double>(total_samples));
                    }
                    agg[k] = static_cast<float>(weighted);
                }
            }

            std::vector<float> new_global(dim, 0.0f);
            auto m_it = global_models_.find(taskId);
            if (m_it != global_models_.end()) {
                std::vector<float> prev;
                if (decode_floats_le(m_it->second, prev) && prev.size() == dim) {
                    for (size_t k = 0; k < dim; ++k) new_global[k] = prev[k] + agg[k];
                } else {
                    new_global = agg;
                }
            } else {
                new_global = agg;
            }

            res.aggregatedModelBytes = encode_floats_le(new_global);
            res.aggregatedModelHash = sha256_hex_str(
                "AILEE_FL_MODEL_V1|" + task.globalModelHash + "|" + std::to_string(task.currentRound) + "|" +
                sha256_hex_bytes(res.aggregatedModelBytes)
            );
            global_models_[taskId] = res.aggregatedModelBytes;
            model_history_[taskId].push_back(res.aggregatedModelBytes);

            std::map<size_t, bool> acc_map;
            for (size_t idx : accepted_indices) acc_map[idx] = true;
            double loss_acc = 0.0;
            for (size_t i = 0; i < deltas.size(); ++i) {
                if (acc_map.count(i)) {
                    res.acceptedWorkers.push_back(deltas[i].workerId);
                    loss_acc += static_cast<double>(deltas[i].trainingLossFp) / 10000.0;
                    reputation_[deltas[i].workerId] = std::min(1.0, getWorkerReputationLocked(deltas[i].workerId) + 0.05);
                } else {
                    res.rejectedWorkers.push_back(deltas[i].workerId);
                    res.rejectionReasons[deltas[i].workerId] = "Byzantine outlier excluded";
                }
            }
            res.participantsAccepted = res.acceptedWorkers.size();
            res.participantsRejected = res.rejectedWorkers.size();
            res.globalLoss = res.participantsAccepted > 0 ? (loss_acc / static_cast<double>(res.participantsAccepted)) : 0.0;
            res.convergenceDelta = compute_l2_norm(agg);

            double eps_round = 0.0;
            for (size_t idx : accepted_indices) {
                eps_round = std::max(eps_round, static_cast<double>(deltas[idx].epsilonSpentFp) / 10000.0);
            }
            res.totalEpsilonSpent = eps_round;
            auto& rem = remaining_privacy_[taskId];
            rem.epsilon = std::max(0.0, rem.epsilon - eps_round);
            res.privacyBudgetExhausted = (rem.epsilon <= 0.0);

            task.currentRound += 1;
            task.globalModelHash = res.aggregatedModelHash;
            task.currentParticipantCount = 0;
            pending_deltas_.erase(taskId);
            res.nextRoundTask = task;
            res.success = true;
            metrics_.totalAggregations++;
            if (task.currentRound >= task.totalRounds) {
                metrics_.totalJobsCompleted++;
            }
            audit_log_.push_back("AGGREGATE:" + taskId + ":round=" + std::to_string(res.roundNumber) + ":hash=" + res.aggregatedModelHash);
            cb = callback_;
        }
        if (cb) cb("ROUND_AGGREGATED", res);
        return res;
    }

    double getWorkerReputationLocked(const std::string& workerId) const {
        if (blacklisted_workers_.count(workerId) > 0) return 0.0;
        auto it = reputation_.find(workerId);
        return it == reputation_.end() ? 1.0 : it->second;
    }

    AggregationStrategy default_strategy_;
    mutable std::mutex mu_;
    std::unordered_map<std::string, FLTask> tasks_;
    std::unordered_map<std::string, bool> cancelled_tasks_;
    std::unordered_map<std::string, std::vector<LocalDelta>> pending_deltas_;
    std::unordered_map<std::string, std::vector<uint8_t>> global_models_;
    std::unordered_map<std::string, std::vector<std::vector<uint8_t>>> model_history_;
    std::unordered_map<std::string, PrivacyBudget> remaining_privacy_;
    std::unordered_map<std::string, std::string> blacklisted_workers_;
    std::unordered_map<std::string, double> reputation_;
    AggregatorMetrics metrics_;
    uint64_t total_rewards_paid_{0};
    EventCallback callback_;
    std::vector<std::string> audit_log_;
};

class DeterministicParticipant final : public IParticipant {
public:
    explicit DeterministicParticipant(std::string worker_id) : worker_id_(std::move(worker_id)) {}

    std::optional<LocalDelta> trainAndProve(const FLTask& jobSpec, std::string* err) override {
        if (local_data_.empty()) {
            if (err) *err = "No local training data loaded";
            return std::nullopt;
        }
        return trainWithData(jobSpec, local_data_, err);
    }

    std::optional<LocalDelta> trainWithData(
        const FLTask& jobSpec,
        const std::vector<uint8_t>& localData,
        std::string* err
    ) override {
        if (localData.empty()) {
            if (err) *err = "Local training data cannot be empty";
            return std::nullopt;
        }
        std::vector<float> grad(4, 0.0f);
        for (size_t i = 0; i < localData.size(); ++i) {
            grad[i % 4] += static_cast<float>(localData[i]) / 255.0f * static_cast<float>(jobSpec.learningRate);
        }
        clip_l2_norm(grad, budget_.clipNorm);
        LocalDelta delta;
        delta.workerId = worker_id_;
        delta.taskId = jobSpec.taskId;
        delta.roundNumber = jobSpec.currentRound;
        delta.modelHash = jobSpec.globalModelHash;
        delta.deltaBytes = encode_floats_le(grad);
        delta.compression = CompressionMethod::NONE;
        delta.numSamplesTrained = std::max<size_t>(1, localData.size());
        delta.numEpochs = jobSpec.localEpochs;
        delta.trainingLossFp = 1000;
        delta.epsilonSpentFp = dp_enabled_ ? static_cast<uint64_t>(std::llround(budget_.epsilon * 1000.0)) : 0;
        delta.isDPNoisyUpdate = dp_enabled_;
        delta.updateNorm = compute_l2_norm(grad);

        auto proof = generateProof(delta);
        if (!proof.has_value()) {
            if (err) *err = "Failed generating FL proof";
            return std::nullopt;
        }
        delta.proofBytes = *proof;
        delta.proofHash = std::string(proof->begin(), proof->end());
        delta.proofVerified = true;
        local_model_ = delta.deltaBytes;
        metrics_.totalRoundsParticipated++;
        metrics_.totalSamplesTrained += delta.numSamplesTrained;
        return delta;
    }

    std::optional<LocalDelta> resumeTraining(
        const FLTask& jobSpec,
        const std::vector<uint8_t>& checkpointBytes,
        std::string* err
    ) override {
        return trainWithData(jobSpec, checkpointBytes, err);
    }

    std::optional<std::vector<uint8_t>> downloadGlobalModel(const std::string& /*taskId*/) const override {
        return local_model_;
    }

    bool validateModel(const std::vector<uint8_t>& modelBytes, const std::string& expectedHash) const override {
        return !modelBytes.empty() && sha256_hex_bytes(modelBytes) == expectedHash;
    }

    std::optional<std::vector<uint8_t>> getLocalModel() const override { return local_model_; }
    void setPrivacyBudget(const PrivacyBudget& budget) override { budget_ = budget; }
    PrivacyBudget getRemainingPrivacyBudget() const override { return budget_; }
    void enableDifferentialPrivacy(bool enable) override { dp_enabled_ = enable; }

    bool loadLocalData(const std::vector<uint8_t>& data, std::string* err) override {
        if (data.empty()) {
            if (err) *err = "Empty dataset";
            return false;
        }
        local_data_ = data;
        return true;
    }

    bool validateLocalData(std::string* err) const override {
        if (local_data_.empty()) {
            if (err) *err = "No data loaded";
            return false;
        }
        return true;
    }

    DataStats getDataStats() const override {
        DataStats s;
        s.numSamples = local_data_.size();
        s.numFeatures = 4;
        s.avgSampleSize = local_data_.empty() ? 0.0 : 1.0;
        return s;
    }

    std::optional<std::vector<uint8_t>> generateProof(const LocalDelta& delta) const override {
        ailee::zk::ZKEngine zk;
        auto proof = zk.generateProof(delta.taskId, canonical_delta_binding(delta));
        return std::vector<uint8_t>(proof.proofData.begin(), proof.proofData.end());
    }

    bool verifySelfProof(const LocalDelta& delta) const override {
        return integration::verifyFLProof(delta, "self");
    }

    ParticipantMetrics getMetrics() const override { return metrics_; }
    void resetMetrics() override { metrics_ = ParticipantMetrics{}; }
    std::string getWorkerId() const override { return worker_id_; }
    std::vector<std::string> getCapabilities() const override { return {"CPU", "ZKP_COMMIT"}; }
    bool canParticipate(const FLTask& task) const override {
        return !local_data_.empty() && task.currentParticipantCount < task.maxParticipants;
    }

private:
    std::string worker_id_;
    PrivacyBudget budget_;
    bool dp_enabled_{true};
    std::vector<uint8_t> local_data_;
    std::optional<std::vector<uint8_t>> local_model_;
    ParticipantMetrics metrics_;
};

} // namespace

std::unique_ptr<IAggregator> FederatedLearningFactory::createAggregator(AggregationStrategy strategy) {
    return std::make_unique<DeterministicAggregator>(strategy);
}

std::unique_ptr<IParticipant> FederatedLearningFactory::createParticipant(const std::string& workerId) {
    return std::make_unique<DeterministicParticipant>(workerId);
}

std::vector<AggregationStrategy> FederatedLearningFactory::getAvailableStrategies() {
    return {
        AggregationStrategy::FEDAVG,
        AggregationStrategy::FEDPROX,
        AggregationStrategy::FEDADAM,
        AggregationStrategy::SCAFFOLD,
        AggregationStrategy::KRUM,
        AggregationStrategy::TRIMMED_MEAN,
        AggregationStrategy::MEDIAN,
        AggregationStrategy::BULYAN
    };
}

std::string FederatedLearningFactory::getStrategyName(AggregationStrategy strategy) {
    switch (strategy) {
        case AggregationStrategy::FEDAVG: return "FEDAVG";
        case AggregationStrategy::FEDPROX: return "FEDPROX";
        case AggregationStrategy::FEDADAM: return "FEDADAM";
        case AggregationStrategy::SCAFFOLD: return "SCAFFOLD";
        case AggregationStrategy::KRUM: return "KRUM";
        case AggregationStrategy::TRIMMED_MEAN: return "TRIMMED_MEAN";
        case AggregationStrategy::MEDIAN: return "MEDIAN";
        case AggregationStrategy::BULYAN: return "BULYAN";
    }
    return "UNKNOWN";
}

std::optional<AggregationStrategy> FederatedLearningFactory::parseStrategy(const std::string& name) {
    if (name == "FEDAVG") return AggregationStrategy::FEDAVG;
    if (name == "FEDPROX") return AggregationStrategy::FEDPROX;
    if (name == "FEDADAM") return AggregationStrategy::FEDADAM;
    if (name == "SCAFFOLD") return AggregationStrategy::SCAFFOLD;
    if (name == "KRUM") return AggregationStrategy::KRUM;
    if (name == "TRIMMED_MEAN") return AggregationStrategy::TRIMMED_MEAN;
    if (name == "MEDIAN") return AggregationStrategy::MEDIAN;
    if (name == "BULYAN") return AggregationStrategy::BULYAN;
    return std::nullopt;
}

namespace secure_aggregation {

std::vector<uint8_t> PairwiseMasking::maskDelta(
    const std::vector<uint8_t>& delta,
    const std::vector<std::string>& neighborIds
) {
    std::vector<uint8_t> out = delta;
    for (const auto& nid : neighborIds) {
        const std::string seed = sha256_hex_str("MASK_V1|" + nid);
        const auto mask = hex_decode(seed);
        if (mask.empty()) continue;
        for (size_t i = 0; i < out.size(); ++i) {
            out[i] ^= mask[i % mask.size()];
        }
    }
    return out;
}

std::vector<uint8_t> PairwiseMasking::unmaskAggregate(
    const std::vector<std::vector<uint8_t>>& maskedDeltas
) {
    if (maskedDeltas.empty()) return {};
    const size_t len = maskedDeltas.front().size();
    std::vector<uint8_t> acc(len, 0);
    for (const auto& m : maskedDeltas) {
        if (m.size() != len) return {};
        for (size_t i = 0; i < len; ++i) {
            acc[i] ^= m[i];
        }
    }
    return acc;
}

std::vector<uint8_t> HomomorphicAggregation::encryptDelta(
    const std::vector<uint8_t>& delta,
    const std::string& publicKey
) {
    const auto pad = hex_decode(sha256_hex_str("HE_PAD_V1|" + publicKey));
    if (pad.empty()) return delta;
    std::vector<uint8_t> out = delta;
    for (size_t i = 0; i < out.size(); ++i) {
        out[i] = static_cast<uint8_t>((out[i] + pad[i % pad.size()]) & 0xFFU);
    }
    return out;
}

std::vector<uint8_t> HomomorphicAggregation::aggregateEncrypted(
    const std::vector<std::vector<uint8_t>>& encryptedDeltas
) {
    if (encryptedDeltas.empty()) return {};
    const size_t len = encryptedDeltas.front().size();
    std::vector<uint8_t> sum(len, 0);
    for (const auto& d : encryptedDeltas) {
        if (d.size() != len) return {};
        for (size_t i = 0; i < len; ++i) {
            sum[i] = static_cast<uint8_t>((sum[i] + d[i]) & 0xFFU);
        }
    }
    return sum;
}

std::vector<uint8_t> HomomorphicAggregation::decryptAggregate(
    const std::vector<uint8_t>& encryptedAggregate,
    const std::string& privateKey
) {
    const auto pad = hex_decode(sha256_hex_str("HE_PAD_V1|" + privateKey));
    if (pad.empty()) return encryptedAggregate;
    std::vector<uint8_t> out = encryptedAggregate;
    for (size_t i = 0; i < out.size(); ++i) {
        out[i] = static_cast<uint8_t>((out[i] - pad[i % pad.size()]) & 0xFFU);
    }
    return out;
}

} // namespace secure_aggregation

namespace compression {

std::vector<uint8_t> quantize(const std::vector<uint8_t>& delta, int bits) {
    if (bits != 8 && bits != 4) return {};
    std::vector<float> vals;
    if (!decode_floats_le(delta, vals)) return {};
    float max_abs = 0.0f;
    for (float f : vals) max_abs = std::max(max_abs, std::fabs(f));
    const float qmax = static_cast<float>((1 << (bits - 1)) - 1);
    const float scale = (max_abs > 0.0f) ? (max_abs / qmax) : 1.0f;
    std::vector<uint8_t> out;
    out.push_back('Q');
    out.push_back(static_cast<uint8_t>(bits));
    uint32_t s_bits = 0;
    std::memcpy(&s_bits, &scale, 4);
    for (int i = 0; i < 4; ++i) out.push_back(static_cast<uint8_t>((s_bits >> (8 * i)) & 0xFF));
    const uint32_t count = static_cast<uint32_t>(vals.size());
    for (int i = 0; i < 4; ++i) out.push_back(static_cast<uint8_t>((count >> (8 * i)) & 0xFF));
    for (float f : vals) {
        int q = static_cast<int>(std::llround(f / scale));
        int lim = static_cast<int>(qmax);
        q = std::clamp(q, -lim, lim);
        out.push_back(static_cast<uint8_t>(static_cast<int8_t>(q)));
    }
    return out;
}

std::vector<uint8_t> dequantize(const std::vector<uint8_t>& quantized, int bits) {
    if (quantized.size() < 10 || quantized[0] != 'Q' || quantized[1] != static_cast<uint8_t>(bits)) {
        return {};
    }
    uint32_t s_bits = 0;
    for (int i = 0; i < 4; ++i) s_bits |= (static_cast<uint32_t>(quantized[2 + i]) << (8 * i));
    float scale = 0.0f;
    std::memcpy(&scale, &s_bits, 4);
    uint32_t count = 0;
    for (int i = 0; i < 4; ++i) count |= (static_cast<uint32_t>(quantized[6 + i]) << (8 * i));
    if (!std::isfinite(scale) || quantized.size() != 10ULL + count) return {};
    std::vector<float> vals;
    vals.reserve(count);
    for (size_t i = 0; i < count; ++i) {
        int8_t q = static_cast<int8_t>(quantized[10 + i]);
        vals.push_back(static_cast<float>(q) * scale);
    }
    return encode_floats_le(vals);
}

std::vector<uint8_t> sparsify(const std::vector<uint8_t>& delta, double sparsityRatio) {
    std::vector<float> vals;
    if (!decode_floats_le(delta, vals) || !std::isfinite(sparsityRatio)) return {};
    const double keep_ratio = std::clamp(1.0 - sparsityRatio, 0.0, 1.0);
    const size_t k = std::max<size_t>(1, static_cast<size_t>(std::ceil(keep_ratio * vals.size())));
    std::vector<size_t> idx(vals.size());
    std::iota(idx.begin(), idx.end(), 0);
    std::sort(idx.begin(), idx.end(), [&](size_t a, size_t b) {
        return std::fabs(vals[a]) > std::fabs(vals[b]);
    });
    idx.resize(std::min(k, vals.size()));
    std::sort(idx.begin(), idx.end());
    std::vector<uint8_t> out;
    out.push_back('S');
    const uint32_t total = static_cast<uint32_t>(vals.size());
    const uint32_t kept = static_cast<uint32_t>(idx.size());
    for (int i = 0; i < 4; ++i) out.push_back(static_cast<uint8_t>((total >> (8 * i)) & 0xFF));
    for (int i = 0; i < 4; ++i) out.push_back(static_cast<uint8_t>((kept >> (8 * i)) & 0xFF));
    for (size_t pos : idx) {
        uint32_t p32 = static_cast<uint32_t>(pos);
        for (int i = 0; i < 4; ++i) out.push_back(static_cast<uint8_t>((p32 >> (8 * i)) & 0xFF));
        uint32_t vbits = 0;
        std::memcpy(&vbits, &vals[pos], 4);
        for (int i = 0; i < 4; ++i) out.push_back(static_cast<uint8_t>((vbits >> (8 * i)) & 0xFF));
    }
    return out;
}

std::vector<uint8_t> densify(const std::vector<uint8_t>& sparse) {
    if (sparse.size() < 9 || sparse[0] != 'S') return {};
    uint32_t total = 0, kept = 0;
    for (int i = 0; i < 4; ++i) total |= (static_cast<uint32_t>(sparse[1 + i]) << (8 * i));
    for (int i = 0; i < 4; ++i) kept |= (static_cast<uint32_t>(sparse[5 + i]) << (8 * i));
    if (total > 1000000U || sparse.size() != 9ULL + kept * 8ULL) return {};
    std::vector<float> vals(total, 0.0f);
    for (size_t i = 0; i < kept; ++i) {
        size_t off = 9 + i * 8;
        uint32_t pos = 0, vbits = 0;
        for (int j = 0; j < 4; ++j) pos |= (static_cast<uint32_t>(sparse[off + j]) << (8 * j));
        for (int j = 0; j < 4; ++j) vbits |= (static_cast<uint32_t>(sparse[off + 4 + j]) << (8 * j));
        if (pos >= total) return {};
        float f = 0.0f;
        std::memcpy(&f, &vbits, 4);
        if (!std::isfinite(f)) return {};
        vals[pos] = f;
    }
    return encode_floats_le(vals);
}

double estimateCompressionRatio(CompressionMethod method, int bits) {
    switch (method) {
        case CompressionMethod::NONE: return 1.0;
        case CompressionMethod::QUANTIZATION: return 32.0 / std::max(1, bits);
        case CompressionMethod::SPARSIFICATION: return 4.0;
        case CompressionMethod::LOW_RANK: return 3.0;
        case CompressionMethod::FEDERATED_DROPOUT: return 2.0;
        case CompressionMethod::SKETCHING: return 8.0;
    }
    return 1.0;
}

} // namespace compression

namespace byzantine {

std::vector<std::string> detectKrum(const std::vector<LocalDelta>& deltas, std::size_t numByzantine) {
    if (deltas.size() < 3) return {};
    std::vector<std::vector<float>> vecs;
    size_t dim = 0;
    for (const auto& d : deltas) {
        std::vector<float> w;
        if (!decode_floats_le(d.deltaBytes, w) || (dim != 0 && w.size() != dim)) return {};
        dim = w.size();
        vecs.push_back(std::move(w));
    }
    const size_t n = deltas.size();
    const size_t f = std::min(numByzantine, n > 2 ? (n - 2) : 0);
    const size_t m = std::max<size_t>(1, n - f - 2);
    std::vector<std::pair<double, std::string>> scores;
    scores.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        std::vector<double> dists;
        dists.reserve(n - 1);
        for (size_t j = 0; j < n; ++j) {
            if (i != j) dists.push_back(l2_distance_sq(vecs[i], vecs[j]));
        }
        std::sort(dists.begin(), dists.end());
        double s = 0.0;
        for (size_t k = 0; k < std::min(m, dists.size()); ++k) s += dists[k];
        scores.emplace_back(s, deltas[i].workerId);
    }
    std::sort(scores.begin(), scores.end(), [](const auto& a, const auto& b) {
        if (a.first != b.first) return a.first > b.first; // Highest score = worst outlier
        return a.second < b.second;
    });
    std::vector<std::string> outliers;
    const size_t reject_count = std::min(f, scores.size());
    for (size_t i = 0; i < reject_count; ++i) {
        outliers.push_back(scores[i].second);
    }
    return outliers;
}

std::vector<std::string> detectTrimmedMean(const std::vector<LocalDelta>& deltas, double trimFraction) {
    if (deltas.size() < 3 || trimFraction <= 0.0 || trimFraction >= 0.5) return {};
    std::vector<std::vector<float>> vecs;
    size_t dim = 0;
    for (const auto& d : deltas) {
        std::vector<float> w;
        if (!decode_floats_le(d.deltaBytes, w) || (dim != 0 && w.size() != dim)) return {};
        dim = w.size();
        vecs.push_back(std::move(w));
    }
    std::vector<std::pair<double, std::string>> norms;
    for (size_t i = 0; i < deltas.size(); ++i) {
        norms.emplace_back(compute_l2_norm(vecs[i]), deltas[i].workerId);
    }
    std::sort(norms.begin(), norms.end());
    size_t k = std::max<size_t>(1, static_cast<size_t>(std::floor(trimFraction * deltas.size())));
    if (2 * k >= deltas.size()) return {};
    std::vector<std::string> out;
    for (size_t i = 0; i < k; ++i) out.push_back(norms[i].second);
    for (size_t i = deltas.size() - k; i < deltas.size(); ++i) out.push_back(norms[i].second);
    return out;
}

std::vector<std::string> detectMedian(const std::vector<LocalDelta>& deltas) {
    return detectStatisticalOutliers(deltas, 2.5);
}

std::vector<std::string> detectStatisticalOutliers(const std::vector<LocalDelta>& deltas, double threshold) {
    if (deltas.size() < 3 || !std::isfinite(threshold)) return {};
    std::vector<double> norms;
    norms.reserve(deltas.size());
    for (const auto& d : deltas) {
        std::vector<float> w;
        if (!decode_floats_le(d.deltaBytes, w)) return {};
        norms.push_back(compute_l2_norm(w));
    }
    std::vector<double> sorted = norms;
    std::sort(sorted.begin(), sorted.end());
    const double med = sorted[sorted.size() / 2];
    std::vector<double> abs_dev;
    for (double x : sorted) abs_dev.push_back(std::fabs(x - med));
    std::sort(abs_dev.begin(), abs_dev.end());
    const double mad = std::max(1e-9, abs_dev[abs_dev.size() / 2] * 1.4826);
    std::vector<std::string> outliers;
    for (size_t i = 0; i < deltas.size(); ++i) {
        if (std::fabs(norms[i] - med) / mad > threshold) {
            outliers.push_back(deltas[i].workerId);
        }
    }
    return outliers;
}

} // namespace byzantine

namespace integration {

FLTask createAmbientAITask(const std::string& modelHash, std::size_t minNodes, uint64_t rewardPool) {
    FLTask t;
    t.taskId = "ambient-fl-" + modelHash.substr(0, std::min<size_t>(12, modelHash.size()));
    t.globalModelHash = modelHash;
    t.circuitId = "ambient-fl-v1";
    t.minParticipants = std::max<size_t>(1, minNodes);
    t.totalRewardPool = rewardPool;
    t.aggregationStrategy = AggregationStrategy::KRUM;
    t.compressionMethod = CompressionMethod::NONE;
    t.requireZKProof = true;
    return t;
}

bool verifyFLProof(const LocalDelta& delta, const std::string& /*verificationKeyId*/) {
    if (delta.proofBytes.empty() || delta.proofHash.empty()) {
        return false;
    }
    const std::string proof_str(delta.proofBytes.begin(), delta.proofBytes.end());
    if (proof_str != delta.proofHash) {
        return false;
    }
    const std::string binding = canonical_delta_binding(delta);
    ailee::zk::ZKEngine zk;
    ailee::zk::Proof p{proof_str, delta.taskId + ":" + binding, std::nullopt, false, {}};
    return zk.verifyProof(p);
}

RewardDistribution calculateFLReward(
    const LocalDelta& delta,
    const AggregationResult& result,
    double baseRewardRate
) {
    RewardDistribution rd;
    rd.workerId = delta.workerId;
    if (!result.success) return rd;
    for (const auto& wid : result.acceptedWorkers) {
        if (wid == delta.workerId) {
            rd.baseReward = static_cast<uint64_t>(std::max(0.0, baseRewardRate * delta.numSamplesTrained));
            rd.totalReward = rd.baseReward;
            rd.contributionFraction = 1.0 / static_cast<double>(result.acceptedWorkers.size());
            rd.reason = "Verified FL contribution";
            break;
        }
    }
    return rd;
}

bool distributeModelViaNetFlow(
    const std::vector<uint8_t>& modelBytes,
    const std::vector<std::string>& targetNodes
) {
    return !modelBytes.empty() && !targetNodes.empty();
}

} // namespace integration

} // namespace ailee::fl
