// Licensed under the MIT License
// Copyright (c) 2026 Don Michael Feeney Jr.
// Deterministic federated learning round coordination.

#include "FederatedLearning.h"
#include "crypto_utils.h"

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
#include <set>
#include <locale>
#include <sstream>
#include <string_view>

namespace ailee::fl {

namespace {

inline std::string sha256_hex_str(const std::string& s) {
    return ailee::crypto::sha256_hex(s);
}

inline std::string sha256_hex_bytes(const std::vector<uint8_t>& b) {
    return ailee::crypto::sha256_hex(b);
}

constexpr size_t MAX_PARTICIPANTS = 128;
constexpr size_t MAX_MODEL_COORDINATES = 65'536;
constexpr uint64_t MAX_SAMPLES_PER_WORKER = 1'000'000'000;
constexpr uint64_t MAX_EPSILON_FP = 1'000'000'000;
constexpr double EPSILON_SCALE = 10'000.0;

bool lower_hex(std::string_view value, size_t length) {
    return value.size() == length && std::all_of(value.begin(), value.end(), [](char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    });
}

bool valid_id(const std::string& id) {
    return !id.empty() && id.size() <= 128 && std::all_of(id.begin(), id.end(), [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
    });
}

std::string_view model_hash(std::string_view value) {
    if (value.substr(0, 2) == "0x") value.remove_prefix(2);
    return value;
}

std::vector<uint8_t> decode_digest(const std::string& hex) {
    std::vector<uint8_t> result;
    if (!lower_hex(hex, 64)) return result;
    const auto nibble = [](char c) { return c <= '9' ? c - '0' : c - 'a' + 10; };
    for (size_t i = 0; i < hex.size(); i += 2) {
        result.push_back(static_cast<uint8_t>(16 * nibble(hex[i]) + nibble(hex[i + 1])));
    }
    return result;
}

bool decode_floats_le(const std::vector<uint8_t>& bytes, std::vector<float>& out) {
    out.clear();
    if (bytes.empty() || bytes.size() > 4 * MAX_MODEL_COORDINATES || (bytes.size() % 4 != 0)) {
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
        uint32_t u = 0;
        std::memcpy(&u, &f, sizeof(uint32_t));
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
        sum_sq = std::fma(static_cast<double>(f), static_cast<double>(f), sum_sq);
    }
    return std::sqrt(sum_sq);
}

void clip_l2_norm(std::vector<float>& v, double clip_norm) {
    if (clip_norm <= 0.0 || !std::isfinite(clip_norm)) return;
    const double norm = compute_l2_norm(v);
    const double scale = norm > clip_norm ? clip_norm / norm : 1.0;
    for (float& f : v) {
        f = static_cast<float>(static_cast<double>(f) * scale);
        if (f == 0.0f) f = 0.0f;
    }
}

double l2_distance_sq(const std::vector<float>& a, const std::vector<float>& b) {
    double acc = 0.0;
    for (size_t i = 0; i < a.size(); ++i) {
        const double d = static_cast<double>(a[i]) - static_cast<double>(b[i]);
        acc = std::fma(d, d, acc);
    }
    return acc;
}

std::string canonical_delta_binding(const LocalDelta& d) {
    std::ostringstream oss;
    oss.imbue(std::locale::classic());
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
    const auto pub = decode_digest(*d.workerPubkey);
    if (pub.size() != 32 || d.workerSignature->size() != 64) return false;
    const auto message = decode_digest(canonical_delta_binding(d));

    EVP_PKEY* pkey = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, pub.data(), pub.size());
    if (!pkey) return false;
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    const bool ok = ctx &&
        EVP_DigestVerifyInit(ctx, nullptr, nullptr, nullptr, pkey) == 1 &&
        EVP_DigestVerify(ctx, d.workerSignature->data(), d.workerSignature->size(),
                         message.data(), message.size()) == 1;
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return ok;
}

bool verify_qualification_commitment(const LocalDelta& delta) {
    const auto expected = sha256_hex_str("MOCK_ZK_PROOF:" + delta.taskId + ":" + canonical_delta_binding(delta));
    return delta.proofHash == expected &&
        (delta.proofBytes.empty() || std::string(delta.proofBytes.begin(), delta.proofBytes.end()) == expected);
}

std::vector<std::pair<double, size_t>> krum_scores(const std::vector<std::vector<float>>& vectors, size_t f) {
    std::vector<std::pair<double, size_t>> scores;
    const size_t nearest = vectors.size() - f - 2;
    for (size_t i = 0; i < vectors.size(); ++i) {
        std::vector<double> distances;
        for (size_t j = 0; j < vectors.size(); ++j) {
            if (i != j) distances.push_back(l2_distance_sq(vectors[i], vectors[j]));
        }
        std::sort(distances.begin(), distances.end());
        scores.emplace_back(std::accumulate(distances.begin(), distances.begin() + nearest, 0.0), i);
    }
    std::sort(scores.begin(), scores.end());
    return scores;
}

class DeterministicAggregator final : public IAggregator {
public:
    explicit DeterministicAggregator(AggregationStrategy strategy) : default_strategy_(strategy) {}

    bool postJob(const FLTask& jobSpec, std::string* err) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!valid_id(jobSpec.taskId) || !lower_hex(model_hash(jobSpec.globalModelHash), 64) ||
            jobSpec.totalRounds == 0 || jobSpec.currentRound >= jobSpec.totalRounds) {
            if (err) *err = "Invalid task identity, model hash or round bounds";
            return false;
        }
        if (jobSpec.requireZKProof || jobSpec.requireDataCommitment ||
            jobSpec.privacyBudget.enableSecureAggregation || jobSpec.privacyBudget.enableHomomorphicEncryption) {
            if (err) *err = "The required proof, data commitment or secure aggregation backend is unavailable";
            return false;
        }
        if (jobSpec.minParticipants == 0 || jobSpec.minParticipants > jobSpec.maxParticipants ||
            jobSpec.maxParticipants > MAX_PARTICIPANTS || jobSpec.compressionMethod != CompressionMethod::NONE) {
            if (err) *err = "Invalid participant bounds or unsupported compression";
            return false;
        }
        const double epsilon_fp = jobSpec.privacyBudget.epsilon * EPSILON_SCALE;
        if (!std::isfinite(epsilon_fp) || epsilon_fp < 1.0 || epsilon_fp > MAX_EPSILON_FP ||
            jobSpec.privacyBudget.clipNorm <= 0 || !std::isfinite(jobSpec.privacyBudget.clipNorm)) {
            if (err) *err = "Invalid epsilon budget or clip norm";
            return false;
        }
        if (tasks_.count(jobSpec.taskId) || cancelled_tasks_.count(jobSpec.taskId)) {
            if (err) *err = "Duplicate taskId: " + jobSpec.taskId;
            return false;
        }
        std::set<std::string> distinct_keys;
        for (const auto& [worker, key] : jobSpec.authorizedWorkerKeys) {
            if (!valid_id(worker) || !lower_hex(key, 64) || !distinct_keys.insert(key).second) {
                if (err) *err = "Worker IDs and authorized Ed25519 keys must be valid and distinct";
                return false;
            }
        }
        if ((!jobSpec.qualificationOnly || !distinct_keys.empty()) && distinct_keys.size() < jobSpec.minParticipants) {
            if (err) *err = "A quorum of independently authorized workers is required";
            return false;
        }

        FLTask copy = jobSpec;
        if (copy.aggregationStrategy == AggregationStrategy::FEDAVG) {
            copy.aggregationStrategy = default_strategy_;
        }
        const auto strategies = FederatedLearningFactory::getAvailableStrategies();
        if (std::find(strategies.begin(), strategies.end(), copy.aggregationStrategy) == strategies.end() ||
            (copy.aggregationStrategy == AggregationStrategy::KRUM &&
                (copy.numByzantine > MAX_PARTICIPANTS / 2 || copy.minParticipants < 2 * copy.numByzantine + 3))) {
            if (err) *err = "Unsupported aggregation strategy or invalid Krum quorum";
            return false;
        }

        tasks_[copy.taskId] = copy;
        remaining_epsilon_fp_[copy.taskId] = static_cast<uint64_t>(epsilon_fp);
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
        remaining_epsilon_fp_.erase(taskId);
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
        if (t_it == tasks_.end()) {
            metrics_.totalDeltasRejected++;
            if (err) *err = "Task not active: " + delta.taskId;
            return false;
        }
        const FLTask& task = t_it->second;
        if (!valid_id(delta.workerId) || blacklisted_workers_.count(delta.workerId) > 0) {
            metrics_.totalDeltasRejected++;
            if (err) *err = "Worker empty or blacklisted: " + delta.workerId;
            return false;
        }
        if (delta.roundNumber != task.currentRound || task.currentRound >= task.totalRounds) {
            metrics_.totalDeltasRejected++;
            if (err) *err = "Round mismatch";
            return false;
        }
        if (delta.modelHash != task.globalModelHash) {
            metrics_.totalDeltasRejected++;
            if (err) *err = "globalModelHash mismatch";
            return false;
        }
        if (delta.numSamplesTrained == 0 || delta.numSamplesTrained > MAX_SAMPLES_PER_WORKER ||
            delta.compression != CompressionMethod::NONE || delta.encryptedDelta || delta.secretSharingShare ||
            delta.isDPNoisyUpdate || delta.deltaSpentFp != 0) {
            metrics_.totalDeltasRejected++;
            if (err) *err = "Unsupported update parameters or sample count";
            return false;
        }
        const auto remaining = remaining_epsilon_fp_.at(delta.taskId);
        if (remaining == 0 || delta.epsilonSpentFp > remaining) {
            metrics_.totalDeltasRejected++;
            if (err) *err = "Reported epsilon exceeds the remaining budget";
            return false;
        }
        const auto key = task.authorizedWorkerKeys.find(delta.workerId);
        const bool requires_membership = !task.qualificationOnly || !task.authorizedWorkerKeys.empty();
        if ((requires_membership && (key == task.authorizedWorkerKeys.end() || !delta.workerPubkey ||
                                        *delta.workerPubkey != key->second)) ||
            !verify_worker_signature(delta)) {
            metrics_.totalDeltasRejected++;
            if (err) *err = "Missing authorized worker key or invalid worker signature";
            return false;
        }
        if ((!delta.proofHash.empty() || !delta.proofBytes.empty()) &&
            (!task.qualificationOnly || !verify_qualification_commitment(delta))) {
            metrics_.totalDeltasRejected++;
            if (err) *err = "Invalid qualification commitment or operational use of mock evidence";
            return false;
        }

        std::vector<float> weights;
        const auto model = global_models_.find(delta.taskId);
        if (((!task.qualificationOnly || task.currentRound != 0) && model == global_models_.end()) ||
            (model != global_models_.end() && model->second.size() != delta.deltaBytes.size()) ||
            !decode_floats_le(delta.deltaBytes, weights)) {
            metrics_.totalDeltasRejected++;
            if (err) *err = "Missing model bytes or mismatched, non-finite delta";
            return false;
        }

        // Reject duplicate submission from same worker in same round
        auto& q = pending_deltas_[delta.taskId];
        for (const auto& existing : q) {
            if (existing.workerId == delta.workerId || existing.deltaBytes.size() != delta.deltaBytes.size()) {
                metrics_.totalDeltasRejected++;
                if (err) *err = "Duplicate worker or mismatched vector dimension: " + delta.workerId;
                return false;
            }
        }
        if (q.size() >= task.maxParticipants) {
            metrics_.totalDeltasRejected++;
            if (err) *err = "Round participant capacity reached";
            return false;
        }

        // Clip using the same float32/f64 arithmetic as the offline replay.
        clip_l2_norm(weights, task.privacyBudget.clipNorm);
        LocalDelta stored = delta;
        stored.deltaBytes = encode_floats_le(weights);
        stored.proofVerified = false;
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
        return aggregate_internal(taskId);
    }

    AggregationResult forceAggregate(const std::string& taskId) override {
        return aggregate_internal(taskId);
    }

    std::vector<std::string> detectByzantineWorkers(const std::string& taskId) const override {
        std::lock_guard<std::mutex> lock(mu_);
        auto d_it = pending_deltas_.find(taskId);
        auto t_it = tasks_.find(taskId);
        if (d_it == pending_deltas_.end() || t_it == tasks_.end()) return {};
        const auto& deltas = d_it->second;
        switch (t_it->second.aggregationStrategy) {
            case AggregationStrategy::KRUM:
                return byzantine::detectKrum(deltas, t_it->second.numByzantine);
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
        for (auto& [task_id, deltas] : pending_deltas_) {
            deltas.erase(std::remove_if(deltas.begin(), deltas.end(), [&](const LocalDelta& d) {
                return d.workerId == workerId;
            }), deltas.end());
            tasks_.at(task_id).currentParticipantCount = deltas.size();
        }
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
        auto it = tasks_.find(taskId);
        if (it == tasks_.end()) return PrivacyBudget{};
        auto budget = it->second.privacyBudget;
        budget.epsilon = remaining_epsilon_fp_.at(taskId) / EPSILON_SCALE;
        return budget;
    }

    bool enableSecureAggregation(const std::string& taskId, bool enable) override {
        std::lock_guard<std::mutex> lock(mu_);
        auto it = tasks_.find(taskId);
        return it != tasks_.end() && !enable;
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
        auto task = tasks_.find(taskId);
        if (task == tasks_.end() || pending_deltas_.count(taskId) || global_models_.count(taskId)) {
            if (err) *err = "Model initialization requires an active task before its first submission";
            return false;
        }
        std::vector<float> weights;
        if (!decode_floats_le(modelBytes, weights) || sha256_hex_bytes(modelBytes) != model_hash(task->second.globalModelHash)) {
            if (err) *err = "Global model bytes must match the pinned float32 model hash";
            return false;
        }
        global_models_[taskId] = modelBytes;
        model_history_[taskId].push_back(modelBytes);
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
    AggregationResult aggregate_internal(const std::string& taskId) {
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
            if (deltas.size() < task.minParticipants || task.currentRound >= task.totalRounds ||
                remaining_epsilon_fp_.at(taskId) == 0) {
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

            uint64_t epsilon_round = 0;
            for (const auto& d : deltas) epsilon_round = std::max(epsilon_round, d.epsilonSpentFp);
            auto& remaining = remaining_epsilon_fp_.at(taskId);
            if (epsilon_round > remaining) {
                res.error = "Reported epsilon exceeds the remaining budget";
                return res;
            }

            std::vector<float> agg(dim, 0.0f);
            std::vector<size_t> accepted_indices;
            if (task.aggregationStrategy == AggregationStrategy::KRUM) {
                const auto ranked = krum_scores(vectors, task.numByzantine);
                accepted_indices.push_back(ranked.front().second);
                agg = vectors[ranked.front().second];
                for (size_t i = 0; i < task.numByzantine; ++i) {
                    res.byzantineWorkersDetected.push_back(deltas[ranked[ranked.size() - 1 - i].second].workerId);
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
            } else if (task.aggregationStrategy == AggregationStrategy::TRIMMED_MEAN) {
                for (size_t i = 0; i < deltas.size(); ++i) accepted_indices.push_back(i);
                const size_t trim = vectors.size() > 2 ? 1 : 0;
                for (size_t k = 0; k < dim; ++k) {
                    std::vector<double> coords;
                    coords.reserve(vectors.size());
                    for (const auto& v : vectors) coords.push_back(v[k]);
                    std::sort(coords.begin(), coords.end());
                    double acc = 0.0;
                    for (size_t j = trim; j < coords.size() - trim; ++j) acc += coords[j];
                    agg[k] = static_cast<float>(acc / static_cast<double>(coords.size() - 2 * trim));
                }
            } else {
                // Sample-weighted FedAvg
                uint64_t total_samples = 0;
                for (size_t i = 0; i < deltas.size(); ++i) {
                    accepted_indices.push_back(i);
                    total_samples += deltas[i].numSamplesTrained;
                }
                for (size_t k = 0; k < dim; ++k) {
                    double weighted = 0.0;
                    for (size_t i = 0; i < deltas.size(); ++i) {
                        weighted = std::fma(static_cast<double>(vectors[i][k]),
                            static_cast<double>(deltas[i].numSamplesTrained) / static_cast<double>(total_samples), weighted);
                    }
                    agg[k] = static_cast<float>(weighted);
                }
            }

            std::vector<float> new_global(dim, 0.0f);
            auto m_it = global_models_.find(taskId);
            if (m_it != global_models_.end()) {
                std::vector<float> prev;
                if (!decode_floats_le(m_it->second, prev) || prev.size() != dim) {
                    res.error = "Previous model dimension mismatch";
                    return res;
                }
                for (size_t k = 0; k < dim; ++k) new_global[k] = prev[k] + agg[k];
            } else {
                new_global = agg;
            }

            if (!std::all_of(new_global.begin(), new_global.end(), [](float v) { return std::isfinite(v); })) {
                res.error = "Non-finite aggregate model";
                return res;
            }
            res.aggregatedModelBytes = encode_floats_le(new_global);
            res.aggregatedModelHash = sha256_hex_bytes(res.aggregatedModelBytes);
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
                    res.rejectionReasons[deltas[i].workerId] = "Update not selected by Krum";
                }
            }
            res.participantsAccepted = res.acceptedWorkers.size();
            res.participantsRejected = res.rejectedWorkers.size();
            res.globalLoss = res.participantsAccepted > 0 ? (loss_acc / static_cast<double>(res.participantsAccepted)) : 0.0;
            res.convergenceDelta = compute_l2_norm(agg);

            res.totalEpsilonSpent = epsilon_round / EPSILON_SCALE;
            remaining -= epsilon_round;
            res.privacyBudgetExhausted = remaining == 0;
            metrics_.totalByzantineDetections += res.byzantineWorkersDetected.size();

            task.currentRound += 1;
            task.globalModelHash = res.aggregatedModelHash;
            task.currentParticipantCount = 0;
            pending_deltas_.erase(taskId);
            if (task.currentRound < task.totalRounds && remaining != 0) {
                res.nextRoundTask = task;
            }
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
    std::unordered_map<std::string, uint64_t> remaining_epsilon_fp_;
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
        if (!jobSpec.qualificationOnly || jobSpec.requireZKProof || localData.empty() ||
            localData.size() > MAX_SAMPLES_PER_WORKER) {
            if (err) *err = "This participant supports bounded local qualification only";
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
        delta.epsilonSpentFp = 0;
        delta.isDPNoisyUpdate = false;
        delta.updateNorm = compute_l2_norm(grad);

        auto proof = generateProof(delta);
        if (!proof.has_value()) {
            if (err) *err = "Failed generating FL proof";
            return std::nullopt;
        }
        delta.proofBytes = *proof;
        delta.proofHash = std::string(proof->begin(), proof->end());
        delta.proofVerified = false;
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
        return !modelBytes.empty() && sha256_hex_bytes(modelBytes) == model_hash(expectedHash);
    }

    std::optional<std::vector<uint8_t>> getLocalModel() const override { return local_model_; }
    void setPrivacyBudget(const PrivacyBudget& budget) override { budget_ = budget; }
    PrivacyBudget getRemainingPrivacyBudget() const override { return budget_; }
    void enableDifferentialPrivacy(bool /*enable*/) override {}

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
        const auto commitment = sha256_hex_str("MOCK_ZK_PROOF:" + delta.taskId + ":" + canonical_delta_binding(delta));
        return std::vector<uint8_t>(commitment.begin(), commitment.end());
    }

    bool verifySelfProof(const LocalDelta& delta) const override {
        return integration::verifyFLProof(delta, "self");
    }

    ParticipantMetrics getMetrics() const override { return metrics_; }
    void resetMetrics() override { metrics_ = ParticipantMetrics{}; }
    std::string getWorkerId() const override { return worker_id_; }
    std::vector<std::string> getCapabilities() const override { return {"CPU", "QUALIFICATION_COMMITMENT"}; }
    bool canParticipate(const FLTask& task) const override {
        return !local_data_.empty() && task.currentParticipantCount < task.maxParticipants;
    }

private:
    std::string worker_id_;
    PrivacyBudget budget_;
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
        AggregationStrategy::KRUM,
        AggregationStrategy::TRIMMED_MEAN,
        AggregationStrategy::MEDIAN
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
    if (name == "KRUM") return AggregationStrategy::KRUM;
    if (name == "TRIMMED_MEAN") return AggregationStrategy::TRIMMED_MEAN;
    if (name == "MEDIAN") return AggregationStrategy::MEDIAN;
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
        const auto mask = decode_digest(seed);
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
    const auto pad = decode_digest(sha256_hex_str("HE_PAD_V1|" + publicKey));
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
    const auto pad = decode_digest(sha256_hex_str("HE_PAD_V1|" + privateKey));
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
    if (numByzantine > MAX_PARTICIPANTS / 2 || deltas.size() < 2 * numByzantine + 3 ||
        deltas.size() > MAX_PARTICIPANTS) return {};
    std::vector<const LocalDelta*> sorted;
    for (const auto& delta : deltas) sorted.push_back(&delta);
    std::sort(sorted.begin(), sorted.end(), [](const LocalDelta* a, const LocalDelta* b) {
        return a->workerId < b->workerId;
    });
    std::vector<std::vector<float>> vectors;
    for (const auto* delta : sorted) {
        std::vector<float> weights;
        if (!decode_floats_le(delta->deltaBytes, weights) ||
            (!vectors.empty() && weights.size() != vectors.front().size())) return {};
        vectors.push_back(std::move(weights));
    }
    const auto scores = krum_scores(vectors, numByzantine);
    std::vector<std::string> outliers;
    for (size_t i = 0; i < numByzantine; ++i) {
        outliers.push_back(sorted[scores[scores.size() - 1 - i].second]->workerId);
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

bool verifyFLProof(const LocalDelta& /*delta*/, const std::string& /*verificationKeyId*/) {
    // No configured backend verifies the FL training statement against a pinned circuit.
    return false;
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
            rd.reason = "Update selected in a deterministic FL round";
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
