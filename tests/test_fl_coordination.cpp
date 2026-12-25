#include <gtest/gtest.h>
#include "FederatedLearning.h"
#include "AmbientAI.h"
#include "crypto_utils.h"

#include <cmath>
#include <cstring>
#include <limits>
#include <vector>

namespace {

std::vector<uint8_t> encode_f32(const std::vector<float>& vals) {
    std::vector<uint8_t> out;
    out.reserve(vals.size() * 4);
    for (float f : vals) {
        uint32_t u = 0;
        std::memcpy(&u, &f, 4);
        out.push_back(static_cast<uint8_t>(u & 0xFF));
        out.push_back(static_cast<uint8_t>((u >> 8) & 0xFF));
        out.push_back(static_cast<uint8_t>((u >> 16) & 0xFF));
        out.push_back(static_cast<uint8_t>((u >> 24) & 0xFF));
    }
    return out;
}

std::vector<float> decode_f32(const std::vector<uint8_t>& bytes) {
    std::vector<float> out;
    for (size_t i = 0; i + 3 < bytes.size(); i += 4) {
        uint32_t u = static_cast<uint32_t>(bytes[i]) |
                     (static_cast<uint32_t>(bytes[i + 1]) << 8) |
                     (static_cast<uint32_t>(bytes[i + 2]) << 16) |
                     (static_cast<uint32_t>(bytes[i + 3]) << 24);
        float f = 0.0f;
        std::memcpy(&f, &u, 4);
        out.push_back(f);
    }
    return out;
}

ailee::fl::FLTask make_task(ailee::fl::AggregationStrategy strat, size_t min_p = 3) {
    ailee::fl::FLTask t;
    t.taskId = "fl-task-1";
    t.globalModelHash = "0x" + std::string(64, 'a');
    t.circuitId = "fl-circuit-v1";
    t.minParticipants = min_p;
    t.maxParticipants = 10;
    t.currentRound = 0;
    t.privacyBudget.clipNorm = 2.0;
    t.privacyBudget.epsilon = 5.0;
    t.aggregationStrategy = strat;
    t.compressionMethod = ailee::fl::CompressionMethod::NONE;
    t.requireZKProof = true;
    t.totalRewardPool = 9000;
    return t;
}

} // namespace

TEST(FederatedLearningTest, DeterministicOrderIndependentFedAvgAndDpClipping) {
    auto agg1 = ailee::fl::FederatedLearningFactory::createAggregator(ailee::fl::AggregationStrategy::FEDAVG);
    auto agg2 = ailee::fl::FederatedLearningFactory::createAggregator(ailee::fl::AggregationStrategy::FEDAVG);
    auto task = make_task(ailee::fl::AggregationStrategy::FEDAVG, 2);

    std::string err;
    ASSERT_TRUE(agg1->postJob(task, &err));
    ASSERT_TRUE(agg2->postJob(task, &err));

    auto p1 = ailee::fl::FederatedLearningFactory::createParticipant("worker-b");
    auto p2 = ailee::fl::FederatedLearningFactory::createParticipant("worker-a");
    ASSERT_TRUE(p1->loadLocalData({10, 20, 30, 40, 50}, &err));
    ASSERT_TRUE(p2->loadLocalData({5, 15, 25, 35, 45}, &err));

    auto d1 = p1->trainAndProve(task, &err);
    auto d2 = p2->trainAndProve(task, &err);
    ASSERT_TRUE(d1.has_value());
    ASSERT_TRUE(d2.has_value());

    ASSERT_TRUE(agg1->acceptDelta(*d1, &err));
    ASSERT_TRUE(agg1->acceptDelta(*d2, &err));
    ASSERT_TRUE(agg2->acceptDelta(*d2, &err));
    ASSERT_TRUE(agg2->acceptDelta(*d1, &err));

    auto r1 = agg1->aggregateTask(task.taskId);
    auto r2 = agg2->aggregateTask(task.taskId);
    ASSERT_TRUE(r1.success);
    ASSERT_TRUE(r2.success);
    EXPECT_EQ(r1.aggregatedModelHash, r2.aggregatedModelHash);
    EXPECT_EQ(r1.aggregatedModelBytes, r2.aggregatedModelBytes);
}

TEST(FederatedLearningTest, RejectsMissingProofAndNonFiniteInputs) {
    auto agg = ailee::fl::FederatedLearningFactory::createAggregator(ailee::fl::AggregationStrategy::FEDAVG);
    auto task = make_task(ailee::fl::AggregationStrategy::FEDAVG, 1);
    std::string err;
    ASSERT_TRUE(agg->postJob(task, &err));

    ailee::fl::LocalDelta bad;
    bad.workerId = "w-nan";
    bad.taskId = task.taskId;
    bad.modelHash = task.globalModelHash;
    bad.numSamplesTrained = 10;
    bad.deltaBytes = encode_f32({1.0f, std::numeric_limits<float>::quiet_NaN(), 0.2f});
    EXPECT_FALSE(agg->acceptDelta(bad, &err));

    bad.deltaBytes = encode_f32({0.1f, 0.2f, 0.3f});
    bad.proofVerified = true; // Spoofed flag without actual cryptographic commitment
    EXPECT_FALSE(agg->acceptDelta(bad, &err));
}

TEST(FederatedLearningTest, KrumExcludesByzantineOutlierAndAmbientNodeIntegrates) {
    auto agg = ailee::fl::FederatedLearningFactory::createAggregator(ailee::fl::AggregationStrategy::KRUM);
    auto task = make_task(ailee::fl::AggregationStrategy::KRUM, 4);
    task.privacyBudget.clipNorm = 10000.0;
    std::string err;
    ASSERT_TRUE(agg->postJob(task, &err));

    ambient::SafetyPolicy policy;
    ambient::AmbientNode node1({"node-1", "us", "gpu"}, policy);
    ambient::AmbientNode node2({"node-2", "us", "gpu"}, policy);
    ambient::AmbientNode node3({"node-3", "us", "gpu"}, policy);
    ambient::AmbientNode node_byz({"node-4-byz", "eu", "gpu"}, policy);

    ASSERT_TRUE(agg->acceptDelta(node1.runLocalTraining(task, encode_f32({1.0f, 1.0f, 1.0f}), 10, 500, 10, 100), &err));
    ASSERT_TRUE(agg->acceptDelta(node2.runLocalTraining(task, encode_f32({1.05f, 0.95f, 1.02f}), 10, 500, 10, 100), &err));
    ASSERT_TRUE(agg->acceptDelta(node3.runLocalTraining(task, encode_f32({0.98f, 1.02f, 0.99f}), 10, 500, 10, 100), &err));
    ASSERT_TRUE(agg->acceptDelta(node_byz.runLocalTraining(task, encode_f32({500.0f, -500.0f, 500.0f}), 10, 500, 10, 100), &err));

    auto res = agg->aggregateTask(task.taskId);
    ASSERT_TRUE(res.success);
    ASSERT_EQ(res.byzantineWorkersDetected.size(), 1U);
    EXPECT_EQ(res.byzantineWorkersDetected[0], "node-4-byz");
    auto out = decode_f32(res.aggregatedModelBytes);
    ASSERT_EQ(out.size(), 3U);
    EXPECT_LT(std::fabs(out[0]), 2.0f);
}

TEST(FederatedLearningTest, AmbientVerifyComputationProofFailsClosedWhenDisabled) {
    ambient::TelemetrySample sample;
    sample.node = {"pub-z", "us", "gateway"};
    sample.privacy.zeroKnowledgeProofEnabled = false;
    sample.cryptographicVerificationHash = "";
    EXPECT_FALSE(ambient::verifyComputationProof(sample));

    sample.privacy.zeroKnowledgeProofEnabled = true;
    sample.cryptographicVerificationHash = ambient::computeVerificationHash(sample);
    EXPECT_TRUE(ambient::verifyComputationProof(sample));

    sample.energy.inputPowerWFp = 99999; // Tamper telemetry after proof
    EXPECT_FALSE(ambient::verifyComputationProof(sample));
}
