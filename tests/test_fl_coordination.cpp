#include <gtest/gtest.h>
#include "FederatedLearning.h"
#include "AmbientAI.h"
#include "crypto_utils.h"
#include "ailee_rust_ffi.h"
#include "L2State.h"
#include "zk_proofs.h"

#include <array>
#include <openssl/evp.h>
#include <openssl/sha.h>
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
    t.requireZKProof = false;
    t.qualificationOnly = true;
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
    EXPECT_TRUE(r1.aggregatedModelBytes == r2.aggregatedModelBytes);
}

TEST(FederatedLearningTest, RejectsProofRequirementsAndNonFiniteOrOverBudgetInputs) {
    auto agg = ailee::fl::FederatedLearningFactory::createAggregator(ailee::fl::AggregationStrategy::FEDAVG);
    auto task = make_task(ailee::fl::AggregationStrategy::FEDAVG, 2);
    std::string err;

    task.requireZKProof = true;
    EXPECT_FALSE(agg->postJob(task, &err));
    task.requireZKProof = false;
    task.qualificationOnly = false;
    EXPECT_FALSE(agg->postJob(task, &err));
    task.qualificationOnly = true;
    task.totalRounds = 1;
    ASSERT_TRUE(agg->postJob(task, &err));

    ailee::fl::LocalDelta delta;
    delta.workerId = "w1";
    delta.taskId = task.taskId;
    delta.modelHash = task.globalModelHash;
    delta.numSamplesTrained = 10;
    delta.deltaBytes = encode_f32({1.0f, std::numeric_limits<float>::quiet_NaN(), 0.2f});
    EXPECT_FALSE(agg->acceptDelta(delta, &err));

    delta.deltaBytes = encode_f32({0.1f, 0.2f, 0.3f});
    delta.epsilonSpentFp = 50'001;
    EXPECT_FALSE(agg->acceptDelta(delta, &err));
    delta.epsilonSpentFp = 50'000;
    ASSERT_TRUE(agg->acceptDelta(delta, &err));
    EXPECT_FALSE(agg->forceAggregate(task.taskId).success);
    delta.workerId = "w2";
    ASSERT_TRUE(agg->acceptDelta(delta, &err));
    const auto result = agg->aggregateTask(task.taskId);
    ASSERT_TRUE(result.success);
    EXPECT_TRUE(result.privacyBudgetExhausted);
    EXPECT_FALSE(result.nextRoundTask.has_value());
    delta.roundNumber = 1;
    delta.modelHash = result.aggregatedModelHash;
    delta.epsilonSpentFp = 0;
    EXPECT_FALSE(agg->acceptDelta(delta, &err));
}

TEST(FederatedLearningTest, OperationalRoundsRequirePinnedWorkerAndModelBytes) {
    auto agg = ailee::fl::FederatedLearningFactory::createAggregator(ailee::fl::AggregationStrategy::FEDAVG);
    auto task = make_task(ailee::fl::AggregationStrategy::FEDAVG, 1);
    task.qualificationOnly = false;
    const auto initial = encode_f32({0.0f, 0.0f});
    task.globalModelHash = ailee::crypto::sha256_hex(initial);

    std::array<uint8_t, 32> test_seed{};
    test_seed.fill(0x42);
    auto key = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>(
        EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, test_seed.data(), test_seed.size()), EVP_PKEY_free);
    ASSERT_TRUE(key != nullptr);
    std::vector<uint8_t> public_key(32);
    size_t public_key_size = public_key.size();
    ASSERT_EQ(EVP_PKEY_get_raw_public_key(key.get(), public_key.data(), &public_key_size), 1);
    const auto as_hex = [](const std::vector<uint8_t>& bytes) {
        constexpr char digits[] = "0123456789abcdef";
        std::string hex;
        for (uint8_t byte : bytes) {
            hex += digits[byte >> 4];
            hex += digits[byte & 15];
        }
        return hex;
    };
    task.authorizedWorkerKeys.emplace("worker", as_hex(public_key));
    std::string err;
    ASSERT_TRUE(agg->postJob(task, &err));
    EXPECT_FALSE(agg->updateGlobalModel(task.taskId, encode_f32({0.0f}), &err));
    ASSERT_TRUE(agg->updateGlobalModel(task.taskId, initial, &err));

    ailee::fl::LocalDelta delta;
    delta.workerId = "worker";
    delta.taskId = task.taskId;
    delta.modelHash = task.globalModelHash;
    delta.deltaBytes = encode_f32({1.0f, 0.0f});
    delta.numSamplesTrained = 10;
    EXPECT_FALSE(agg->acceptDelta(delta, &err));

    const auto preimage = "AILEE_FL_DELTA_V1|" + task.taskId + "|0|worker|" + task.globalModelHash + "|" +
        ailee::crypto::sha256_hex(delta.deltaBytes) + "|10|0";
    std::array<uint8_t, 32> digest{};
    ASSERT_TRUE(SHA256(reinterpret_cast<const uint8_t*>(preimage.data()), preimage.size(), digest.data()));

    auto ctx = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    ASSERT_TRUE(ctx != nullptr);
    ASSERT_EQ(EVP_DigestSignInit(ctx.get(), nullptr, nullptr, nullptr, key.get()), 1);
    delta.workerSignature.emplace(64);
    size_t size = delta.workerSignature->size();
    ASSERT_EQ(EVP_DigestSign(ctx.get(), delta.workerSignature->data(), &size, digest.data(), digest.size()), 1);

    delta.workerPubkey = std::string(64, '0');
    EXPECT_FALSE(agg->acceptDelta(delta, &err));
    delta.workerPubkey = task.authorizedWorkerKeys.at("worker");
    ASSERT_TRUE(agg->acceptDelta(delta, &err));
    EXPECT_TRUE(agg->aggregateTask(task.taskId).success);
}

TEST(FederatedLearningTest, KrumMatchesStandaloneReplayVector) {
    auto agg = ailee::fl::FederatedLearningFactory::createAggregator(ailee::fl::AggregationStrategy::KRUM);
    auto task = make_task(ailee::fl::AggregationStrategy::KRUM, 5);
    task.privacyBudget.clipNorm = 100.0;
    task.numByzantine = 1;
    std::string err;
    ASSERT_TRUE(agg->postJob(task, &err));

    ambient::SafetyPolicy policy;
    const std::vector<std::pair<std::string, std::vector<float>>> updates = {
        {"w1", {1.0f, 1.0f}},
        {"w2", {1.05f, 0.95f}},
        {"w3", {0.98f, 1.02f}},
        {"w4", {1.06f, 0.94f}},
        {"w_byz", {90.0f, -90.0f}},
    };
    for (const auto& [worker, weights] : updates) {
        ambient::AmbientNode node({worker, "us", "gpu"}, policy);
        const auto delta = node.runLocalTraining(task, encode_f32(weights), 10, 500, 10, 100);
        EXPECT_FALSE(ailee::fl::integration::verifyFLProof(delta, task.circuitId));
        ASSERT_TRUE(agg->acceptDelta(delta, &err));
    }
    const auto result = agg->aggregateTask(task.taskId);
    ASSERT_TRUE(result.success);
    ASSERT_EQ(result.acceptedWorkers.size(), 1U);
    EXPECT_EQ(result.acceptedWorkers.front(), "w2");
    ASSERT_EQ(result.byzantineWorkersDetected.size(), 1U);
    EXPECT_EQ(result.byzantineWorkersDetected.front(), "w_byz");
    EXPECT_TRUE(result.aggregatedModelBytes == encode_f32({1.05f, 0.95f}));
    EXPECT_EQ(result.aggregatedModelHash, "9dde914d79a1969f92c1b8182e5c3aa395337551a64ebf2df891cca2c72dbe32");
}

TEST(ProofBoundaryTest, RuntimeDoesNotAuthorizePublicTelemetryCommitments) {
    ambient::TelemetrySample sample;
    sample.node = {"pub-z", "us", "gateway"};
    sample.privacy.zeroKnowledgeProofEnabled = true;
    sample.cryptographicVerificationHash =
        ailee::zk::qualificationCommitment(sample.node.pubkey, ambient::computeVerificationHash(sample));
    EXPECT_FALSE(ambient::verifyComputationProof(sample));

    ambient::AmbientNode node(sample.node, {});
    ambient::MeshCoordinator mesh("proof-boundary");
    mesh.registerNode(&node);
    node.ingestTelemetry(sample);
    EXPECT_FALSE(node.lastProof().has_value());
    EXPECT_TRUE(mesh.selectNodeForTask() == nullptr);
    EXPECT_TRUE(mesh.selectNodeForTask(false) == &node);
    const auto proof = node.verifyComputation("job", "circuit", "result", 1);
    EXPECT_FALSE(proof.verified);
    EXPECT_TRUE(proof.proofHash.empty());
    EXPECT_TRUE(proof.status == ailee::zk::ProofStatus::Unavailable);
}

TEST(ProofBoundaryTest, FfiClearsOutputAndRejectsFormerProofEncodings) {
    Halo2ProofOutput sentinel{};
    Halo2ProofOutput* output = &sentinel;
    EXPECT_EQ(generate_halo2_proof_ffi("task", "roots", &output), AILEE_HALO2_UNAVAILABLE);
    EXPECT_TRUE(output == nullptr);
    output = &sentinel;
    EXPECT_EQ(generate_halo2_proof_ffi(nullptr, "roots", &output), AILEE_HALO2_INVALID_ARGUMENT);
    EXPECT_TRUE(output == nullptr);
    EXPECT_EQ(generate_halo2_proof_ffi("task", "roots", nullptr), AILEE_HALO2_INVALID_ARGUMENT);
    EXPECT_EQ(verify_halo2_proof_ffi(nullptr, 12, "roots"), AILEE_HALO2_INVALID_ARGUMENT);
    free_halo2_proof_ffi(output);

    ailee::zk::ZKEngine engine;
    auto unavailable = engine.generateHalo2Proof("task", "roots");
    EXPECT_TRUE(unavailable.status == ailee::zk::ProofStatus::Unavailable);
    EXPECT_TRUE(unavailable.proofData.empty());
    EXPECT_TRUE(unavailable.commitmentBytes.empty());
    EXPECT_FALSE(unavailable.verified);

    for (const std::string fabricated : {"halo2_proof_roots", "halo2_proof_mock_roots"}) {
        EXPECT_EQ(verify_halo2_proof_ffi(
            reinterpret_cast<const unsigned char*>(fabricated.data()), fabricated.size(), "roots"),
            AILEE_HALO2_UNAVAILABLE);
        ailee::zk::Proof proof{fabricated, "roots", std::nullopt, true, std::vector<uint8_t>(96)};
        EXPECT_TRUE(engine.checkHalo2Proof(proof) == ailee::zk::ProofStatus::Unavailable);
        EXPECT_FALSE(engine.verifyProof(proof));
        EXPECT_FALSE(engine.verifyHalo2Proof(proof));
        EXPECT_FALSE(engine.batchVerify({proof}));
    }
    EXPECT_FALSE(engine.batchVerify({}));
}

TEST(ProofBoundaryTest, UnsupportedL2DiffDoesNotModifyTheSnapshot) {
    ailee::l2::L2StateSnapshot before;
    before.snapshotTimestampMs = 123;
    before.ledger.balances.push_back({"worker", 10});
    auto target = before;
    target.snapshotTimestampMs = 456;
    target.ledger.balances.front().balance = 20;

    auto diff = ailee::l2::calculateStateDiff(before, target, 1);
    EXPECT_TRUE(diff.serializedChanges.empty());
    EXPECT_NE(diff.priorStateRoot, diff.newStateRoot);
    diff.serializedChanges = {1, 2, 3};
    std::string error;
    EXPECT_FALSE(diff.verifyDiff("halo2_proof_" + diff.priorStateRoot + ":" + diff.newStateRoot, &error));
    EXPECT_NE(error.find("unavailable"), std::string::npos);
    EXPECT_FALSE(ailee::l2::applyStateDiff(before, diff, &error));
    EXPECT_NE(error.find("unavailable"), std::string::npos);
    EXPECT_EQ(before.snapshotTimestampMs, 123U);
    EXPECT_EQ(before.ledger.balances.front().balance, 10U);
    EXPECT_EQ(ailee::l2::computeL2StateRoot(before), diff.priorStateRoot);
}
