#include "heartbeat/HeartbeatOrchestrator.hpp"
#include "heartbeat/HeartbeatRunner.hpp"
#include "../include/ambient_ai_runtime_model.hpp"
#include <gtest/gtest.h>
#include <cmath>
#include <filesystem>
#include <fstream>
#include <limits>
#include <sstream>
#include <stdexcept>
#include <vector>

namespace {

std::filesystem::path temp_test_dir(const std::string& name) {
    auto p = std::filesystem::temp_directory_path() / ("ailee_hb_test_" + name);
    std::filesystem::remove_all(p);
    std::filesystem::create_directories(p);
    return p;
}

} // namespace

TEST(HeartbeatActivationTest, AssertionsEvaluateStateMutatingOperandsExactlyOnce) {
    int lhs = 0, rhs = 0;
    EXPECT_EQ(++lhs, ++rhs);
    EXPECT_EQ(lhs, 1);
    EXPECT_EQ(rhs, 1);
    ASSERT_EQ(++lhs, ++rhs);
    EXPECT_EQ(lhs, 2);
    EXPECT_EQ(rhs, 2);
    EXPECT_NEAR(static_cast<double>(++lhs), static_cast<double>(++rhs), 1e-9);
    EXPECT_EQ(lhs, 3);
    EXPECT_EQ(rhs, 3);
}

TEST(HeartbeatActivationTest, CanonicalEmptyEpochRootsMatchIndependentBinaryFixtures) {
    ailee::runtime::AmbientRuntime runtime(ailee::runtime::AmbientRuntimeConfig{});
    ASSERT_TRUE(runtime.initialize());
    // Independent SHA-256 of BE64(epoch,start,end), 32-byte L2 root
    // with the low 16 bits in little-endian order, then four zero roots.
    EXPECT_EQ(runtime.run_epoch(1).state_root, "bf3f8a82da4c61c4a675610542f1dd45a7ee8d07d5115dabc0a5a6fc90bf5d89");
    EXPECT_EQ(runtime.run_epoch(10).state_root, "f9ca535706a6cc436849af2d694f83f29643c59f94dc63a9b686184c74949df7");
    EXPECT_EQ(runtime.run_epoch(256).state_root, "e14740eb80f35599d53d9e8c14700256a6a9594adab772f525537cfef3aa2309");
}

TEST(HeartbeatActivationTest, CliArgValidationRejectsInvalidAndConflictingModes) {
    ailee::heartbeat::HeartbeatCliOptions opts;
    std::string err;

    // Default daemon mode (no args)
    {
        const char* argv[] = {"ailee_node"};
        EXPECT_TRUE(ailee::heartbeat::parse_cli_args(1, argv, opts, err));
        EXPECT_TRUE(opts.run_default_daemon);
        EXPECT_FALSE(opts.simulate_wnn);
    }

    // Valid CI heartbeat simulation invocation
    {
        const char* argv[] = {"ailee_node", "--heartbeat", "--simulate-wnn", "--ticks", "500"};
        EXPECT_TRUE(ailee::heartbeat::parse_cli_args(5, argv, opts, err));
        EXPECT_TRUE(opts.heartbeat);
        EXPECT_TRUE(opts.simulate_wnn);
        EXPECT_TRUE(opts.has_ticks);
        EXPECT_EQ(opts.ticks, 500u);
        EXPECT_FALSE(opts.run_default_daemon);
    }

    // Valid Dockerfile web + heartbeat mode
    {
        const char* argv[] = {"ailee_node", "--web", "--heartbeat"};
        EXPECT_TRUE(ailee::heartbeat::parse_cli_args(3, argv, opts, err));
        EXPECT_TRUE(opts.web_mode);
        EXPECT_TRUE(opts.heartbeat);
        EXPECT_TRUE(opts.run_default_daemon);
    }

    // Help flag
    {
        const char* argv[] = {"ailee_node", "--help"};
        EXPECT_TRUE(ailee::heartbeat::parse_cli_args(2, argv, opts, err));
        EXPECT_TRUE(opts.show_help);
        EXPECT_FALSE(opts.run_default_daemon);
    }

    // Invalid invocations that must fail closed without launching daemon
    const std::vector<std::vector<const char*>> invalid_cases = {
        {"ailee_node", "--unknown-flag"},
        {"ailee_node", "--heartbeat"},
        {"ailee_node", "--simulate-wnn", "--ticks", "500"},
        {"ailee_node", "--heartbeat", "--simulate-wnn"},
        {"ailee_node", "--heartbeat", "--simulate-wnn", "--ticks"},
        {"ailee_node", "--heartbeat", "--simulate-wnn", "--ticks", "0"},
        {"ailee_node", "--heartbeat", "--simulate-wnn", "--ticks", "-5"},
        {"ailee_node", "--heartbeat", "--simulate-wnn", "--ticks", "500abc"},
        {"ailee_node", "--heartbeat", "--simulate-wnn", "--ticks", "10000001"},
        {"ailee_node", "--heartbeat", "--simulate-wnn", "--ticks", "999999999999999999999999"},
        {"ailee_node", "--heartbeat", "--simulate-wnn", "--ticks", "10", "--omega", "NaN"},
        {"ailee_node", "--heartbeat", "--simulate-wnn", "--ticks", "10", "--omega", "-1.0"},
        {"ailee_node", "--heartbeat", "--simulate-wnn", "--ticks", "10", "--omega", "9000000.0"},
        {"ailee_node", "--heartbeat", "--simulate-wnn", "--web", "--ticks", "10"},
        {"ailee_node", "--web", "--ticks", "10"},
    };

    for (const auto& args : invalid_cases) {
        EXPECT_FALSE(ailee::heartbeat::parse_cli_args(static_cast<int>(args.size()), args.data(), opts, err));
        EXPECT_FALSE(err.empty());
    }
}

TEST(HeartbeatActivationTest, Bounded500TickSimulationSeparatesTicksFromEpochsAndIsDeterministic) {
    ailee::heartbeat::HeartbeatCliOptions opts;
    opts.heartbeat = true;
    opts.simulate_wnn = true;
    opts.has_ticks = true;
    opts.ticks = 500;

    std::ostringstream out1;
    std::ostringstream out2;
    auto s1 = ailee::heartbeat::execute_wnn_simulation_core(opts, out1);
    auto s2 = ailee::heartbeat::execute_wnn_simulation_core(opts, out2);

    ASSERT_TRUE(s1.success);
    ASSERT_TRUE(s2.success);
    EXPECT_EQ(s1.ticks_executed, 500u);
    EXPECT_EQ(s1.final_tick_index, 500u);
    EXPECT_EQ(s1.completed_epochs, 10u);
    EXPECT_NE(s1.completed_epochs, s1.ticks_executed);
    EXPECT_EQ(s1.completed_epochs, s1.final_epoch_id);
    EXPECT_EQ(out1.str(), out2.str());
    EXPECT_EQ(s1.final_state_root, s2.final_state_root);
    EXPECT_EQ(s1.final_local_anchor_commitment, s2.final_local_anchor_commitment);
    EXPECT_NE(s1.final_local_anchor_commitment, "none");
}

TEST(HeartbeatActivationTest, WavePhaseControllerDetectsMonotonicAndWrappedRollover) {
    // 1. Monotonic phase rollover across 2*pi
    ailee::wnn::WaveState state{0.5, 6.20, 126000.0, 0.0, 0.0};
    ailee::heartbeat::WavePhaseController ctrl(state);

    state.ts = 1e-6;
    state.theta = 6.25; // Still cycle 0 (< 2*pi)
    auto r1 = ctrl.evaluate_observation();
    EXPECT_EQ(r1.outcome, ailee::heartbeat::PhaseTransitionOutcome::PHASE_ADVANCE);
    EXPECT_FALSE(r1.rollover);
    EXPECT_TRUE(r1.state_accepted);

    state.ts = 2e-6;
    state.theta = 6.35; // Crossed 2*pi (cycle 1)
    auto r2 = ctrl.evaluate_observation();
    EXPECT_EQ(r2.outcome, ailee::heartbeat::PhaseTransitionOutcome::EPOCH_ROLLOVER);
    EXPECT_TRUE(r2.rollover);
    EXPECT_EQ(r2.cycle_index, 1u);

    // 2. Externally wrapped [0, 2*pi) rollover
    ailee::wnn::WaveState wrapped_state{0.5, 6.10, 1.0, 0.0, 0.0};
    ailee::heartbeat::WavePhaseController wrapped_ctrl(wrapped_state);
    wrapped_state.ts = 1.0;
    wrapped_state.theta = 0.12;
    auto rw = wrapped_ctrl.evaluate_observation();
    EXPECT_EQ(rw.outcome, ailee::heartbeat::PhaseTransitionOutcome::EPOCH_ROLLOVER);
    EXPECT_TRUE(rw.rollover);
    EXPECT_EQ(rw.cycle_index, 1u);
}

TEST(HeartbeatActivationTest, RejectsDuplicateMalformedStaleRegressionAndJumpObservationsNonMutating) {
    ailee::wnn::WaveState state{0.5, 1.0, 126000.0, 0.0, 1.0};
    ailee::heartbeat::WavePhaseController phase_ctrl(state);
    ailee::heartbeat::EpochScheduler scheduler;
    ailee::runtime::AmbientRuntimeConfig rt_cfg;
    ailee::runtime::AmbientRuntime runtime(rt_cfg);
    runtime.initialize();
    ailee::heartbeat::DeterministicEpochExecutorWrapper exec(runtime);
    ailee::heartbeat::DeterministicBitcoinAnchor anchor;
    ailee::heartbeat::HeartbeatOrchestrator orchestrator(phase_ctrl, scheduler, exec, anchor);

    // Advance once validly
    state.ts = 2.0;
    state.theta = 1.2;
    auto ok_rec = orchestrator.step_record(false);
    ASSERT_TRUE(ok_rec.state_accepted);
    const std::string stable_root = ok_rec.state_root;
    const uint64_t stable_tick = ok_rec.tick_index;
    const uint64_t stable_epoch = ok_rec.epoch_id;

    // Duplicate observation (no change in theta or ts)
    auto dup_rec = orchestrator.step_record(false);
    EXPECT_FALSE(dup_rec.state_accepted);
    EXPECT_EQ(dup_rec.transition_outcome, "DUPLICATE_OBSERVATION");
    EXPECT_EQ(dup_rec.state_root, stable_root);
    EXPECT_EQ(orchestrator.get_tick_index(), stable_tick);
    EXPECT_EQ(scheduler.get_current_epoch(), stable_epoch);

    // Malformed NaN / Inf / negative domain observations
    const std::vector<ailee::wnn::WaveState> malformed_states = {
        {std::numeric_limits<double>::quiet_NaN(), 1.3, 1.0, 0.0, 3.0},
        {0.5, std::numeric_limits<double>::infinity(), 1.0, 0.0, 3.0},
        {0.5, -0.5, 1.0, 0.0, 3.0},
        {0.5, 1.3, -1.0, 0.0, 3.0},
        {0.5, 1.3, ailee::wnn::WaveDomainBounds::kMaxOmega + 1.0, 0.0, 3.0},
        {0.5, 1.3, 1.0, 0.0, -0.1},
        {ailee::wnn::WaveDomainBounds::kMaxAmplitude * 2.0, 1.3, 1.0, 0.0, 3.0},
    };
    for (const auto& bad : malformed_states) {
        state = bad;
        auto rec = orchestrator.step_record(false);
        EXPECT_FALSE(rec.state_accepted);
        EXPECT_EQ(rec.transition_outcome, "REJECTED_MALFORMED");
        EXPECT_EQ(rec.state_root, stable_root);
        EXPECT_EQ(orchestrator.get_tick_index(), stable_tick);
        EXPECT_EQ(scheduler.get_current_epoch(), stable_epoch);
    }

    // Stale timestamp
    state = {0.5, 1.3, 1.0, 0.0, 1.5};
    auto stale_rec = orchestrator.step_record(false);
    EXPECT_FALSE(stale_rec.state_accepted);
    EXPECT_EQ(stale_rec.transition_outcome, "REJECTED_STALE_TIMESTAMP");
    EXPECT_EQ(stale_rec.state_root, stable_root);

    // Non-wrap phase regression (1.2 -> 1.0)
    state = {0.5, 1.0, 1.0, 0.0, 3.0};
    auto reg_rec = orchestrator.step_record(false);
    EXPECT_FALSE(reg_rec.state_accepted);
    EXPECT_EQ(reg_rec.transition_outcome, "REJECTED_PHASE_REGRESSION");
    EXPECT_EQ(reg_rec.state_root, stable_root);

    // Discontinuous phase jump >= 2*pi in single tick
    state = {0.5, 1.2 + 7.0, 1.0, 0.0, 3.0};
    auto jump_rec = orchestrator.step_record(false);
    EXPECT_FALSE(jump_rec.state_accepted);
    EXPECT_EQ(jump_rec.transition_outcome, "REJECTED_OVERFLOW_OR_JUMP");
    EXPECT_EQ(jump_rec.state_root, stable_root);

    // Controller must still recover cleanly once a valid forward observation arrives
    state = {0.5, 1.4, 1.0, 0.0, 3.0};
    auto recovered_rec = orchestrator.step_record(false);
    EXPECT_TRUE(recovered_rec.state_accepted);
    EXPECT_EQ(recovered_rec.transition_outcome, "PHASE_ADVANCE");
    EXPECT_EQ(recovered_rec.previous_root, stable_root);
    EXPECT_EQ(recovered_rec.tick_index, stable_tick + 1);
}

TEST(HeartbeatActivationTest, EpochSchedulerOverflowBoundaryDoesNotWrap) {
    ailee::heartbeat::EpochScheduler scheduler;
    const uint64_t max_u64 = std::numeric_limits<uint64_t>::max();
    scheduler.set_state(max_u64, max_u64);

    EXPECT_FALSE(scheduler.try_advance_epoch());
    EXPECT_EQ(scheduler.get_current_epoch(), max_u64);
    bool threw_overflow = false;
    try {
        scheduler.advance_epoch();
    } catch (const std::overflow_error&) {
        threw_overflow = true;
    }
    EXPECT_TRUE(threw_overflow);
}

TEST(HeartbeatActivationTest, RestartFromCheckpointMatchesContinuousExecutionAndRejectsCorruption) {
    const auto dir = temp_test_dir("restart");
    const std::string ckpt_path = (dir / "heartbeat.ckpt").string();

    // Uninterrupted 500-tick run
    ailee::heartbeat::HeartbeatCliOptions full_opts;
    full_opts.heartbeat = true;
    full_opts.simulate_wnn = true;
    full_opts.has_ticks = true;
    full_opts.ticks = 500;
    full_opts.quiet_ticks = true;

    std::ostringstream full_out;
    auto full_summary = ailee::heartbeat::execute_wnn_simulation_core(full_opts, full_out);
    ASSERT_TRUE(full_summary.success);

    // Split run: 250 ticks -> save checkpoint -> reload -> 250 ticks
    ailee::heartbeat::HeartbeatCliOptions part1 = full_opts;
    part1.ticks = 250;
    part1.state_file = ckpt_path;
    std::ostringstream p1_out;
    auto p1_summary = ailee::heartbeat::execute_wnn_simulation_core(part1, p1_out);
    ASSERT_TRUE(p1_summary.success);
    EXPECT_EQ(p1_summary.ticks_executed, 250u);
    EXPECT_EQ(p1_summary.final_tick_index, 250u);

    ailee::heartbeat::HeartbeatCliOptions part2 = full_opts;
    part2.ticks = 250;
    part2.state_file = ckpt_path;
    std::ostringstream p2_out;
    auto p2_summary = ailee::heartbeat::execute_wnn_simulation_core(part2, p2_out);
    ASSERT_TRUE(p2_summary.success);
    EXPECT_EQ(p2_summary.ticks_executed, 250u);
    EXPECT_EQ(p2_summary.initial_tick_index, 250u);
    EXPECT_EQ(p2_summary.final_tick_index, 500u);

    EXPECT_EQ(p2_summary.completed_epochs, full_summary.completed_epochs);
    EXPECT_EQ(p2_summary.final_epoch_id, full_summary.final_epoch_id);
    EXPECT_EQ(p2_summary.final_state_root, full_summary.final_state_root);
    EXPECT_EQ(p2_summary.final_local_anchor_commitment, full_summary.final_local_anchor_commitment);

    // Corrupt checkpoint must fail closed
    {
        std::ofstream corrupt(ckpt_path, std::ios::app);
        corrupt << "#tampered\n";
    }
    ailee::heartbeat::HeartbeatCheckpoint loaded;
    std::string err;
    EXPECT_FALSE(ailee::heartbeat::HeartbeatCheckpoint::load_from_file(ckpt_path, loaded, &err));

    std::filesystem::remove_all(dir);
}
