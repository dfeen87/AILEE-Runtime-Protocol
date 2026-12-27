#include "ailee/dual_clock/DualClockRuntime.hpp"
#include "ailee/dual_clock/BitcoinRpcObserver.hpp"
#include "ailee/dual_clock/CheckpointStateMachine.hpp"
#include "ailee/dual_clock/ObservationJournal.hpp"
#include "rpc/BitcoinRPCClient.h"
#include <gtest/gtest.h>
#include <filesystem>
#include <fstream>
#include <json/json.h>
#include <memory>
#include <vector>

using namespace ailee::dual_clock;

namespace {

std::filesystem::path temp_dc_dir(const std::string& name) {
    auto p = std::filesystem::temp_directory_path() / ("ailee_dc_test_" + name);
    std::filesystem::remove_all(p);
    std::filesystem::create_directories(p);
    return p;
}

} // namespace

TEST(DualClockTest, EnforcesExplicitModeSeparationAndReadOnlyBoundaries) {
    auto sim_obs = std::make_shared<SimulatedChainObserver>();

    // Mode mismatch must throw (no automatic fallback from mock to mainnet or regtest)
    DualClockConfig mainnet_cfg;
    mainnet_cfg.mode = OperatingMode::MAINNET_READ_ONLY;
    bool threw = false;
    try {
        DualClockRuntime runtime(mainnet_cfg, sim_obs);
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    EXPECT_TRUE(threw);

    // MAINNET_READ_ONLY requires explicit opt-in
    BitcoinRpcEndpointConfig rpc_cfg;
    rpc_cfg.mode = OperatingMode::MAINNET_READ_ONLY;
    rpc_cfg.rpc_url = "http://127.0.0.1:8332";
    rpc_cfg.rpc_user = "ext_user";
    rpc_cfg.rpc_password = "ext_password";
    rpc_cfg.opt_in_mainnet_read_only = false;
    BitcoinCoreRpcObserver unopted(rpc_cfg);
    std::string err;
    EXPECT_FALSE(unopted.validate_config(&err));

    // Read-only RPC observer strictly forbids write/wallet methods
    rpc_cfg.opt_in_mainnet_read_only = true;
    BitcoinCoreRpcObserver read_only_obs(rpc_cfg);
    EXPECT_TRUE(read_only_obs.validate_config(&err));
    EXPECT_TRUE(read_only_obs.is_method_allowed("getblockchaininfo"));
    EXPECT_TRUE(read_only_obs.is_method_allowed("getblockheader"));
    EXPECT_FALSE(read_only_obs.is_method_allowed("sendrawtransaction"));
    EXPECT_FALSE(read_only_obs.is_method_allowed("createrawtransaction"));
    EXPECT_FALSE(read_only_obs.is_method_allowed("signrawtransactionwithwallet"));
    EXPECT_FALSE(read_only_obs.is_method_allowed("sendtoaddress"));

    std::string dummy_res;
    EXPECT_FALSE(read_only_obs.call_read_only_rpc("sendrawtransaction", "[\"00\"]", dummy_res, &err));

    // Legacy BitcoinRPCClient also enforces readOnlyMode when requested
    ailee::BitcoinRPCClient legacy_client("u", "p", "http://127.0.0.1:8332", true, true);
    EXPECT_FALSE(legacy_client.broadcastCheckpoint("deadbeef"));

    // Direct replay inputs must not populate an externally observed chain.
    auto native_observer = std::make_shared<BitcoinCoreRpcObserver>(rpc_cfg);
    DualClockRuntime read_only_runtime(mainnet_cfg, native_observer);
    auto synthetic = sim_obs->mine_next_block();
    EXPECT_EQ(read_only_runtime.ingest_direct_observation(ObservationSource::REPLAY_INPUT, 1, synthetic),
              ValidationStatus::PENDING_RECONCILIATION);
    EXPECT_FALSE(read_only_runtime.journal().best_tip().has_value());
}

TEST(DualClockTest, FastClockRunsContinuouslyWithoutSettlementAndDistinguishesLocalCommitment) {
    auto sim = std::make_shared<SimulatedChainObserver>();
    sim->set_available(false); // External Bitcoin node unavailable

    DualClockConfig cfg;
    cfg.mode = OperatingMode::SIMULATED;
    cfg.required_confirmations = 3;
    DualClockRuntime runtime(cfg, sim);

    // Reconciliation fails cleanly without crashing or falling back
    std::string err;
    EXPECT_FALSE(runtime.reconcile_with_external_clock(&err));
    EXPECT_FALSE(runtime.is_external_connected());

    // Fast execution clock continues advancing and making local commitments
    ASSERT_TRUE(runtime.step_fast_clock(120, &err));
    const auto sum = runtime.summary();
    EXPECT_EQ(sum.fast_tick_index, 120u);
    EXPECT_GT(sum.completed_epochs, 0u);
    EXPECT_FALSE(sum.external_connected);

    // Every locally committed checkpoint MUST report on_chain_settled == false
    bool saw_locally_committed = false;
    bool saw_provisional = false;
    for (const auto& cp : runtime.checkpoints().checkpoints()) {
        EXPECT_FALSE(cp.on_chain_settled);
        if (cp.state == CheckpointState::LOCALLY_COMMITTED) saw_locally_committed = true;
        if (cp.state == CheckpointState::PROVISIONAL) saw_provisional = true;
    }
    EXPECT_TRUE(saw_locally_committed);
    EXPECT_TRUE(saw_provisional);
    EXPECT_TRUE(runtime.journal().verify_integrity());
}

TEST(DualClockTest, ZmqMissingSequenceDuplicatesDelayedAndRpcReconciliation) {
    auto sim = std::make_shared<SimulatedChainObserver>();
    auto b1 = sim->mine_next_block();
    auto b2 = sim->mine_next_block();
    auto b3 = sim->mine_next_block();

    DualClockConfig cfg;
    cfg.mode = OperatingMode::SIMULATED;
    cfg.required_confirmations = 3;
    DualClockRuntime runtime(cfg, sim);

    std::string err;
    ASSERT_TRUE(runtime.step_fast_clock(60, &err)); // 1 local commitment

    // Receive ZMQ seq=1 for b1
    auto z1 = runtime.ingest_zmq_hint(ZmqBlockHint{b1.block_hash, 1, 0}, false);
    EXPECT_TRUE(z1.accepted);
    EXPECT_FALSE(z1.is_duplicate);

    // Duplicate ZMQ seq=1 for b1 must be ignored idempotently
    auto z1_dup = runtime.ingest_zmq_hint(ZmqBlockHint{b1.block_hash, 1, 0}, false);
    EXPECT_TRUE(z1_dup.is_duplicate);
    EXPECT_EQ(runtime.journal().duplicate_count(), 1u);

    // Skip seq=2 (missing ZMQ notification!) and deliver seq=3 for b3
    auto z3 = runtime.ingest_zmq_hint(ZmqBlockHint{b3.block_hash, 3, 0}, false);
    EXPECT_TRUE(z3.accepted);
    EXPECT_TRUE(z3.missing_sequence_detected);
    EXPECT_EQ(runtime.journal().missing_sequence_count(), 1u);

    // Delayed out-of-order ZMQ seq=2 for b2 arrives late
    auto z2_late = runtime.ingest_zmq_hint(ZmqBlockHint{b2.block_hash, 2, 0}, false);
    EXPECT_TRUE(z2_late.accepted);

    // Reconcile via authoritative RPC: must backfill height 0, 1, 2, 3 in ancestry order
    ASSERT_TRUE(runtime.reconcile_with_external_clock(&err));
    EXPECT_TRUE(runtime.is_external_connected());
    EXPECT_EQ(runtime.summary().external_height, 3u);
    ASSERT_TRUE(runtime.journal().block_at_height(2).has_value());
    EXPECT_EQ(runtime.journal().block_at_height(2)->block_hash, b2.block_hash);

    // Checkpoint attached at height 3 starts EXTERNALLY_OBSERVED (1 conf < 3 required)
    const auto& cps = runtime.checkpoints().checkpoints();
    ASSERT_TRUE(cps.size() >= 2u);
    EXPECT_EQ(cps[0].state, CheckpointState::EXTERNALLY_OBSERVED);
    EXPECT_FALSE(cps[0].on_chain_settled);

    // Mine 2 more EMPTY blocks without anchor inclusion proof -> depth >= 3 yet on_chain_settled MUST stay false!
    sim->mine_next_block();
    sim->mine_next_block();
    ASSERT_TRUE(runtime.reconcile_with_external_clock(&err));
    auto empty_blocks_cp = runtime.checkpoints().get_checkpoint(cps[0].checkpoint_id);
    ASSERT_TRUE(empty_blocks_cp.has_value());
    EXPECT_EQ(empty_blocks_cp->state, CheckpointState::EXTERNALLY_OBSERVED);
    EXPECT_FALSE(empty_blocks_cp->on_chain_settled);
    EXPECT_FALSE(empty_blocks_cp->anchor_inclusion_verified);

    // Attach verified on-chain anchor settlement inclusion evidence matching b3 + local_anchor_commitment -> CONFIRMATION_QUALIFIED!
    AnchorSettlementEvidence ev;
    ev.anchor_txid = sha256_hex("sim-anchor-tx-1");
    ev.commitment_hash = empty_blocks_cp->local_anchor_commitment;
    ev.block_hash = b3.block_hash;
    ev.inclusion_verified = true;
    EXPECT_FALSE(runtime.confirm_anchor_settlement(cps[0].checkpoint_id, ev, &err));
    EXPECT_FALSE(runtime.checkpoints().get_checkpoint(cps[0].checkpoint_id)->on_chain_settled);
    ASSERT_TRUE(sim->record_commitment_in_block(b3.block_hash, ev.commitment_hash, ev.anchor_txid));
    auto wrong_tx = ev;
    wrong_tx.anchor_txid = sha256_hex("not-the-observed-tx");
    EXPECT_FALSE(runtime.confirm_anchor_settlement(cps[0].checkpoint_id, wrong_tx, &err));
    ASSERT_TRUE(runtime.confirm_anchor_settlement(cps[0].checkpoint_id, ev, &err));

    auto qualified_cp = runtime.checkpoints().get_checkpoint(cps[0].checkpoint_id);
    ASSERT_TRUE(qualified_cp.has_value());
    EXPECT_EQ(qualified_cp->state, CheckpointState::CONFIRMATION_QUALIFIED);
    EXPECT_TRUE(qualified_cp->on_chain_settled);
    EXPECT_TRUE(qualified_cp->anchor_inclusion_verified);
    EXPECT_GE(qualified_cp->observed_confirmations, 3u);

    // Disk state cannot reassert settlement without a fresh observer check.
    auto state_dir = temp_dc_dir("settlement_recheck");
    ASSERT_TRUE(runtime.save_snapshot(state_dir.string(), &err));
    DualClockRuntime restored(cfg, sim);
    ASSERT_TRUE(restored.load_snapshot(state_dir.string(), &err));
    auto restored_cp = restored.checkpoints().get_checkpoint(cps[0].checkpoint_id);
    ASSERT_TRUE(restored_cp.has_value());
    EXPECT_FALSE(restored_cp->anchor_inclusion_verified);
    EXPECT_FALSE(restored_cp->on_chain_settled);
    ASSERT_TRUE(restored.confirm_anchor_settlement(cps[0].checkpoint_id, ev, &err));
    EXPECT_TRUE(restored.checkpoints().get_checkpoint(cps[0].checkpoint_id)->on_chain_settled);
    std::filesystem::remove_all(state_dir);
}

TEST(DualClockTest, ReorgOrphansAffectedCheckpointsAndSupportsRollbackReconciliation) {
    auto sim = std::make_shared<SimulatedChainObserver>();
    sim->mine_next_block(); // height 1
    sim->mine_next_block(); // height 2
    auto b3 = sim->mine_next_block(); // height 3

    DualClockConfig cfg;
    cfg.mode = OperatingMode::SIMULATED;
    cfg.required_confirmations = 2;
    DualClockRuntime runtime(cfg, sim);

    std::string err;
    ASSERT_TRUE(runtime.step_fast_clock(60, &err)); // 1 local commitment
    ASSERT_TRUE(runtime.reconcile_with_external_clock(&err)); // observed at height 3

    const auto cp0 = runtime.checkpoints().checkpoints()[0];
    ASSERT_TRUE(sim->record_commitment_in_block(b3.block_hash, cp0.local_anchor_commitment, sha256_hex("reorg-anchor-tx")));
    AnchorSettlementEvidence ev{sha256_hex("reorg-anchor-tx"), cp0.local_anchor_commitment, b3.block_hash, true};
    ASSERT_TRUE(runtime.confirm_anchor_settlement(cp0.checkpoint_id, ev, &err));

    sim->mine_next_block(); // height 4 -> height 3 now has 2 confs + inclusion -> CONFIRMATION_QUALIFIED
    ASSERT_TRUE(runtime.reconcile_with_external_clock(&err));
    const std::string cp_id = cp0.checkpoint_id;
    auto before_reorg = runtime.checkpoints().get_checkpoint(cp_id);
    ASSERT_TRUE(before_reorg.has_value());
    EXPECT_EQ(before_reorg->state, CheckpointState::CONFIRMATION_QUALIFIED);
    EXPECT_TRUE(before_reorg->on_chain_settled);

    // Trigger 2-block reorg from fork height 2 (detaches blocks 3 and 4, mines 3', 4', 5')
    auto new_branch = sim->trigger_reorg(2, 3, 4);
    ASSERT_EQ(new_branch.size(), 3u);
    ASSERT_TRUE(runtime.reconcile_with_external_clock(&err));

    // Checkpoint observed on detached block 3 MUST transition to ORPHANED and clear on_chain_settled + inclusion
    auto after_reorg = runtime.checkpoints().get_checkpoint(cp_id);
    ASSERT_TRUE(after_reorg.has_value());
    EXPECT_EQ(after_reorg->state, CheckpointState::ORPHANED);
    EXPECT_FALSE(after_reorg->on_chain_settled);
    EXPECT_FALSE(after_reorg->anchor_inclusion_verified);
    EXPECT_EQ(runtime.checkpoints().rollbacks().size(), 1u);
    EXPECT_EQ(runtime.journal().reorg_count(), 1u);

    // Execute explicit orphan rollback/reconciliation path -> re-anchored onto new canonical tip 5'
    EXPECT_EQ(runtime.reconcile_orphaned_checkpoints("Re-anchor after 2-block reorg"), 1u);
    auto reconciled = runtime.checkpoints().get_checkpoint(cp_id);
    ASSERT_TRUE(reconciled.has_value());
    EXPECT_EQ(reconciled->state, CheckpointState::EXTERNALLY_OBSERVED);
    EXPECT_EQ(reconciled->observed_height, 5u);
    EXPECT_EQ(reconciled->observed_block_hash, new_branch.back().block_hash);
    EXPECT_FALSE(reconciled->on_chain_settled);
}

TEST(DualClockTest, IgnoresNonMonotonicBlockTimestampsAndQuarantinesContradictions) {
    auto sim = std::make_shared<SimulatedChainObserver>();
    DualClockConfig cfg;
    cfg.mode = OperatingMode::SIMULATED;
    DualClockRuntime runtime(cfg, sim);

    // Direct valid blocks where block 2 has an earlier block timestamp than block 1
    ExternalBlockObservation b1;
    b1.height = 1;
    b1.prev_block_hash = std::string(64, '0');
    b1.block_hash = sha256_hex("b1");
    b1.chainwork = std::string(63, '0') + "4";
    b1.confirmations = 1;
    b1.chain_name = "simulated";
    b1.informational_block_time = 1700001000;
    b1.connected = true;

    ExternalBlockObservation b2;
    b2.height = 2;
    b2.prev_block_hash = b1.block_hash;
    b2.block_hash = sha256_hex("b2");
    b2.chainwork = std::string(63, '0') + "8";
    b2.confirmations = 1;
    b2.chain_name = "simulated";
    b2.informational_block_time = 1700000500; // Backward timestamp must NOT block valid ancestry!
    b2.connected = true;

    EXPECT_EQ(runtime.ingest_direct_observation(ObservationSource::REPLAY_INPUT, 1, b1),
              ValidationStatus::VALIDATED);
    EXPECT_EQ(runtime.ingest_direct_observation(ObservationSource::REPLAY_INPUT, 2, b2),
              ValidationStatus::VALIDATED);
    EXPECT_EQ(runtime.summary().external_height, 2u);

    // Stale lower-chainwork observation at height 1 must be marked STALE
    ExternalBlockObservation stale_b1 = b1;
    stale_b1.block_hash = sha256_hex("stale-b1");
    stale_b1.chainwork = std::string(63, '0') + "3";
    EXPECT_EQ(runtime.ingest_direct_observation(ObservationSource::REPLAY_INPUT, 3, stale_b1),
              ValidationStatus::STALE);

    // Contradictory equal-chainwork block at active tip height 2 must be quarantined
    ExternalBlockObservation bad_b2 = b2;
    bad_b2.block_hash = sha256_hex("contradictory-b2");
    EXPECT_EQ(runtime.ingest_direct_observation(ObservationSource::REPLAY_INPUT, 4, bad_b2),
              ValidationStatus::CONTRADICTORY);
    EXPECT_TRUE(runtime.summary().quarantined);
    EXPECT_TRUE(runtime.journal().verify_integrity());
}

TEST(DualClockTest, RejectsCheckpointSnapshotWithoutDigest) {
    const auto dir = temp_dc_dir("missing_state_digest");
    const auto path = (dir / "checkpoints.json").string();
    CheckpointStateMachine checkpoint(2);
    std::string error;
    ASSERT_TRUE(checkpoint.save_to_file(path, &error));
    CheckpointStateMachine restored;
    ASSERT_TRUE(CheckpointStateMachine::load_from_file(path, restored, &error));

    Json::Value root;
    {
        std::ifstream file(path);
        Json::CharReaderBuilder builder;
        ASSERT_TRUE(Json::parseFromStream(builder, file, &root, &error));
    }
    root.removeMember("state_digest");
    {
        std::ofstream file(path);
        Json::StreamWriterBuilder builder;
        file << Json::writeString(builder, root);
    }
    EXPECT_FALSE(CheckpointStateMachine::load_from_file(path, restored, &error));
    EXPECT_TRUE(error.find("state_digest") != std::string::npos);
    std::filesystem::remove_all(dir);
}

TEST(DualClockTest, IndependentReplayAndRestartRecoveryProduceIdenticalState) {
    const auto dir = temp_dc_dir("restart_replay");
    const std::string state_dir = (dir / "state").string();

    auto sim1 = std::make_shared<SimulatedChainObserver>();
    auto b1 = sim1->mine_next_block();
    auto b2 = sim1->mine_next_block();

    // Build deterministic replay stream with fast ticks, ZMQ, delayed/duplicate, direct, and reorg events
    std::vector<ReplayObservationEvent> events;
    {
        ReplayObservationEvent e;
        e.kind = ReplayObservationEvent::Kind::FAST_TICKS;
        e.fast_ticks = 55;
        events.push_back(e);
    }
    {
        ReplayObservationEvent e;
        e.kind = ReplayObservationEvent::Kind::ZMQ_HINT;
        e.zmq_hint = ZmqBlockHint{b1.block_hash, 1, 0};
        events.push_back(e);
    }
    {
        ReplayObservationEvent e;
        e.kind = ReplayObservationEvent::Kind::ZMQ_HINT;
        e.zmq_hint = ZmqBlockHint{b1.block_hash, 1, 0}; // duplicate
        events.push_back(e);
    }
    {
        ReplayObservationEvent e;
        e.kind = ReplayObservationEvent::Kind::RECONCILE_RPC;
        events.push_back(e);
    }
    {
        ReplayObservationEvent e;
        e.kind = ReplayObservationEvent::Kind::FAST_TICKS;
        e.fast_ticks = 65;
        events.push_back(e);
    }

    DualClockConfig cfg;
    cfg.mode = OperatingMode::SIMULATED;
    cfg.required_confirmations = 2;

    DualClockRuntime rt_full(cfg, sim1);
    std::string err;
    ASSERT_TRUE(rt_full.replay_events(events, &err));
    const auto full_sum = rt_full.summary();

    // Independent second replay on fresh instance must match bit-for-bit
    auto sim2 = std::make_shared<SimulatedChainObserver>();
    sim2->mine_next_block();
    sim2->mine_next_block();
    DualClockRuntime rt_replay(cfg, sim2);
    ASSERT_TRUE(rt_replay.replay_events(events, &err));
    const auto replay_sum = rt_replay.summary();

    EXPECT_EQ(replay_sum.fast_tick_index, full_sum.fast_tick_index);
    EXPECT_EQ(replay_sum.local_state_root, full_sum.local_state_root);
    EXPECT_EQ(replay_sum.last_journal_entry_hash, full_sum.last_journal_entry_hash);
    EXPECT_EQ(replay_sum.checkpoint_count, full_sum.checkpoint_count);

    // Restart recovery: run prefix, save snapshot, reload into fresh runtime, run suffix
    auto sim3 = std::make_shared<SimulatedChainObserver>();
    sim3->mine_next_block();
    sim3->mine_next_block();
    {
        DualClockRuntime rt_part1(cfg, sim3);
        std::vector<ReplayObservationEvent> prefix(events.begin(), events.begin() + 3);
        ASSERT_TRUE(rt_part1.replay_events(prefix, &err));
        ASSERT_TRUE(rt_part1.save_snapshot(state_dir, &err));
    }
    {
        DualClockRuntime rt_part2(cfg, sim3);
        ASSERT_TRUE(rt_part2.load_snapshot(state_dir, &err));
        std::vector<ReplayObservationEvent> suffix(events.begin() + 3, events.end());
        ASSERT_TRUE(rt_part2.replay_events(suffix, &err));
        const auto part2_sum = rt_part2.summary();
        EXPECT_EQ(part2_sum.fast_tick_index, full_sum.fast_tick_index);
        EXPECT_EQ(part2_sum.local_state_root, full_sum.local_state_root);
        EXPECT_EQ(part2_sum.last_journal_entry_hash, full_sum.last_journal_entry_hash);
        EXPECT_EQ(part2_sum.checkpoint_count, full_sum.checkpoint_count);
    }

    (void)b2;
    std::filesystem::remove_all(dir);
}

// V50G red-to-green: an old independently pinned owner must not overwrite
// another owner's newer cumulative selection, even when both loaded a
// previously valid snapshot.
TEST(DualClockTest, CumulativeSnapshotCompareAndSwapRejectsStaleOwner) {
    DualClockConfig cfg;
    cfg.continuity_scope = std::string(64,'a');
    auto sim = std::make_shared<SimulatedChainObserver>();
    DualClockRuntime base(cfg, sim);
    auto dir=temp_dc_dir("v50_cumulative_cas");
    std::string err, pin, newer;
    ASSERT_TRUE(base.step_fast_clock(60,&err));
    ASSERT_TRUE(base.save_snapshot(dir.string(),&err,&pin));
    ASSERT_TRUE(is_hex_64(pin));
    auto restored=cfg;
    restored.continuity_restore_pin=pin;
    DualClockRuntime first(restored,std::make_shared<SimulatedChainObserver>());
    DualClockRuntime stale(restored,std::make_shared<SimulatedChainObserver>());
    ASSERT_TRUE(first.load_snapshot(dir.string(),&err));
    ASSERT_TRUE(stale.load_snapshot(dir.string(),&err));
    ASSERT_TRUE(first.step_fast_clock(50,&err));
    ASSERT_TRUE(first.reconcile_with_external_clock(&err));
    first.select_continuity_tip();
    ASSERT_TRUE(first.save_snapshot(dir.string(),&err,&newer));
    EXPECT_NE(pin,newer);
    ASSERT_TRUE(stale.step_fast_clock(100,&err));
    EXPECT_FALSE(stale.save_snapshot(dir.string(),&err,nullptr));
    std::ifstream meta(dir/"runtime_meta.json",std::ios::binary);
    std::string bytes((std::istreambuf_iterator<char>(meta)),{});
    EXPECT_EQ(sha256_hex(bytes),newer);
    // Even a fresh object with the scope cannot reset an existing selection.
    DualClockRuntime unretained(cfg,std::make_shared<SimulatedChainObserver>());
    EXPECT_FALSE(unretained.save_snapshot(dir.string(),&err,nullptr));
    // Reloading an older snapshot into an already-advanced owner is not recovery.
    EXPECT_FALSE(first.load_snapshot(dir.string(),&err));
    std::filesystem::remove_all(dir);
}

TEST(DualClockTest, CumulativeFastPathNeverScansOrQueriesPerCheckpoint) {
    class CountingObserver final : public SimulatedChainObserver {
    public:
        unsigned polls=0, checks=0;
        bool get_chain_info(std::string& c,uint64_t& h,std::string& b,std::string* e=nullptr) override {
            ++polls;return SimulatedChainObserver::get_chain_info(c,h,b,e);
        }
        bool verify_commitment_in_block(const std::string& h,const std::string& c,std::string& tx,std::string* e=nullptr) override {
            ++checks;return SimulatedChainObserver::verify_commitment_in_block(h,c,tx,e);
        }
    };
    auto obs=std::make_shared<CountingObserver>();
    DualClockConfig cfg;cfg.continuity_scope=std::string(64,'b');
    DualClockRuntime runtime(cfg,obs);
    obs->set_available(false);
    std::string err;
    EXPECT_FALSE(runtime.reconcile_with_external_clock(&err));
    ASSERT_TRUE(runtime.step_fast_clock(6000,&err));
    EXPECT_EQ(obs->polls,1u);EXPECT_EQ(obs->checks,0u);
    obs->set_available(true);auto block=obs->mine_next_block();
    ASSERT_TRUE(runtime.reconcile_with_external_clock(&err));
    runtime.select_continuity_tip();
    EXPECT_EQ(obs->checks,0u);
    const auto prior=obs->polls;
    auto next=obs->mine_next_block();
    (void)runtime.ingest_zmq_hint(ZmqBlockHint{next.block_hash,1,0},true);
    EXPECT_EQ(obs->polls,prior);
    ASSERT_TRUE(runtime.step_fast_clock(100,&err));
    EXPECT_EQ(obs->polls,prior);EXPECT_EQ(obs->checks,0u);
    const auto& cp=runtime.checkpoints().checkpoints().front();
    AnchorSettlementEvidence fake{std::string(64,'a'),cp.local_anchor_commitment,block.block_hash,true};
    EXPECT_FALSE(runtime.confirm_anchor_settlement(cp.checkpoint_id,fake,&err));
    EXPECT_FALSE(cp.on_chain_settled);
}

TEST(DualClockTest, CumulativeWriterRefusesChangedComponentsEvenWithSameMetadataPin) {
    DualClockConfig cfg;cfg.continuity_scope=std::string(64,'c');
    auto sim=std::make_shared<SimulatedChainObserver>();
    DualClockRuntime runtime(cfg,sim);
    auto dir=temp_dc_dir("v50_cumulative_corrupt_save");
    std::string err,pin;
    ASSERT_TRUE(runtime.step_fast_clock(60,&err));
    ASSERT_TRUE(runtime.save_snapshot(dir.string(),&err,&pin));
    {
        std::ofstream out(dir/"checkpoints.json",std::ios::binary|std::ios::app);
        out << " ";
    }
    ASSERT_TRUE(runtime.step_fast_clock(50,&err));
    EXPECT_FALSE(runtime.save_snapshot(dir.string(),&err,nullptr));
    std::ifstream meta(dir/"runtime_meta.json",std::ios::binary);
    std::string bytes((std::istreambuf_iterator<char>(meta)),{});
    EXPECT_EQ(sha256_hex(bytes),pin);
    std::filesystem::remove_all(dir);
}

TEST(DualClockTest, LegacySaveCannotReplaceRetainedSelection) {
    auto dir = temp_dc_dir("v50_legacy_writer");
    DualClockConfig cfg;
    cfg.continuity_scope = std::string(64, 'b');
    DualClockRuntime owner(cfg, std::make_shared<SimulatedChainObserver>());
    std::string err, pin;
    ASSERT_TRUE(owner.step_fast_clock(100, &err));
    ASSERT_TRUE(owner.reconcile_with_external_clock(&err));
    owner.select_continuity_tip();
    ASSERT_TRUE(owner.save_snapshot(dir.string(), &err, &pin));
    DualClockRuntime legacy(DualClockConfig{}, std::make_shared<SimulatedChainObserver>());
    EXPECT_FALSE(legacy.save_snapshot(dir.string(), &err));
    cfg.continuity_restore_pin = pin;
    DualClockRuntime reader(cfg, std::make_shared<SimulatedChainObserver>());
    EXPECT_TRUE(reader.load_snapshot(dir.string(), &err));
    std::filesystem::remove_all(dir);
}
