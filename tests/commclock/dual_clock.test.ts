import {
  DualClockCheckpointCoordinator,
  DualClockCheckpointState,
  DualClockOperatingMode,
} from '../../src/index.js';

describe('Phase 39B Dual-Clock TypeScript Mirror', () => {
  const hash = (tag: string) => tag.padStart(64, '0');
  const work = (n: number) => n.toString(16).padStart(64, '0');

  test('distinguishes local commitment from on-chain settlement and handles reorg orphaning', () => {
    const coord = new DualClockCheckpointCoordinator(DualClockOperatingMode.SIMULATED, 2);
    const local = coord.commitLocalEpoch('cp-1', 50, 1, '0x' + 'a'.repeat(64), '0x' + 'b'.repeat(64));

    expect(local.state).toBe(DualClockCheckpointState.LOCALLY_COMMITTED);
    expect(local.onChainSettled).toBe(false);

    // Observe block 1
    coord.reconcileExternalBranch([
      { height: 0, blockHash: hash('1'), prevBlockHash: '0'.repeat(64), chainworkHex: work(2), connected: true },
      { height: 1, blockHash: hash('2'), prevBlockHash: hash('1'), chainworkHex: work(4), connected: true },
    ]);
    let cp = coord.getCheckpoint('cp-1')!;
    expect(cp.state).toBe(DualClockCheckpointState.EXTERNALLY_OBSERVED);
    expect(cp.onChainSettled).toBe(false);

    // Block 2 reaches 2 header confirmations WITHOUT settlement proof -> MUST remain EXTERNALLY_OBSERVED / not settled
    coord.reconcileExternalBranch([
      { height: 1, blockHash: hash('2'), prevBlockHash: hash('1'), chainworkHex: work(4), connected: true },
      { height: 2, blockHash: hash('3'), prevBlockHash: hash('2'), chainworkHex: work(6), connected: true },
    ]);
    cp = coord.getCheckpoint('cp-1')!;
    expect(cp.observedConfirmations).toBeGreaterThanOrEqual(2);
    expect(cp.state).toBe(DualClockCheckpointState.EXTERNALLY_OBSERVED);
    expect(cp.onChainSettled).toBe(false);

    // A caller assertion is not a verified proof; mirror cannot settle.
    expect(
      coord.confirmAnchorSettlement('cp-1', {
        anchorTxid: hash('f1'),
        commitmentHash: '0x' + 'b'.repeat(64),
        blockHash: hash('2'),
        inclusionVerified: true,
      })
    ).toBe(false);
    cp = coord.getCheckpoint('cp-1')!;
    expect(cp.state).toBe(DualClockCheckpointState.EXTERNALLY_OBSERVED);
    expect(cp.onChainSettled).toBe(false);
    expect(cp.advisoryOnly).toBe(true);
    expect(cp.observationVerified).toBe(false);

    // Reorg replacing blocks 1..2 -> ORPHANED and clears onChainSettled
    const orphaned = coord.reconcileExternalBranch([
      { height: 1, blockHash: hash('a2'), prevBlockHash: hash('1'), chainworkHex: work(5), connected: true },
      { height: 2, blockHash: hash('a3'), prevBlockHash: hash('a2'), chainworkHex: work(9), connected: true },
      { height: 3, blockHash: hash('a4'), prevBlockHash: hash('a3'), chainworkHex: work(13), connected: true },
    ]);
    expect(orphaned).toEqual(['cp-1']);
    cp = coord.getCheckpoint('cp-1')!;
    expect(cp.state).toBe(DualClockCheckpointState.ORPHANED);
    expect(cp.onChainSettled).toBe(false);

    // Rollback/reconciliation restores LOCALLY_COMMITTED
    expect(coord.reconcileOrphaned('cp-1')).toBe(true);
    cp = coord.getCheckpoint('cp-1')!;
    expect(cp.state).toBe(DualClockCheckpointState.LOCALLY_COMMITTED);
    expect(cp.onChainSettled).toBe(false);
  });
});
