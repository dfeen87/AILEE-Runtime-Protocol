/**
 * AILEE Phase 39B - TypeScript Dual-Clock & Checkpoint Mirror
 *
 * Separates deterministic fast logical ticks from external Bitcoin settlement
 * observations without treating block timestamps or mempool arrival times as
 * an authoritative global clock.
 */

export enum DualClockOperatingMode {
  SIMULATED = "SIMULATED",
  REGTEST_OBSERVATION = "REGTEST_OBSERVATION",
  MAINNET_READ_ONLY = "MAINNET_READ_ONLY",
}

export enum DualClockCheckpointState {
  PROVISIONAL = "PROVISIONAL",
  LOCALLY_COMMITTED = "LOCALLY_COMMITTED",
  EXTERNALLY_OBSERVED = "EXTERNALLY_OBSERVED",
  CONFIRMATION_QUALIFIED = "CONFIRMATION_QUALIFIED",
  ORPHANED = "ORPHANED",
  QUARANTINED = "QUARANTINED",
}

export interface ExternalSettlementBlock {
  height: number;
  blockHash: string;
  prevBlockHash: string;
  chainworkHex: string;
  connected: boolean;
}

export interface AnchorSettlementProof {
  anchorTxid: string;
  commitmentHash: string;
  blockHash: string;
  inclusionVerified: boolean;
}

export interface DualClockCheckpointMirror {
  checkpointId: string;
  fastTickIndex: number;
  localEpochId: number;
  localStateRoot: string;
  localAnchorCommitment: string;
  state: DualClockCheckpointState;
  onChainSettled: boolean;
  anchorInclusionVerified: boolean;
  readonly advisoryOnly: true;
  readonly observationVerified: false;
  settlementTxid: string;
  settlementBlockHash: string;
  observedHeight: number;
  observedBlockHash: string;
  observedConfirmations: number;
  requiredConfirmations: number;
}

function isValidHex64(value: string): boolean {
  return /^[0-9a-fA-F]{64}$/.test(value.replace(/^0x/i, ""));
}

export function compareChainworkHex(a: string, b: string): number {
  const na = a.replace(/^0x/i, "").toLowerCase().padStart(64, "0");
  const nb = b.replace(/^0x/i, "").toLowerCase().padStart(64, "0");
  if (na < nb) return -1;
  if (na > nb) return 1;
  return 0;
}

export class DualClockCheckpointCoordinator {
  public readonly mode: DualClockOperatingMode;
  private readonly requiredConfirmations: number;
  private readonly checkpoints: Map<string, DualClockCheckpointMirror> = new Map();
  private readonly activeChain: Map<number, ExternalSettlementBlock> = new Map();
  private tipHeight = -1;
  private tipChainwork = "0".repeat(64);
  private quarantined = false;

  constructor(mode: DualClockOperatingMode, requiredConfirmations = 6) {
    this.mode = mode;
    this.requiredConfirmations = Math.max(1, requiredConfirmations);
  }

  public isQuarantined(): boolean {
    return this.quarantined;
  }

  public commitLocalEpoch(
    checkpointId: string,
    fastTickIndex: number,
    localEpochId: number,
    localStateRoot: string,
    localAnchorCommitment: string
  ): DualClockCheckpointMirror {
    const cp: DualClockCheckpointMirror = {
      checkpointId,
      fastTickIndex,
      localEpochId,
      localStateRoot,
      localAnchorCommitment,
      state: DualClockCheckpointState.LOCALLY_COMMITTED,
      onChainSettled: false,
      anchorInclusionVerified: false,
      advisoryOnly: true,
      observationVerified: false,
      settlementTxid: "",
      settlementBlockHash: "",
      observedHeight: 0,
      observedBlockHash: "",
      observedConfirmations: 0,
      requiredConfirmations: this.requiredConfirmations,
    };
    this.checkpoints.set(checkpointId, cp);
    return { ...cp };
  }

  /** Advisory mirror: no trusted Bitcoin inclusion verifier is installed.
   * Caller-supplied proof objects cannot authorize settlement in this SDK.
   */
  public confirmAnchorSettlement(_checkpointId: string, _proof: AnchorSettlementProof): boolean {
    return false;
  }

  public reconcileExternalBranch(branch: ExternalSettlementBlock[]): string[] {
    if (branch.length === 0) return [];
    for (let i = 0; i < branch.length; i++) {
      const b = branch[i];
      if (!b.connected || !isValidHex64(b.blockHash) || !isValidHex64(b.chainworkHex)) {
        this.quarantined = true;
        return [];
      }
      if (i > 0) {
        const prev = branch[i - 1];
        if (
          b.height !== prev.height + 1 ||
          b.prevBlockHash.toLowerCase() !== prev.blockHash.toLowerCase() ||
          compareChainworkHex(b.chainworkHex, prev.chainworkHex) <= 0
        ) {
          this.quarantined = true;
          return [];
        }
      }
    }

    const newTip = branch[branch.length - 1];
    if (this.tipHeight >= 0 && compareChainworkHex(newTip.chainworkHex, this.tipChainwork) < 0) {
      // Do not regress to lower-work chain.
      return [];
    }

    // Apply branch and prune above new tip.
    for (const b of branch) {
      this.activeChain.set(b.height, {
        ...b,
        blockHash: b.blockHash.toLowerCase(),
        prevBlockHash: b.prevBlockHash.toLowerCase(),
      });
    }
    for (const h of Array.from(this.activeChain.keys())) {
      if (h > newTip.height) {
        this.activeChain.delete(h);
      }
    }
    this.tipHeight = newTip.height;
    this.tipChainwork = newTip.chainworkHex.toLowerCase();

    const orphaned: string[] = [];
    for (const cp of this.checkpoints.values()) {
      if (
        cp.state === DualClockCheckpointState.EXTERNALLY_OBSERVED ||
        cp.state === DualClockCheckpointState.CONFIRMATION_QUALIFIED
      ) {
        const blk = this.activeChain.get(cp.observedHeight);
        if (!blk || blk.blockHash !== cp.observedBlockHash) {
          cp.state = DualClockCheckpointState.ORPHANED;
          cp.onChainSettled = false;
          cp.anchorInclusionVerified = false;
          cp.settlementTxid = "";
          cp.settlementBlockHash = "";
          cp.observedConfirmations = 0;
          orphaned.push(cp.checkpointId);
        } else {
          cp.observedConfirmations = this.tipHeight - cp.observedHeight + 1;
          const settled =
            cp.anchorInclusionVerified &&
            !!cp.settlementTxid &&
            cp.settlementBlockHash === cp.observedBlockHash &&
            cp.observedConfirmations >= cp.requiredConfirmations;
          cp.state = settled
            ? DualClockCheckpointState.CONFIRMATION_QUALIFIED
            : DualClockCheckpointState.EXTERNALLY_OBSERVED;
          cp.onChainSettled = settled;
        }
      } else if (cp.state === DualClockCheckpointState.LOCALLY_COMMITTED && !this.quarantined) {
        cp.observedHeight = newTip.height;
        cp.observedBlockHash = newTip.blockHash.toLowerCase();
        cp.observedConfirmations = 1;
        cp.state = DualClockCheckpointState.EXTERNALLY_OBSERVED;
        cp.onChainSettled = false;
      }
    }
    return orphaned;
  }

  public reconcileOrphaned(checkpointId: string): boolean {
    const cp = this.checkpoints.get(checkpointId);
    if (!cp || cp.state !== DualClockCheckpointState.ORPHANED) {
      return false;
    }
    cp.state = DualClockCheckpointState.LOCALLY_COMMITTED;
    cp.onChainSettled = false;
    cp.anchorInclusionVerified = false;
    cp.settlementTxid = "";
    cp.settlementBlockHash = "";
    cp.observedHeight = 0;
    cp.observedBlockHash = "";
    cp.observedConfirmations = 0;
    return true;
  }

  public getCheckpoint(checkpointId: string): DualClockCheckpointMirror | undefined {
    const cp = this.checkpoints.get(checkpointId);
    return cp ? { ...cp } : undefined;
  }
}
