"""
Phase 39B Dual-Clock Read-Only API Router.
Exposes operating mode separation, checkpoint state machine invariants,
and canonical observation journal status without wallet or tx submission authority.
"""

from __future__ import annotations

import hashlib
import re
from enum import Enum
from typing import Dict, List, Optional

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, ConfigDict, Field

router = APIRouter(prefix="/v39/dual-clock", tags=["v39-dual-clock"])

HEX_64_RE = re.compile(r"^[0-9a-fA-F]{64}$")


class OperatingModeEnum(str, Enum):
    SIMULATED = "SIMULATED"
    REGTEST_OBSERVATION = "REGTEST_OBSERVATION"
    MAINNET_READ_ONLY = "MAINNET_READ_ONLY"


class CheckpointStateEnum(str, Enum):
    PROVISIONAL = "PROVISIONAL"
    LOCALLY_COMMITTED = "LOCALLY_COMMITTED"
    EXTERNALLY_OBSERVED = "EXTERNALLY_OBSERVED"
    CONFIRMATION_QUALIFIED = "CONFIRMATION_QUALIFIED"
    ORPHANED = "ORPHANED"
    QUARANTINED = "QUARANTINED"


class DualClockModeConfigRequest(BaseModel):
    model_config = ConfigDict(allow_inf_nan=False)

    mode: OperatingModeEnum
    opt_in_mainnet_read_only: bool = False
    rpc_endpoint_configured: bool = False


class DualClockModeValidationResponse(BaseModel):
    valid: bool
    mode: OperatingModeEnum
    wallet_authority_enabled: bool = False
    tx_submission_enabled: bool = False
    auto_fallback_allowed: bool = False
    reason: Optional[str] = None


class CheckpointEvaluateRequest(BaseModel):
    model_config = ConfigDict(allow_inf_nan=False)

    checkpoint_id: str = Field(..., min_length=1, max_length=128)
    fast_tick_index: int = Field(..., ge=0)
    local_epoch_id: int = Field(..., ge=0)
    local_state_root: str = Field(..., pattern=r"^0x[0-9a-fA-F]{64}$")
    local_anchor_commitment: str = Field(..., min_length=4, max_length=80)
    external_connected: bool = False
    observed_height: Optional[int] = Field(default=None, ge=0)
    observed_block_hash: Optional[str] = None
    observed_chainwork: Optional[str] = None
    confirmations: int = Field(default=0, ge=0)
    required_confirmations: int = Field(default=6, ge=1, le=1000)
    anchor_inclusion_verified: bool = False
    settlement_txid: Optional[str] = None
    settlement_commitment_hash: Optional[str] = None
    orphaned_by_reorg: bool = False
    contradictory_observation: bool = False


class CheckpointEvaluateResponse(BaseModel):
    checkpoint_id: str
    state: CheckpointStateEnum
    on_chain_settled: bool
    anchor_inclusion_verified: bool = False
    header_confirmations_qualified: bool = False
    local_commitment_present: bool
    confirmations: int
    required_confirmations: int
    rollback_required: bool
    detail: str


@router.get("/status")
async def dual_clock_status() -> Dict[str, object]:
    return {
        "protocol_phase": "39B",
        "fast_clock": "deterministic_logical_ticks_wnn",
        "external_clock": "bitcoin_structural_ancestry_chainwork",
        "timestamps_used_as_global_clock": False,
        "supported_modes": [m.value for m in OperatingModeEnum],
        "wallet_authority_enabled": False,
        "tx_submission_enabled": False,
        "auto_fallback_allowed": False,
    }


@router.post("/mode/validate", response_model=DualClockModeValidationResponse)
async def validate_dual_clock_mode(req: DualClockModeConfigRequest):
    if req.mode == OperatingModeEnum.MAINNET_READ_ONLY:
        if not req.opt_in_mainnet_read_only:
            raise HTTPException(
                status_code=403,
                detail="MAINNET_READ_ONLY requires explicit opt_in_mainnet_read_only=true",
            )
        if not req.rpc_endpoint_configured:
            raise HTTPException(
                status_code=422,
                detail="MAINNET_READ_ONLY requires an explicitly user-configured external RPC endpoint",
            )
    elif req.mode == OperatingModeEnum.REGTEST_OBSERVATION:
        if not req.rpc_endpoint_configured:
            raise HTTPException(
                status_code=422,
                detail="REGTEST_OBSERVATION requires an isolated regtest RPC endpoint",
            )

    return DualClockModeValidationResponse(
        valid=True,
        mode=req.mode,
        wallet_authority_enabled=False,
        tx_submission_enabled=False,
        auto_fallback_allowed=False,
        reason="Mode validated with strict isolation and read-only boundary",
    )


@router.post("/checkpoint/evaluate", response_model=CheckpointEvaluateResponse)
async def evaluate_checkpoint_state(req: CheckpointEvaluateRequest):
    if req.contradictory_observation:
        return CheckpointEvaluateResponse(
            checkpoint_id=req.checkpoint_id,
            state=CheckpointStateEnum.QUARANTINED,
            on_chain_settled=False,
            anchor_inclusion_verified=False,
            header_confirmations_qualified=False,
            local_commitment_present=True,
            confirmations=0,
            required_confirmations=req.required_confirmations,
            rollback_required=False,
            detail="Contradictory external observation quarantined; settlement disallowed",
        )

    if req.orphaned_by_reorg:
        return CheckpointEvaluateResponse(
            checkpoint_id=req.checkpoint_id,
            state=CheckpointStateEnum.ORPHANED,
            on_chain_settled=False,
            anchor_inclusion_verified=False,
            header_confirmations_qualified=False,
            local_commitment_present=True,
            confirmations=0,
            required_confirmations=req.required_confirmations,
            rollback_required=True,
            detail="Observed block detached by reorganization; rollback to LOCALLY_COMMITTED required",
        )

    if not req.external_connected or req.observed_height is None or not req.observed_block_hash:
        return CheckpointEvaluateResponse(
            checkpoint_id=req.checkpoint_id,
            state=CheckpointStateEnum.LOCALLY_COMMITTED,
            on_chain_settled=False,
            anchor_inclusion_verified=False,
            header_confirmations_qualified=False,
            local_commitment_present=True,
            confirmations=0,
            required_confirmations=req.required_confirmations,
            rollback_required=False,
            detail="Local commitment only; no external on-chain settlement evidence",
        )

    norm_hash = req.observed_block_hash.removeprefix("0x")
    if not HEX_64_RE.match(norm_hash):
        raise HTTPException(status_code=422, detail="observed_block_hash must be 32-byte hex")
    if req.observed_chainwork is not None and not HEX_64_RE.match(req.observed_chainwork.removeprefix("0x")):
        raise HTTPException(status_code=422, detail="observed_chainwork must be 32-byte hex")

    depth_qualified = req.confirmations >= req.required_confirmations
    norm_local_comm = req.local_anchor_commitment.removeprefix("0x").lower()
    txid_ok = bool(req.settlement_txid and HEX_64_RE.match(req.settlement_txid.removeprefix("0x")))
    comm_ok = bool(
        req.settlement_commitment_hash
        and HEX_64_RE.match(req.settlement_commitment_hash.removeprefix("0x"))
        and req.settlement_commitment_hash.removeprefix("0x").lower() == norm_local_comm
    )
    inclusion_verified = bool(req.anchor_inclusion_verified and txid_ok and comm_ok)

    if inclusion_verified and depth_qualified:
        return CheckpointEvaluateResponse(
            checkpoint_id=req.checkpoint_id,
            state=CheckpointStateEnum.CONFIRMATION_QUALIFIED,
            on_chain_settled=True,
            anchor_inclusion_verified=True,
            header_confirmations_qualified=True,
            local_commitment_present=True,
            confirmations=req.confirmations,
            required_confirmations=req.required_confirmations,
            rollback_required=False,
            detail="Anchor commitment inclusion verified and confirmation-qualified on active chain",
        )

    return CheckpointEvaluateResponse(
        checkpoint_id=req.checkpoint_id,
        state=CheckpointStateEnum.EXTERNALLY_OBSERVED,
        on_chain_settled=False,
        anchor_inclusion_verified=inclusion_verified,
        header_confirmations_qualified=depth_qualified,
        local_commitment_present=True,
        confirmations=req.confirmations,
        required_confirmations=req.required_confirmations,
        rollback_required=False,
        detail=(
            "External block confirmations reached depth without verified anchor inclusion; not settled"
            if depth_qualified and not inclusion_verified
            else "Externally observed below required confirmation depth; not yet confirmation-qualified"
        ),
    )
