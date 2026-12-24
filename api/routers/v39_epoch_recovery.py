"""
Phase 39E / 39I Governed Epoch Renewal, Revocation Isolation, and Durable Recovery (/v39/epoch).

Enforces:
- Policy-defined recovery quorum & epoch duration bounds (no caller override).
- Signed binding of transition parameters (`transition_context`, duration, target_epoch, base_payload_digest).
- Authenticated revocation (403 on unsigned / unauthorized /revoke).
- Non-poisoning rejection evidence isolation (unauthenticated failures cannot block valid envelopes).
- Optional experimental WAL append + fsync before modeled transitions; no cold-start recovery.
- All HTTP mutations require explicit operator research access; no durable authority is issued.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from api.routers.v37 import PostureEvaluationRequest, evaluate_posture
from api.routers.v39_governance import (
    AuthorizationEnvelopeModel,
    RESEARCH_BOUNDARY,
    require_v39_research_access,
    _clean_token,
    KeyRoleEnum,
    SignedApprovalModel,
    canonical_revocation_payload_digest,
    canonical_transition_payload_digest,
    compute_envelope_bytes,
    compute_envelope_digest,
    get_governance_state,
    verify_signature_backend,
)

router = APIRouter(prefix="/v39/epoch", tags=["v39-epoch-recovery"])


def _sha256_prefixed(raw: str) -> str:
    return "0x" + hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(f".tmp.{os.getpid()}")
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


@dataclass
class EpochRecord:
    epoch_id: int
    parent_epoch_id: int
    epoch_hash: str
    policy_version: str
    policy_digest: str
    transition_context: str
    activated_tick: int
    expires_tick: int
    status: str = "ACTIVE"
    revoked_tick: int = 0
    status_reason: str = ""


class EpochRuntimeStore:
    def __init__(self, journal_dir: Optional[str] = None) -> None:
        self.journal_dir: Optional[Path] = Path(journal_dir) if journal_dir else None
        self.fail_wal_write_for_test: bool = False
        self.current_tick: int = 1
        self.active_epoch_id: int = 1
        self.highest_epoch_id: int = 1
        self.last_seq: int = 0
        self.last_wal_digest: str = ""
        gov = get_governance_state()
        self.epochs: Dict[int, EpochRecord] = {
            1: EpochRecord(
                epoch_id=1,
                parent_epoch_id=0,
                epoch_hash=_sha256_prefixed("AILEE_EPOCH_1"),
                policy_version=gov.policy_version,
                policy_digest=gov.policy_digest(),
                transition_context="genesis-activation",
                activated_tick=1,
                expires_tick=gov.max_epoch_duration_ticks,
                status="ACTIVE",
            )
        }
        self.revoked_keys: Set[str] = set()
        self.revoked_epochs: Set[int] = set()
        self.rejected_digests: Set[str] = set()
        self.applied_events: Set[str] = set()
        self.consumed_nonces: Set[Tuple[str, int, str, str]] = set()
        self.accepted_entries: List[Dict[str, object]] = []
        self.rejection_evidence: List[Dict[str, object]] = []

    def sync_expiry(self) -> None:
        ep = self.epochs.get(self.active_epoch_id)
        if ep and ep.status == "ACTIVE" and self.current_tick > ep.expires_tick:
            ep.status = "EXPIRED"
            ep.status_reason = f"Expired at tick {self.current_tick}"

    def state_root(self) -> str:
        last_eid = self.accepted_entries[-1]["entry_id"] if self.accepted_entries else ""
        eps = ",".join(
            f"{eid}:{r.status}:{r.expires_tick}:{r.policy_digest}" for eid, r in sorted(self.epochs.items())
        )
        raw = (
            f"PY_EPOCH_STATE_V2|{self.active_epoch_id}|{self.highest_epoch_id}|"
            f"{self.current_tick}|{self.last_seq}|{self.last_wal_digest}|{last_eid}|"
            f"{len(self.accepted_entries)}|{len(self.consumed_nonces)}|{eps}|"
            f"REV_K:{','.join(sorted(self.revoked_keys))}|"
            f"REV_E:{','.join(map(str, sorted(self.revoked_epochs)))}|"
            f"TOMB:{','.join(sorted(self.rejected_digests))}"
        )
        return _sha256_prefixed(raw)

    def record_rejection(
        self,
        env_digest: str,
        operation: str,
        policy_digest: str,
        reason: str,
        authenticated_revoked_tombstone: bool = False,
    ) -> Dict[str, object]:
        # Only cryptographically authentic approvals under a revoked key/epoch tombstone env_digest.
        if authenticated_revoked_tombstone and env_digest:
            self.rejected_digests.add(env_digest)
        rec = {
            "sequence": len(self.rejection_evidence) + 1,
            "tick": self.current_tick,
            "epoch_id": self.active_epoch_id,
            "operation": operation,
            "envelope_digest": env_digest,
            "policy_digest": policy_digest,
            "authenticated_revoked_tombstone": authenticated_revoked_tombstone,
            "reason": reason,
        }
        rec["evidence_digest"] = _sha256_prefixed(json.dumps(rec, sort_keys=True, separators=(",", ":")))
        self.rejection_evidence.append(rec)
        if self.journal_dir:
            self.journal_dir.mkdir(parents=True, exist_ok=True)
            with open(self.journal_dir / "rejection_evidence.jsonl", "a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec, sort_keys=True, separators=(",", ":")) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
        return rec

    def _stage_wal_append(
        self, event_type: str, event_digest: str, payload: Dict[str, object]
    ) -> Optional[Tuple[int, str]]:
        if event_digest in self.applied_events:
            return (self.last_seq, self.last_wal_digest)
        next_seq = self.last_seq + 1
        prev = self.last_wal_digest
        canon_payload = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        rec_dig = _sha256_prefixed(
            f"WAL_V1|{next_seq}|{event_type}|{prev}|{event_digest}|{canon_payload}"
        )
        if self.journal_dir:
            if self.fail_wal_write_for_test:
                return None
            row = {
                "seq": next_seq,
                "event_type": event_type,
                "prev_digest": prev,
                "event_digest": event_digest,
                "record_digest": rec_dig,
                "payload": payload,
            }
            try:
                self.journal_dir.mkdir(parents=True, exist_ok=True)
                with open(self.journal_dir / "accepted_journal.jsonl", "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n")
                    fh.flush()
                    os.fsync(fh.fileno())
            except OSError:
                return None
        return (next_seq, rec_dig)

    def save_snapshot(self) -> Path:
        if not self.journal_dir:
            raise ValueError("No persistence directory configured")
        snap = {
            "schema": "ailee_py_epoch_snapshot_v2",
            "current_tick": self.current_tick,
            "active_epoch_id": self.active_epoch_id,
            "highest_epoch_id": self.highest_epoch_id,
            "last_seq": self.last_seq,
            "last_wal_digest": self.last_wal_digest,
            "epochs": [
                {
                    "epoch_id": r.epoch_id,
                    "parent_epoch_id": r.parent_epoch_id,
                    "epoch_hash": r.epoch_hash,
                    "policy_version": r.policy_version,
                    "policy_digest": r.policy_digest,
                    "transition_context": r.transition_context,
                    "activated_tick": r.activated_tick,
                    "expires_tick": r.expires_tick,
                    "status": r.status,
                    "revoked_tick": r.revoked_tick,
                    "status_reason": r.status_reason,
                }
                for _, r in sorted(self.epochs.items())
            ],
            "revoked_keys": sorted(self.revoked_keys),
            "revoked_epochs": sorted(self.revoked_epochs),
            "rejected_digests": sorted(self.rejected_digests),
            "applied_events": sorted(self.applied_events),
            "consumed_nonces": [list(nk) for nk in sorted(self.consumed_nonces)],
            "accepted_entries": self.accepted_entries,
            "state_root": self.state_root(),
        }
        snap["snapshot_root"] = _sha256_prefixed(
            "AILEE_PY_SNAP_V2|" + json.dumps(snap, sort_keys=True, separators=(",", ":"))
        )
        out = self.journal_dir / "state.json"
        _atomic_write_text(out, json.dumps(snap, sort_keys=True, indent=2))
        return out


_EPOCH_STORE = EpochRuntimeStore()


def get_epoch_store() -> EpochRuntimeStore:
    return _EPOCH_STORE


def reset_epoch_store(journal_dir: Optional[str] = None) -> None:
    global _EPOCH_STORE
    _EPOCH_STORE = EpochRuntimeStore(journal_dir=journal_dir)


class EpochTransitionRequest(BaseModel):
    model_config = ConfigDict(allow_inf_nan=False)
    telemetry: PostureEvaluationRequest
    envelope: AuthorizationEnvelopeModel
    base_payload_digest: str = Field(..., pattern=r"^0x[0-9a-fA-F]{64}$")
    approvals: List[SignedApprovalModel]
    approval_claimed_epochs: List[int] = Field(default_factory=list)
    transition_context: str = "governed-operation"
    new_epoch_duration_ticks: int = Field(default=1000, ge=1)


class RevokeAuthorityRequest(BaseModel):
    model_config = ConfigDict(allow_inf_nan=False)
    telemetry: PostureEvaluationRequest
    envelope: AuthorizationEnvelopeModel
    approvals: List[SignedApprovalModel]
    epoch_id: int = Field(default=0, ge=0)
    key_id: str = ""
    reason: str = "Operator key compromise detected"


class GovernedRecoveryRequest(BaseModel):
    model_config = ConfigDict(allow_inf_nan=False)
    telemetry: PostureEvaluationRequest
    envelope: AuthorizationEnvelopeModel
    base_payload_digest: str = Field(..., pattern=r"^0x[0-9a-fA-F]{64}$")
    recovery_approvals: List[SignedApprovalModel]
    recovered_epoch_duration_ticks: int = Field(default=1000, ge=1)


def _has_authentic_sig_ignoring_revocation(env: AuthorizationEnvelopeModel, approvals: List[SignedApprovalModel]) -> bool:
    gov = get_governance_state()
    env_dig = compute_envelope_digest(env)
    msg = compute_envelope_bytes(env)
    for app in approvals:
        if app.bound_envelope_digest.lower() != env_dig.lower():
            continue
        k = gov.keys.get(app.key_id)
        if not k or k.signer_id != app.signer_id or k.algorithm != app.algorithm:
            continue
        ok, _, _ = verify_signature_backend(k.algorithm, k.public_key_hex, msg, app.signature_hex)
        if ok:
            return True
    return False


@router.get("/state")
async def get_epoch_state():
    st = get_epoch_store()
    st.sync_expiry()
    ep = st.epochs[st.active_epoch_id]
    return {
        "active_epoch_id": st.active_epoch_id,
        **RESEARCH_BOUNDARY,
        "durability_mode": "WAL_EXPERIMENT_NO_RESTART" if st.journal_dir else "VOLATILE",
        "epoch_status": ep.status,
        "policy_digest": ep.policy_digest,
        "min_recovery_quorum": get_governance_state().min_recovery_quorum,
        "current_tick": st.current_tick,
        "expires_tick": ep.expires_tick,
        "accepted_entries": len(st.accepted_entries),
        "rejection_evidence_count": len(st.rejection_evidence),
        "revoked_keys": sorted(st.revoked_keys),
        "revoked_epochs": sorted(st.revoked_epochs),
        "state_root": st.state_root(),
    }


@router.post("/tick/{tick}", dependencies=[Depends(require_v39_research_access)])
async def set_tick(tick: int):
    st = get_epoch_store()
    if tick < 0 or tick > (1 << 64) - 1:
        raise HTTPException(status_code=422, detail="Simulation tick outside uint64 domain")
    if tick > st.current_tick:
        st.current_tick = tick
    get_governance_state().current_tick = st.current_tick
    st.sync_expiry()
    return {"current_tick": st.current_tick, "epoch_status": st.epochs[st.active_epoch_id].status, **RESEARCH_BOUNDARY}


def _envelope_context_error(env: AuthorizationEnvelopeModel) -> Optional[str]:
    st = get_epoch_store()
    gov = get_governance_state()
    if not all(_clean_token(t) for t in (
        env.principal_id, env.operation, env.runtime_network_id, env.policy_version, env.replay_nonce
    )):
        return "Malformed envelope token"
    if env.key_epoch != st.active_epoch_id:
        return "Envelope epoch mismatch"
    if env.policy_version != gov.policy_version or env.policy_digest.lower() != gov.policy_digest().lower():
        return "Policy digest/version mismatch"
    if env.runtime_network_id != gov.runtime_network_id:
        return "Network mismatch"
    if env.expiry_tick < st.current_tick:
        return "Envelope expired"
    return None


def _key_context_eligible(k, app, env: AuthorizationEnvelopeModel) -> bool:
    return bool(
        k and k.signer_id == app.signer_id and k.algorithm == app.algorithm
        and k.allowed_network_id == env.runtime_network_id
        and k.valid_from_epoch <= env.key_epoch
        and (k.valid_until_epoch == 0 or env.key_epoch <= k.valid_until_epoch)
        and (not k.allowed_operations or env.operation in k.allowed_operations)
    )


async def _verify_standard_approvals(
    req_telemetry: PostureEvaluationRequest,
    env: AuthorizationEnvelopeModel,
    approvals: List[SignedApprovalModel],
    allow_recovery_role: bool = False,
) -> Tuple[Optional[str], int]:
    st = get_epoch_store()
    gov = get_governance_state()
    pol_dig = gov.policy_digest()
    env_dig = compute_envelope_digest(env)

    context_error = _envelope_context_error(env)
    if context_error:
        return context_error, 0
    if gov.require_pq:
        return "UNSUPPORTED_CAPABILITY: PQ backend unavailable", 0
    if gov.require_verified_zk_proof:
        return "UNSUPPORTED_CAPABILITY: Verified ZK SNARK backend unavailable", 0

    nonce_key = (env.runtime_network_id, env.key_epoch, env.principal_id, env.replay_nonce)
    if nonce_key in gov.seen_nonces or nonce_key in st.consumed_nonces:
        return "Replayed nonce", 0

    posture = await evaluate_posture(req_telemetry)
    if posture.risk_score > gov.max_allowable_posture_score or posture.temporal_coherence_index < gov.min_temporal_coherence:
        return "Authoritative telemetry posture/coherence check failed", 0

    msg = compute_envelope_bytes(env)
    distinct: Set[str] = set()
    op_ok = False
    sys_ok = False
    for app in approvals:
        if app.bound_envelope_digest.lower() != env_dig.lower() or app.key_id in st.revoked_keys:
            continue
        k = gov.keys.get(app.key_id)
        if not _key_context_eligible(k, app, env) or k.revoked:
            continue
        if not allow_recovery_role and k.role == KeyRoleEnum.RECOVERY_AUTHORITY:
            continue
        verified, cap_ok, _ = verify_signature_backend(k.algorithm, k.public_key_hex, msg, app.signature_hex)
        if not cap_ok:
            return "UNSUPPORTED_CAPABILITY", 0
        if not verified:
            continue
        distinct.add(k.signer_id)
        if k.role == KeyRoleEnum.OPERATOR:
            op_ok = True
        if k.role == KeyRoleEnum.SYSTEM:
            sys_ok = True

    if len(distinct) < gov.min_quorum_threshold or (gov.require_operator_signature and not op_ok) or (gov.require_system_signature and not sys_ok):
        return "Insufficient verified distinct signers or missing role", len(distinct)
    return None, len(distinct)


@router.post("/execute", dependencies=[Depends(require_v39_research_access)])
async def execute_in_epoch(req: EpochTransitionRequest):
    st = get_epoch_store()
    gov = get_governance_state()
    gov.bootstrap_sealed = True
    st.sync_expiry()
    gov.active_epoch = st.active_epoch_id
    gov.current_tick = st.current_tick

    env = req.envelope
    env_dig = compute_envelope_digest(env)
    pol_dig = gov.policy_digest()

    def reject(reason: str, tombstone: bool = False, wal_err: bool = False):
        ev = st.record_rejection(env_dig, env.operation, pol_dig, reason, tombstone)
        return {
            "accepted": False,
            **RESEARCH_BOUNDARY,
            "durable_write_failed": wal_err,
            "active_epoch_id": st.active_epoch_id,
            "rejection_reason": reason,
            "rejection_evidence_digest": ev["evidence_digest"],
            "accepted_entries": len(st.accepted_entries),
        }

    if env_dig in st.rejected_digests:
        return reject("Tombstoned revoked-authority approval cannot be resurrected")

    expected_bound = canonical_transition_payload_digest(
        env.operation, req.transition_context, req.base_payload_digest, 0, st.active_epoch_id
    )
    if env.payload_digest.lower() != expected_bound.lower():
        return reject("Unbound transition_context/payload: envelope payload_digest mismatch")

    auth_signed = _has_authentic_sig_ignoring_revocation(env, req.approvals)
    ep = st.epochs.get(st.active_epoch_id)
    if not ep or ep.status != "ACTIVE" or st.active_epoch_id in st.revoked_epochs:
        return reject("Active epoch is expired or revoked", tombstone=auth_signed)

    if req.approval_claimed_epochs:
        if len(req.approval_claimed_epochs) != len(req.approvals) or any(
            ce != st.active_epoch_id for ce in req.approval_claimed_epochs
        ):
            return reject("Cross-epoch approval pooling rejected", tombstone=auth_signed)

    for app in req.approvals:
        if app.key_id in st.revoked_keys:
            return reject(f"Permanently revoked key {app.key_id} rejected", tombstone=auth_signed)

    err_reason, signer_count = await _verify_standard_approvals(req.telemetry, env, req.approvals)
    if err_reason:
        return reject(err_reason, tombstone=False)

    nonce_key = (env.runtime_network_id, env.key_epoch, env.principal_id, env.replay_nonce)
    parent = st.accepted_entries[-1]["entry_id"] if st.accepted_entries else "0x" + ("0" * 64)
    entry = {
        "parent_entry_id": parent,
        "epoch_id": st.active_epoch_id,
        "epoch_hash": ep.epoch_hash,
        "policy_version": env.policy_version,
        "policy_digest": pol_dig,
        "envelope_digest": env_dig,
        "transition_context": req.transition_context,
        "distinct_verified_signers": signer_count,
        "model_authorization_passed": True,
        **RESEARCH_BOUNDARY,
    }
    entry["entry_id"] = "alcoa-" + _sha256_prefixed(json.dumps(entry, sort_keys=True, separators=(",", ":")))[:34]

    wal_res = st._stage_wal_append(
        "AUTHORIZED_TRANSITION",
        env_dig,
        {"entry": entry, "tick": st.current_tick, "replay_key": list(nonce_key)},
    )
    if wal_res is None:
        return reject("Durable WAL append failed; aborted atomically without consuming nonce", wal_err=True)

    st.last_seq, st.last_wal_digest = wal_res
    st.applied_events.add(env_dig)
    gov.seen_nonces.add(nonce_key)
    st.consumed_nonces.add(nonce_key)
    st.accepted_entries.append(entry)

    return {
        "accepted": True,
        **RESEARCH_BOUNDARY,
        "active_epoch_id": st.active_epoch_id,
        "entry": entry,
        "state_root": st.state_root(),
    }


@router.post("/renew", dependencies=[Depends(require_v39_research_access)])
async def renew_epoch(req: EpochTransitionRequest):
    st = get_epoch_store()
    gov = get_governance_state()
    gov.bootstrap_sealed = True
    st.sync_expiry()
    env = req.envelope
    env_dig = compute_envelope_digest(env)
    pol_dig = gov.policy_digest()

    def reject(reason: str, wal_err: bool = False):
        ev = st.record_rejection(env_dig, env.operation, pol_dig, reason, False)
        return {
            "accepted": False,
            **RESEARCH_BOUNDARY,
            "durable_write_failed": wal_err,
            "active_epoch_id": st.active_epoch_id,
            "rejection_reason": reason,
            "rejection_evidence_digest": ev["evidence_digest"],
        }

    if env.operation != "RENEW_AUTHORIZATION_EPOCH":
        return reject("Renewal requires operation RENEW_AUTHORIZATION_EPOCH")
    if req.new_epoch_duration_ticks < gov.min_epoch_duration_ticks or req.new_epoch_duration_ticks > gov.max_epoch_duration_ticks:
        return reject("Renewal duration outside policy bounds")

    old_id = st.active_epoch_id
    new_id = st.highest_epoch_id + 1
    expected_bound = canonical_transition_payload_digest(
        "RENEW_AUTHORIZATION_EPOCH", "governed-epoch-renewal", req.base_payload_digest, req.new_epoch_duration_ticks, new_id
    )
    if env.payload_digest.lower() != expected_bound.lower():
        return reject("Renewal envelope payload_digest does not bind duration and target epoch")

    ep = st.epochs.get(old_id)
    if not ep or ep.status != "ACTIVE" or old_id in st.revoked_epochs:
        return reject("Active epoch is expired or revoked")

    err_reason, signer_count = await _verify_standard_approvals(req.telemetry, env, req.approvals)
    if err_reason:
        return reject(err_reason)

    nonce_key = (env.runtime_network_id, env.key_epoch, env.principal_id, env.replay_nonce)
    parent = st.accepted_entries[-1]["entry_id"] if st.accepted_entries else "0x" + ("0" * 64)
    entry = {
        "parent_entry_id": parent,
        "epoch_id": old_id,
        "epoch_hash": ep.epoch_hash,
        "policy_version": env.policy_version,
        "policy_digest": pol_dig,
        "envelope_digest": env_dig,
        "transition_context": "governed-epoch-renewal",
        "distinct_verified_signers": signer_count,
        "model_authorization_passed": True,
        **RESEARCH_BOUNDARY,
    }
    entry["entry_id"] = "alcoa-" + _sha256_prefixed(json.dumps(entry, sort_keys=True, separators=(",", ":")))[:34]

    new_ep = EpochRecord(
        epoch_id=new_id,
        parent_epoch_id=old_id,
        epoch_hash=_sha256_prefixed(f"AILEE_EPOCH_{new_id}|{entry['entry_id']}"),
        policy_version=env.policy_version,
        policy_digest=pol_dig,
        transition_context="governed-epoch-renewal",
        activated_tick=st.current_tick,
        expires_tick=st.current_tick + req.new_epoch_duration_ticks,
        status="ACTIVE",
    )

    wal_res = st._stage_wal_append(
        "EPOCH_RENEW",
        env_dig,
        {
            "entry": entry,
            "old_epoch_id": old_id,
            "new_epoch_id": new_id,
            "expires_tick": new_ep.expires_tick,
            "replay_key": list(nonce_key),
        },
    )
    if wal_res is None:
        return reject("Durable WAL append failed during renewal", wal_err=True)

    st.last_seq, st.last_wal_digest = wal_res
    st.applied_events.add(env_dig)
    gov.seen_nonces.add(nonce_key)
    st.consumed_nonces.add(nonce_key)
    st.accepted_entries.append(entry)
    st.epochs[old_id].status = "RENEWED"
    st.epochs[new_id] = new_ep
    st.active_epoch_id = new_id
    st.highest_epoch_id = new_id
    gov.active_epoch = new_id

    return {
        "accepted": True,
        **RESEARCH_BOUNDARY,
        "old_epoch_id": old_id,
        "active_epoch_id": new_id,
        "entry": entry,
        "state_root": st.state_root(),
    }


@router.post("/revoke", dependencies=[Depends(require_v39_research_access)])
async def revoke_authority(req: RevokeAuthorityRequest):
    st = get_epoch_store()
    gov = get_governance_state()
    gov.bootstrap_sealed = True
    st.sync_expiry()
    env = req.envelope
    env_dig = compute_envelope_digest(env)

    if env.operation != "REVOKE_AUTHORITY":
        raise HTTPException(status_code=422, detail="Revocation requires operation REVOKE_AUTHORITY")
    expected_dig = canonical_revocation_payload_digest(req.epoch_id, req.key_id, req.reason)
    if env.payload_digest.lower() != expected_dig.lower():
        raise HTTPException(status_code=403, detail="Revocation envelope payload_digest mismatch")

    err_reason, _ = await _verify_standard_approvals(req.telemetry, env, req.approvals, allow_recovery_role=False)
    if err_reason:
        st.record_rejection(env_dig, env.operation, gov.policy_digest(), err_reason, False)
        raise HTTPException(status_code=403, detail=err_reason)

    nonce_key = (env.runtime_network_id, env.key_epoch, env.principal_id, env.replay_nonce)
    wal_res = st._stage_wal_append(
        "AUTHORITY_REVOKE",
        env_dig,
        {"epoch_id": req.epoch_id, "key_id": req.key_id, "reason": req.reason, "replay_key": list(nonce_key)},
    )
    if wal_res is None:
        raise HTTPException(status_code=500, detail="Durable WAL write failed")

    st.last_seq, st.last_wal_digest = wal_res
    st.applied_events.add(env_dig)
    gov.seen_nonces.add(nonce_key)
    st.consumed_nonces.add(nonce_key)
    if req.key_id:
        st.revoked_keys.add(req.key_id)
        if req.key_id in gov.keys:
            gov.keys[req.key_id].revoked = True
    if req.epoch_id and req.epoch_id in st.epochs:
        st.revoked_epochs.add(req.epoch_id)
        st.epochs[req.epoch_id].status = "REVOKED"
        st.epochs[req.epoch_id].revoked_tick = st.current_tick
        st.epochs[req.epoch_id].status_reason = req.reason

    return {"revoked": True, **RESEARCH_BOUNDARY, "revoked_keys": sorted(st.revoked_keys), "revoked_epochs": sorted(st.revoked_epochs)}


@router.post("/recover", dependencies=[Depends(require_v39_research_access)])
async def recover_governed(req: GovernedRecoveryRequest):
    st = get_epoch_store()
    gov = get_governance_state()
    gov.bootstrap_sealed = True
    st.sync_expiry()
    env = req.envelope
    env_dig = compute_envelope_digest(env)
    pol_dig = gov.policy_digest()

    def reject(reason: str, tombstone: bool = False, wal_err: bool = False):
        ev = st.record_rejection(env_dig, env.operation, pol_dig, reason, tombstone)
        return {
            "accepted": False,
            **RESEARCH_BOUNDARY,
            "durable_write_failed": wal_err,
            "local_recovery_valid": False,
            "bitcoin_consensus_restored": False,
            "rejection_reason": reason,
            "rejection_evidence_digest": ev["evidence_digest"],
        }

    if env.operation != "GOVERNED_EPOCH_RECOVERY":
        return reject("Recovery requires operation GOVERNED_EPOCH_RECOVERY")
    if env_dig in st.rejected_digests:
        return reject("Tombstoned revoked recovery approval cannot be resurrected")
    if (
        req.recovered_epoch_duration_ticks < gov.min_epoch_duration_ticks
        or req.recovered_epoch_duration_ticks > gov.max_epoch_duration_ticks
    ):
        return reject("Recovered duration outside policy bounds")

    old_id = st.active_epoch_id
    new_id = st.highest_epoch_id + 1
    expected_bound = canonical_transition_payload_digest(
        "GOVERNED_EPOCH_RECOVERY",
        "governed-recovery-local-only",
        req.base_payload_digest,
        req.recovered_epoch_duration_ticks,
        new_id,
    )
    if env.payload_digest.lower() != expected_bound.lower():
        return reject("Recovery envelope payload_digest does not bind recovered duration and target epoch")

    context_error = _envelope_context_error(env)
    if context_error:
        return reject(context_error)
    nonce_key = (env.runtime_network_id, env.key_epoch, env.principal_id, env.replay_nonce)
    if nonce_key in gov.seen_nonces or nonce_key in st.consumed_nonces:
        return reject("Replayed recovery nonce")

    if gov.require_pq or gov.require_verified_zk_proof:
        return reject("UNSUPPORTED_CAPABILITY: Required PQ or ZK backend unavailable")

    posture = await evaluate_posture(req.telemetry)
    if posture.risk_score > gov.max_allowable_posture_score or posture.temporal_coherence_index < gov.min_temporal_coherence:
        return reject("Recovery telemetry guard failed")

    msg = compute_envelope_bytes(env)
    verified_rec: Set[str] = set()
    used_revoked_rec = False
    for app in req.recovery_approvals:
        if app.bound_envelope_digest.lower() != env_dig.lower():
            continue
        k = gov.keys.get(app.key_id)
        if not _key_context_eligible(k, app, env) or k.role != KeyRoleEnum.RECOVERY_AUTHORITY:
            continue
        if app.key_id in st.revoked_keys or k.revoked:
            ok_rev, _, _ = verify_signature_backend(k.algorithm, k.public_key_hex, msg, app.signature_hex)
            if ok_rev:
                used_revoked_rec = True
            continue
        ok, cap_ok, _ = verify_signature_backend(k.algorithm, k.public_key_hex, msg, app.signature_hex)
        if not cap_ok:
            return reject("UNSUPPORTED_CAPABILITY")
        if ok:
            verified_rec.add(k.signer_id)

    # Always uses policy-defined gov.min_recovery_quorum (never caller override!)
    if len(verified_rec) < gov.min_recovery_quorum:
        return reject(
            f"Insufficient RECOVERY_AUTHORITY signatures ({len(verified_rec)}/{gov.min_recovery_quorum})",
            tombstone=used_revoked_rec,
        )

    rec_epoch = EpochRecord(
        epoch_id=new_id,
        parent_epoch_id=old_id,
        epoch_hash=_sha256_prefixed(f"AILEE_RECOVERED_{new_id}|{env_dig}"),
        policy_version=env.policy_version,
        policy_digest=pol_dig,
        transition_context="governed-recovery-local-only",
        activated_tick=st.current_tick,
        expires_tick=st.current_tick + req.recovered_epoch_duration_ticks,
        status="ACTIVE",
    )
    parent = st.accepted_entries[-1]["entry_id"] if st.accepted_entries else "0x" + ("0" * 64)
    entry = {
        "parent_entry_id": parent,
        "epoch_id": new_id,
        "epoch_hash": rec_epoch.epoch_hash,
        "policy_version": env.policy_version,
        "policy_digest": pol_dig,
        "envelope_digest": env_dig,
        "transition_context": "governed-recovery-local-only",
        "distinct_verified_signers": len(verified_rec),
        "model_authorization_passed": True,
        **RESEARCH_BOUNDARY,
    }
    entry["entry_id"] = "alcoa-" + _sha256_prefixed(json.dumps(entry, sort_keys=True, separators=(",", ":")))[:34]

    wal_res = st._stage_wal_append(
        "GOVERNED_RECOVERY",
        env_dig,
        {"entry": entry, "old_epoch_id": old_id, "new_epoch_id": new_id, "replay_key": list(nonce_key)},
    )
    if wal_res is None:
        return reject("Durable WAL append failed during recovery", wal_err=True)

    st.last_seq, st.last_wal_digest = wal_res
    st.applied_events.add(env_dig)
    gov.seen_nonces.add(nonce_key)
    st.consumed_nonces.add(nonce_key)
    if st.epochs[old_id].status != "REVOKED":
        st.epochs[old_id].status = "RECOVERED_LOCAL_ONLY"
    st.epochs[new_id] = rec_epoch
    st.active_epoch_id = new_id
    st.highest_epoch_id = new_id
    gov.active_epoch = new_id
    st.accepted_entries.append(entry)

    return {
        "accepted": True,
        **RESEARCH_BOUNDARY,
        "local_recovery_valid": True,
        "bitcoin_consensus_restored": False,
        "active_epoch_id": new_id,
        "entry": entry,
        "state_root": st.state_root(),
    }
