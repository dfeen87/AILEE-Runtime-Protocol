"""
Phase 39E Governed Epoch Renewal, Revocation Non-Resurrection, and Durable Recovery (/v39/epoch).

Enforces epoch-bound authorization continuity, strict per-epoch approval non-pooling,
monotonic revocations and rejected-approval tombstones unaffected by external chain
reorganizations, governed recovery authorization (no normal policy bypass), atomic
JSON snapshot + checksummed WAL recovery, and explicit separation of local recovery from
Bitcoin consensus settlement guarantees.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from fastapi import APIRouter
from pydantic import BaseModel, ConfigDict, Field

from api.routers.v37 import PostureEvaluationRequest, evaluate_posture
from api.routers.v39_governance import (
    AuthorizationEnvelopeModel,
    KeyRoleEnum,
    SignedApprovalModel,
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
    status: str = "ACTIVE"  # ACTIVE, EXPIRED, RENEWED, REVOKED, RECOVERED_LOCAL_ONLY
    revoked_tick: int = 0
    status_reason: str = ""


class EpochRuntimeStore:
    def __init__(self, journal_dir: Optional[str] = None) -> None:
        self.journal_dir: Optional[Path] = Path(journal_dir) if journal_dir else None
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
                expires_tick=1000,
                status="ACTIVE",
            )
        }
        self.revoked_keys: Set[str] = set()
        self.revoked_epochs: Set[int] = set()
        self.rejected_digests: Set[str] = set()
        self.applied_events: Set[str] = set()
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
            f"{eid}:{r.status}:{r.policy_digest}" for eid, r in sorted(self.epochs.items())
        )
        raw = (
            f"PY_EPOCH_STATE_V1|{self.active_epoch_id}|{self.highest_epoch_id}|"
            f"{self.current_tick}|{self.last_seq}|{self.last_wal_digest}|{last_eid}|"
            f"{len(self.accepted_entries)}|{eps}|REV_K:{','.join(sorted(self.revoked_keys))}|"
            f"REV_E:{','.join(map(str, sorted(self.revoked_epochs)))}|"
            f"TOMB:{','.join(sorted(self.rejected_digests))}"
        )
        return _sha256_prefixed(raw)

    def record_rejection(self, env_digest: str, operation: str, policy_digest: str, reason: str) -> Dict[str, object]:
        if env_digest:
            self.rejected_digests.add(env_digest)
        rec = {
            "sequence": len(self.rejection_evidence) + 1,
            "tick": self.current_tick,
            "epoch_id": self.active_epoch_id,
            "operation": operation,
            "envelope_digest": env_digest,
            "policy_digest": policy_digest,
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

    def _append_wal(self, event_type: str, event_digest: str, payload: Dict[str, object]) -> None:
        if event_digest in self.applied_events:
            return
        self.last_seq += 1
        prev = self.last_wal_digest
        canon_payload = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        rec_dig = _sha256_prefixed(
            f"WAL_V1|{self.last_seq}|{event_type}|{prev}|{event_digest}|{canon_payload}"
        )
        self.last_wal_digest = rec_dig
        self.applied_events.add(event_digest)
        if self.journal_dir:
            row = {
                "seq": self.last_seq,
                "event_type": event_type,
                "prev_digest": prev,
                "event_digest": event_digest,
                "record_digest": rec_dig,
                "payload": payload,
            }
            self.journal_dir.mkdir(parents=True, exist_ok=True)
            with open(self.journal_dir / "accepted_journal.jsonl", "a", encoding="utf-8") as fh:
                fh.write(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n")
                fh.flush()
                os.fsync(fh.fileno())

    def save_snapshot(self) -> Path:
        if not self.journal_dir:
            raise ValueError("No persistence directory configured")
        snap = {
            "schema": "ailee_py_epoch_snapshot_v1",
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
            "accepted_entries": self.accepted_entries,
            "state_root": self.state_root(),
        }
        snap["snapshot_root"] = _sha256_prefixed(
            "AILEE_PY_SNAP_V1|" + json.dumps(snap, sort_keys=True, separators=(",", ":"))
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
    approvals: List[SignedApprovalModel]
    approval_claimed_epochs: List[int] = Field(default_factory=list)
    zk_recursion_root: str = Field(..., pattern=r"^0x[0-9a-fA-F]{64}$")
    zk_state_consistent: bool = True
    transition_context: str = "governed-operation"
    new_epoch_duration_ticks: int = Field(default=1000, ge=1)


class RevokeAuthorityRequest(BaseModel):
    epoch_id: int = Field(default=0, ge=0)
    key_id: str = ""
    reason: str = "Operator key compromise detected"


class GovernedRecoveryRequest(BaseModel):
    model_config = ConfigDict(allow_inf_nan=False)
    telemetry: PostureEvaluationRequest
    envelope: AuthorizationEnvelopeModel
    recovery_approvals: List[SignedApprovalModel]
    zk_recursion_root: str = Field(..., pattern=r"^0x[0-9a-fA-F]{64}$")
    zk_state_consistent: bool = True
    min_recovery_quorum: int = Field(default=2, ge=1)
    recovered_epoch_duration_ticks: int = Field(default=1000, ge=1)


@router.get("/state")
async def get_epoch_state():
    st = get_epoch_store()
    st.sync_expiry()
    ep = st.epochs[st.active_epoch_id]
    return {
        "active_epoch_id": st.active_epoch_id,
        "epoch_status": ep.status,
        "policy_digest": ep.policy_digest,
        "current_tick": st.current_tick,
        "expires_tick": ep.expires_tick,
        "accepted_entries": len(st.accepted_entries),
        "rejection_evidence_count": len(st.rejection_evidence),
        "revoked_keys": sorted(st.revoked_keys),
        "revoked_epochs": sorted(st.revoked_epochs),
        "state_root": st.state_root(),
    }


@router.post("/tick/{tick}")
async def set_tick(tick: int):
    st = get_epoch_store()
    if tick > st.current_tick:
        st.current_tick = tick
    st.sync_expiry()
    return {"current_tick": st.current_tick, "epoch_status": st.epochs[st.active_epoch_id].status}


@router.post("/execute")
async def execute_in_epoch(req: EpochTransitionRequest):
    st = get_epoch_store()
    gov = get_governance_state()
    st.sync_expiry()
    gov.active_epoch = st.active_epoch_id
    gov.current_tick = st.current_tick

    env = req.envelope
    env_dig = compute_envelope_digest(env)
    pol_dig = gov.policy_digest()

    def reject(reason: str):
        ev = st.record_rejection(env_dig, env.operation, pol_dig, reason)
        return {
            "accepted": False,
            "active_epoch_id": st.active_epoch_id,
            "rejection_reason": reason,
            "rejection_evidence_digest": ev["evidence_digest"],
            "accepted_entries": len(st.accepted_entries),
        }

    if env_dig in st.rejected_digests:
        return reject("Previously rejected approval digest tombstoned")

    ep = st.epochs.get(st.active_epoch_id)
    if not ep or ep.status != "ACTIVE" or st.active_epoch_id in st.revoked_epochs:
        return reject("Active epoch is expired or revoked")

    if req.approval_claimed_epochs:
        if len(req.approval_claimed_epochs) != len(req.approvals) or any(
            ce != st.active_epoch_id for ce in req.approval_claimed_epochs
        ):
            return reject("Cross-epoch approval pooling rejected")

    for app in req.approvals:
        if app.key_id in st.revoked_keys:
            return reject(f"Permanently revoked key {app.key_id} rejected")

    if env.key_epoch != st.active_epoch_id:
        return reject(f"Envelope epoch {env.key_epoch} != active epoch {st.active_epoch_id}")
    if env.policy_digest.lower() != pol_dig.lower() or env.policy_version != gov.policy_version:
        return reject("Policy digest mismatch")
    if env.runtime_network_id != gov.runtime_network_id:
        return reject("Network mismatch")
    if env.expiry_tick < st.current_tick:
        return reject("Envelope expired")

    nonce_key = (env.runtime_network_id, env.key_epoch, env.principal_id, env.replay_nonce)
    if nonce_key in gov.seen_nonces:
        return reject("Replayed nonce")

    posture = await evaluate_posture(req.telemetry)
    if posture.risk_score > gov.max_allowable_posture_score or posture.temporal_coherence_index < gov.min_temporal_coherence:
        return reject("Authoritative telemetry posture/coherence check failed")
    if not req.zk_state_consistent or req.zk_recursion_root == "0x" + "0" * 64:
        return reject("ZK state inconsistent")

    msg = compute_envelope_bytes(env)
    distinct: Set[str] = set()
    op_ok = False
    sys_ok = False
    for app in req.approvals:
        if app.bound_envelope_digest.lower() != env_dig.lower():
            continue
        k = gov.keys.get(app.key_id)
        if not k or k.revoked or k.key_id in st.revoked_keys:
            continue
        if k.signer_id != app.signer_id or k.allowed_network_id != env.runtime_network_id:
            continue
        if k.algorithm != app.algorithm:
            continue
        verified, cap_ok, _ = verify_signature_backend(k.algorithm, k.public_key_hex, msg, app.signature_hex)
        if not cap_ok:
            return reject("UNSUPPORTED_CAPABILITY")
        if not verified:
            continue
        distinct.add(k.signer_id)
        if k.role == KeyRoleEnum.OPERATOR:
            op_ok = True
        if k.role == KeyRoleEnum.SYSTEM:
            sys_ok = True

    if len(distinct) < gov.min_quorum_threshold or (gov.require_operator_signature and not op_ok) or (gov.require_system_signature and not sys_ok):
        return reject("Insufficient verified distinct signers or missing role")

    gov.seen_nonces.add(nonce_key)
    parent = st.accepted_entries[-1]["entry_id"] if st.accepted_entries else "0x" + ("0" * 64)
    entry = {
        "parent_entry_id": parent,
        "epoch_id": st.active_epoch_id,
        "epoch_hash": ep.epoch_hash,
        "policy_version": env.policy_version,
        "policy_digest": pol_dig,
        "envelope_digest": env_dig,
        "transition_context": req.transition_context,
        "distinct_verified_signers": len(distinct),
        "qualified_authorization": True,
    }
    entry["entry_id"] = "alcoa-" + _sha256_prefixed(json.dumps(entry, sort_keys=True, separators=(",", ":")))[:34]
    st.accepted_entries.append(entry)
    st._append_wal("AUTHORIZED_TRANSITION", env_dig, {"entry": entry, "tick": st.current_tick})

    return {
        "accepted": True,
        "active_epoch_id": st.active_epoch_id,
        "entry": entry,
        "state_root": st.state_root(),
    }


@router.post("/renew")
async def renew_epoch(req: EpochTransitionRequest):
    if req.envelope.operation != "RENEW_AUTHORIZATION_EPOCH":
        st = get_epoch_store()
        ev = st.record_rejection(
            compute_envelope_digest(req.envelope), req.envelope.operation, get_governance_state().policy_digest(),
            "Renewal requires operation RENEW_AUTHORIZATION_EPOCH",
        )
        return {"accepted": False, "rejection_reason": "Wrong operation for renewal", "rejection_evidence_digest": ev["evidence_digest"]}

    req_mod = req.model_copy(update={"transition_context": "governed-epoch-renewal"})
    res = await execute_in_epoch(req_mod)
    if not res["accepted"]:
        return res

    st = get_epoch_store()
    old_id = st.active_epoch_id
    new_id = st.highest_epoch_id + 1
    st.epochs[old_id].status = "RENEWED"
    new_ep = EpochRecord(
        epoch_id=new_id,
        parent_epoch_id=old_id,
        epoch_hash=_sha256_prefixed(f"AILEE_EPOCH_{new_id}|{res['entry']['entry_id']}"),
        policy_version=req.envelope.policy_version,
        policy_digest=req.envelope.policy_digest,
        transition_context="governed-epoch-renewal",
        activated_tick=st.current_tick,
        expires_tick=st.current_tick + req.new_epoch_duration_ticks,
        status="ACTIVE",
    )
    st.epochs[new_id] = new_ep
    st.active_epoch_id = new_id
    st.highest_epoch_id = new_id
    get_governance_state().active_epoch = new_id
    st._append_wal(
        "EPOCH_RENEW",
        res["entry"]["entry_id"] + ":renew",
        {"old_epoch_id": old_id, "new_epoch_id": new_id, "expires_tick": new_ep.expires_tick},
    )
    return {
        "accepted": True,
        "old_epoch_id": old_id,
        "active_epoch_id": new_id,
        "entry": res["entry"],
        "state_root": st.state_root(),
    }


@router.post("/revoke")
async def revoke_authority(req: RevokeAuthorityRequest):
    st = get_epoch_store()
    gov = get_governance_state()
    if req.key_id:
        st.revoked_keys.add(req.key_id)
        if req.key_id in gov.keys:
            gov.keys[req.key_id].revoked = True
    if req.epoch_id and req.epoch_id in st.epochs:
        st.revoked_epochs.add(req.epoch_id)
        st.epochs[req.epoch_id].status = "REVOKED"
        st.epochs[req.epoch_id].revoked_tick = st.current_tick
        st.epochs[req.epoch_id].status_reason = req.reason
    st._append_wal(
        "AUTHORITY_REVOKE",
        _sha256_prefixed(f"REVOKE|{req.epoch_id}|{req.key_id}|{st.current_tick}"),
        {"epoch_id": req.epoch_id, "key_id": req.key_id, "reason": req.reason},
    )
    return {"revoked": True, "revoked_keys": sorted(st.revoked_keys), "revoked_epochs": sorted(st.revoked_epochs)}


@router.post("/recover")
async def recover_governed(req: GovernedRecoveryRequest):
    st = get_epoch_store()
    gov = get_governance_state()
    env = req.envelope
    env_dig = compute_envelope_digest(env)
    pol_dig = gov.policy_digest()

    def reject(reason: str):
        ev = st.record_rejection(env_dig, env.operation, pol_dig, reason)
        return {
            "accepted": False,
            "local_recovery_valid": False,
            "bitcoin_consensus_restored": False,
            "rejection_reason": reason,
            "rejection_evidence_digest": ev["evidence_digest"],
        }

    if env.operation != "GOVERNED_EPOCH_RECOVERY":
        return reject("Recovery requires operation GOVERNED_EPOCH_RECOVERY")
    if env_dig in st.rejected_digests:
        return reject("Tombstoned recovery envelope rejected")
    if env.key_epoch != st.active_epoch_id or env.policy_digest.lower() != pol_dig.lower() or env.expiry_tick < st.current_tick:
        return reject("Recovery context/epoch/policy/expiry invalid")

    posture = await evaluate_posture(req.telemetry)
    if posture.risk_score > gov.max_allowable_posture_score or not req.zk_state_consistent:
        return reject("Recovery telemetry or ZK guard failed")

    msg = compute_envelope_bytes(env)
    verified_rec: Set[str] = set()
    for app in req.recovery_approvals:
        if app.bound_envelope_digest.lower() != env_dig.lower() or app.key_id in st.revoked_keys:
            continue
        k = gov.keys.get(app.key_id)
        if not k or k.revoked or k.role != KeyRoleEnum.RECOVERY_AUTHORITY or k.signer_id != app.signer_id:
            continue
        ok, cap_ok, _ = verify_signature_backend(k.algorithm, k.public_key_hex, msg, app.signature_hex)
        if not cap_ok:
            return reject("UNSUPPORTED_CAPABILITY")
        if ok:
            verified_rec.add(k.signer_id)

    if len(verified_rec) < req.min_recovery_quorum:
        return reject("Insufficient RECOVERY_AUTHORITY signatures")

    old_id = st.active_epoch_id
    new_id = st.highest_epoch_id + 1
    if st.epochs[old_id].status != "REVOKED":
        st.epochs[old_id].status = "RECOVERED_LOCAL_ONLY"
    st.epochs[new_id] = EpochRecord(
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
    st.active_epoch_id = new_id
    st.highest_epoch_id = new_id
    gov.active_epoch = new_id
    parent = st.accepted_entries[-1]["entry_id"] if st.accepted_entries else "0x" + ("0" * 64)
    entry = {
        "parent_entry_id": parent,
        "epoch_id": new_id,
        "epoch_hash": st.epochs[new_id].epoch_hash,
        "policy_version": env.policy_version,
        "policy_digest": pol_dig,
        "envelope_digest": env_dig,
        "transition_context": "governed-recovery-local-only",
        "distinct_verified_signers": len(verified_rec),
        "qualified_authorization": True,
    }
    entry["entry_id"] = "alcoa-" + _sha256_prefixed(json.dumps(entry, sort_keys=True, separators=(",", ":")))[:34]
    st.accepted_entries.append(entry)
    st._append_wal("GOVERNED_RECOVERY", env_dig, {"entry": entry, "old_epoch_id": old_id, "new_epoch_id": new_id})

    return {
        "accepted": True,
        "local_recovery_valid": True,
        "bitcoin_consensus_restored": False,
        "active_epoch_id": new_id,
        "entry": entry,
        "state_root": st.state_root(),
    }
