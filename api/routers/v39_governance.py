"""
Phase 39C Context-Bound Cryptographic Governance Router (/v39/governance).

Replaces caller-asserted booleans and raw quorum counts with canonical
AuthorizationEnvelope verification, vetted cryptographic signature checks,
trusted key registry lookup, replay protection, distinct signer counting,
and authoritative telemetry posture binding.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional, Set, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from api.routers.v37 import PostureEvaluationRequest, evaluate_posture

router = APIRouter(prefix="/v39/governance", tags=["v39-governance"])

def require_v39_research_access(
    token: Optional[str] = Header(default=None, alias="X-AILEE-Research-Token"),
) -> None:
    """Default off: operator-controlled isolated experiment, not production authority."""
    configured = os.environ.get("AILEE_V39_RESEARCH_TOKEN", "")
    if len(configured) < 32:
        raise HTTPException(status_code=503, detail="V39 research mutation API disabled")
    if token is None or not hmac.compare_digest(token.encode("utf-8"), configured.encode("utf-8")):
        raise HTTPException(status_code=403, detail="Authorized research session required")


RESEARCH_BOUNDARY = {"advisory_only": True, "qualified_authorization": False, "durable_authority": False}


HEX_64_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")


class SignatureAlgorithmEnum(str, Enum):
    ED25519 = "ED25519"
    SECP256K1_ECDSA_SHA256 = "SECP256K1_ECDSA_SHA256"
    ML_DSA_65 = "ML_DSA_65"
    UNSUPPORTED_PQ = "UNSUPPORTED_PQ"


class KeyRoleEnum(str, Enum):
    OPERATOR = "OPERATOR"
    VALIDATOR = "VALIDATOR"
    SYSTEM = "SYSTEM"
    RECOVERY_AUTHORITY = "RECOVERY_AUTHORITY"


@dataclass
class RegistryKey:
    key_id: str
    signer_id: str
    role: KeyRoleEnum
    algorithm: SignatureAlgorithmEnum
    public_key_hex: str
    allowed_network_id: str
    valid_from_epoch: int
    valid_until_epoch: int = 0
    revoked: bool = False
    allowed_operations: Set[str] = field(default_factory=set)


class PolicyState:
    def __init__(self) -> None:
        self.constitution_id: str = "v39.0.0-canonical-constitution"
        self.policy_version: str = "v39.0.0"
        self.runtime_network_id: str = "ailee-v39-sim"
        self.active_epoch: int = 1
        self.current_tick: int = 1
        self.min_quorum_threshold: int = 3
        self.min_recovery_quorum: int = 2
        self.min_epoch_duration_ticks: int = 1
        self.max_epoch_duration_ticks: int = 10000
        self.max_allowable_posture_score: float = 2.5
        self.min_temporal_coherence: float = 0.70
        self.require_operator_signature: bool = True
        self.require_system_signature: bool = True
        self.require_pq: bool = False
        self.require_verified_zk_proof: bool = False
        self.bootstrap_sealed: bool = False
        self.keys: Dict[str, RegistryKey] = {}
        self.seen_nonces: Set[Tuple[str, int, str, str]] = set()

    def policy_digest(self) -> str:
        raw = (
            f"AILEE_POLICY_V2|{self.constitution_id}|{self.policy_version}|"
            f"{self.runtime_network_id}|{self.min_quorum_threshold}|"
            f"{self.min_recovery_quorum}|{self.min_epoch_duration_ticks}|{self.max_epoch_duration_ticks}|"
            f"{self.max_allowable_posture_score}|{self.min_temporal_coherence}|"
            f"{int(self.require_operator_signature)}|{int(self.require_system_signature)}|"
            f"{int(self.require_pq)}|{int(self.require_verified_zk_proof)}"
        )
        return "0x" + hashlib.sha256(raw.encode("utf-8")).hexdigest()


_STATE = PolicyState()


def get_governance_state() -> PolicyState:
    return _STATE


def reset_governance_state() -> None:
    global _STATE
    _STATE = PolicyState()


def _clean_token(val: str) -> bool:
    return bool(val) and len(val) <= 256 and all(c not in val for c in ("|", "\n", "\r", "\x00"))


def canonical_transition_payload_digest(
    operation: str,
    transition_context: str,
    base_payload_digest: str,
    duration_ticks: int = 0,
    target_epoch: int = 0,
) -> str:
    raw = (
        f"AILEE_TRANSITION_V1|{operation}|{transition_context}|"
        f"{base_payload_digest.lower()}|{duration_ticks}|{target_epoch}"
    )
    return "0x" + hashlib.sha256(raw.encode("utf-8")).hexdigest()


def canonical_revocation_payload_digest(epoch_id: int, key_id: str, reason: str) -> str:
    raw = f"AILEE_REVOKE_V1|{epoch_id}|{key_id}|{reason}"
    return "0x" + hashlib.sha256(raw.encode("utf-8")).hexdigest()


def canonical_key_enrollment_digest(req: "RegisterKeyRequest") -> str:
    ops = ",".join(sorted(req.allowed_operations))
    pub_norm = bytes.fromhex(req.public_key_hex.removeprefix("0x")).hex()
    raw = (
        f"AILEE_KEY_ENROLL_V1|{req.key_id}|{req.signer_id}|{req.role.value}|{req.algorithm.value}|"
        f"{pub_norm}|{req.allowed_network_id}|{req.valid_from_epoch}|{req.valid_until_epoch}|{ops}"
    )
    return "0x" + hashlib.sha256(raw.encode("utf-8")).hexdigest()


def validate_public_key_hex(alg: SignatureAlgorithmEnum, public_key_hex: str) -> Optional[str]:
    try:
        pub = bytes.fromhex(public_key_hex.removeprefix("0x"))
    except ValueError:
        return "Invalid public_key_hex"
    if not pub:
        return "Empty public key bytes"
    if alg == SignatureAlgorithmEnum.ED25519:
        if len(pub) != 32:
            return "Ed25519 public key must be 32 raw bytes"
        try:
            ed25519.Ed25519PublicKey.from_public_bytes(pub)
        except ValueError:
            return "Invalid Ed25519 public key bytes"
    elif alg == SignatureAlgorithmEnum.SECP256K1_ECDSA_SHA256:
        try:
            ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), pub)
        except ValueError:
            return "Invalid secp256k1 encoded public key point"
    elif alg in (SignatureAlgorithmEnum.ML_DSA_65, SignatureAlgorithmEnum.UNSUPPORTED_PQ):
        return f"UNSUPPORTED_CAPABILITY: No validated Python PQ backend for {alg.value}"
    else:
        return f"Unsupported signature algorithm: {alg}"
    return None


def compute_envelope_bytes(env: "AuthorizationEnvelopeModel") -> bytes:
    canonical = (
        f"AILEE_AUTH_ENVELOPE_V1|{env.principal_id}|{env.operation}|"
        f"{env.payload_digest.lower()}|{env.policy_version}|{env.policy_digest.lower()}|"
        f"{env.runtime_network_id}|{env.key_epoch}|{env.expiry_tick}|{env.replay_nonce}"
    )
    return canonical.encode("utf-8")


def compute_envelope_digest(env: "AuthorizationEnvelopeModel") -> str:
    return "0x" + hashlib.sha256(compute_envelope_bytes(env)).hexdigest()


def verify_signature_backend(
    alg: SignatureAlgorithmEnum, public_key_hex: str, message: bytes, signature_hex: str
) -> Tuple[bool, bool, str]:
    """Returns (verified, capability_supported, detail)."""
    if alg in (SignatureAlgorithmEnum.ML_DSA_65, SignatureAlgorithmEnum.UNSUPPORTED_PQ):
        return (
            False,
            False,
            f"UNSUPPORTED_CAPABILITY: No validated Python PQ backend for {alg.value}",
        )

    try:
        pub_bytes = bytes.fromhex(public_key_hex.removeprefix("0x"))
        sig_bytes = bytes.fromhex(signature_hex.removeprefix("0x"))
    except ValueError:
        return False, True, "Malformed hex in public key or signature"

    if alg == SignatureAlgorithmEnum.ED25519:
        try:
            pub = ed25519.Ed25519PublicKey.from_public_bytes(pub_bytes)
            pub.verify(sig_bytes, message)
            return True, True, "Ed25519 verified"
        except (ValueError, InvalidSignature):
            return False, True, "Ed25519 verification failed"

    if alg == SignatureAlgorithmEnum.SECP256K1_ECDSA_SHA256:
        try:
            pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), pub_bytes)
            pub.verify(sig_bytes, message, ec.ECDSA(hashes.SHA256()))
            return True, True, "secp256k1 ECDSA verified"
        except (ValueError, InvalidSignature):
            return False, True, "secp256k1 ECDSA verification failed"

    return False, False, f"UNSUPPORTED_CAPABILITY: {alg.value}"


class RegisterKeyRequest(BaseModel):
    model_config = ConfigDict(allow_inf_nan=False)

    key_id: str = Field(..., min_length=1, max_length=128)
    signer_id: str = Field(..., min_length=1, max_length=128)
    role: KeyRoleEnum
    algorithm: SignatureAlgorithmEnum
    public_key_hex: str = Field(..., min_length=4, max_length=8192)
    allowed_network_id: str = Field(..., min_length=1, max_length=128)
    valid_from_epoch: int = Field(default=1, ge=1)
    valid_until_epoch: int = Field(default=0, ge=0)
    allowed_operations: List[str] = Field(default_factory=list)


class AuthorizationEnvelopeModel(BaseModel):
    model_config = ConfigDict(allow_inf_nan=False)

    principal_id: str = Field(..., min_length=1, max_length=256)
    operation: str = Field(..., min_length=1, max_length=128)
    payload_digest: str = Field(..., pattern=r"^0x[0-9a-fA-F]{64}$")
    policy_version: str = Field(..., min_length=1, max_length=64)
    policy_digest: str = Field(..., pattern=r"^0x[0-9a-fA-F]{64}$")
    runtime_network_id: str = Field(..., min_length=1, max_length=128)
    key_epoch: int = Field(..., ge=1)
    expiry_tick: int = Field(..., ge=1)
    replay_nonce: str = Field(..., min_length=1, max_length=128)


class SignedApprovalModel(BaseModel):
    model_config = ConfigDict(allow_inf_nan=False)

    key_id: str = Field(..., min_length=1, max_length=128)
    signer_id: str = Field(..., min_length=1, max_length=128)
    algorithm: SignatureAlgorithmEnum
    signature_hex: str = Field(..., min_length=4, max_length=16384)
    bound_envelope_digest: str = Field(..., pattern=r"^0x[0-9a-fA-F]{64}$")


class ContextBoundAuthorizeRequest(BaseModel):
    model_config = ConfigDict(allow_inf_nan=False)

    telemetry: PostureEvaluationRequest
    envelope: AuthorizationEnvelopeModel
    approvals: List[SignedApprovalModel]
    zk_recursion_root: str = Field(
        default="0x" + ("0" * 64), pattern=r"^0x[0-9a-fA-F]{64}$"
    )
    zk_state_consistent: bool = False  # Ignored for authoritative decisions
    require_post_quantum: bool = False
    require_verified_zk_proof: bool = False


class GovernedKeyEnrollRequest(BaseModel):
    model_config = ConfigDict(allow_inf_nan=False)

    new_key: RegisterKeyRequest
    telemetry: PostureEvaluationRequest
    envelope: AuthorizationEnvelopeModel
    approvals: List[SignedApprovalModel]


class ContextBoundAuthorizeResponse(BaseModel):
    model_config = ConfigDict(protected_namespaces=())
    approved: bool
    qualified_authorization: bool
    advisory_only: bool = True
    durable_authority: bool = False
    model_authorization_passed: bool = False
    capability_supported: bool
    caller_proof_assertion_ignored: bool = True
    proof_verified: bool = False
    distinct_verified_signers: int
    authoritative_posture_score: float
    authoritative_temporal_coherence: float
    envelope_digest: str
    policy_digest: str
    active_epoch: int
    rejection_reason: Optional[str] = None


@router.get("/capabilities")
async def get_capabilities():
    return {
        **RESEARCH_BOUNDARY,
        "classical": {
            "ED25519": {"supported": True, "backend": "python-cryptography"},
            "SECP256K1_ECDSA_SHA256": {"supported": True, "backend": "python-cryptography"},
        },
        "post_quantum": {
            "ML_DSA_65": {"supported": False, "status": "UNSUPPORTED_CAPABILITY"},
            "UNSUPPORTED_PQ": {"supported": False, "status": "UNSUPPORTED_CAPABILITY"},
        },
    }


@router.get("/state")
async def get_state():
    st = get_governance_state()
    return {
        "policy_version": st.policy_version,
        "policy_digest": st.policy_digest(),
        "runtime_network_id": st.runtime_network_id,
        "active_epoch": st.active_epoch,
        "current_tick": st.current_tick,
        "bootstrap_sealed": st.bootstrap_sealed,
        "registered_keys": len(st.keys),
        **RESEARCH_BOUNDARY,
        "consumed_nonces": len(st.seen_nonces),
    }


@router.post("/seal-bootstrap", dependencies=[Depends(require_v39_research_access)])
async def seal_bootstrap():
    st = get_governance_state()
    st.bootstrap_sealed = True
    return {"bootstrap_sealed": True, **RESEARCH_BOUNDARY}


@router.post("/keys/register", dependencies=[Depends(require_v39_research_access)])
async def register_key(req: RegisterKeyRequest):
    st = get_governance_state()
    if st.bootstrap_sealed:
        raise HTTPException(
            status_code=403,
            detail="Bootstrap registry is sealed; unauthenticated key registration forbidden",
        )
    if req.key_id in st.keys:
        raise HTTPException(status_code=409, detail="Duplicate key_id")
    if req.valid_until_epoch != 0 and req.valid_until_epoch < req.valid_from_epoch:
        raise HTTPException(status_code=422, detail="valid_until_epoch precedes valid_from_epoch")
    pk_err = validate_public_key_hex(req.algorithm, req.public_key_hex)
    if pk_err:
        raise HTTPException(status_code=422, detail=pk_err)
    norm_pub = bytes.fromhex(req.public_key_hex.removeprefix("0x")).hex()
    if any(
        bytes.fromhex(existing.public_key_hex.removeprefix("0x")).hex() == norm_pub
        for existing in st.keys.values()
    ):
        raise HTTPException(status_code=409, detail="Duplicate raw public key already registered")

    st.keys[req.key_id] = RegistryKey(
        key_id=req.key_id,
        signer_id=req.signer_id,
        role=req.role,
        algorithm=req.algorithm,
        public_key_hex=req.public_key_hex,
        allowed_network_id=req.allowed_network_id,
        valid_from_epoch=req.valid_from_epoch,
        valid_until_epoch=req.valid_until_epoch,
        allowed_operations=set(req.allowed_operations),
    )
    return {"registered": True, "key_id": req.key_id, "bootstrap_sealed": st.bootstrap_sealed, **RESEARCH_BOUNDARY}


@router.post("/keys/enroll", dependencies=[Depends(require_v39_research_access)])
async def enroll_key_governed(req: GovernedKeyEnrollRequest):
    st = get_governance_state()
    if req.new_key.key_id in st.keys:
        raise HTTPException(status_code=409, detail="Duplicate key_id")
    pk_err = validate_public_key_hex(req.new_key.algorithm, req.new_key.public_key_hex)
    if pk_err:
        raise HTTPException(status_code=422, detail=pk_err)
    norm_pub = bytes.fromhex(req.new_key.public_key_hex.removeprefix("0x")).hex()
    if any(
        bytes.fromhex(existing.public_key_hex.removeprefix("0x")).hex() == norm_pub
        for existing in st.keys.values()
    ):
        raise HTTPException(status_code=409, detail="Duplicate raw public key already registered")
    if req.envelope.operation != "ENROLL_TRUSTED_KEY":
        raise HTTPException(status_code=422, detail="Envelope operation must be ENROLL_TRUSTED_KEY")
    expected_key_digest = canonical_key_enrollment_digest(req.new_key)
    if req.envelope.payload_digest.lower() != expected_key_digest.lower():
        raise HTTPException(status_code=403, detail="Envelope payload_digest does not bind enrolled key parameters")

    auth_res = await authorize_context_bound(
        ContextBoundAuthorizeRequest(
            telemetry=req.telemetry,
            envelope=req.envelope,
            approvals=req.approvals,
        )
    )
    if not auth_res.approved or not auth_res.model_authorization_passed:
        raise HTTPException(status_code=403, detail=auth_res.rejection_reason or "Key enrollment unauthorized")

    st.keys[req.new_key.key_id] = RegistryKey(
        key_id=req.new_key.key_id,
        signer_id=req.new_key.signer_id,
        role=req.new_key.role,
        algorithm=req.new_key.algorithm,
        public_key_hex=req.new_key.public_key_hex,
        allowed_network_id=req.new_key.allowed_network_id,
        valid_from_epoch=req.new_key.valid_from_epoch,
        valid_until_epoch=req.new_key.valid_until_epoch,
        allowed_operations=set(req.new_key.allowed_operations),
    )
    return {"enrolled": True, "key_id": req.new_key.key_id, "envelope_digest": auth_res.envelope_digest, **RESEARCH_BOUNDARY}


@router.post("/authorize", response_model=ContextBoundAuthorizeResponse, dependencies=[Depends(require_v39_research_access)])
async def authorize_context_bound(req: ContextBoundAuthorizeRequest):
    st = get_governance_state()
    st.bootstrap_sealed = True
    posture = await evaluate_posture(req.telemetry)
    env = req.envelope
    expected_digest = compute_envelope_digest(env)
    policy_digest = st.policy_digest()

    def reject(reason: str, cap_supported: bool = True, distinct_count: int = 0) -> ContextBoundAuthorizeResponse:
        return ContextBoundAuthorizeResponse(
            approved=False,
            qualified_authorization=False,
            advisory_only=True,
            capability_supported=cap_supported,
            caller_proof_assertion_ignored=True,
            proof_verified=False,
            distinct_verified_signers=distinct_count,
            authoritative_posture_score=posture.risk_score,
            authoritative_temporal_coherence=posture.temporal_coherence_index,
            envelope_digest=expected_digest,
            policy_digest=policy_digest,
            active_epoch=st.active_epoch,
            rejection_reason=reason,
        )

    for tok in (env.principal_id, env.operation, env.policy_version, env.runtime_network_id, env.replay_nonce):
        if not _clean_token(tok):
            return reject("Malformed envelope delimiter or empty token")

    if env.runtime_network_id != st.runtime_network_id:
        return reject("Runtime network identity mismatch")
    if env.key_epoch != st.active_epoch:
        return reject(f"Wrong key epoch: expected {st.active_epoch}, got {env.key_epoch}")
    if env.policy_version != st.policy_version or env.policy_digest.lower() != policy_digest.lower():
        return reject("Stale or mismatched policy version/digest")
    if env.expiry_tick < st.current_tick:
        return reject("Authorization envelope expired")

    nonce_key = (env.runtime_network_id, env.key_epoch, env.principal_id, env.replay_nonce)
    if nonce_key in st.seen_nonces:
        return reject("Replayed authorization nonce rejected")

    if req.require_post_quantum or st.require_pq:
        return reject("UNSUPPORTED_CAPABILITY: Post-quantum backend unavailable in FastAPI gateway", cap_supported=False)
    if req.require_verified_zk_proof or st.require_verified_zk_proof:
        return reject(
            "UNSUPPORTED_CAPABILITY: Verified ZK SNARK backend unavailable in FastAPI gateway; caller-asserted proof validity forbidden",
            cap_supported=False,
        )

    msg = compute_envelope_bytes(env)
    distinct_signers: Set[str] = set()
    operator_ok = False
    system_ok = False
    last_err = ""

    for app in req.approvals:
        if app.bound_envelope_digest.lower() != expected_digest.lower():
            last_err = "Mixed-context approval digest mismatch"
            continue
        key = st.keys.get(app.key_id)
        if not key or key.revoked:
            last_err = f"Unknown or revoked key: {app.key_id}"
            continue
        if key.role == KeyRoleEnum.RECOVERY_AUTHORITY and env.operation != "GOVERNED_EPOCH_RECOVERY":
            last_err = "RECOVERY_AUTHORITY key cannot authorize operational transitions"
            continue
        if key.signer_id != app.signer_id or key.allowed_network_id != env.runtime_network_id:
            last_err = f"Key signer/network mismatch for {app.key_id}"
            continue
        if env.key_epoch < key.valid_from_epoch or (key.valid_until_epoch != 0 and env.key_epoch > key.valid_until_epoch):
            last_err = f"Key epoch out of range for {app.key_id}"
            continue
        if key.allowed_operations and env.operation not in key.allowed_operations:
            last_err = f"Key not authorized for operation {env.operation}"
            continue
        if key.algorithm != app.algorithm:
            last_err = "Algorithm mismatch against trusted key registry"
            continue

        verified, cap_ok, detail = verify_signature_backend(key.algorithm, key.public_key_hex, msg, app.signature_hex)
        if not cap_ok:
            return reject(detail, cap_supported=False, distinct_count=len(distinct_signers))
        if not verified:
            last_err = detail
            continue

        distinct_signers.add(key.signer_id)
        if key.role == KeyRoleEnum.OPERATOR:
            operator_ok = True
        if key.role == KeyRoleEnum.SYSTEM:
            system_ok = True

    if len(distinct_signers) < st.min_quorum_threshold:
        return reject(
            f"Insufficient distinct verified signers ({len(distinct_signers)}/{st.min_quorum_threshold})"
            + (f": {last_err}" if last_err else ""),
            distinct_count=len(distinct_signers),
        )
    if st.require_operator_signature and not operator_ok:
        return reject("Required operator cryptographic approval missing", distinct_count=len(distinct_signers))
    if st.require_system_signature and not system_ok:
        return reject("Required system cryptographic approval missing", distinct_count=len(distinct_signers))

    if posture.risk_score > st.max_allowable_posture_score:
        return reject("Authoritative posture risk score exceeds threshold", distinct_count=len(distinct_signers))
    if posture.temporal_coherence_index < st.min_temporal_coherence:
        return reject("Authoritative temporal coherence below threshold", distinct_count=len(distinct_signers))

    st.seen_nonces.add(nonce_key)
    return ContextBoundAuthorizeResponse(
        approved=True,
        qualified_authorization=False,
        advisory_only=True,
        model_authorization_passed=True,
        capability_supported=True,
        caller_proof_assertion_ignored=True,
        proof_verified=False,
        distinct_verified_signers=len(distinct_signers),
        authoritative_posture_score=posture.risk_score,
        authoritative_temporal_coherence=posture.temporal_coherence_index,
        envelope_digest=expected_digest,
        policy_digest=policy_digest,
        active_epoch=st.active_epoch,
        rejection_reason=None,
    )
