"""Dual-profile cryptography (Ed25519 + pure FIPS-204 ML-DSA-65) and salted commitments."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import time
from typing import Any, Iterable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa

from ailee_interop.cbor import WireParseError, decode_cbor, encode_cbor

ED_ALG = -19
PQ_ALG = -49
ED25519_PUB_BYTES = 32
ED25519_SIG_BYTES = 64
MLDSA65_PUB_BYTES = 1952
MLDSA65_SIG_BYTES = 3309

AILEE_HYBRID_PROFILE = "AILEE_ED25519_AND_MLDSA65_V1"
PROFILE_AILEE_COSE = "ailee-hybrid-ed25519-mldsa65-v1"
PROFILE_VCP_NATIVE = "ambient-vcp-v4-hybrid-auth"
VCP_SIG_DOMAIN = b"AMBIENT-VCP-V4-SIG-ENVELOPE-V1"
VCP_ALG_ID = "hybrid_ed25519_ml_dsa65"
VCP_ALG_TAG = b"hybrid_ed25519_mldsa65"
VCP_CTX = b"ambient-vcp-v4-hybrid-auth"

COMMIT_DOMAIN = b"ailee-42e-commit-v1\x00"
VERTEX_DOMAIN = b"ailee-42e-vertex-v1\x00"


def sha256_bytes(data: bytes) -> bytes:
    """Return raw 32-byte SHA-256 digest."""
    return hashlib.sha256(data).digest()


def sha256_hex(data: bytes) -> str:
    """Return lowercase 64-char SHA-256 hex digest."""
    return hashlib.sha256(data).hexdigest()


def raw_json(obj: Any) -> bytes:
    """Serialize canonical JSON (sorted keys, compact separators, LF-terminated)."""
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")


def decode_hex(s: str, *, expected_bytes: int | None = None, limit: int = 1_048_576) -> bytes:
    """Validate and decode lowercase/uppercase even-length hex strings."""
    if type(s) is not str or len(s) > limit or re.fullmatch(r"(?:[0-9a-fA-F]{2})*", s) is None:
        raise ValueError("invalid hex encoding")
    out = bytes.fromhex(s)
    if expected_bytes is not None and len(out) != expected_bytes:
        raise ValueError(f"expected {expected_bytes} bytes, got {len(out)}")
    return out


def cose_key_thumbprint(alg: int, pub_raw: bytes) -> bytes:
    """Compute RFC 9679 / Phase 40J COSE_Key SHA-256 thumbprint."""
    if alg == ED_ALG:
        if len(pub_raw) != ED25519_PUB_BYTES:
            raise ValueError("Ed25519 raw public key must be 32 bytes")
        return sha256_bytes(encode_cbor({1: 1, -1: 6, -2: pub_raw}))
    if alg == PQ_ALG:
        if len(pub_raw) != MLDSA65_PUB_BYTES:
            raise ValueError("ML-DSA-65 raw public key must be 1952 bytes")
        return sha256_bytes(encode_cbor({1: 7, 3: PQ_ALG, -1: pub_raw}))
    raise ValueError(f"unsupported COSE alg {alg}")


def cose_key_bytes(alg: int, pub_raw: bytes) -> bytes:
    """Encode public key as canonical CBOR COSE_Key with embedded thumbprint kid."""
    kid = cose_key_thumbprint(alg, pub_raw)
    if alg == ED_ALG:
        return encode_cbor({1: 1, 2: kid, 3: ED_ALG, -1: 6, -2: pub_raw})
    if alg == PQ_ALG:
        return encode_cbor({1: 7, 2: kid, 3: PQ_ALG, -1: pub_raw})
    raise ValueError(f"unsupported COSE alg {alg}")


def inspect_cose_key(raw_key: bytes, alg: int) -> tuple[bytes, bytes]:
    """Validate canonical CBOR COSE_Key structure and return (raw_pub, kid)."""
    k = decode_cbor(raw_key, allow_tag18=False)
    if type(k) is not dict:
        raise ValueError("COSE_Key must decode to CBOR map")
    pub = k.get(-2) if alg == ED_ALG else k.get(-1)
    expected_len = ED25519_PUB_BYTES if alg == ED_ALG else MLDSA65_PUB_BYTES
    if type(pub) is not bytes or len(pub) != expected_len:
        raise ValueError("COSE_Key raw public key length mismatch")
    kid = cose_key_thumbprint(alg, pub)
    if cose_key_bytes(alg, pub) != raw_key:
        raise ValueError("COSE_Key profile/algorithm/kid mismatch")
    return pub, kid


def cose_pair_digest_hex(pair_bytes: list[bytes] | tuple[bytes, bytes]) -> str:
    """Compute length-prefixed pair digest: SHA-256('ailee-vcp-cose-pair-v1\\0' || u32be(|ed|) || ed || u32be(|pq|) || pq)."""
    if len(pair_bytes) != 2:
        raise ValueError("expected 2-element COSE pair")
    ed_bytes, pq_bytes = pair_bytes
    if type(ed_bytes) is not bytes or type(pq_bytes) is not bytes:
        raise ValueError("COSE pair elements must be bytes")
    return sha256_hex(
        b"ailee-vcp-cose-pair-v1\x00"
        + struct.pack(">I", len(ed_bytes))
        + ed_bytes
        + struct.pack(">I", len(pq_bytes))
        + pq_bytes
    )


@dataclass(frozen=True)
class RoleKeyPair:
    """Isolated classical Ed25519 + post-quantum pure ML-DSA-65 role keypair."""

    role: str
    ed_private: ed25519.Ed25519PrivateKey
    pq_private: mldsa.MLDSA65PrivateKey
    ed_pub_raw: bytes
    pq_pub_raw: bytes
    pq_seed: bytes | None = None

    @property
    def ed_kid(self) -> bytes:
        return cose_key_thumbprint(ED_ALG, self.ed_pub_raw)

    @property
    def pq_kid(self) -> bytes:
        return cose_key_thumbprint(PQ_ALG, self.pq_pub_raw)

    def public_metadata(self) -> dict[str, str]:
        """Return public-only key fingerprints and COSE_Key encodings."""
        ed_cose = cose_key_bytes(ED_ALG, self.ed_pub_raw)
        pq_cose = cose_key_bytes(PQ_ALG, self.pq_pub_raw)
        return {
            "role": self.role,
            "ed_raw_hex": self.ed_pub_raw.hex(),
            "pq_raw_hex": self.pq_pub_raw.hex(),
            "pq_raw_sha256": sha256_hex(self.pq_pub_raw),
            "ed": ed_cose.hex(),
            "pq": pq_cose.hex(),
            "ed_kid_hex": self.ed_kid.hex(),
            "pq_kid_hex": self.pq_kid.hex(),
            "thumbprint": sha256_hex(encode_cbor([self.ed_kid, self.pq_kid])),
        }

    def to_secret_json_obj(self) -> dict[str, Any]:
        """Serialize private key material for restricted local storage (mode 0600)."""
        ed_pkcs8 = self.ed_private.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        out: dict[str, Any] = {
            "role": self.role,
            "ed_pkcs8_hex": ed_pkcs8.hex(),
            "ed_raw_hex": self.ed_pub_raw.hex(),
            "pq_raw_hex": self.pq_pub_raw.hex(),
        }
        if self.pq_seed is not None:
            out["pq_seed_hex"] = self.pq_seed.hex()
        else:
            out["pq_pkcs8_hex"] = self.pq_private.private_bytes(
                serialization.Encoding.DER,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ).hex()
        return out


def generate_role_keys(role: str, *, deterministic_label: str | None = None) -> RoleKeyPair:
    """Generate independent Ed25519 + ML-DSA-65 role keys (CSPRNG by default)."""
    if deterministic_label is None:
        ed_priv = ed25519.Ed25519PrivateKey.generate()
        pq_seed = os.urandom(32)
    else:
        ed_seed = sha256_bytes(f"AILEE-INTEROP-ED:{deterministic_label}".encode("utf-8"))
        ed_priv = ed25519.Ed25519PrivateKey.from_private_bytes(ed_seed)
        pq_seed = sha256_bytes(f"AILEE-INTEROP-PQ:{deterministic_label}".encode("utf-8"))
    if ed_priv.private_bytes_raw() == pq_seed:
        raise ValueError("Ed25519 and ML-DSA-65 seeds collided")
    pq_priv = mldsa.MLDSA65PrivateKey.from_seed_bytes(pq_seed)
    return RoleKeyPair(
        role=role,
        ed_private=ed_priv,
        pq_private=pq_priv,
        ed_pub_raw=ed_priv.public_key().public_bytes_raw(),
        pq_pub_raw=pq_priv.public_key().public_bytes_raw(),
        pq_seed=pq_seed,
    )


def load_role_keys(path: str | Path, *, role: str = "operator") -> RoleKeyPair:
    """Load private role keys from JSON file (supports SDK and Phase 42 key JSON formats)."""
    data = json.loads(Path(path).read_bytes())
    ed_priv = serialization.load_der_private_key(bytes.fromhex(data["ed_pkcs8_hex"]), password=None)
    if not isinstance(ed_priv, ed25519.Ed25519PrivateKey):
        raise ValueError("expected Ed25519 PKCS8 private key")
    pq_seed: bytes | None = None
    if "pq_seed_hex" in data:
        pq_seed = decode_hex(data["pq_seed_hex"], expected_bytes=32)
        pq_priv = mldsa.MLDSA65PrivateKey.from_seed_bytes(pq_seed)
    elif "pq_pkcs8_hex" in data:
        loaded = serialization.load_der_private_key(bytes.fromhex(data["pq_pkcs8_hex"]), password=None)
        if not isinstance(loaded, mldsa.MLDSA65PrivateKey):
            raise ValueError("expected ML-DSA-65 PKCS8 private key")
        pq_priv = loaded
    else:
        raise ValueError("role key file missing pq_seed_hex or pq_pkcs8_hex")
    return RoleKeyPair(
        role=data.get("role", role),
        ed_private=ed_priv,
        pq_private=pq_priv,
        ed_pub_raw=ed_priv.public_key().public_bytes_raw(),
        pq_pub_raw=pq_priv.public_key().public_bytes_raw(),
        pq_seed=pq_seed,
    )


def save_role_keys(path: str | Path, kp: RoleKeyPair) -> None:
    """Persist role private keys atomically with 0600 permissions."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f".tmp-{target.name}.{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, raw_json(kp.to_secret_json_obj()))
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, target)


def ailee_pair_id(
    *,
    ed_pub: bytes,
    pq_pub: bytes,
    epoch: int,
    kind: str,
    payload_bytes: bytes,
) -> str:
    """Compute canonical AILEE pair identifier binding both thumbprints, epoch, kind, and payload hash."""
    return sha256_hex(
        raw_json({
            "epoch": int(epoch),
            "ed_kid": cose_key_thumbprint(ED_ALG, ed_pub).hex(),
            "kind": kind,
            "payload_sha256": sha256_hex(payload_bytes),
            "pq_kid": cose_key_thumbprint(PQ_ALG, pq_pub).hex(),
            "profile": AILEE_HYBRID_PROFILE,
        })
    )


def build_ailee_cose_protected_header(
    *,
    alg: int,
    ed_pub: bytes,
    pq_pub: bytes,
    role_name: str,
    epoch: int,
    kind: str,
    payload_bytes: bytes,
    content_type: str | None = "application/cbor",
    extra_headers: list[tuple[int | str, Any]] | None = None,
) -> dict[int | str, Any]:
    """Construct exact COSE protected header map matching Phase 40J/42A-42F."""
    kid = cose_key_thumbprint(alg, ed_pub if alg == ED_ALG else pq_pub)
    comp_kid = cose_key_thumbprint(PQ_ALG, pq_pub) if alg == ED_ALG else cose_key_thumbprint(ED_ALG, ed_pub)
    extra = list(extra_headers or [])
    critical = [
        "ailee-hybrid-profile",
        "ailee-pair-id",
        "ailee-companion-kid",
        "ailee-epoch",
        *[k for k, _ in extra if isinstance(k, str)],
    ]
    ph: dict[int | str, Any] = {
        1: alg,
        2: critical,
        4: kid,
        15: {1: f"urn:ailee:40j:{role_name}", 2: f"urn:ailee:40j:{kind}"},
        "ailee-hybrid-profile": AILEE_HYBRID_PROFILE,
        "ailee-pair-id": ailee_pair_id(
            ed_pub=ed_pub,
            pq_pub=pq_pub,
            epoch=epoch,
            kind=kind,
            payload_bytes=payload_bytes,
        ),
        "ailee-companion-kid": comp_kid,
        "ailee-epoch": int(epoch),
    }
    if content_type is not None:
        ph[3] = content_type
    for k, v in extra:
        ph[k] = v
    return ph


def sign_ailee_cose_pair(
    role_kp: RoleKeyPair,
    payload_bytes: bytes,
    epoch: int,
    kind: str,
    *,
    role_name: str = "issuer",
    content_type: str | None = "application/cbor",
    extra_headers: list[tuple[int | str, Any]] | None = None,
    unprotected: dict[int | str, Any] | None = None,
    detached: bool = False,
    detached_context_payload: bytes | None = None,
    pq_context: bytes = b"",
) -> list[bytes]:
    """Sign payload_bytes (or detached digest) with paired Ed25519 + pure ML-DSA-65 COSE_Sign1."""
    uh = unprotected if unprotected is not None else {}
    ctx_payload = detached_context_payload if detached_context_payload is not None else payload_bytes
    pair_out: list[bytes] = []
    for alg in (ED_ALG, PQ_ALG):
        ph_map = build_ailee_cose_protected_header(
            alg=alg,
            ed_pub=role_kp.ed_pub_raw,
            pq_pub=role_kp.pq_pub_raw,
            role_name=role_name,
            epoch=epoch,
            kind=kind,
            payload_bytes=ctx_payload,
            content_type=content_type,
            extra_headers=extra_headers,
        )
        ph_bytes = encode_cbor(ph_map)
        preimage = encode_cbor(["Signature1", ph_bytes, b"", payload_bytes])
        if alg == ED_ALG:
            sig = role_kp.ed_private.sign(preimage)
        else:
            sig = role_kp.pq_private.sign(preimage, context=pq_context)
        wire_payload = None if detached else payload_bytes
        pair_out.append(encode_cbor((18, [ph_bytes, uh, wire_payload, sig])))
    return pair_out


def verify_ailee_cose_single(
    raw_cose: bytes,
    ed_pub: bytes,
    pq_pub: bytes,
    *,
    role_name: str,
    epoch: int,
    kind: str,
    content_type: str | None = "application/cbor",
    extra_headers: list[tuple[int | str, Any]] | None = None,
    detached: bool = False,
    detached_payload: bytes | None = None,
    detached_context_payload: bytes | None = None,
    pq_context: bytes = b"",
) -> dict[str, Any]:
    """Strictly verify a single COSE_Sign1 envelope under the AILEE hybrid profile."""
    if len(ed_pub) != ED25519_PUB_BYTES or len(pq_pub) != MLDSA65_PUB_BYTES:
        raise ValueError("invalid raw public key length")
    t = decode_cbor(raw_cose, allow_tag18=True)
    if type(t) is not tuple or len(t) != 2 or t[0] != 18 or type(t[1]) is not list or len(t[1]) != 4:
        raise ValueError("COSE_Sign1 must be CBOR tag 18 4-element array")
    ph, uh, payload, sig = t[1]
    if type(ph) is not bytes or type(uh) is not dict or type(sig) is not bytes:
        raise ValueError("invalid COSE_Sign1 field types")
    if detached:
        if payload is not None or detached_payload is None:
            raise ValueError("detached COSE_Sign1 requires null wire payload and explicit detached_payload")
        signed_payload = detached_payload
    else:
        if type(payload) is not bytes:
            raise ValueError("non-detached COSE_Sign1 requires byte-string payload")
        signed_payload = payload

    ph_map = decode_cbor(ph, allow_tag18=False)
    if type(ph_map) is not dict:
        raise ValueError("COSE protected headers must be CBOR map")
    alg = ph_map.get(1)
    if alg not in (ED_ALG, PQ_ALG):
        raise ValueError(f"unsupported COSE algorithm {alg}")

    ctx_payload = detached_context_payload if detached_context_payload is not None else signed_payload
    exp_ph = build_ailee_cose_protected_header(
        alg=alg,
        ed_pub=ed_pub,
        pq_pub=pq_pub,
        role_name=role_name,
        epoch=epoch,
        kind=kind,
        payload_bytes=ctx_payload,
        content_type=content_type,
        extra_headers=extra_headers,
    )
    if ph != encode_cbor(exp_ph):
        raise ValueError("COSE protected headers mismatch")

    preimage = encode_cbor(["Signature1", ph, b"", signed_payload])
    if alg == ED_ALG:
        if len(sig) != ED25519_SIG_BYTES:
            raise ValueError("Ed25519 signature must be 64 bytes")
        ed25519.Ed25519PublicKey.from_public_bytes(ed_pub).verify(sig, preimage)
    else:
        if len(sig) != MLDSA65_SIG_BYTES:
            raise ValueError("ML-DSA-65 signature must be 3309 bytes")
        mldsa.MLDSA65PublicKey.from_public_bytes(pq_pub).verify(sig, preimage, context=pq_context)
    return {"alg": alg, "uh": uh, "payload": signed_payload}


def verify_ailee_cose_pair(
    pair_raw: list[bytes],
    ed_pub: bytes,
    pq_pub: bytes,
    payload_bytes: bytes,
    *,
    role_name: str,
    epoch: int,
    kind: str,
    content_type: str | None = "application/cbor",
    require_empty_uh: bool = True,
    pq_context: bytes = b"",
) -> bool:
    """Conjunctively verify an ordered [Ed25519, ML-DSA-65] COSE_Sign1 pair."""
    try:
        if type(pair_raw) is not list or len(pair_raw) != 2:
            return False
        if not all(type(x) is bytes and len(x) > 0 for x in pair_raw):
            return False
        r0 = verify_ailee_cose_single(
            pair_raw[0],
            ed_pub,
            pq_pub,
            role_name=role_name,
            epoch=epoch,
            kind=kind,
            content_type=content_type,
            pq_context=pq_context,
        )
        r1 = verify_ailee_cose_single(
            pair_raw[1],
            ed_pub,
            pq_pub,
            role_name=role_name,
            epoch=epoch,
            kind=kind,
            content_type=content_type,
            pq_context=pq_context,
        )
        if r0["alg"] != ED_ALG or r1["alg"] != PQ_ALG:
            return False
        if r0["payload"] != payload_bytes or r1["payload"] != payload_bytes:
            return False
        if require_empty_uh and (r0["uh"] != {} or r1["uh"] != {}):
            return False
        return True
    except (ValueError, TypeError, KeyError, WireParseError, InvalidSignature):
        return False


def _lp_le(b: bytes) -> bytes:
    return len(b).to_bytes(4, "little") + b


def vcp_signature_preimage(
    *,
    algorithm_tag: bytes,
    signer_key_id: str,
    epoch: int,
    nonce: str,
    expires_at: int,
    payload_cbor: bytes,
) -> bytes:
    """Build length-prefixed canonical preimage matching Ambient-AI-VCP-System hybrid_auth.rs."""
    return b"".join([
        _lp_le(VCP_SIG_DOMAIN),
        _lp_le(algorithm_tag),
        _lp_le(signer_key_id.encode("utf-8")),
        int(epoch).to_bytes(8, "little"),
        _lp_le(nonce.encode("utf-8")),
        int(expires_at).to_bytes(8, "little"),
        _lp_le(payload_cbor),
    ])


def sign_vcp_hybrid_bundle(
    role_kp: RoleKeyPair,
    payload_cbor: bytes,
    epoch: int,
    nonce: str,
    *,
    signer_key_id: str = "vcp-executor",
    expires_at: int = 4102444800,
    pq_context: bytes = VCP_CTX,
) -> dict[str, Any]:
    """Sign canonical CBOR payload under Ambient VCP HybridSignatureBundle (ctx='ambient-vcp-v4-hybrid-auth')."""
    if not nonce:
        raise ValueError("VCP bundle nonce must be non-empty")
    preimage = vcp_signature_preimage(
        algorithm_tag=VCP_ALG_TAG,
        signer_key_id=signer_key_id,
        epoch=epoch,
        nonce=nonce,
        expires_at=expires_at,
        payload_cbor=payload_cbor,
    )
    ed_sig = role_kp.ed_private.sign(preimage)
    pq_sig = role_kp.pq_private.sign(preimage, context=pq_context)
    return {
        "algorithm": VCP_ALG_ID,
        "signer_key_id": signer_key_id,
        "epoch": int(epoch),
        "nonce": nonce,
        "expires_at": int(expires_at),
        "ed25519_sig": ed_sig,
        "mldsa65_sig": pq_sig,
    }


def _extract_vcp_sig_bytes(bundle: dict[str, Any], raw_key: str, hex_key: str, expected_len: int) -> bytes:
    if raw_key in bundle and type(bundle[raw_key]) is bytes:
        sig = bundle[raw_key]
    elif hex_key in bundle and type(bundle[hex_key]) is str:
        sig = decode_hex(bundle[hex_key], expected_bytes=expected_len)
    elif raw_key in bundle and isinstance(bundle[raw_key], list):
        sig = bytes(bundle[raw_key])
    else:
        raise ValueError(f"missing {raw_key}/{hex_key}")
    if len(sig) != expected_len:
        raise ValueError(f"{raw_key} length {len(sig)} != {expected_len}")
    return sig


def verify_vcp_hybrid_bundle(
    bundle: dict[str, Any],
    payload_cbor: bytes,
    ed_pub: bytes,
    pq_pub: bytes,
    expected_epoch: int,
    *,
    signer_key_id: str | None = "vcp-executor",
    now: int | None = None,
    pq_context: bytes = VCP_CTX,
) -> bool:
    """Conjunctively verify Ambient VCP HybridSignatureBundle (rejects downgrade and wrong FIPS-204 ctx)."""
    try:
        if type(bundle) is not dict:
            return False
        if len(ed_pub) != ED25519_PUB_BYTES or len(pq_pub) != MLDSA65_PUB_BYTES:
            return False
        if bundle.get("algorithm") != VCP_ALG_ID:
            return False
        if signer_key_id is not None and bundle.get("signer_key_id") != signer_key_id:
            return False
        if type(bundle.get("signer_key_id")) is not str or not bundle["signer_key_id"]:
            return False
        if type(bundle.get("nonce")) is not str or not bundle["nonce"]:
            return False
        if int(bundle.get("epoch", -1)) != int(expected_epoch):
            return False
        expires_at = int(bundle.get("expires_at", 0))
        check_now = int(time.time()) if now is None else int(now)
        if expires_at <= 0 or check_now >= expires_at:
            return False

        ed_sig = _extract_vcp_sig_bytes(bundle, "ed25519_sig", "ed25519_sig_hex", ED25519_SIG_BYTES)
        pq_sig = _extract_vcp_sig_bytes(bundle, "mldsa65_sig", "mldsa65_sig_hex", MLDSA65_SIG_BYTES)

        preimage = vcp_signature_preimage(
            algorithm_tag=VCP_ALG_TAG,
            signer_key_id=bundle["signer_key_id"],
            epoch=int(bundle["epoch"]),
            nonce=bundle["nonce"],
            expires_at=expires_at,
            payload_cbor=payload_cbor,
        )
        ed25519.Ed25519PublicKey.from_public_bytes(ed_pub).verify(ed_sig, preimage)
        mldsa.MLDSA65PublicKey.from_public_bytes(pq_pub).verify(pq_sig, preimage, context=pq_context)
        return True
    except (ValueError, TypeError, KeyError, OverflowError, InvalidSignature):
        return False


def assert_raw_keys_distinct(roles: Iterable[dict[str, Any]]) -> bool:
    """Validate 32B Ed25519 / 1952B ML-DSA-65 decoded key lengths and pairwise distinctness across roles."""
    seen_ed: set[bytes] = set()
    seen_pq: set[bytes] = set()
    seen_spki: set[str] = set()
    for role in roles:
        ed_hex = role.get("ed25519_pub_hex") or role.get("ed_raw_hex")
        pq_hex = role.get("mldsa65_pub_hex") or role.get("pq_raw_hex")
        if ed_hex is not None:
            ed_raw = decode_hex(ed_hex, expected_bytes=ED25519_PUB_BYTES)
            if ed_raw in seen_ed:
                raise ValueError("ERR_RAW_KEY_ROLE_COLLISION: duplicate Ed25519 public key across roles")
            seen_ed.add(ed_raw)
        if pq_hex is not None:
            pq_raw = decode_hex(pq_hex, expected_bytes=MLDSA65_PUB_BYTES)
            if pq_raw in seen_pq:
                raise ValueError("ERR_RAW_KEY_ROLE_COLLISION: duplicate ML-DSA-65 public key across roles")
            seen_pq.add(pq_raw)
        spki_hex = role.get("tls_spki_sha256")
        if spki_hex is not None:
            decode_hex(spki_hex, expected_bytes=32)
            if spki_hex in seen_spki:
                raise ValueError("ERR_TLS_SPKI_COLLISION: duplicate TLS SPKI SHA-256 across roles")
            seen_spki.add(spki_hex)
    return True


def generate_salt_32b() -> bytes:
    """Draw 32 fresh CSPRNG bytes for public-graph commitments."""
    return os.urandom(32)


def compute_field_commitment(field_tag: str, salt_32b: bytes, value_obj: Any) -> str:
    """Compute SHA-256('ailee-42e-commit-v1\\0' || field_tag || salt_32B || cbor(value))."""
    if type(salt_32b) is not bytes or len(salt_32b) != 32:
        raise ValueError("commitment salt must be exactly 32 bytes")
    preimage = COMMIT_DOMAIN + field_tag.encode("utf-8") + salt_32b + encode_cbor(value_obj)
    return sha256_hex(preimage)


def compute_public_event_id(
    salt_vertex_32b: bytes,
    commit_grant_ref: str,
    commit_workload_spec: str,
    commit_io_pair: str,
) -> str:
    """Compute SHA-256('ailee-42e-vertex-v1\\0' || salt_vertex_32B || cbor([c_grant, c_spec, c_io]))."""
    if type(salt_vertex_32b) is not bytes or len(salt_vertex_32b) != 32:
        raise ValueError("vertex salt must be exactly 32 bytes")
    tuple_cbor = encode_cbor([commit_grant_ref, commit_workload_spec, commit_io_pair])
    return sha256_hex(VERTEX_DOMAIN + salt_vertex_32b + tuple_cbor)
