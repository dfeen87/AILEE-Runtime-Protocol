"""Unit and negative tests for dual-profile Ed25519 + ML-DSA-65 crypto and commitments."""
from __future__ import annotations

import pytest

from ailee_interop.cbor import encode_cbor
from ailee_interop.crypto import (
    ED25519_PUB_BYTES,
    MLDSA65_PUB_BYTES,
    VCP_CTX,
    assert_raw_keys_distinct,
    compute_field_commitment,
    compute_public_event_id,
    cose_pair_digest_hex,
    generate_role_keys,
    generate_salt_32b,
    inspect_cose_key,
    sign_ailee_cose_pair,
    sign_vcp_hybrid_bundle,
    verify_ailee_cose_pair,
    verify_vcp_hybrid_bundle,
)


def test_ailee_cose_and_vcp_hybrid_context_isolation() -> None:
    issuer = generate_role_keys("issuer")
    executor = generate_role_keys("executor")
    assert len(issuer.ed_pub_raw) == ED25519_PUB_BYTES
    assert len(issuer.pq_pub_raw) == MLDSA65_PUB_BYTES
    assert_raw_keys_distinct([
        {"ed25519_pub_hex": issuer.ed_pub_raw.hex(), "mldsa65_pub_hex": issuer.pq_pub_raw.hex()},
        {"ed25519_pub_hex": executor.ed_pub_raw.hex(), "mldsa65_pub_hex": executor.pq_pub_raw.hex()},
    ])

    meta = issuer.public_metadata()
    ed_pub, _ = inspect_cose_key(bytes.fromhex(meta["ed"]), -19)
    pq_pub, _ = inspect_cose_key(bytes.fromhex(meta["pq"]), -49)
    assert ed_pub == issuer.ed_pub_raw and pq_pub == issuer.pq_pub_raw

    payload = encode_cbor({"hello": "world", "epoch": 1})
    pair = sign_ailee_cose_pair(issuer, payload, 1, "ailee-42b-dispatch-v1")
    assert verify_ailee_cose_pair(pair, issuer.ed_pub_raw, issuer.pq_pub_raw, payload, role_name="issuer", epoch=1, kind="ailee-42b-dispatch-v1")
    # Wrong FIPS-204 context must fail
    assert not verify_ailee_cose_pair(pair, issuer.ed_pub_raw, issuer.pq_pub_raw, payload, role_name="issuer", epoch=1, kind="ailee-42b-dispatch-v1", pq_context=VCP_CTX)
    # Stripped ML-DSA-65 must fail
    assert not verify_ailee_cose_pair([pair[0]], issuer.ed_pub_raw, issuer.pq_pub_raw, payload, role_name="issuer", epoch=1, kind="ailee-42b-dispatch-v1")
    # HashML-DSA (pre-hashed SHA-256 DigestInfo signed instead of pure FIPS 204 ML-DSA-65) must fail
    from cryptography.hazmat.primitives import hashes
    import hashlib
    ph_digest = hashlib.sha256(payload).digest()
    sha256_oid_der = bytes.fromhex("3031300d060960864801650304020105000420") + ph_digest
    hashml_cose = sign_ailee_cose_pair(issuer, sha256_oid_der, 1, "ailee-42b-dispatch-v1")
    assert not verify_ailee_cose_pair([pair[0], hashml_cose[1]], issuer.ed_pub_raw, issuer.pq_pub_raw, payload, role_name="issuer", epoch=1, kind="ailee-42b-dispatch-v1")
    # 1-byte payload tamper must fail
    tampered = bytearray(payload)
    tampered[-1] ^= 0x01
    assert not verify_ailee_cose_pair(pair, issuer.ed_pub_raw, issuer.pq_pub_raw, bytes(tampered), role_name="issuer", epoch=1, kind="ailee-42b-dispatch-v1")

    # VCP hybrid bundle uses ctx = ambient-vcp-v4-hybrid-auth
    bundle = sign_vcp_hybrid_bundle(executor, payload, 1, "nonce-1")
    assert verify_vcp_hybrid_bundle(bundle, payload, executor.ed_pub_raw, executor.pq_pub_raw, 1)
    assert not verify_vcp_hybrid_bundle(bundle, payload, executor.ed_pub_raw, executor.pq_pub_raw, 1, pq_context=b"")
    assert len(cose_pair_digest_hex(pair)) == 64


def test_raw_key_collision_and_salted_commitments() -> None:
    r1 = generate_role_keys("r1")
    r2 = generate_role_keys("r2")
    with pytest.raises(ValueError, match="ERR_RAW_KEY_ROLE_COLLISION"):
        assert_raw_keys_distinct([
            {"ed25519_pub_hex": r1.ed_pub_raw.hex(), "mldsa65_pub_hex": r1.pq_pub_raw.hex()},
            {"ed25519_pub_hex": r1.ed_pub_raw.hex(), "mldsa65_pub_hex": r2.pq_pub_raw.hex()},
        ])
    with pytest.raises(ValueError, match="ERR_RAW_KEY_ROLE_COLLISION"):
        assert_raw_keys_distinct([
            {"ed25519_pub_hex": r1.ed_pub_raw.hex(), "mldsa65_pub_hex": r1.pq_pub_raw.hex()},
            {"ed25519_pub_hex": r2.ed_pub_raw.hex(), "mldsa65_pub_hex": r1.pq_pub_raw.hex()},
        ])

    s1 = generate_salt_32b()
    s2 = generate_salt_32b()
    assert len(s1) == 32 and s1 != s2
    c1 = compute_field_commitment("workload_spec", s1, ["mod", 100, 4096])
    c2 = compute_field_commitment("workload_spec", s2, ["mod", 100, 4096])
    assert c1 != c2
    v1 = compute_public_event_id(generate_salt_32b(), "a" * 64, c1, "b" * 64)
    v2 = compute_public_event_id(generate_salt_32b(), "a" * 64, c2, "b" * 64)
    assert v1 != v2
