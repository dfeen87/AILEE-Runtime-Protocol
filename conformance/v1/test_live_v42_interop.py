"""Live cross-codebase mTLS 1.3 interop test: standalone ailee-interop SDK <-> Phase 42A & 42B reference peers & Rust binaries."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import selectors
import struct
import subprocess
import sys
import tempfile

import pytest

from ailee_interop.cbor import MAX_CBOR_DEPTH, MAX_FRAME_BYTES, decode_cbor, encode_cbor, frame_encode
from ailee_interop.crypto import (
    PROFILE_AILEE_COSE,
    VCP_CTX,
    RoleKeyPair,
    cose_pair_digest_hex,
    sha256_hex,
    sign_ailee_cose_pair,
    sign_vcp_hybrid_bundle,
    verify_ailee_cose_pair,
    verify_vcp_hybrid_bundle,
)
from ailee_interop.idempotency import (
    build_canonical_request,
    evaluate_four_axes,
    idempotency_key_hex,
    slot_key_hex,
    validate_idempotency_conflict_reject,
)
from ailee_interop.transport import (
    PROTOCOL_VERSION_42A,
    PROTOCOL_VERSION_42B,
    WIRE_SCHEMA,
    connect_mtls,
    read_wire_frame,
    write_wire_frame,
)
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa

REPO_ROOT = Path(__file__).resolve().parents[2]
PHASE42A_DIR = REPO_ROOT / "live-observer" / "research" / "phase42a"
PHASE42B_DIR = REPO_ROOT / "live-observer" / "research" / "phase42b"


def _read_startup_json(proc: subprocess.Popen, label: str) -> dict:
    with selectors.DefaultSelector() as sel:
        assert proc.stdout is not None
        sel.register(proc.stdout, selectors.EVENT_READ)
        if not sel.select(timeout=20):
            raise TimeoutError(f"{label} startup timeout")
        line = proc.stdout.readline()
    if not line:
        err = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
        raise RuntimeError(f"{label} exited early: {err}")
    return json.loads(line)


def _stop_proc(proc: subprocess.Popen) -> None:
    if proc.poll() is None:
        proc.terminate()
    try:
        proc.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate(timeout=5)


def _require_42a_env() -> None:
    for var in ("AILEE_MLDSA_BIN", "AILEE_41D_AUTH"):
        val = os.environ.get(var, "")
        if not val or not Path(val).is_file():
            pytest.fail(f"Missing required live interop binary {var}={val!r}; fail-closed (no skip)")


def _require_42b_env() -> None:
    for var in ("AILEE_MLDSA_BIN", "AILEE_41D_AUTH", "AILEE_41D_WORKER"):
        val = os.environ.get(var, "")
        if not val or not Path(val).is_file():
            pytest.fail(f"Missing required live interop binary {var}={val!r}; fail-closed (no skip)")
    lib_dir = os.environ.get("AILEE_41D_WASMEDGE_LIB", "")
    if not lib_dir or not Path(lib_dir).is_dir():
        pytest.fail(f"Missing required WasmEdge lib dir AILEE_41D_WASMEDGE_LIB={lib_dir!r}; fail-closed (no skip)")


def _load_42a_key_as_sdk(keydir: Path) -> RoleKeyPair:
    """Hydrate Phase 42A issuer key JSON into ailee_interop RoleKeyPair without importing phase42a code."""
    from cryptography.hazmat.primitives import serialization

    saved = json.loads((keydir / "issuer.json").read_bytes())
    ed_priv = serialization.load_der_private_key(bytes.fromhex(saved["ed_pkcs8_hex"]), password=None)
    assert isinstance(ed_priv, ed25519.Ed25519PrivateKey)
    pq_seed = bytes.fromhex(saved["pq_seed_hex"])
    pq_priv = mldsa.MLDSA65PrivateKey.from_seed_bytes(pq_seed)
    return RoleKeyPair(
        role="issuer",
        ed_private=ed_priv,
        pq_private=pq_priv,
        ed_pub_raw=ed_priv.public_key().public_bytes_raw(),
        pq_pub_raw=pq_priv.public_key().public_bytes_raw(),
        pq_seed=pq_seed,
    )


def _assert_bidirectional_rust_python_mldsa65(pq_bin: str, auth_bin: str) -> None:
    """Directly verify Python cryptography <-> Rust fips204 & Ambient VCP bidirectional signatures and HashML-DSA reject."""
    seed = bytes(range(32))
    rand = bytes(range(32, 64))
    kp_pq = mldsa.MLDSA65PrivateKey.from_seed_bytes(seed)
    kp_ed = ed25519.Ed25519PrivateKey.generate()
    kp = RoleKeyPair("cross", kp_ed, kp_pq, kp_ed.public_key().public_bytes_raw(), kp_pq.public_key().public_bytes_raw(), seed)
    msg_cbor = encode_cbor({"cross_check": True, "epoch": 1})

    # 1. Python signs AILEE COSE pair (ctx="") -> extract ML-DSA-65 Sig_structure + sig -> Rust fips204 verifies VALID (ctx=""), INVALID (ctx=VCP_CTX)
    pair = sign_ailee_cose_pair(kp, msg_cbor, 1, "ailee-42b-dispatch-v1")
    _, pq_arr = decode_cbor(pair[1], allow_tag18=True)
    ph_bytes, _, pay_bytes, py_pq_sig = pq_arr
    cose_preimage = encode_cbor(["Signature1", ph_bytes, b"", pay_bytes])
    v_ok = subprocess.run(
        [pq_bin],
        input=f"verify\n{kp.pq_pub_raw.hex()}\n{cose_preimage.hex()}\n{py_pq_sig.hex()}\n",
        capture_output=True,
        text=True,
        check=True,
    )
    assert v_ok.stdout.strip() == "VALID"
    v_wrong_ctx = subprocess.run(
        [pq_bin],
        input=f"verify\n{kp.pq_pub_raw.hex()}\n{cose_preimage.hex()}\n{py_pq_sig.hex()}\n{VCP_CTX.hex()}",
        capture_output=True,
        text=True,
        check=True,
    )
    assert v_wrong_ctx.stdout.strip() == "INVALID"

    # 2. Rust fips204 signs ML-DSA-65 (ctx="") -> Python SDK verifies VALID, rejects wrong ctx, and rejects Rust HashML-DSA
    rust_sig_hex = subprocess.run(
        [pq_bin],
        input=f"sign\n{seed.hex()}\n{rand.hex()}\n{cose_preimage.hex()}\n",
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    rust_cose_pq = encode_cbor((18, [ph_bytes, {}, pay_bytes, bytes.fromhex(rust_sig_hex)]))
    assert verify_ailee_cose_pair([pair[0], rust_cose_pq], kp.ed_pub_raw, kp.pq_pub_raw, msg_cbor, role_name="issuer", epoch=1, kind="ailee-42b-dispatch-v1")
    assert not verify_ailee_cose_pair([pair[0], rust_cose_pq], kp.ed_pub_raw, kp.pq_pub_raw, msg_cbor, role_name="issuer", epoch=1, kind="ailee-42b-dispatch-v1", pq_context=VCP_CTX)

    sha512_dig = hashlib.sha512(cose_preimage).hexdigest()
    hash_sig_hex = subprocess.run(
        [pq_bin],
        input=f"hash-sign-test-only\n{seed.hex()}\n{rand.hex()}\n{sha512_dig}",
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    hash_cose_pq = encode_cbor((18, [ph_bytes, {}, pay_bytes, bytes.fromhex(hash_sig_hex)]))
    assert not verify_ailee_cose_pair([pair[0], hash_cose_pq], kp.ed_pub_raw, kp.pq_pub_raw, msg_cbor, role_name="issuer", epoch=1, kind="ailee-42b-dispatch-v1")

    # 3. Ambient VCP native binary bidirectional check (ctx="ambient-vcp-v4-hybrid-auth", executor seeds 0x41*32 / 0x42*32)
    exe_ed = ed25519.Ed25519PrivateKey.from_private_bytes(bytes([0x41]) * 32)
    exe_pq = mldsa.MLDSA65PrivateKey.from_seed_bytes(bytes([0x42]) * 32)
    exe_kp = RoleKeyPair("vcp-executor", exe_ed, exe_pq, exe_ed.public_key().public_bytes_raw(), exe_pq.public_key().public_bytes_raw(), bytes([0x42]) * 32)

    rust_vcp = json.loads(subprocess.run(
        [auth_bin],
        input=json.dumps({"role": "vcp-executor", "mode": "sign", "payload": list(msg_cbor), "epoch": 1, "nonce": "rust-n1", "expires_at": 4102444800}),
        capture_output=True,
        text=True,
        check=True,
    ).stdout)
    assert verify_vcp_hybrid_bundle(rust_vcp, msg_cbor, exe_kp.ed_pub_raw, exe_kp.pq_pub_raw, 1, now=100)
    assert not verify_vcp_hybrid_bundle(rust_vcp, msg_cbor, exe_kp.ed_pub_raw, exe_kp.pq_pub_raw, 1, now=100, pq_context=b"")

    py_vcp = sign_vcp_hybrid_bundle(exe_kp, msg_cbor, 1, "py-n1", expires_at=4102444800)
    py_vcp_json = {
        "algorithm": py_vcp["algorithm"],
        "signer_key_id": py_vcp["signer_key_id"],
        "epoch": py_vcp["epoch"],
        "nonce": py_vcp["nonce"],
        "expires_at": py_vcp["expires_at"],
        "ed25519_sig": list(py_vcp["ed25519_sig"]),
        "mldsa65_sig": list(py_vcp["mldsa65_sig"]),
    }
    r_ver = json.loads(subprocess.run(
        [auth_bin],
        input=json.dumps({"role": "vcp-executor", "mode": "verify", "payload": list(msg_cbor), "bundle": py_vcp_json, "epoch": 1, "now": 100}),
        capture_output=True,
        text=True,
        check=True,
    ).stdout)
    assert r_ver["valid"] is True

    bad_ctx_vcp = sign_vcp_hybrid_bundle(exe_kp, msg_cbor, 1, "py-n2", expires_at=4102444800, pq_context=b"")
    bad_vcp_json = {**py_vcp_json, "nonce": "py-n2", "ed25519_sig": list(bad_ctx_vcp["ed25519_sig"]), "mldsa65_sig": list(bad_ctx_vcp["mldsa65_sig"])}
    r_bad = json.loads(subprocess.run(
        [auth_bin],
        input=json.dumps({"role": "vcp-executor", "mode": "verify", "payload": list(msg_cbor), "bundle": bad_vcp_json, "epoch": 1, "now": 100}),
        capture_output=True,
        text=True,
        check=True,
    ).stdout)
    assert r_bad["valid"] is False


def test_live_sdk_to_phase42a_reference_executor() -> None:
    """Verify bidirectional Rust/Python ML-DSA-65 interop and drive Phase 42A node_executor over live mTLS 1.3."""
    _require_42a_env()
    _assert_bidirectional_rust_python_mldsa65(os.environ["AILEE_MLDSA_BIN"], os.environ["AILEE_41D_AUTH"])

    with tempfile.TemporaryDirectory(prefix="ailee-43-42a-interop-") as tmp:
        work = Path(tmp)
        setup_script = """
import json, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import transport, campaign
work = Path(sys.argv[2])
pki = transport.create_lab_pki(work / 'pki', campaign='fresh')
kd = work / 'keys'
kd.mkdir(mode=0o700)
al = campaign.build_allowlist(pki, kd, 'fresh')
(work / 'allowlist.json').write_text(json.dumps(al, indent=2))
print(json.dumps({'pki': pki, 'allowlist': al}))
"""
        prep = subprocess.run(
            [sys.executable, "-c", setup_script, str(PHASE42A_DIR), str(work)],
            capture_output=True,
            text=True,
            check=True,
        )
        info = json.loads(prep.stdout)
        pki = info["pki"]
        allowlist = info["allowlist"]
        metrics_file = work / "metrics.json"
        iss_kp = _load_42a_key_as_sdk(work / "keys")

        proc = subprocess.Popen(
            [
                sys.executable,
                str(PHASE42A_DIR / "node_executor.py"),
                str(work / "allowlist.json"),
                pki["executor"]["cert"],
                pki["executor"]["key"],
                pki["ca_cert"],
                str(metrics_file),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        try:
            meta = _read_startup_json(proc, "phase42a/node_executor")
            tpol = meta["transport_policy"]
            assert tpol["tls_min_version"] == "TLSv1_3" and tpol["tls_max_version"] == "TLSv1_3"
            assert tpol["max_early_data_size"] == 0 and tpol["num_tickets"] == 0

            iss_id = "urn:ailee:42a:node:issuer"
            exe_id = "urn:ailee:42a:node:executor"
            iss_entry = allowlist["peers"][iss_id]
            exe_entry = allowlist["peers"][exe_id]
            exe_ed = bytes.fromhex(exe_entry["ed25519_pub_hex"])
            exe_pq = bytes.fromhex(exe_entry["mldsa65_pub_hex"])

            boundary = {
                "dispatch_executed": False,
                "execution_authorized": False,
                "external_authority": False,
                "settlement": False,
                "zero_rtt_allowed": False,
            }

            # 1. ALL 7 pre-auth CBOR bounds must reject on live mTLS 1.3 with crypto_verifications strictly unchanged (+0)
            pre_auth_vectors = [
                ("oversized", struct.pack(">I", MAX_FRAME_BYTES + 1) + b"\x00", "ERR_FRAME_TOO_LARGE"),
                ("over_deep", frame_encode((b"\x81" * (MAX_CBOR_DEPTH + 2)) + b"\x01"), "ERR_CBOR_DEPTH_EXCEEDED"),
                ("indefinite", frame_encode(b"\x5f\x41aa\xff"), "ERR_CBOR_INDEFINITE_LENGTH"),
                ("noncanonical_int", frame_encode(b"\x18\x05"), "ERR_CBOR_NONCANONICAL_INT"),
                ("unsorted_keys", frame_encode(b"\xa2\x61b\x01\x61a\x02"), "ERR_CBOR_UNSORTED_KEYS"),
                ("duplicate_keys", frame_encode(b"\xa2\x61a\x01\x61a\x02"), "ERR_CBOR_DUPLICATE_KEY"),
                ("trailing_bytes", frame_encode(encode_cbor({"a": 1}) + b"\x00"), "ERR_CBOR_TRAILING_BYTES"),
            ]
            for label, bad_bytes, exp_code in pre_auth_vectors:
                before_m = json.loads(metrics_file.read_bytes())
                tls_bad, _ = connect_mtls(
                    "127.0.0.1",
                    meta["port"],
                    allowlist=allowlist,
                    cert_file=pki["issuer"]["cert"],
                    key_file=pki["issuer"]["key"],
                    ca_file=pki["ca_cert"],
                    expected_node_id=exe_id,
                )
                try:
                    tls_bad.sendall(bad_bytes)
                    _, rej = read_wire_frame(tls_bad)
                    assert rej["msg_type"] == "WireReject" and rej["error_code"] == exp_code, f"{label}: {rej}"
                    assert rej["pre_auth"] is True and rej["authority_granted"] is False
                finally:
                    tls_bad.close()
                after_bad = json.loads(metrics_file.read_bytes())
                assert after_bad["pre_auth_rejections"] == before_m["pre_auth_rejections"] + 1
                assert after_bad["crypto_verifications"] == before_m["crypto_verifications"], f"{label} ran crypto!"

            # 2. Positive NodeHello -> NodeHelloAck -> GrantEnvelopePreview -> EnvelopeAck via SDK
            tls_sock, (peer_id, peer_spki, _) = connect_mtls(
                "127.0.0.1",
                meta["port"],
                allowlist=allowlist,
                cert_file=pki["issuer"]["cert"],
                key_file=pki["issuer"]["key"],
                ca_file=pki["ca_cert"],
                expected_node_id=exe_id,
            )
            try:
                assert tls_sock.version() == "TLSv1.3" and tls_sock.session_reused is False
                assert peer_id == exe_id and peer_spki == exe_entry["tls_spki_sha256"]

                hello_nonce = os.urandom(16).hex()
                hello_payload = {
                    "announced_epoch": 1,
                    "boundary": boundary,
                    "capabilities": ["mTLS-1.3-no-0rtt", "cbor-rfc8949-4.2"],
                    "epoch": 1,
                    "msg_type": "NodeHello",
                    "nonce": hello_nonce,
                    "profile_id": PROFILE_AILEE_COSE,
                    "protocol_version": PROTOCOL_VERSION_42A,
                    "receiver_node_id": exe_id,
                    "sender_ed25519_pub_hex": iss_kp.ed_pub_raw.hex(),
                    "sender_mldsa65_pub_sha256": sha256_hex(iss_kp.pq_pub_raw),
                    "sender_node_id": iss_id,
                    "sender_tls_spki_sha256": iss_entry["tls_spki_sha256"],
                }
                hello_cbor = encode_cbor(hello_payload)
                hello_pair = sign_ailee_cose_pair(iss_kp, hello_cbor, 1, "ailee-42a-hello-v1")
                write_wire_frame(tls_sock, {
                    "auth": {"kind": "cose_pair_v1", "pair": hello_pair},
                    "msg_type": "NodeHello",
                    "payload_cbor": hello_cbor,
                    "profile_id": PROFILE_AILEE_COSE,
                    "protocol_version": PROTOCOL_VERSION_42A,
                    "wire_schema": WIRE_SCHEMA,
                })
                _, hello_ack = read_wire_frame(tls_sock)
                assert hello_ack["msg_type"] == "NodeHelloAck"
                assert verify_vcp_hybrid_bundle(hello_ack["auth"]["bundle"], hello_ack["payload_cbor"], exe_ed, exe_pq, 1)
                ack1 = decode_cbor(hello_ack["payload_cbor"], allow_tag18=False)
                assert ack1["hello_digest"] == sha256_hex(hello_cbor)

                prev_nonce = os.urandom(16).hex()
                req_cbor = encode_cbor({"action": "WIRE_CONTRACT_PREVIEW_ONLY", "execute": False, "function": "add"})
                idem_obj = {
                    "canonical_request_digest": sha256_hex(req_cbor),
                    "epoch": 1,
                    "executor": exe_id,
                    "issuer": iss_id,
                    "nonce": prev_nonce,
                }
                prev_payload = {
                    "boundary": boundary,
                    "epoch": 1,
                    "hello_digest": sha256_hex(hello_cbor),
                    "idempotency_key": idem_obj,
                    "msg_type": "GrantEnvelopePreview",
                    "nonce": prev_nonce,
                    "preview_request_cbor": req_cbor,
                    "profile_id": PROFILE_AILEE_COSE,
                    "protocol_version": PROTOCOL_VERSION_42A,
                    "receiver_node_id": exe_id,
                    "sender_node_id": iss_id,
                    "sender_tls_spki_sha256": iss_entry["tls_spki_sha256"],
                }
                prev_cbor = encode_cbor(prev_payload)
                prev_pair = sign_ailee_cose_pair(iss_kp, prev_cbor, 1, "ailee-42a-preview-v1")
                write_wire_frame(tls_sock, {
                    "auth": {"kind": "cose_pair_v1", "pair": prev_pair},
                    "msg_type": "GrantEnvelopePreview",
                    "payload_cbor": prev_cbor,
                    "profile_id": PROFILE_AILEE_COSE,
                    "protocol_version": PROTOCOL_VERSION_42A,
                    "wire_schema": WIRE_SCHEMA,
                })
                _, env_ack = read_wire_frame(tls_sock)
                assert env_ack["msg_type"] == "EnvelopeAck"
                assert verify_vcp_hybrid_bundle(env_ack["auth"]["bundle"], env_ack["payload_cbor"], exe_ed, exe_pq, 1)
                ack2 = decode_cbor(env_ack["payload_cbor"], allow_tag18=False)
                assert ack2["status"] == "WIRE_CONTRACT_VALIDATED_NO_EXECUTION"
                assert ack2["cose_pair_digest"] == cose_pair_digest_hex(prev_pair)
            finally:
                tls_sock.close()
        finally:
            _stop_proc(proc)


def test_live_sdk_to_phase42b_reference_executor() -> None:
    """Spawn real Phase 42B executor_node.py and verify NodeHello, pre-auth counters, DispatchGrant, verbatim retry, and conflict."""
    _require_42b_env()

    with tempfile.TemporaryDirectory(prefix="ailee-43-42b-interop-") as tmp:
        work = Path(tmp)
        exec_state = work / "exec_state"
        prep_script = """
import json, sys, hashlib
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import protocol42b
work = Path(sys.argv[2])
lab = protocol42b.build_phase42b_lab(work / 'lab', campaign='fresh', include_observer=False)
add_wasm = protocol42b.WASM_CATALOG['add']['wasm']
print(json.dumps({
    'pki': lab['pki'],
    'allowlist': lab['allowlist'],
    'allowlist_path': lab['allowlist_path'],
    'issuer_keydir': lab['issuer_keydir'],
    'add_wasm_sha256': hashlib.sha256(add_wasm).hexdigest(),
}))
"""
        prep = subprocess.run(
            [sys.executable, "-c", prep_script, str(PHASE42B_DIR), str(work)],
            capture_output=True,
            text=True,
            check=True,
        )
        info = json.loads(prep.stdout)
        pki = info["pki"]
        allowlist = info["allowlist"]
        iss_kp = _load_42a_key_as_sdk(Path(info["issuer_keydir"]))
        metrics_file = exec_state / "executor_metrics.json"

        proc = subprocess.Popen(
            [
                sys.executable,
                str(PHASE42B_DIR / "executor_node.py"),
                "--allowlist",
                info["allowlist_path"],
                "--cert",
                pki["executor"]["cert"],
                "--key",
                pki["executor"]["key"],
                "--ca",
                pki["ca_cert"],
                "--state-dir",
                str(exec_state),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        try:
            meta = _read_startup_json(proc, "phase42b/executor_node")
            assert meta["transport_policy"]["tls_min_version"] == "TLSv1_3"
            assert meta["transport_policy"]["max_early_data_size"] == 0

            iss_id = "urn:ailee:42a:node:issuer"
            exe_id = "urn:ailee:42a:node:executor"
            iss_entry = allowlist["peers"][iss_id]
            exe_entry = allowlist["peers"][exe_id]
            exe_ed = bytes.fromhex(exe_entry["ed25519_pub_hex"])
            exe_pq = bytes.fromhex(exe_entry["mldsa65_pub_hex"])

            # 1. Pre-auth duplicate CBOR key rejection leaves crypto_verifications unchanged
            before_m = json.loads(metrics_file.read_bytes())
            tls_bad, _ = connect_mtls(
                "127.0.0.1",
                meta["port"],
                allowlist=allowlist,
                cert_file=pki["issuer"]["cert"],
                key_file=pki["issuer"]["key"],
                ca_file=pki["ca_cert"],
                expected_node_id=exe_id,
            )
            try:
                tls_bad.sendall(frame_encode(b"\xa2\x61a\x01\x61a\x02"))
                _, rej = read_wire_frame(tls_bad)
                assert rej["msg_type"] == "WireReject"
                rej_pay = decode_cbor(rej["payload_cbor"], allow_tag18=False)
                assert rej_pay["error_code"] == "ERR_CBOR_DUPLICATE_KEY" and rej_pay["pre_auth"] is True
            finally:
                tls_bad.close()

            after_bad = json.loads(metrics_file.read_bytes())
            assert after_bad["pre_auth_rejections"] > before_m["pre_auth_rejections"]
            assert after_bad["crypto_verifications"] == before_m["crypto_verifications"]

            # 2. NodeHello + DispatchGrant via SDK
            in_bytes = struct.pack("<II", 17, 25)
            _, req_bytes, req_digest = build_canonical_request(
                wasm_module_sha256=info["add_wasm_sha256"],
                input_bytes=in_bytes,
                fuel_limit=1_000_000,
                execution_timeout_ms=5000,
            )
            nonce = os.urandom(16).hex()
            sk = slot_key_hex(iss_id, exe_id, 1, nonce)
            ik = idempotency_key_hex(iss_id, exe_id, req_digest, 1, nonce)

            grant_payload = {
                "canonical_request_bytes": req_bytes,
                "canonical_request_digest": req_digest,
                "epoch": 1,
                "idempotency_key": ik,
                "input_bytes": in_bytes,
                "msg_type": "DispatchGrant",
                "nonce": nonce,
                "profile_id": PROFILE_AILEE_COSE,
                "protocol_version": PROTOCOL_VERSION_42B,
                "receiver_node_id": exe_id,
                "sender_node_id": iss_id,
                "sender_tls_spki_sha256": iss_entry["tls_spki_sha256"],
                "slot_key": sk,
            }
            grant_cbor = encode_cbor(grant_payload)
            grant_pair = sign_ailee_cose_pair(iss_kp, grant_cbor, 1, "ailee-42b-dispatch-v1")
            pair_digest = cose_pair_digest_hex(grant_pair)
            grant_outer = {
                "auth": {"kind": "cose_pair_v1", "pair": grant_pair},
                "msg_type": "DispatchGrant",
                "payload_cbor": grant_cbor,
                "profile_id": PROFILE_AILEE_COSE,
                "protocol_version": PROTOCOL_VERSION_42B,
                "wire_schema": WIRE_SCHEMA,
            }

            tls_sock, _ = connect_mtls(
                "127.0.0.1",
                meta["port"],
                allowlist=allowlist,
                cert_file=pki["issuer"]["cert"],
                key_file=pki["issuer"]["key"],
                ca_file=pki["ca_cert"],
                expected_node_id=exe_id,
            )
            try:
                hello_cbor = encode_cbor({
                    "announced_epoch": 1,
                    "epoch": 1,
                    "msg_type": "NodeHello",
                    "nonce": os.urandom(16).hex(),
                    "profile_id": PROFILE_AILEE_COSE,
                    "protocol_version": PROTOCOL_VERSION_42B,
                    "receiver_node_id": exe_id,
                    "sender_ed25519_pub_hex": iss_kp.ed_pub_raw.hex(),
                    "sender_mldsa65_pub_sha256": sha256_hex(iss_kp.pq_pub_raw),
                    "sender_node_id": iss_id,
                    "sender_tls_spki_sha256": iss_entry["tls_spki_sha256"],
                })
                hello_pair = sign_ailee_cose_pair(iss_kp, hello_cbor, 1, "ailee-42b-hello-v1")
                write_wire_frame(tls_sock, {
                    "auth": {"kind": "cose_pair_v1", "pair": hello_pair},
                    "msg_type": "NodeHello",
                    "payload_cbor": hello_cbor,
                    "profile_id": PROFILE_AILEE_COSE,
                    "protocol_version": PROTOCOL_VERSION_42B,
                    "wire_schema": WIRE_SCHEMA,
                })
                _, hello_ack = read_wire_frame(tls_sock)
                assert hello_ack["msg_type"] == "NodeHelloAck"
                assert verify_vcp_hybrid_bundle(hello_ack["auth"]["bundle"], hello_ack["payload_cbor"], exe_ed, exe_pq, 1)

                write_wire_frame(tls_sock, grant_outer)
                rx1_bytes, rx1_outer = read_wire_frame(tls_sock)
                assert rx1_outer["msg_type"] == "ExecutionReceipt"
                rx1_pay = decode_cbor(rx1_outer["payload_cbor"], allow_tag18=False)
                assert rx1_pay["outcome"] == "VERIFIED_SUCCESS"
                assert rx1_pay["output_hex"] == struct.pack("<I", 42).hex()
                assert rx1_pay["spawn_count"] == 1

                ev4 = evaluate_four_axes(
                    grant_pair_bytes=grant_pair,
                    grant_payload_cbor=grant_cbor,
                    grant_epoch=1,
                    receipt_bundle=rx1_outer["auth"]["bundle"],
                    receipt_payload_cbor=rx1_outer["payload_cbor"],
                    receipt_epoch=1,
                    issuer_entry=iss_entry,
                    executor_entry=exe_entry,
                    expected_binding={
                        "slot_key": sk,
                        "idempotency_key": ik,
                        "canonical_request_digest": req_digest,
                        "ailee_grant_pair_digest": pair_digest,
                        "epoch": 1,
                        "nonce": nonce,
                    },
                )
                assert ev4["verdict_vector"] == [True, True, True, True]
            finally:
                tls_sock.close()

            # 3. Retry identical grant -> must return verbatim identical bytes with spawn_count == 1
            tls_retry, _ = connect_mtls(
                "127.0.0.1",
                meta["port"],
                allowlist=allowlist,
                cert_file=pki["issuer"]["cert"],
                key_file=pki["issuer"]["key"],
                ca_file=pki["ca_cert"],
                expected_node_id=exe_id,
            )
            try:
                write_wire_frame(tls_retry, grant_outer)
                rx2_bytes, _ = read_wire_frame(tls_retry)
                assert rx2_bytes == rx1_bytes, "retry receipt bytes differed from original!"
            finally:
                tls_retry.close()

            # 4. Mutated request under same slot_key -> signed 14-key IDEMPOTENCY_CONFLICT WireReject
            _, bad_req_bytes, bad_req_digest = build_canonical_request(
                wasm_module_sha256=info["add_wasm_sha256"],
                input_bytes=in_bytes,
                fuel_limit=2_000_000,
                execution_timeout_ms=5000,
            )
            bad_ik = idempotency_key_hex(iss_id, exe_id, bad_req_digest, 1, nonce)
            bad_grant_cbor = encode_cbor(dict(
                grant_payload,
                canonical_request_bytes=bad_req_bytes,
                canonical_request_digest=bad_req_digest,
                idempotency_key=bad_ik,
            ))
            bad_pair = sign_ailee_cose_pair(iss_kp, bad_grant_cbor, 1, "ailee-42b-dispatch-v1")
            tls_conf, _ = connect_mtls(
                "127.0.0.1",
                meta["port"],
                allowlist=allowlist,
                cert_file=pki["issuer"]["cert"],
                key_file=pki["issuer"]["key"],
                ca_file=pki["ca_cert"],
                expected_node_id=exe_id,
            )
            try:
                write_wire_frame(tls_conf, {
                    "auth": {"kind": "cose_pair_v1", "pair": bad_pair},
                    "msg_type": "DispatchGrant",
                    "payload_cbor": bad_grant_cbor,
                    "profile_id": PROFILE_AILEE_COSE,
                    "protocol_version": PROTOCOL_VERSION_42B,
                    "wire_schema": WIRE_SCHEMA,
                })
                _, conf_rej = read_wire_frame(tls_conf)
                assert conf_rej["msg_type"] == "WireReject"
                conf_pay = decode_cbor(conf_rej["payload_cbor"], allow_tag18=False)
                assert verify_vcp_hybrid_bundle(conf_rej["auth"]["bundle"], conf_rej["payload_cbor"], exe_ed, exe_pq, 1)
                assert validate_idempotency_conflict_reject(conf_pay) is True
            finally:
                tls_conf.close()

            final_m = json.loads(metrics_file.read_bytes())
            assert final_m["worker_spawns"] == 1
            assert final_m["idempotent_cache_hits"] == 1
            assert final_m["idempotency_conflicts"] == 1
        finally:
            _stop_proc(proc)
