"""Unit and live loopback socket tests for mTLS 1.3 (0-RTT disabled), SPKI pinning, deadlines, and pre-auth gating."""
from __future__ import annotations

from pathlib import Path
import socket
import ssl
import struct
import threading
import time

import pytest

from ailee_interop.cbor import MAX_CBOR_DEPTH, MAX_FRAME_BYTES, WireParseError, encode_cbor, frame_encode
from ailee_interop.crypto import PROFILE_AILEE_COSE, generate_role_keys, sha256_hex, sign_ailee_cose_pair
from ailee_interop.transport import (
    PROTOCOL_VERSION_42B,
    WIRE_SCHEMA,
    MonotonicDeadline,
    PreAuthMetrics,
    build_tls_context,
    connect_mtls,
    generate_mtls_identity,
    read_wire_frame,
    transport_policy_snapshot,
    verify_peer_cert_pin,
    verify_wire_frame_message,
    write_wire_frame,
)


def _setup_mtls_lab(tmp_path: Path):
    ca = generate_mtls_identity(tmp_path / "ca", "ca", common_name="test-ca", is_ca=True)
    rogue_ca = generate_mtls_identity(tmp_path / "rogue_ca", "ca", common_name="rogue-ca", is_ca=True)
    iss_tls = generate_mtls_identity(tmp_path / "iss", "issuer", common_name="urn:ailee:test:issuer", ca_cert_path=ca["cert_path"], ca_key_path=ca["key_path"])
    exe_tls = generate_mtls_identity(tmp_path / "exe", "executor", common_name="urn:ailee:test:executor", ca_cert_path=ca["cert_path"], ca_key_path=ca["key_path"])
    unlisted_tls = generate_mtls_identity(tmp_path / "unlisted", "unlisted", common_name="urn:ailee:test:unlisted", ca_cert_path=ca["cert_path"], ca_key_path=ca["key_path"])
    rogue_tls = generate_mtls_identity(tmp_path / "rogue", "rogue", common_name="urn:ailee:test:rogue", ca_cert_path=rogue_ca["cert_path"], ca_key_path=rogue_ca["key_path"])

    iss_kp = generate_role_keys("issuer")
    exe_kp = generate_role_keys("executor")
    allowlist = {
        "schema": "ailee-42a-allowlist-v1",
        "peers": {
            "urn:ailee:test:issuer": {
                "node_id": "urn:ailee:test:issuer",
                "protocol_version": PROTOCOL_VERSION_42B,
                "profile_id": PROFILE_AILEE_COSE,
                "tls_cert_sha256": iss_tls["cert_sha256"],
                "tls_spki_sha256": iss_tls["spki_sha256"],
                "ed25519_pub_hex": iss_kp.ed_pub_raw.hex(),
                "mldsa65_pub_hex": iss_kp.pq_pub_raw.hex(),
            },
            "urn:ailee:test:executor": {
                "node_id": "urn:ailee:test:executor",
                "protocol_version": PROTOCOL_VERSION_42B,
                "profile_id": "ambient-vcp-v4-hybrid-auth",
                "tls_cert_sha256": exe_tls["cert_sha256"],
                "tls_spki_sha256": exe_tls["spki_sha256"],
                "ed25519_pub_hex": exe_kp.ed_pub_raw.hex(),
                "mldsa65_pub_hex": exe_kp.pq_pub_raw.hex(),
            },
        },
    }
    return ca, rogue_ca, iss_tls, exe_tls, unlisted_tls, rogue_tls, iss_kp, exe_kp, allowlist


def _send_enveloped_pre_auth_reject(tls: ssl.SSLSocket, code: str, detail: str) -> None:
    payload_cbor = encode_cbor({
        "authority_granted": False,
        "detail": detail,
        "epoch": 1,
        "error_code": code,
        "idempotency_key": "",
        "msg_type": "WireReject",
        "nonce": "preauth0000000000000000000000000",
        "pre_auth": True,
        "profile_id": PROFILE_AILEE_COSE,
        "protocol_version": PROTOCOL_VERSION_42B,
        "receiver_node_id": "urn:ailee:test:issuer",
        "sender_node_id": "urn:ailee:test:executor",
        "sender_tls_spki_sha256": "00" * 32,
        "slot_key": "",
    })
    write_wire_frame(tls, {
        "auth": {"kind": "none"},
        "msg_type": "WireReject",
        "payload_cbor": payload_cbor,
        "profile_id": PROFILE_AILEE_COSE,
        "protocol_version": PROTOCOL_VERSION_42B,
        "wire_schema": WIRE_SCHEMA,
    })


def test_mtls13_zero_0rtt_spki_pinning_and_all_pre_auth_zero_crypto(tmp_path: Path) -> None:
    ca, rogue_ca, iss_tls, exe_tls, unlisted_tls, rogue_tls, iss_kp, exe_kp, allowlist = _setup_mtls_lab(tmp_path)
    srv_ctx = build_tls_context(server=True, cert_file=exe_tls["cert_path"], key_file=exe_tls["key_path"], ca_file=ca["cert_path"])
    pol = transport_policy_snapshot(srv_ctx)
    assert pol["tls_min_version"] == "TLSv1_3" and pol["tls_max_version"] == "TLSv1_3"
    assert pol["verify_mode"] == "CERT_REQUIRED"
    assert pol["num_tickets"] == 0 and pol["max_early_data_size"] == 0 and pol["no_ticket_option"] is True

    metrics = PreAuthMetrics()
    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv_sock.bind(("127.0.0.1", 0))
    srv_sock.listen(16)
    port = srv_sock.getsockname()[1]
    stop = threading.Event()

    def serve() -> None:
        srv_sock.settimeout(0.1)
        while not stop.is_set():
            try:
                conn, _ = srv_sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            try:
                conn.settimeout(0.25)
                tls = srv_ctx.wrap_socket(conn, server_side=True, do_handshake_on_connect=False)
                try:
                    tls.do_handshake()
                except (ssl.SSLError, OSError, TimeoutError):
                    metrics.bump("tls_handshake_rejections", error_code="ERR_TLS_HANDSHAKE")
                    tls.close()
                    continue
                try:
                    peer_id, peer_spki, _ = verify_peer_cert_pin(tls, allowlist)
                except ValueError as exc:
                    metrics.bump("allowlist_rejections", error_code=str(exc))
                    tls.close()
                    continue

                dl = MonotonicDeadline.from_seconds(0.25)
                hdr = b""
                try:
                    # Read 4-byte length + exact bounded payload using MonotonicDeadline
                    from ailee_interop.cbor import frame_decode_length
                    from ailee_interop.transport import recv_exact
                    hdr = recv_exact(tls, 4, deadline=dl)
                    ln = frame_decode_length(hdr)
                    body = recv_exact(tls, ln, deadline=dl)
                    res = verify_wire_frame_message(
                        hdr + body,
                        allowlist=allowlist,
                        peer_node_id=peer_id,
                        peer_spki_sha256=peer_spki,
                        expected_receiver_id="urn:ailee:test:executor",
                        metrics=metrics,
                    )
                    _send_enveloped_pre_auth_reject(tls, "OK_ACK", res["msg_type"])
                except (WireParseError, EOFError) as exc:
                    code = exc.code if isinstance(exc, WireParseError) else "ERR_FRAME_READ"
                    detail = exc.detail if isinstance(exc, WireParseError) else str(exc)
                    if not isinstance(exc, WireParseError):
                        metrics.bump("pre_auth_rejections", error_code=code)
                    _send_enveloped_pre_auth_reject(tls, code, detail)
                tls.close()
            except OSError:
                pass

    th = threading.Thread(target=serve, daemon=True)
    th.start()
    try:
        # 1. TLS 1.2 client rejected at handshake
        cli_12 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        cli_12.maximum_version = ssl.TLSVersion.TLSv1_2
        cli_12.load_verify_locations(cafile=ca["cert_path"])
        cli_12.load_cert_chain(certfile=iss_tls["cert_path"], keyfile=iss_tls["key_path"])
        with pytest.raises((ssl.SSLError, OSError)):
            s = socket.create_connection(("127.0.0.1", port), timeout=2.0)
            cli_12.wrap_socket(s, server_hostname="localhost").do_handshake()

        # 2. Rogue CA client cert rejected at handshake
        cli_rogue = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        cli_rogue.minimum_version = ssl.TLSVersion.TLSv1_3
        cli_rogue.load_verify_locations(cafile=ca["cert_path"])
        cli_rogue.load_cert_chain(certfile=rogue_tls["cert_path"], keyfile=rogue_tls["key_path"])
        with pytest.raises((ssl.SSLError, OSError)):
            s = socket.create_connection(("127.0.0.1", port), timeout=2.0)
            t = cli_rogue.wrap_socket(s, server_hostname="localhost")
            t.recv(1)

        # 3. CA-signed unlisted client rejected by server allowlist
        tls_unlisted = build_tls_context(
            server=False, cert_file=unlisted_tls["cert_path"], key_file=unlisted_tls["key_path"], ca_file=ca["cert_path"]
        ).wrap_socket(socket.create_connection(("127.0.0.1", port), timeout=2.0), server_hostname="localhost", do_handshake_on_connect=False)
        tls_unlisted.do_handshake()
        try:
            tls_unlisted.recv(1)
        except OSError:
            pass
        tls_unlisted.close()
        time.sleep(0.05)
        assert metrics.snapshot()["allowlist_rejections"] >= 1

        # 4. Client connect_mtls rejects pinned SPKI mismatch (server cert != expected_node_id or unlisted)
        srv_unlisted_ctx = build_tls_context(
            server=True, cert_file=unlisted_tls["cert_path"], key_file=unlisted_tls["key_path"], ca_file=ca["cert_path"]
        )
        u_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        u_sock.bind(("127.0.0.1", 0))
        u_sock.listen(2)
        u_port = u_sock.getsockname()[1]

        def serve_unlisted() -> None:
            conn, _ = u_sock.accept()
            t = srv_unlisted_ctx.wrap_socket(conn, server_side=True)
            time.sleep(0.1)
            t.close()

        u_th = threading.Thread(target=serve_unlisted, daemon=True)
        u_th.start()
        with pytest.raises(ValueError, match="ERR_PEER_NOT_ALLOWLISTED"):
            connect_mtls("127.0.0.1", u_port, allowlist=allowlist, cert_file=iss_tls["cert_path"], key_file=iss_tls["key_path"], ca_file=ca["cert_path"])
        u_th.join(timeout=2.0)
        u_sock.close()

        # 5. All 7 malformed pre-auth CBOR bounds reject over live mTLS with crypto_verifications == 0
        pre_auth_cases = [
            ("oversized", struct.pack(">I", MAX_FRAME_BYTES + 1) + b"\x00", "ERR_FRAME_TOO_LARGE"),
            ("over_deep", frame_encode((b"\x81" * (MAX_CBOR_DEPTH + 2)) + b"\x01"), "ERR_CBOR_DEPTH_EXCEEDED"),
            ("indefinite_bytes", frame_encode(b"\x5f\x41aa\xff"), "ERR_CBOR_INDEFINITE_LENGTH"),
            ("noncanonical_int", frame_encode(b"\x18\x05"), "ERR_CBOR_NONCANONICAL_INT"),
            ("unsorted_keys", frame_encode(b"\xa2\x61b\x01\x61a\x02"), "ERR_CBOR_UNSORTED_KEYS"),
            ("duplicate_keys", frame_encode(b"\xa2\x61a\x01\x61a\x02"), "ERR_CBOR_DUPLICATE_KEY"),
            ("trailing_bytes", frame_encode(encode_cbor({"a": 1}) + b"\x00"), "ERR_CBOR_TRAILING_BYTES"),
        ]
        for label, bad_bytes, exp_code in pre_auth_cases:
            before_crypto = metrics.snapshot()["crypto_verifications"]
            tls_cli, _ = connect_mtls("127.0.0.1", port, allowlist=allowlist, cert_file=iss_tls["cert_path"], key_file=iss_tls["key_path"], ca_file=ca["cert_path"], expected_node_id="urn:ailee:test:executor")
            assert tls_cli.session_reused is False
            tls_cli.sendall(bad_bytes)
            _, rej_outer = read_wire_frame(tls_cli)
            tls_cli.close()
            check_res = verify_wire_frame_message(frame_encode(encode_cbor(rej_outer)), allowlist=allowlist)
            assert check_res["pre_auth_reject"] is True
            assert check_res["payload"]["error_code"] == exp_code, f"{label} got {check_res['payload']}"
            assert metrics.snapshot()["crypto_verifications"] == before_crypto == 0, f"{label} touched crypto!"

        # 6. Pre-auth MonotonicDeadline timeout on partial frame leaves crypto_verifications == 0
        before_crypto = metrics.snapshot()["crypto_verifications"]
        tls_slow, _ = connect_mtls("127.0.0.1", port, allowlist=allowlist, cert_file=iss_tls["cert_path"], key_file=iss_tls["key_path"], ca_file=ca["cert_path"], expected_node_id="urn:ailee:test:executor")
        tls_slow.sendall(b"\x00\x00")
        _, slow_rej = read_wire_frame(tls_slow, timeout_s=2.0)
        tls_slow.close()
        assert slow_rej["msg_type"] == "WireReject"
        assert metrics.snapshot()["crypto_verifications"] == before_crypto == 0

        # 7. Sequential valid connections verify session_reused is False (0-RTT disabled) and crypto runs ONLY after pre-auth
        hello_payload = {
            "announced_epoch": 1,
            "epoch": 1,
            "msg_type": "NodeHello",
            "nonce": "a" * 32,
            "profile_id": PROFILE_AILEE_COSE,
            "protocol_version": PROTOCOL_VERSION_42B,
            "receiver_node_id": "urn:ailee:test:executor",
            "sender_ed25519_pub_hex": iss_kp.ed_pub_raw.hex(),
            "sender_mldsa65_pub_sha256": sha256_hex(iss_kp.pq_pub_raw),
            "sender_node_id": "urn:ailee:test:issuer",
            "sender_tls_spki_sha256": iss_tls["spki_sha256"],
        }
        hcbor = encode_cbor(hello_payload)
        pair = sign_ailee_cose_pair(iss_kp, hcbor, 1, "ailee-42b-hello-v1")
        for idx in range(2):
            tls_ok, _ = connect_mtls("127.0.0.1", port, allowlist=allowlist, cert_file=iss_tls["cert_path"], key_file=iss_tls["key_path"], ca_file=ca["cert_path"], expected_node_id="urn:ailee:test:executor")
            assert tls_ok.version() == "TLSv1.3" and tls_ok.session_reused is False
            write_wire_frame(tls_ok, {"auth": {"kind": "cose_pair_v1", "pair": pair}, "msg_type": "NodeHello", "payload_cbor": hcbor, "profile_id": PROFILE_AILEE_COSE, "protocol_version": PROTOCOL_VERSION_42B, "wire_schema": WIRE_SCHEMA})
            _, ack = read_wire_frame(tls_ok)
            tls_ok.close()
            assert ack["msg_type"] == "WireReject"
            from ailee_interop.cbor import decode_cbor
            ack_pay = decode_cbor(ack["payload_cbor"], allow_tag18=False)
            assert ack_pay["detail"] == "NodeHello" and idx >= 0
        assert metrics.snapshot()["accepted_frames"] == 2
        assert transport_policy_snapshot(srv_ctx)["session_hits"] == 0
    finally:
        stop.set()
        srv_sock.close()
        th.join(timeout=2.0)


def test_monotonic_deadline_expiration() -> None:
    dl = MonotonicDeadline.from_ms(15)
    assert dl.remaining_s() > 0.0
    time.sleep(0.03)
    assert dl.expired() is True
    assert dl.remaining_s() == 0.0
