"""Phase 48E.1 tests for the private mTLS continuity custodian transport.

Uses isolated disposable credentials and real TLS 1.3 loopback sockets strictly
under the explicit `allow_loopback_test=True` gate.

Honesty boundary: These single-host tests qualify the transport protocol,
mTLS pinning, role enforcement, RPC bounds, continuity verification, and
crash/retry recovery mechanics only. Phase 48E.2 remains BLOCKED pending
genuinely separate hosts, administrators, credential and restore domains,
countersigned evidence, and real power-loss testing.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import os
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from ipaddress import IPv4Address
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from pilots.execution_history import profile as h
from pilots.interchange import contract, transport
from pilots.network import _sync_io as io, components as c, custodian as cust, handoff, sync
from pilots.network import custodian_transport as ct
from pilots.network.tests.test_custody_48d import CustodyLab, _run_op, base_source
from pilots.network.tests.test_operators_48b import _make_ca, _make_leaf, _write_0600, bins, edge_pki, full_lab
from pilots.network.tests.test_sync_48c import index


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _spki_sha(cert_pem: bytes) -> str:
    cert = x509.load_pem_x509_certificate(cert_pem)
    der = cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()


def _make_custodian_pki(root: Path, *, server_ip: str = "127.0.0.1") -> dict[str, Any]:
    pki = root / "custodian_pki"
    pki.mkdir(mode=0o700)
    s_ca_k, s_ca_c, s_ca_pem = _make_ca("cust-server-ca")
    c_ca_k, c_ca_c, c_ca_pem = _make_ca("cust-client-ca")
    other_s_ca_k, other_s_ca_c, other_s_ca_pem = _make_ca("wrong-server-ca")
    other_c_ca_k, other_c_ca_c, other_c_ca_pem = _make_ca("wrong-client-ca")

    s_pem, s_key, s_spki = _make_leaf(s_ca_k, s_ca_c, "cust-server", role="server", ip=server_ip)
    s_bad_san_pem, s_bad_san_key, s_bad_san_spki = _make_leaf(s_ca_k, s_ca_c, "cust-bad-san", role="server", ip="10.48.0.99")
    s_exp_pem, s_exp_key, s_exp_spki = _make_leaf(s_ca_k, s_ca_c, "cust-expired", role="server", ip=server_ip, expired=True)
    s_wrong_ca_pem, s_wrong_ca_key, s_wrong_ca_spki = _make_leaf(other_s_ca_k, other_s_ca_c, "cust-wrong-ca", role="server", ip=server_ip)

    clients: dict[str, dict[str, Any]] = {}
    for name in ("witness_a", "witness_b", "relying", "unlisted"):
        pem, key, spki = _make_leaf(c_ca_k, c_ca_c, f"cli-{name}", role="client")
        clients[name] = {
            "cert": _write_0600(pki / f"{name}.pem", pem),
            "key": _write_0600(pki / f"{name}.key", key),
            "spki": spki,
        }
    wc_pem, wc_key, wc_spki = _make_leaf(other_c_ca_k, other_c_ca_c, "cli-wrong-ca", role="client")
    clients["wrong_ca"] = {
        "cert": _write_0600(pki / "wrong_ca.pem", wc_pem),
        "key": _write_0600(pki / "wrong_ca.key", wc_key),
        "spki": wc_spki,
    }
    eku_pem, eku_key, eku_spki = _make_leaf(c_ca_k, c_ca_c, "cli-bad-eku", role="server", ip=server_ip)
    clients["bad_eku"] = {
        "cert": _write_0600(pki / "bad_eku.pem", eku_pem),
        "key": _write_0600(pki / "bad_eku.key", eku_key),
        "spki": eku_spki,
    }
    return {
        "dir": pki,
        "server_ca": _write_0600(pki / "server-ca.pem", s_ca_pem),
        "client_ca": _write_0600(pki / "client-ca.pem", c_ca_pem),
        "wrong_server_ca": _write_0600(pki / "wrong-server-ca.pem", other_s_ca_pem),
        "wrong_client_ca": _write_0600(pki / "wrong-client-ca.pem", other_c_ca_pem),
        "server_ca_sha256": hashlib.sha256(s_ca_pem).hexdigest(),
        "client_ca_sha256": hashlib.sha256(c_ca_pem).hexdigest(),
        "wrong_server_ca_sha256": hashlib.sha256(other_s_ca_pem).hexdigest(),
        "server_cert": _write_0600(pki / "server.pem", s_pem),
        "server_key": _write_0600(pki / "server.key", s_key),
        "server_spki_sha256": s_spki,
        "bad_san_cert": _write_0600(pki / "bad-san.pem", s_bad_san_pem),
        "bad_san_key": _write_0600(pki / "bad-san.key", s_bad_san_key),
        "bad_san_spki": s_bad_san_spki,
        "expired_cert": _write_0600(pki / "expired.pem", s_exp_pem),
        "expired_key": _write_0600(pki / "expired.key", s_exp_key),
        "expired_spki": s_exp_spki,
        "wrong_ca_cert": _write_0600(pki / "wrong-ca-srv.pem", s_wrong_ca_pem),
        "wrong_ca_key": _write_0600(pki / "wrong-ca-srv.key", s_wrong_ca_key),
        "wrong_ca_spki": s_wrong_ca_spki,
        "clients": clients,
    }


def _client_cfg(
    pki: dict[str, Any],
    endpoint: str,
    client_name: str,
    custodian_pub_hex: str,
    *,
    allow_loopback_test: bool = True,
    **overrides: Any,
) -> ct.RemoteCustodianConfig:
    cli = pki["clients"][client_name]
    args: dict[str, Any] = dict(
        endpoint=endpoint,
        server_ca_path=pki["server_ca"],
        client_ca_path=pki["client_ca"],
        client_cert_path=cli["cert"],
        client_key_path=cli["key"],
        server_ca_sha256=pki["server_ca_sha256"],
        client_ca_sha256=pki["client_ca_sha256"],
        server_spki_sha256=pki["server_spki_sha256"],
        client_spki_sha256=cli["spki"],
        custodian_pub_hex=custodian_pub_hex,
        connect_timeout_s=5.0,
        read_timeout_s=5.0,
        max_retries=0,
        allow_loopback_test=allow_loopback_test,
    )
    args.update(overrides)
    return ct.RemoteCustodianConfig(**args)


def _start_server(
    c_dir: Path,
    pki: dict[str, Any],
    run_id: str,
    *,
    enabled: bool = True,
    expected_generation: int = 2,
    endpoint: str = "https://127.0.0.1:0",
    max_concurrent: int = 8,
    request_timeout_s: float = 10.0,
    allow_loopback_test: bool = True,
    server_cert_key: tuple[str, str, str] | None = None,
    listener_state_dir: Path | None = None,
) -> tuple[ct.CustodianRpcServer, threading.Thread, str]:
    s_cert, s_key, s_spki = (
        (pki[server_cert_key[0]], pki[server_cert_key[1]], pki[server_cert_key[2]])
        if server_cert_key is not None
        else (pki["server_cert"], pki["server_key"], pki["server_spki_sha256"])
    )
    bindings = (
        ct.ClientRoleBinding(
            client_id="witness-a",
            role="witness",
            spki_sha256=pki["clients"]["witness_a"]["spki"],
            run_id=run_id,
            peer_ids=frozenset(("a",)),
        ),
        ct.ClientRoleBinding(
            client_id="witness-b",
            role="witness",
            spki_sha256=pki["clients"]["witness_b"]["spki"],
            run_id=run_id,
            peer_ids=frozenset(("b",)),
        ),
        ct.ClientRoleBinding(
            client_id="relying-w",
            role="relying",
            spki_sha256=pki["clients"]["relying"]["spki"],
            run_id=run_id,
            peer_ids=frozenset(("a", "b")),
        ),
    )
    cfg = ct.CustodianRpcConfig(
        custodian_dir=c_dir,
        endpoint=endpoint,
        enabled=enabled,
        expected_generation=expected_generation,
        server_ca_path=pki["server_ca"],
        client_ca_path=pki["client_ca"],
        server_cert_path=s_cert,
        server_key_path=s_key,
        server_ca_sha256=pki["server_ca_sha256"],
        client_ca_sha256=pki["client_ca_sha256"],
        server_spki_sha256=s_spki,
        authorized_clients=bindings,
        request_timeout_s=request_timeout_s,
        max_concurrent=max_concurrent,
        rate_limit_requests=500,
        rate_limit_window_s=10.0,
        allow_loopback_test=allow_loopback_test,
        listener_state_dir=listener_state_dir,
    )
    srv = ct.CustodianRpcServer(cfg)
    t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    t.start()
    ep = f"https://127.0.0.1:{srv.server_address[1]}"
    return srv, t, ep


def _stop_server(srv: ct.CustodianRpcServer, t: threading.Thread) -> None:
    srv.shutdown()
    srv.server_close()
    t.join(timeout=3.0)


def _raw_tls_post(
    endpoint: str,
    pki: dict[str, Any],
    client_name: str,
    path: str,
    body: bytes,
    *,
    method: str = "POST",
    content_type: str = "application/json",
    host_header: str | None = None,
    extra_headers: dict[str, str] | None = None,
    content_length_override: str | None = None,
    timeout_s: float = 5.0,
) -> tuple[int, bytes]:
    host, port_s = endpoint.removeprefix("https://").split(":")
    port = int(port_s)
    cli = pki["clients"][client_name]
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True
    ctx.load_verify_locations(cafile=str(pki["server_ca"]))
    ctx.load_cert_chain(certfile=str(cli["cert"]), keyfile=str(cli["key"]))
    raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw.settimeout(timeout_s)
    raw.connect((host, port))
    sock = ctx.wrap_socket(raw, server_hostname=host)
    try:
        cl = content_length_override if content_length_override is not None else str(len(body))
        lines = [
            f"{method} {path} HTTP/1.1",
            f"Host: {host_header or f'{host}:{port}'}",
            f"Content-Type: {content_type}",
            f"Content-Length: {cl}",
            "Connection: close",
        ]
        if extra_headers:
            for k, v in extra_headers.items():
                lines.append(f"{k}: {v}")
        req = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + body
        sock.sendall(req)
        buf = bytearray()
        while True:
            try:
                chunk = sock.recv(16384)
            except (ssl.SSLError, OSError):
                break
            if not chunk:
                break
            buf.extend(chunk)
        head, _, payload = bytes(buf).partition(b"\r\n\r\n")
        status_line = head.split(b"\r\n", 1)[0].decode("ascii", "replace")
        parts = status_line.split(" ", 2)
        status = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
        return status, payload
    finally:
        sock.close()


class _ScriptedTlsServer:
    """Minimal real TLS 1.3 mTLS server returning scripted raw HTTP responses."""

    def __init__(
        self,
        pki: dict[str, Any],
        responder,
        *,
        server_cert: Path | None = None,
        server_key: Path | None = None,
    ) -> None:
        self.pki = pki
        self.responder = responder
        self.calls = 0
        self._lock = threading.Lock()
        self._stop = threading.Event()
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(cafile=str(pki["client_ca"]))
        ctx.load_cert_chain(
            certfile=str(server_cert or pki["server_cert"]),
            keyfile=str(server_key or pki["server_key"]),
        )
        raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        raw.bind(("127.0.0.1", 0))
        raw.listen(16)
        raw.settimeout(0.1)
        self._raw = raw
        self.endpoint = f"https://127.0.0.1:{raw.getsockname()[1]}"
        self._sock = ctx.wrap_socket(raw, server_side=True, do_handshake_on_connect=False)
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            try:
                conn.settimeout(5.0)
                conn.do_handshake()
                with self._lock:
                    self.calls += 1
                    idx = self.calls
                reader = transport._DeadlineSocketReader(conn, time.monotonic() + 5.0)
                req_line = reader.read_crlf_line(2048, too_long_code="ERR")
                headers = transport._parse_headers_bounded(reader, error_code="ERR")
                cl = int(headers.get("content-length", ["0"])[0])
                body = reader.read_exact(cl, max_bytes=2 * 1024 * 1024) if cl else b""
                resp = self.responder(idx, req_line.decode("ascii"), headers, body)
                if resp is not None:
                    conn.sendall(resp)
            except Exception:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)


@pytest.fixture
def rlab(tmp_path, base_source, monkeypatch):
    clab = CustodyLab(tmp_path / "clab", base_source)
    pki = _make_custodian_pki(tmp_path)
    srv, t, ep = _start_server(clab.c_dir, pki, clab.run_id)
    monkeypatch.setattr(sync, "time", clab.clock)
    monkeypatch.setattr(io, "fetch", clab.get)
    try:
        yield clab, pki, srv, ep
    finally:
        _stop_server(srv, t)


def test_config_rejects_loopback_without_gate_wildcard_dns_plaintext_and_gates(rlab, tmp_path):
    clab, pki, srv, ep = rlab
    # Loopback forbidden by default (production mode).
    with pytest.raises(c.OperatorError, match="ERR_OP_ENDPOINT"):
        _client_cfg(pki, ep, "relying", clab.pin.custodian_pub_hex, allow_loopback_test=False).validate()
    # Wildcard, DNS, plaintext, public IP, path/query/userinfo, retries>0 all refused.
    bad_endpoints = [
        "https://0.0.0.0:8443",
        "https://localhost:8443",
        "https://8.8.8.8:8443",
        "http://10.48.0.5:8443",
        "https://10.48.0.5:8443/custodian",
        "https://10.48.0.5:8443?x=1",
        "https://user@10.48.0.5:8443",
    ]
    for bad in bad_endpoints:
        with pytest.raises(c.OperatorError, match="ERR_OP_ENDPOINT"):
            _client_cfg(pki, bad, "relying", clab.pin.custodian_pub_hex, allow_loopback_test=False).validate()
        with pytest.raises(c.OperatorError, match="ERR_OP_ENDPOINT"):
            _client_cfg(pki, bad, "relying", clab.pin.custodian_pub_hex, allow_loopback_test=True).validate()
    with pytest.raises(c.OperatorError, match=cust.ERR_SCOPE):
        _client_cfg(pki, ep, "relying", clab.pin.custodian_pub_hex, max_retries=1).validate()
    with pytest.raises(c.OperatorError, match="ERR_OP_CREDENTIAL_REUSE"):
        _client_cfg(
            pki, ep, "relying", clab.pin.custodian_pub_hex,
            server_spki_sha256=pki["clients"]["relying"]["spki"],
        ).validate()

    # Server refuses default disabled and wrong generation before binding.
    with pytest.raises(c.OperatorError, match=ct.ERR_RPC_DISABLED):
        _start_server(clab.c_dir, pki, clab.run_id, enabled=False)
    with pytest.raises(c.OperatorError, match=cust.ERR_CAS):
        _start_server(clab.c_dir, pki, clab.run_id, expected_generation=99)
    with pytest.raises(c.OperatorError, match="ERR_OP_ENDPOINT"):
        _start_server(clab.c_dir, pki, clab.run_id, allow_loopback_test=False)

    # Mismatched custodian_pub_hex refused.
    with pytest.raises(c.OperatorError, match=cust.ERR_AUTH):
        ct.RemoteCustodianClient(
            _client_cfg(pki, ep, "relying", "f" * 64),
            clab.pin, state_dir=tmp_path / "bad_pub_state", create_state=True,
        )

    # Remote client never exposes a local custodian root.
    rc = ct.RemoteCustodianClient(
        _client_cfg(pki, ep, "relying", clab.pin.custodian_pub_hex),
        clab.pin, state_dir=tmp_path / "rc_state", create_state=True,
    )
    assert not hasattr(rc, "root")
    assert not hasattr(rc, "_custodian")

    # Duck-typed fake and subclass of RemoteCustodianClient MUST be rejected by sync.open_run.
    class FakeSub(ct.RemoteCustodianClient):
        pass

    sub = FakeSub(_client_cfg(pki, ep, "relying", clab.pin.custodian_pub_hex), clab.pin, state_dir=tmp_path / "sub_state", create_state=True)
    with pytest.raises(c.OperatorError, match=cust.ERR_REQUIRED):
        sync.open_run(
            clab.w, create=True, run_id=clab.run_id,
            expected_config_sha256=clab.approval["config_sha256"],
            expected_generation=2, authorize=True, disposable_test=False,
            reference=sub, custodian_pin=clab.pin,
        )

    class Duck:
        is_disposable = False
        mode = "fake"
        pin = clab.pin
        state_dir = tmp_path / "duck_state"

    with pytest.raises(c.OperatorError, match=cust.ERR_REQUIRED):
        sync.open_run(
            clab.w, create=True, run_id=clab.run_id,
            expected_config_sha256=clab.approval["config_sha256"],
            expected_generation=2, authorize=True, disposable_test=False,
            reference=Duck(), custodian_pin=clab.pin,
        )


def test_genuine_mtls_read_lookup_writes_and_native_replay(rlab, tmp_path, monkeypatch):
    clab, pki, srv, ep = rlab
    wit_a = ct.RemoteCustodianClient(
        _client_cfg(pki, ep, "witness_a", clab.pin.custodian_pub_hex),
        clab.pin, state_dir=tmp_path / "wit_a_state", create_state=True,
    )
    rel = ct.RemoteCustodianClient(
        _client_cfg(pki, ep, "relying", clab.pin.custodian_pub_hex),
        clab.pin, state_dir=tmp_path / "rel_state", create_state=True,
    )
    assert rel.mode == "remote_custodian_mtls_48e1" and rel.is_disposable is False

    # Prove RemoteCustodianClient never instantiates a local Custodian.
    def forbid_local(_self, _dir):
        raise AssertionError("remote client must never instantiate Custodian")

    with monkeypatch.context() as m:
        m.setattr(cust.Custodian, "__init__", forbid_local)
        assert wit_a.fresh_read("a")["seq"] == 1
        rel.check(clab.approval, clab.run_id)
        # Native replay refuses fork and false output before mutating C.
        bf, wf, _ = clab.source["bundles"]["fork"]
        with pytest.raises(c.OperatorError, match=cust.ERR_CONTINUITY):
            wit_a.record_signed(clab.peers["a"], wf, bundle_raw=bf)
        bf2, wf2, _ = clab.source["bundles"]["fork2"]
        with pytest.raises(c.OperatorError, match="ERR_HISTORY_FORK"):
            wit_a.record_signed(clab.peers["a"], wf2, bundle_raw=bf2)
        b_bad, w_bad, _ = clab.source["bundles"]["false"]
        with pytest.raises(c.OperatorError, match="ERR_REPLAY_OUTPUT_MISMATCH"):
            wit_a.record_signed(clab.peers["a"], w_bad, bundle_raw=b_bad)
        # Genuine A2 witness extension succeeds and advances C via native replay.
        b2, w2, _ = clab.source["bundles"]["a2"]
        req_id = secrets.token_hex(32)
        r2 = wit_a.record_signed(clab.peers["a"], w2, bundle_raw=b2, request_id=req_id)
        assert r2["record"]["seq"] == 2 and r2["record"]["new_witness_head"]["count"] == 2
        # Exact idempotent retry over mTLS returns identical receipt without advancing seq.
        assert wit_a.record_signed(clab.peers["a"], w2, bundle_raw=b2, request_id=req_id) == r2
        # Relying client refreshes via /2 extension proof and validates witness envelope.
        raw_env, cp = rel.signed(clab.peers["a"])
        assert raw_env == w2 and cp["count"] == 2
        assert rel.retained_head("a") == (2, r2["record_digest"])

    assert clab.custodian.verify_chain(run_id=clab.run_id, peer_id="a")["head_seq"] == 2


def test_tls_pinning_san_ca_spki_and_role_scope_rejections(rlab, tmp_path):
    clab, pki, srv, ep = rlab
    # Wrong server CA pin.
    bad_ca = ct.RemoteCustodianClient(
        _client_cfg(pki, ep, "relying", clab.pin.custodian_pub_hex,
                    server_ca_path=pki["wrong_server_ca"], server_ca_sha256=pki["wrong_server_ca_sha256"]),
        clab.pin, state_dir=tmp_path / "s_bad_ca", create_state=True,
    )
    with pytest.raises(c.OperatorError, match=ct.ERR_TLS):
        bad_ca.fresh_read("a")

    # Wrong server SPKI pin.
    bad_spki = ct.RemoteCustodianClient(
        _client_cfg(pki, ep, "relying", clab.pin.custodian_pub_hex, server_spki_sha256="aa" * 32),
        clab.pin, state_dir=tmp_path / "s_bad_spki", create_state=True,
    )
    with pytest.raises(c.OperatorError, match="ERR_OP_SPKI_PIN_MISMATCH|ERR_CUSTODY_TRANSPORT_TLS"):
        bad_spki.fresh_read("a")

    # Server itself refuses to start with a wrong-SAN or expired server cert.
    with pytest.raises(c.OperatorError, match="ERR_OP_TLS"):
        _start_server(
            clab.c_dir, pki, clab.run_id,
            server_cert_key=("bad_san_cert", "bad_san_key", "bad_san_spki"),
        )
    with pytest.raises(c.OperatorError, match="ERR_OP_TLS"):
        _start_server(
            clab.c_dir, pki, clab.run_id,
            server_cert_key=("expired_cert", "expired_key", "expired_spki"),
        )

    # Client ALSO rejects wrong IP SAN, expired cert, and wrong-CA cert on the wire
    # even when the client knows the certificate's exact SPKI pin.
    for label, cert_k, key_k, spki_k in (
        ("bad_san", "bad_san_cert", "bad_san_key", "bad_san_spki"),
        ("expired", "expired_cert", "expired_key", "expired_spki"),
        ("wrong_ca", "wrong_ca_cert", "wrong_ca_key", "wrong_ca_spki"),
    ):
        rogue = _ScriptedTlsServer(
            pki,
            lambda *_a: b"",
            server_cert=pki[cert_k],
            server_key=pki[key_k],
        )
        try:
            rcli = ct.RemoteCustodianClient(
                _client_cfg(pki, rogue.endpoint, "relying", clab.pin.custodian_pub_hex, server_spki_sha256=pki[spki_k]),
                clab.pin, state_dir=tmp_path / f"s_{label}", create_state=True,
            )
            with pytest.raises(c.OperatorError, match=ct.ERR_TLS):
                rcli.fresh_read("a")
            assert rogue.calls == 0
        finally:
            rogue.close()

    # Wrong client CA and unlisted client SPKI and wrong client EKU rejected by server.
    for bad_cli in ("wrong_ca", "unlisted", "bad_eku"):
        payload = cust._canon({
            "version": ct.RPC_VERSION, "op": "read_extended",
            "params": {
                "run_id": clab.run_id, "peer_id": "a", "challenge": secrets.token_hex(32),
                "from_seq": 1, "from_record_digest": clab.pin.initial_receipts["a"]["record_digest"],
                "max_steps": 64,
            },
        })
        status, _ = _raw_tls_post(ep, pki, bad_cli, "/custodian/v1/rpc/read_extended", payload)
        assert status in (0, 401, 403), f"expected refusal for {bad_cli}, got {status}"

    # Role / scope enforcement: witness A cannot read B, write B, check_enrollment, get_slot_state, or commit_state_transition.
    seq1_d = clab.pin.initial_receipts["a"]["record_digest"]
    read_b = cust._canon({
        "version": ct.RPC_VERSION, "op": "read_extended",
        "params": {
            "run_id": clab.run_id, "peer_id": "b", "challenge": secrets.token_hex(32),
            "from_seq": 1, "from_record_digest": clab.pin.initial_receipts["b"]["record_digest"], "max_steps": 64,
        },
    })
    assert _raw_tls_post(ep, pki, "witness_a", "/custodian/v1/rpc/read_extended", read_b)[0] == 403
    assert _raw_tls_post(ep, pki, "witness_a", "/custodian/v1/rpc/get_slot_state",
                         cust._canon({"version": ct.RPC_VERSION, "op": "get_slot_state",
                                      "params": {"run_id": clab.run_id, "peer_id": "a"}}))[0] == 403
    assert _raw_tls_post(ep, pki, "witness_a", "/custodian/v1/rpc/check_enrollment",
                         cust._canon({"version": ct.RPC_VERSION, "op": "check_enrollment",
                                      "params": {"run_id": clab.run_id, "inventory": clab.approval}}))[0] == 403
    b2, w2, _ = clab.source["bundles"]["a2"]
    wit_a_body = cust._canon({
        "version": ct.RPC_VERSION, "op": "record_witness_signed",
        "params": {
            "run_id": clab.run_id, "peer_id": "a",
            "witness_envelope_b64": _b64(w2), "bundle_b64": _b64(b2),
            "expected_seq": 1, "expected_record_digest": seq1_d, "request_id": secrets.token_hex(32),
        },
    })
    # Relying W cannot submit witness signatures!
    assert _raw_tls_post(ep, pki, "relying", "/custodian/v1/rpc/record_witness_signed", wit_a_body)[0] == 403
    # Wrong run_id rejected.
    wrong_run = cust._canon({
        "version": ct.RPC_VERSION, "op": "read_extended",
        "params": {
            "run_id": "e" * 64, "peer_id": "a", "challenge": secrets.token_hex(32),
            "from_seq": 1, "from_record_digest": seq1_d, "max_steps": 64,
        },
    })
    assert _raw_tls_post(ep, pki, "relying", "/custodian/v1/rpc/read_extended", wrong_run)[0] == 403
    # Witness A cannot commit state transitions.
    st_body = cust._canon({
        "version": ct.RPC_VERSION, "op": "commit_state_transition",
        "params": {
            "run_id": clab.run_id, "peer_id": "a", "transition": "state_sync",
            "expected_seq": 1, "expected_record_digest": seq1_d, "request_id": secrets.token_hex(32),
            "old_state_b64": None, "new_state_b64": _b64(b"{}"),
            "package_sha256": None, "decision_sha256": None, "reason": None,
        },
    })
    assert _raw_tls_post(ep, pki, "witness_a", "/custodian/v1/rpc/commit_state_transition", st_body)[0] == 403
    assert clab.custodian.verify_chain(run_id=clab.run_id, peer_id="a")["head_seq"] == 1


def test_protocol_version_routes_schema_encoding_and_oversize_rejected(rlab, tmp_path):
    clab, pki, srv, ep = rlab
    seq1_d = clab.pin.initial_receipts["a"]["record_digest"]
    # Bad RPC version.
    bad_ver = cust._canon({
        "version": "ailee-custodian-rpc/999", "op": "read_extended",
        "params": {
            "run_id": clab.run_id, "peer_id": "a", "challenge": secrets.token_hex(32),
            "from_seq": 1, "from_record_digest": seq1_d, "max_steps": 64,
        },
    })
    st, pl = _raw_tls_post(ep, pki, "relying", "/custodian/v1/rpc/read_extended", bad_ver)
    assert st == 400 and json.loads(pl)["error"] == ct.ERR_RPC_VERSION
    # Disallowed / getattr probe routes.
    for route in ("__init__", "enroll", "set_enabled", "_load_key", "read_extended?x=1", "../read_extended"):
        st, _ = _raw_tls_post(ep, pki, "relying", f"/custodian/v1/rpc/{route}", b"{}")
        assert st in (400, 404), f"unexpected status for route {route}: {st}"
    # GET forbidden.
    assert _raw_tls_post(ep, pki, "relying", "/custodian/v1/rpc/read_extended", b"", method="GET")[0] == 405
    # Wrong Content-Type, Transfer-Encoding, wrong Host, op mismatch.
    good_read = cust._canon({
        "version": ct.RPC_VERSION, "op": "read_extended",
        "params": {
            "run_id": clab.run_id, "peer_id": "a", "challenge": secrets.token_hex(32),
            "from_seq": 1, "from_record_digest": seq1_d, "max_steps": 64,
        },
    })
    assert _raw_tls_post(ep, pki, "relying", "/custodian/v1/rpc/read_extended", good_read, content_type="text/plain")[0] == 400
    assert _raw_tls_post(ep, pki, "relying", "/custodian/v1/rpc/read_extended", good_read, extra_headers={"Transfer-Encoding": "chunked"})[0] == 400
    assert _raw_tls_post(ep, pki, "relying", "/custodian/v1/rpc/read_extended", good_read, host_header="evil.example:8443")[0] == 400
    assert _raw_tls_post(ep, pki, "relying", "/custodian/v1/rpc/lookup_request", good_read)[0] == 400
    # Non-canonical JSON (extra space), duplicate key, extra param field, non-canonical base64.
    assert _raw_tls_post(ep, pki, "relying", "/custodian/v1/rpc/read_extended", good_read.replace(b":", b": "))[0] == 400
    assert _raw_tls_post(ep, pki, "relying", "/custodian/v1/rpc/get_slot_state",
                         b'{"op":"get_slot_state","op":"get_slot_state","params":{},"version":"ailee-custodian-rpc/1"}')[0] == 400
    extra_param = cust._canon({
        "version": ct.RPC_VERSION, "op": "get_slot_state",
        "params": {"run_id": clab.run_id, "peer_id": "a", "extra": 1},
    })
    assert _raw_tls_post(ep, pki, "relying", "/custodian/v1/rpc/get_slot_state", extra_param)[0] == 400
    # Bad base64 padding / non-zero trailing pad bits rejected.
    bad_b64 = cust._canon({
        "version": ct.RPC_VERSION, "op": "record_witness_signed",
        "params": {
            "run_id": clab.run_id, "peer_id": "a",
            "witness_envelope_b64": "AB==", "bundle_b64": "AA==",
            "expected_seq": 1, "expected_record_digest": seq1_d, "request_id": secrets.token_hex(32),
        },
    })
    assert _raw_tls_post(ep, pki, "witness_a", "/custodian/v1/rpc/record_witness_signed", bad_b64)[0] == 400
    # Oversized Content-Length rejected before body allocation / C mutation.
    st, pl = _raw_tls_post(
        ep, pki, "relying", "/custodian/v1/rpc/get_slot_state", b"{}",
        content_length_override=str(ct.MAX_REQ_BYTES["get_slot_state"] + 1),
    )
    assert st == 413 and json.loads(pl)["error"] == ct.ERR_RPC_SIZE
    assert clab.custodian.verify_chain(run_id=clab.run_id, peer_id="a")["head_seq"] == 1


def test_no_extra_calls_on_timeout_redirect_503_and_concurrency_bound(rlab, tmp_path):
    clab, pki, srv, ep = rlab
    # Timeout -> exactly 1 call, no hidden retry.
    def slow_resp(_idx, _req, _hdrs, _body):
        time.sleep(1.5)
        return None

    slow = _ScriptedTlsServer(pki, slow_resp)
    try:
        cli = ct.RemoteCustodianClient(
            _client_cfg(pki, slow.endpoint, "relying", clab.pin.custodian_pub_hex, read_timeout_s=0.6),
            clab.pin, state_dir=tmp_path / "slow_state", create_state=True,
        )
        with pytest.raises(c.OperatorError, match=f"{ct.ERR_RPC_TIMEOUT}|{ct.ERR_RPC_UNAVAILABLE}"):
            cli.fresh_read("a")
        assert slow.calls == 1
    finally:
        slow.close()

    # 302 redirect and 503 unavailable -> exactly 1 call, no redirect follow, no retry.
    for status, reason in ((302, "Found"), (503, "Service Unavailable"), (429, "Too Many Requests")):
        def err_resp(_idx, _req, _hdrs, _body, st=status, rsn=reason):
            hdrs = f"HTTP/1.1 {st} {rsn}\r\nContent-Length: 0\r\nLocation: https://10.48.0.1:8443/\r\nConnection: close\r\n\r\n"
            return hdrs.encode("ascii")

        esrv = _ScriptedTlsServer(pki, err_resp)
        try:
            cli = ct.RemoteCustodianClient(
                _client_cfg(pki, esrv.endpoint, "relying", clab.pin.custodian_pub_hex),
                clab.pin, state_dir=tmp_path / f"err_{status}_state", create_state=True,
            )
            with pytest.raises(c.OperatorError):
                cli.fresh_read("a")
            assert esrv.calls == 1
        finally:
            esrv.close()

    # Oversized Content-Length response rejected before allocation.
    def huge_resp(_idx, _req, _hdrs, _body):
        cl = ct.MAX_RESP_BYTES["read_extended"] + 10
        return f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {cl}\r\nConnection: close\r\n\r\n".encode("ascii")

    hsrv = _ScriptedTlsServer(pki, huge_resp)
    try:
        cli = ct.RemoteCustodianClient(
            _client_cfg(pki, hsrv.endpoint, "relying", clab.pin.custodian_pub_hex),
            clab.pin, state_dir=tmp_path / "huge_state", create_state=True,
        )
        with pytest.raises(c.OperatorError, match=ct.ERR_RPC_SIZE):
            cli.fresh_read("a")
        assert hsrv.calls == 1
    finally:
        hsrv.close()

    # Concurrency saturation (max_concurrent=1) rejects excess request immediately without weakening custody.
    sat_srv, sat_t, sat_ep = _start_server(clab.c_dir, pki, clab.run_id, max_concurrent=1)
    try:
        sat_cli = ct.RemoteCustodianClient(
            _client_cfg(pki, sat_ep, "relying", clab.pin.custodian_pub_hex),
            clab.pin, state_dir=tmp_path / "sat_state", create_state=True,
        )
        # Hold the single server slot open with an idle TLS socket.
        raw_hold = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        raw_hold.settimeout(3.0)
        port = int(sat_ep.rsplit(":", 1)[1])
        raw_hold.connect(("127.0.0.1", port))
        try:
            time.sleep(0.1)
            with pytest.raises(c.OperatorError, match=f"{ct.ERR_RPC_UNAVAILABLE}|{ct.ERR_RPC_PROTOCOL}|{ct.ERR_TLS}"):
                sat_cli.fresh_read("a")
        finally:
            raw_hold.close()
        time.sleep(0.1)
        assert sat_cli.fresh_read("a")["seq"] == 1
    finally:
        _stop_server(sat_srv, sat_t)


def test_drop_connection_after_commit_restart_recovers_once(rlab, tmp_path, monkeypatch):
    clab, pki, srv, ep = rlab
    wit_state = tmp_path / "wit_drop_state"
    wit_a = ct.RemoteCustodianClient(
        _client_cfg(pki, ep, "witness_a", clab.pin.custodian_pub_hex),
        clab.pin, state_dir=wit_state, create_state=True,
    )
    b2, w2, _ = clab.source["bundles"]["a2"]
    req_id = "7" * 64
    armed = {"drop": True}
    real_send = ct.transport._send_all_deadline

    def drop_write(sock, data, deadline):
        if armed["drop"] and b'"record_witness_signed"' in data and b'"ok":true' in data:
            armed["drop"] = False
            raise OSError("simulated disconnect after C commit")
        return real_send(sock, data, deadline)

    with monkeypatch.context() as m:
        m.setattr(ct.transport, "_send_all_deadline", drop_write)
        with pytest.raises(c.OperatorError, match=f"{ct.ERR_RPC_UNAVAILABLE}|{ct.ERR_RPC_PROTOCOL}"):
            wit_a.record_signed(clab.peers["a"], w2, bundle_raw=b2, request_id=req_id)

    # C committed seq=2 exactly once; client still retains seq=1 and pending request.
    assert clab.custodian.verify_chain(run_id=clab.run_id, peer_id="a")["head_seq"] == 2
    assert wit_a.retained_head("a")[0] == 1
    pend = json.loads((wit_state / "client-state.json").read_bytes())["pending"]["a"]
    assert req_id in pend

    # Full W restart with fresh RemoteCustodianClient sharing durable state_dir.
    restarted = ct.RemoteCustodianClient(
        _client_cfg(pki, ep, "witness_a", clab.pin.custodian_pub_hex),
        clab.pin, state_dir=wit_state, create_state=False,
    )
    recovered = restarted.record_signed(clab.peers["a"], w2, bundle_raw=b2, request_id=req_id)
    assert recovered["record"]["seq"] == 2 and recovered["record"]["request_id"] == req_id
    assert restarted.retained_head("a") == (2, recovered["record_digest"])
    assert clab.custodian.verify_chain(run_id=clab.run_id, peer_id="a")["head_seq"] == 2
    assert req_id not in json.loads((wit_state / "client-state.json").read_bytes())["pending"]["a"]

    # Also prove drop-after-commit + restart + recover for commit_state_transition (`replace`).
    rel_state = tmp_path / "rel_drop_state"
    rel = ct.RemoteCustodianClient(
        _client_cfg(pki, ep, "relying", clab.pin.custodian_pub_hex),
        clab.pin, state_dir=rel_state, create_state=True,
    )
    init_state = {
        "version": sync.VERSION, "peer": "a", "run_id": clab.run_id,
        "approval": io.sha(c.encode_canonical_json(clab.approval)),
        "config_sha256": clab.approval["config_sha256"],
        "config_generation": clab.approval["generation"],
        "generation": clab.peers["a"]["generation"], "enabled": True,
        "revision": 1, "round": 0, "selected": None, "cursor": "", "phase": "idle",
        "intent": None, "attempts": 0, "remaining": {}, "exhausted": 0, "hold": None,
        "accepted": clab.row("a"), "signed": w2.hex(), "signed_count": 2,
        "signed_digest": recovered["record"]["new_witness_head"]["checkpoint_digest"],
        "retained": [], "audit": [], "controls": [], "eligible_ns": 0, "deadline_ns": 0,
    }
    init_raw = c.encode_canonical_json(init_state)
    state_req_id = "8" * 64
    armed_state = {"drop": True}

    def drop_state_write(sock, data, deadline):
        if armed_state["drop"] and b'"commit_state_transition"' in data and b'"ok":true' in data:
            armed_state["drop"] = False
            raise OSError("simulated disconnect after state commit")
        return real_send(sock, data, deadline)

    with monkeypatch.context() as m:
        m.setattr(ct.transport, "_send_all_deadline", drop_state_write)
        with pytest.raises(c.OperatorError, match=f"{ct.ERR_RPC_UNAVAILABLE}|{ct.ERR_RPC_PROTOCOL}"):
            rel.replace("a", None, init_raw, transition="state_sync", request_id=state_req_id)
    assert clab.custodian.verify_chain(run_id=clab.run_id, peer_id="a")["head_seq"] == 3
    rel_restarted = ct.RemoteCustodianClient(
        _client_cfg(pki, ep, "relying", clab.pin.custodian_pub_hex),
        clab.pin, state_dir=rel_state, create_state=False,
    )
    st_rec = rel_restarted.replace("a", None, init_raw, transition="state_sync", request_id=state_req_id)
    assert st_rec["record"]["seq"] == 3 and st_rec["record"]["request_id"] == state_req_id
    assert clab.custodian.verify_chain(run_id=clab.run_id, peer_id="a")["head_seq"] == 3
    rel_restarted.compare("a", init_raw)


def test_dot_48d_longer_divergent_journal_over_remote_transport(rlab, tmp_path):
    clab, pki, srv, ep = rlab
    c_a1_copy = shutil.copytree(clab.c_dir, tmp_path / "c_a1_copy")
    # Advance original C via real remote mTLS to seq=2 (A2).
    wit_a = ct.RemoteCustodianClient(
        _client_cfg(pki, ep, "witness_a", clab.pin.custodian_pub_hex),
        clab.pin, state_dir=tmp_path / "wit_a_div", create_state=True,
    )
    rel_state = tmp_path / "rel_div_state"
    rel = ct.RemoteCustodianClient(
        _client_cfg(pki, ep, "relying", clab.pin.custodian_pub_hex),
        clab.pin, state_dir=rel_state, create_state=True,
    )
    b2, w2, _ = clab.source["bundles"]["a2"]
    r2 = wit_a.record_signed(clab.peers["a"], w2, bundle_raw=b2)
    assert rel.fresh_read("a")["seq"] == 2
    retained_before = rel.retained_head("a")
    assert retained_before == (2, r2["record_digest"])

    # Serve restored older copy (same signing key!) and append 2 divergent same-A1 records -> seq=3.
    div_srv, div_t, div_ep = _start_server(c_a1_copy, pki, clab.run_id)
    try:
        alt_wit = ct.RemoteCustodianClient(
            _client_cfg(pki, div_ep, "witness_a", clab.pin.custodian_pub_hex),
            clab.pin, state_dir=tmp_path / "alt_wit_state", create_state=True,
        )
        b1, w1, _ = clab.source["bundles"]["a1"]
        alt_wit.record_signed(clab.peers["a"], w1, bundle_raw=b1, request_id="1" * 64)
        alt_r3 = alt_wit.record_signed(clab.peers["a"], w1, bundle_raw=b1, request_id="2" * 64)
        assert alt_r3["record"]["seq"] == 3
        # Original relying W (repointed to valid TLS 1.3 divergent server at higher seq=3) MUST reject!
        restarted_rel = ct.RemoteCustodianClient(
            _client_cfg(pki, div_ep, "relying", clab.pin.custodian_pub_hex),
            clab.pin, state_dir=rel_state, create_state=False,
        )
        with pytest.raises(c.OperatorError, match=cust.ERR_CHAIN):
            restarted_rel.fresh_read("a")
        assert restarted_rel.retained_head("a") == retained_before
    finally:
        _stop_server(div_srv, div_t)


def test_mixed_state_stale_challenge_truncated_invalid_proof_and_disable_race(rlab, tmp_path):
    clab, pki, srv, ep = rlab
    b2, w2, _ = clab.source["bundles"]["a2"]
    wit_a = ct.RemoteCustodianClient(
        _client_cfg(pki, ep, "witness_a", clab.pin.custodian_pub_hex),
        clab.pin, state_dir=tmp_path / "wit_mix", create_state=True,
    )
    r1 = clab.pin.initial_receipts["a"]
    r2 = wit_a.record_signed(clab.peers["a"], w2, bundle_raw=b2)
    b1, w1, _ = clab.source["bundles"]["a1"]
    key = clab.custodian._load_key(clab.pin.custodian_pub_hex)

    def _ok_json(op: str, result: dict[str, Any]) -> bytes:
        body = cust._canon({"ok": True, "op": op, "result": result, "version": ct.RPC_VERSION})
        return f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii") + body

    # 1. Mixed raw slot state: valid /2 read at seq=2, but get_slot_state mixes A1 envelope bytes with seq=2!
    def mixed_resp(_idx, req_line, _hdrs, req_body):
        doc = json.loads(req_body)
        if "/read_extended" in req_line:
            p = doc["params"]
            v2 = clab.custodian.fresh_read_extended(
                run_id=p["run_id"], peer_id=p["peer_id"], challenge=p["challenge"],
                from_seq=p["from_seq"], from_record_digest=p["from_record_digest"], max_steps=p["max_steps"],
            )
            return _ok_json("read_extended", {"response": v2})
        return _ok_json("get_slot_state", {
            "signed_envelope_b64": _b64(w1), "state_blob_b64": None,
            "seq": 2, "record_digest": r2["record_digest"],
        })

    msrv = _ScriptedTlsServer(pki, mixed_resp)
    try:
        cli = ct.RemoteCustodianClient(
            _client_cfg(pki, msrv.endpoint, "relying", clab.pin.custodian_pub_hex),
            clab.pin, state_dir=tmp_path / "mix_state", create_state=True,
        )
        with pytest.raises(c.OperatorError, match=cust.ERR_RECEIPT):
            cli.signed(clab.peers["a"])
    finally:
        msrv.close()

    # 2. Stale challenge mismatch.
    def stale_resp(_idx, _req_line, _hdrs, req_body):
        p = json.loads(req_body)["params"]
        v2 = clab.custodian.fresh_read_extended(
            run_id=p["run_id"], peer_id=p["peer_id"], challenge="9" * 64,
            from_seq=p["from_seq"], from_record_digest=p["from_record_digest"], max_steps=p["max_steps"],
        )
        return _ok_json("read_extended", {"response": v2})

    ssrv = _ScriptedTlsServer(pki, stale_resp)
    try:
        cli = ct.RemoteCustodianClient(
            _client_cfg(pki, ssrv.endpoint, "relying", clab.pin.custodian_pub_hex),
            clab.pin, state_dir=tmp_path / "stale_state", create_state=True,
        )
        with pytest.raises(c.OperatorError, match=cust.ERR_STALE):
            cli.fresh_read("a")
    finally:
        ssrv.close()

    # 3. Truncated response body.
    def trunc_resp(_idx, _req_line, _hdrs, _req_body):
        return b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 500\r\nConnection: close\r\n\r\n{\"ok\":true"

    tsrv = _ScriptedTlsServer(pki, trunc_resp)
    try:
        cli = ct.RemoteCustodianClient(
            _client_cfg(pki, tsrv.endpoint, "relying", clab.pin.custodian_pub_hex),
            clab.pin, state_dir=tmp_path / "trunc_state", create_state=True,
        )
        with pytest.raises(c.OperatorError, match=ct.ERR_RPC_PROTOCOL):
            cli.fresh_read("a")
    finally:
        tsrv.close()

    # 4. Invalid /2 proof (empty extension receipts for seq 1->2, re-signed by C's real key!).
    def bad_proof_resp(_idx, _req_line, _hdrs, req_body):
        p = json.loads(req_body)["params"]
        v2 = clab.custodian.fresh_read_extended(
            run_id=p["run_id"], peer_id=p["peer_id"], challenge=p["challenge"],
            from_seq=1, from_record_digest=r1["record_digest"], max_steps=64,
        )
        raw_body = {k: v for k, v in v2.items() if k != "signature"}
        raw_body["extension_receipts"] = []
        raw_body["signature"] = cust._sign_ed(key, cust._READ_V2_DOMAIN, raw_body)
        return _ok_json("read_extended", {"response": raw_body})

    psrv = _ScriptedTlsServer(pki, bad_proof_resp)
    try:
        cli = ct.RemoteCustodianClient(
            _client_cfg(pki, psrv.endpoint, "relying", clab.pin.custodian_pub_hex),
            clab.pin, state_dir=tmp_path / "bad_proof_state", create_state=True,
        )
        with pytest.raises(c.OperatorError, match=cust.ERR_CHAIN):
            cli.fresh_read("a")
    finally:
        psrv.close()

    # 4b. Mixed raw state_blob (wrong state_blob paired with valid seq=2) rejected on compare().
    def mixed_blob_resp(_idx, req_line, _hdrs, req_body):
        doc = json.loads(req_body)
        if "/read_extended" in req_line:
            p = doc["params"]
            v2 = clab.custodian.fresh_read_extended(
                run_id=p["run_id"], peer_id=p["peer_id"], challenge=p["challenge"],
                from_seq=p["from_seq"], from_record_digest=p["from_record_digest"], max_steps=p["max_steps"],
            )
            return _ok_json("read_extended", {"response": v2})
        return _ok_json("get_slot_state", {
            "signed_envelope_b64": _b64(w2), "state_blob_b64": _b64(b'{"tampered":true}'),
            "seq": 2, "record_digest": r2["record_digest"],
        })

    mbsrv = _ScriptedTlsServer(pki, mixed_blob_resp)
    try:
        cli = ct.RemoteCustodianClient(
            _client_cfg(pki, mbsrv.endpoint, "relying", clab.pin.custodian_pub_hex),
            clab.pin, state_dir=tmp_path / "mix_blob_state", create_state=True,
        )
        with pytest.raises(c.OperatorError, match=cust.ERR_SPLIT):
            cli.compare("a", b'{"tampered":true}')
    finally:
        mbsrv.close()

    # 4c. lookup_request challenge mismatch rejected over remote transport.
    def bad_lookup_resp(_idx, _req_line, _hdrs, req_body):
        p = json.loads(req_body)["params"]
        lk = clab.custodian.lookup_request(
            run_id=p["run_id"], peer_id=p["peer_id"], request_id=p["request_id"], challenge="5" * 64,
        )
        return _ok_json("lookup_request", {"response": lk})

    lsrv = _ScriptedTlsServer(pki, bad_lookup_resp)
    try:
        cli = ct.RemoteCustodianClient(
            _client_cfg(pki, lsrv.endpoint, "witness_a", clab.pin.custodian_pub_hex),
            clab.pin, state_dir=tmp_path / "bad_lk_state", create_state=True,
        )
        with pytest.raises(c.OperatorError, match=cust.ERR_STALE):
            cli.record_signed(clab.peers["a"], w2, bundle_raw=b2, request_id=r2["record"]["request_id"])
    finally:
        lsrv.close()

    # 5. Disable / generation race fails closed on server pinned to generation 2.
    clab.custodian.set_enabled(enabled=False, expected_generation=2, reason="race disable")
    with pytest.raises(c.OperatorError, match=cust.ERR_DISABLED):
        wit_a.fresh_read("a")
    clab.custodian.set_enabled(enabled=True, expected_generation=3, reason="race reenable")
    with pytest.raises(c.OperatorError, match=cust.ERR_CAS):
        wit_a.fresh_read("a")

    # 6. Missing / corrupt client state_dir fails closed without connecting.
    cs_path = tmp_path / "wit_mix" / "client-state.json"
    saved = cs_path.read_bytes()
    cs_path.unlink()
    with pytest.raises(c.OperatorError, match=cust.ERR_CLIENT_MISSING):
        ct.RemoteCustodianClient(_client_cfg(pki, ep, "witness_a", clab.pin.custodian_pub_hex), clab.pin, state_dir=tmp_path / "wit_mix")
    c.atomic_write_new_mode(cs_path, b"{bad", 0o600)
    with pytest.raises(c.OperatorError, match=cust.ERR_CLIENT_CORRUPT):
        ct.RemoteCustodianClient(_client_cfg(pki, ep, "witness_a", clab.pin.custodian_pub_hex), clab.pin, state_dir=tmp_path / "wit_mix")
    c.atomic_replace_private(cs_path, saved)


def test_two_peer_sync_and_guarded_handoff_remote_no_authority_leak(tmp_path, bins, monkeypatch):
    root = tmp_path / "e2e"
    root.mkdir(mode=0o700)
    lab = full_lab.__wrapped__(root, bins, edge_pki.__wrapped__(root))
    for name in ("producer_a", "producer_b", "witness_a", "witness_b"):
        c.set_enabled(lab["dirs"][name], enabled=True, expected_generation=1, reason="e48e1")
    clab = CustodyLab(tmp_path / "clab", {**lab, "bundles": {}}, start_gen_witness=True)
    pki = _make_custodian_pki(tmp_path)
    srv, t, ep = _start_server(clab.c_dir, pki, clab.run_id)
    try:
        d = lab["dirs"]
        wit_a = ct.RemoteCustodianClient(
            _client_cfg(pki, ep, "witness_a", clab.pin.custodian_pub_hex),
            clab.pin, state_dir=tmp_path / "state_wit_a", create_state=True,
        )
        wit_b = ct.RemoteCustodianClient(
            _client_cfg(pki, ep, "witness_b", clab.pin.custodian_pub_hex),
            clab.pin, state_dir=tmp_path / "state_wit_b", create_state=True,
        )
        rel = ct.RemoteCustodianClient(
            _client_cfg(pki, ep, "relying", clab.pin.custodian_pub_hex),
            clab.pin, state_dir=tmp_path / "state_relying", create_state=True,
        )

        # Producer A and B commit and prepare immutable handoffs.
        b_a1, b_b1 = root / "a1.bundle", root / "b1.bundle"
        _run_op(bins, d["producer_a"], lab["meta_a"]["trust_sha256"], "1" * 32, "1100000019000000", "add", b_a1)
        _run_op(bins, d["producer_b"], lab["meta_b"]["trust_sha256"], "2" * 32, "0500000007000000", "add", b_b1)
        h_a1, h_b1 = root / "h-a1", root / "h-b1"
        handoff.prepare_handoff(d["producer_a"], bundle_path=b_a1, out_dir=h_a1)
        handoff.prepare_handoff(d["producer_b"], bundle_path=b_b1, out_dir=h_b1)

        # handoff.sign_handoff rejects duck-typed fake and subclass clients.
        class SubCli(ct.RemoteCustodianClient):
            pass

        sub_w = SubCli(
            _client_cfg(pki, ep, "witness_a", clab.pin.custodian_pub_hex),
            clab.pin, state_dir=tmp_path / "state_sub_w", create_state=True,
        )
        with pytest.raises(c.OperatorError, match=cust.ERR_SCOPE):
            handoff.sign_handoff(
                d["witness_a"], handoff_dir=h_a1, out_dir=root / "r-sub-reject",
                custodian=sub_w, custodian_pin=clab.pin,
            )
        assert not (root / "r-sub-reject").exists()

        # Drop connection after C commits witness A's handoff record -> output withheld;
        # restart witness A client and replay -> recovers identical receipt once!
        real_send = ct.transport._send_all_deadline
        armed = {"drop": True}
        def drop_hand(sock, data, deadline):
            if armed["drop"] and b'"record_witness_signed"' in data and b'"ok":true' in data:
                armed["drop"] = False
                raise OSError("drop after witness commit")
            return real_send(sock, data, deadline)
        with monkeypatch.context() as m:
            m.setattr(ct.transport, "_send_all_deadline", drop_hand)
            with pytest.raises(c.OperatorError, match="ERR_OP_WITNESS_COMMITTED"):
                handoff.sign_handoff(
                    d["witness_a"], handoff_dir=h_a1, out_dir=root / "r-a1-drop",
                    custodian=wit_a, custodian_pin=clab.pin,
                )
        assert not (root / "r-a1-drop").exists()
        assert clab.custodian.verify_chain(run_id=clab.run_id, peer_id="a")["head_seq"] == 2
        wit_a_restarted = ct.RemoteCustodianClient(
            _client_cfg(pki, ep, "witness_a", clab.pin.custodian_pub_hex),
            clab.pin, state_dir=tmp_path / "state_wit_a", create_state=False,
        )
        r_a1, r_b1 = root / "r-a1", root / "r-b1"
        assert handoff.sign_handoff(d["witness_a"], handoff_dir=h_a1, out_dir=r_a1,
                                    custodian=wit_a_restarted, custodian_pin=clab.pin)["signed"] is True
        assert handoff.sign_handoff(d["witness_b"], handoff_dir=h_b1, out_dir=r_b1,
                                    custodian=wit_b, custodian_pin=clab.pin)["signed"] is True
        assert clab.custodian.verify_chain(run_id=clab.run_id, peer_id="a")["head_seq"] == 2
        assert clab.custodian.verify_chain(run_id=clab.run_id, peer_id="b")["head_seq"] == 2

        # Build interchange packages from the handoff outputs and sync both peers via remote relying client.
        pkgs = {
            "a": contract.build_package(
                (h_a1 / "bundle.cbor").read_bytes(), (d["producer_a"] / "roles/trust.cbor").read_bytes(),
                lab["meta_a"]["trust_sha256"], witness_raw=(r_a1 / "witness.sig").read_bytes(),
            )[0],
            "b": contract.build_package(
                (h_b1 / "bundle.cbor").read_bytes(), (d["producer_b"] / "roles/trust.cbor").read_bytes(),
                lab["meta_b"]["trust_sha256"], witness_raw=(r_b1 / "witness.sig").read_bytes(),
            )[0],
        }
        monkeypatch.setattr(sync, "time", clab.clock)
        monkeypatch.setattr(io, "fetch", lambda peer, _f, digest, _b: index(io.sha(pkgs[peer["peer_id"]])) if digest is None else pkgs[peer["peer_id"]])
        run = sync.open_run(
            clab.w, create=True, run_id=clab.run_id,
            expected_config_sha256=clab.approval["config_sha256"],
            expected_generation=2, authorize=True, disposable_test=False,
            reference=rel, custodian_pin=clab.pin,
        )
        res = run.tick()
        assert res["a"]["status"] == "new" and res["b"]["status"] == "new"
        assert res["a"]["custody_mode"] == "remote_custodian_mtls_48e1"
        assert res["a"]["cross_host_custody"] == "blocked_48e2"
        assert res["a"]["custody_independence_proven"] is False
        assert clab.row("a")["version"] == 1 and clab.row("b")["version"] == 1
    finally:
        _stop_server(srv, t)


def test_cli_serve_disabled_by_default_and_listener_lease_exclusive(rlab, tmp_path):
    clab, pki, _srv, _ep = rlab
    lease_dir = tmp_path / "lease_state"
    lease_dir.mkdir(mode=0o700)
    # Without --enable-rpc, CLI refuses before binding.
    proc = subprocess.run(
        [
            sys.executable, "-B", "-m", "pilots.network.custodian_transport", "serve",
            "--custodian-dir", str(clab.c_dir),
            "--endpoint", "https://127.0.0.1:0",
            "--expected-generation", "2",
            "--server-ca", str(pki["server_ca"]),
            "--client-ca", str(pki["client_ca"]),
            "--server-cert", str(pki["server_cert"]),
            "--server-key", str(pki["server_key"]),
            "--server-ca-sha256", pki["server_ca_sha256"],
            "--client-ca-sha256", pki["client_ca_sha256"],
            "--server-spki-sha256", pki["server_spki_sha256"],
            "--clients-file", str(tmp_path / "clients.json"),
            "--listener-state-dir", str(lease_dir),
            "--allow-loopback-test",
        ],
        capture_output=True, text=True, timeout=15, check=False,
    )
    assert proc.returncode == 1 and json.loads(proc.stderr)["error"] == ct.ERR_RPC_DISABLED

    # Second server on same listener_state_dir fails closed with ERR_OP_BUSY.
    s1, t1, _ = _start_server(clab.c_dir, pki, clab.run_id, listener_state_dir=lease_dir)
    try:
        with pytest.raises(c.OperatorError, match="ERR_OP_BUSY"):
            _start_server(clab.c_dir, pki, clab.run_id, listener_state_dir=lease_dir)
    finally:
        _stop_server(s1, t1)
