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
        status, _ = _raw_tls_post(ep, pki, bad_cli, "/custodian/v2/rpc/read_extended", payload)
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
    assert _raw_tls_post(ep, pki, "witness_a", "/custodian/v2/rpc/read_extended", read_b)[0] == 403
    assert _raw_tls_post(ep, pki, "witness_a", "/custodian/v2/rpc/get_slot_state",
                         cust._canon({"version": ct.RPC_VERSION, "op": "get_slot_state",
                                      "params": {"run_id": clab.run_id, "peer_id": "a"}}))[0] == 403
    assert _raw_tls_post(ep, pki, "witness_a", "/custodian/v2/rpc/check_enrollment",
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
    assert _raw_tls_post(ep, pki, "relying", "/custodian/v2/rpc/record_witness_signed", wit_a_body)[0] == 403
    # Wrong run_id rejected.
    wrong_run = cust._canon({
        "version": ct.RPC_VERSION, "op": "read_extended",
        "params": {
            "run_id": "e" * 64, "peer_id": "a", "challenge": secrets.token_hex(32),
            "from_seq": 1, "from_record_digest": seq1_d, "max_steps": 64,
        },
    })
    assert _raw_tls_post(ep, pki, "relying", "/custodian/v2/rpc/read_extended", wrong_run)[0] == 403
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
    assert _raw_tls_post(ep, pki, "witness_a", "/custodian/v2/rpc/commit_state_transition", st_body)[0] == 403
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
    st, pl = _raw_tls_post(ep, pki, "relying", "/custodian/v2/rpc/read_extended", bad_ver)
    assert st == 400 and json.loads(pl)["error"] == ct.ERR_RPC_VERSION
    # Disallowed / getattr probe routes.
    for route in ("__init__", "enroll", "set_enabled", "_load_key", "read_extended?x=1", "../read_extended"):
        st, _ = _raw_tls_post(ep, pki, "relying", f"/custodian/v2/rpc/{route}", b"{}")
        assert st in (400, 404), f"unexpected status for route {route}: {st}"
    # GET forbidden.
    assert _raw_tls_post(ep, pki, "relying", "/custodian/v2/rpc/read_extended", b"", method="GET")[0] == 405
    # Wrong Content-Type, Transfer-Encoding, wrong Host, op mismatch.
    good_read = cust._canon({
        "version": ct.RPC_VERSION, "op": "read_extended",
        "params": {
            "run_id": clab.run_id, "peer_id": "a", "challenge": secrets.token_hex(32),
            "from_seq": 1, "from_record_digest": seq1_d, "max_steps": 64,
        },
    })
    assert _raw_tls_post(ep, pki, "relying", "/custodian/v2/rpc/read_extended", good_read, content_type="text/plain")[0] == 400
    assert _raw_tls_post(ep, pki, "relying", "/custodian/v2/rpc/read_extended", good_read, extra_headers={"Transfer-Encoding": "chunked"})[0] == 400
    assert _raw_tls_post(ep, pki, "relying", "/custodian/v2/rpc/read_extended", good_read, host_header="evil.example:8443")[0] == 400
    assert _raw_tls_post(ep, pki, "relying", "/custodian/v2/rpc/lookup_request", good_read)[0] == 400
    # Non-canonical JSON (extra space), duplicate key, extra param field, non-canonical base64.
    assert _raw_tls_post(ep, pki, "relying", "/custodian/v2/rpc/read_extended", good_read.replace(b":", b": "))[0] == 400
    assert _raw_tls_post(ep, pki, "relying", "/custodian/v2/rpc/get_slot_state",
                         b'{"op":"get_slot_state","op":"get_slot_state","params":{},"version":"ailee-custodian-rpc/2"}')[0] == 400
    extra_param = cust._canon({
        "version": ct.RPC_VERSION, "op": "get_slot_state",
        "params": {"run_id": clab.run_id, "peer_id": "a", "extra": 1},
    })
    assert _raw_tls_post(ep, pki, "relying", "/custodian/v2/rpc/get_slot_state", extra_param)[0] == 400
    # Bad base64 padding / non-zero trailing pad bits rejected.
    bad_b64 = cust._canon({
        "version": ct.RPC_VERSION, "op": "record_witness_signed",
        "params": {
            "run_id": clab.run_id, "peer_id": "a",
            "witness_envelope_b64": "AB==", "bundle_b64": "AA==",
            "expected_seq": 1, "expected_record_digest": seq1_d, "request_id": secrets.token_hex(32),
        },
    })
    # Obtain a real token for these exact malformed bytes: the request must
    # reach the original base64 validator, not merely fail for no permit.
    malformed = json.loads(bad_b64)
    be = ct.RemoteCustodianBackend(_client_cfg(pki, ep, "witness_a", clab.pin.custodian_pub_hex))
    permit = _issue_test_permit(be, "record_witness_signed", malformed["params"])
    malformed["permit_id"] = permit["permit_id"]
    st, pl = _raw_tls_post(ep, pki, "witness_a", "/custodian/v2/rpc/record_witness_signed", cust._canon(malformed))
    assert st == 400 and json.loads(pl)["error"] == ct.ERR_RPC_SCHEMA
    # v1 cannot silently bypass the new mutation contract.
    assert _raw_tls_post(ep, pki, "witness_a", "/custodian/v1/rpc/record_witness_signed", bad_b64)[0] == 404
    # Oversized Content-Length rejected before body allocation / C mutation.
    st, pl = _raw_tls_post(
        ep, pki, "relying", "/custodian/v2/rpc/get_slot_state", b"{}",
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
    # Use a disjoint custodian_dir copy because rlab's listener already owns clab.c_dir exclusively.
    sat_c_dir = shutil.copytree(clab.c_dir, tmp_path / "sat_c_dir")
    sat_srv, sat_t, sat_ep = _start_server(sat_c_dir, pki, clab.run_id, max_concurrent=1)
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
        if armed["drop"] and b'"op":"record_witness_signed"' in data and b'"ok":true' in data:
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
        if armed_state["drop"] and b'"op":"commit_state_transition"' in data and b'"ok":true' in data:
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
    # The old listener was permanently revoked on disable. It must not
    # resume admission merely because the custodian was re-enabled.
    with pytest.raises(c.OperatorError, match=ct.ERR_RPC_UNAVAILABLE):
        wit_a.fresh_read("a")
    assert not srv._is_live()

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
            if armed["drop"] and b'"op":"record_witness_signed"' in data and b'"ok":true' in data:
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
    # Use a disjoint custodian_dir copy because rlab's listener already owns clab.c_dir exclusively.
    lease_c_dir = shutil.copytree(clab.c_dir, tmp_path / "lease_c_dir")
    s1, t1, _ = _start_server(lease_c_dir, pki, clab.run_id, listener_state_dir=lease_dir)
    try:
        with pytest.raises(c.OperatorError, match="ERR_OP_BUSY"):
            _start_server(lease_c_dir, pki, clab.run_id, listener_state_dir=lease_dir)
    finally:
        _stop_server(s1, t1)


# --- Phase 48E.1 Remediation Regressions (Gates 1, 2, 3) ---


def _make_init_sync_state(clab: CustodyLab, signed_env: bytes, signed_count: int, signed_digest: str) -> bytes:
    doc = {
        "version": sync.VERSION, "peer": "a", "run_id": clab.run_id,
        "approval": io.sha(c.encode_canonical_json(clab.approval)),
        "config_sha256": clab.approval["config_sha256"],
        "config_generation": clab.approval["generation"],
        "generation": clab.peers["a"]["generation"], "enabled": True,
        "revision": 1, "round": 0, "selected": None, "cursor": "", "phase": "idle",
        "intent": None, "attempts": 0, "remaining": {}, "exhausted": 0, "hold": None,
        "accepted": clab.row("a"), "signed": signed_env.hex(), "signed_count": signed_count,
        "signed_digest": signed_digest,
        "retained": [], "audit": [], "controls": [], "eligible_ns": 0, "deadline_ns": 0,
    }
    return c.encode_canonical_json(doc)


def _start_server_cfg(
    c_dir: Path,
    pki: dict[str, Any],
    run_id: str,
    **overrides: Any,
) -> tuple[ct.CustodianRpcServer, threading.Thread, str]:
    bindings = (
        ct.ClientRoleBinding(
            client_id="witness-a", role="witness",
            spki_sha256=pki["clients"]["witness_a"]["spki"],
            run_id=run_id, peer_ids=frozenset(("a",)),
        ),
        ct.ClientRoleBinding(
            client_id="witness-b", role="witness",
            spki_sha256=pki["clients"]["witness_b"]["spki"],
            run_id=run_id, peer_ids=frozenset(("b",)),
        ),
        ct.ClientRoleBinding(
            client_id="relying-w", role="relying",
            spki_sha256=pki["clients"]["relying"]["spki"],
            run_id=run_id, peer_ids=frozenset(("a", "b")),
        ),
    )
    args: dict[str, Any] = dict(
        custodian_dir=c_dir,
        endpoint="https://127.0.0.1:0",
        enabled=True,
        expected_generation=2,
        server_ca_path=pki["server_ca"],
        client_ca_path=pki["client_ca"],
        server_cert_path=pki["server_cert"],
        server_key_path=pki["server_key"],
        server_ca_sha256=pki["server_ca_sha256"],
        client_ca_sha256=pki["client_ca_sha256"],
        server_spki_sha256=pki["server_spki_sha256"],
        authorized_clients=bindings,
        request_timeout_s=10.0,
        drain_timeout_s=5.0,
        max_concurrent=8,
        rate_limit_requests=500,
        rate_limit_window_s=10.0,
        allow_loopback_test=True,
        listener_state_dir=None,
    )
    args.update(overrides)
    srv = ct.CustodianRpcServer(ct.CustodianRpcConfig(**args))
    t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    t.start()
    return srv, t, f"https://127.0.0.1:{srv.server_address[1]}"


def test_gate1_dot_paused_handler_race_fences_and_retains_lease(tmp_path, base_source, monkeypatch):
    clab = CustodyLab(tmp_path / "g1_dot", base_source)
    pki = _make_custodian_pki(tmp_path)
    lease_dir = tmp_path / "lease_1"
    lease_dir_alt = tmp_path / "lease_2"
    lease_dir.mkdir(mode=0o700)
    lease_dir_alt.mkdir(mode=0o700)
    b2, w2, _ = clab.source["bundles"]["a2"]

    entered = threading.Event()
    release = threading.Event()
    real_handler = ct.ROUTES["record_witness_signed"]

    def paused_handler(custodian, binding, params, rpc_guard, deadline):
        entered.set()
        release.wait(timeout=10.0)
        return real_handler(custodian, binding, params, rpc_guard, deadline)

    monkeypatch.setitem(ct.ROUTES, "record_witness_signed", paused_handler)
    l1, t1, ep1 = _start_server_cfg(
        clab.c_dir, pki, clab.run_id, listener_state_dir=lease_dir, drain_timeout_s=0.3
    )
    assert l1.state == "RUNNING" and l1.owner_epoch == 1 and l1.lease_owned is True
    old_guard = l1._rpc_guard

    wit_cli = ct.RemoteCustodianClient(
        _client_cfg(pki, ep1, "witness_a", clab.pin.custodian_pub_hex),
        clab.pin, state_dir=tmp_path / "wit_dot", create_state=True,
    )
    res: dict[str, Any] = {}

    def call() -> None:
        try:
            res["receipt"] = wit_cli.record_signed(clab.peers["a"], w2, bundle_raw=b2, request_id="a" * 64)
        except Exception as exc:
            res["error"] = getattr(exc, "code", type(exc).__name__)

    wt = threading.Thread(target=call, daemon=True)
    wt.start()
    assert entered.wait(timeout=5.0)
    assert l1.active_worker_count == 1

    # Shutdown/close MUST time out while worker is active, stay DRAINING, and retain the lease.
    with pytest.raises(c.OperatorError, match="ERR_OP_BUSY"):
        l1.shutdown()
    assert l1.state == "DRAINING" and l1.lease_owned is True
    with pytest.raises(c.OperatorError, match="ERR_OP_BUSY"):
        l1.server_close()
    assert l1.state == "DRAINING" and l1.lease_owned is True

    # On-disk listener ownership state is already revoked (active=False).
    owner_doc = json.loads((clab.c_dir / cust.LISTENER_STATE_FILE).read_bytes())
    assert owner_doc["active"] is False and owner_doc["owner_epoch"] == 1

    # Replacement listener cannot acquire ownership via same dir, different dir, or omitted dir.
    for alt in (lease_dir, lease_dir_alt, None):
        with pytest.raises(c.OperatorError, match="ERR_OP_BUSY"):
            _start_server_cfg(clab.c_dir, pki, clab.run_id, listener_state_dir=alt)

    # Release paused handler: L1 worker MUST fail without mutating C.
    release.set()
    wt.join(timeout=5.0)
    t1.join(timeout=5.0)
    assert "receipt" not in res
    assert clab.custodian.verify_chain(run_id=clab.run_id, peer_id="a")["head_seq"] == 1
    # The client and accept-loop threads can exit before the worker's
    # finally block unregisters it. server_close is the bounded drain barrier.
    # Assert zero workers and no mutation AFTER that barrier, not after a
    # client-side join that has no happens-before relationship to unregister.
    l1.server_close()
    assert l1.active_worker_count == 0
    assert clab.custodian.verify_chain(run_id=clab.run_id, peer_id="a")["head_seq"] == 1
    assert l1.state == "CLOSED" and l1.lease_owned is False
    l1.shutdown()
    l1.server_close()
    assert l1.state == "CLOSED"

    # L2 starts cleanly on the exact same lease dir with strictly higher owner_epoch.
    l2, t2, ep2 = _start_server_cfg(clab.c_dir, pki, clab.run_id, listener_state_dir=lease_dir)
    try:
        assert l2.state == "RUNNING" and l2.owner_epoch == 2 and l2.lease_owned is True
        # Old L1 guard (epoch 1) MUST be refused by Custodian even at the same config generation (2).
        seq1_d = clab.pin.initial_receipts["a"]["record_digest"]
        with pytest.raises(c.OperatorError, match=cust.ERR_RPC_UNAVAILABLE):
            clab.custodian.record_witness_signed(
                run_id=clab.run_id, peer_id="a", witness_envelope=w2, bundle_raw=b2,
                expected_seq=1, expected_record_digest=seq1_d, request_id="c" * 64,
                _rpc_guard=old_guard,
            )
        # Plain generation-only 2-tuple MUST be rejected.
        with pytest.raises(c.OperatorError, match=cust.ERR_SCOPE):
            clab.custodian.record_witness_signed(
                run_id=clab.run_id, peer_id="a", witness_envelope=w2, bundle_raw=b2,
                expected_seq=1, expected_record_digest=seq1_d, request_id="d" * 64,
                _rpc_guard=(2, l2._custodian_config_sha256),  # type: ignore[arg-type]
            )
        assert clab.custodian.verify_chain(run_id=clab.run_id, peer_id="a")["head_seq"] == 1
        # L2 commits cleanly with exact receipt & journal sequence.
        wit_cli2 = ct.RemoteCustodianClient(
            _client_cfg(pki, ep2, "witness_a", clab.pin.custodian_pub_hex),
            clab.pin, state_dir=tmp_path / "wit_dot_2", create_state=True,
        )
        r2 = wit_cli2.record_signed(clab.peers["a"], w2, bundle_raw=b2, request_id="a" * 64)
        assert r2["record"]["seq"] == 2
        assert clab.custodian.verify_chain(run_id=clab.run_id, peer_id="a")["head_seq"] == 2
    finally:
        _stop_server(l2, t2)


@pytest.mark.parametrize("phase", ["handshake", "partial_body"])
def test_drain_interrupts_io_without_cross_thread_socket_close(tmp_path, base_source, monkeypatch, phase):
    """Descriptor and TLS state remain worker-owned until it leaves I/O."""
    pki = _make_custodian_pki(tmp_path)
    clab = CustodyLab(tmp_path / "io_owner", base_source)
    entered = threading.Event()
    resume = threading.Event()
    interrupted = threading.Event()
    observed = {}
    original_handshake = ssl.SSLSocket.do_handshake
    original_read_exact = transport._DeadlineSocketReader.read_exact
    original_shutdown = socket.socket.shutdown

    def pause(conn):
        observed["conn"] = conn
        observed["fd"] = conn.fileno()
        observed["sslobj"] = conn._sslobj
        entered.set()
        assert resume.wait(timeout=5.0)

    def paused_handshake(conn, *args, **kwargs):
        if phase == "handshake" and conn.server_side:
            pause(conn)
        return original_handshake(conn, *args, **kwargs)

    def paused_body(reader, *args, **kwargs):
        if phase == "partial_body" and reader._sock.server_side:
            pause(reader._sock)
        return original_read_exact(reader, *args, **kwargs)

    def note_shutdown(conn, how):
        try:
            return original_shutdown(conn, how)
        finally:
            if conn is observed.get("conn"):
                interrupted.set()

    monkeypatch.setattr(ssl.SSLSocket, "do_handshake", paused_handshake)
    monkeypatch.setattr(transport._DeadlineSocketReader, "read_exact", paused_body)
    monkeypatch.setattr(socket.socket, "shutdown", note_shutdown)
    srv, serve, ep = _start_server_cfg(clab.c_dir, pki, clab.run_id, request_timeout_s=10.0)
    port = int(ep.rsplit(":", 1)[1])
    client = socket.create_connection(("127.0.0.1", port), timeout=5.0)
    stopper = None
    result = {}
    try:
        if phase == "partial_body":
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
            ctx.load_verify_locations(cafile=str(pki["server_ca"]))
            cli = pki["clients"]["witness_a"]
            ctx.load_cert_chain(certfile=str(cli["cert"]), keyfile=str(cli["key"]))
            client = ctx.wrap_socket(client, server_hostname="127.0.0.1")
            client.sendall((
                f"POST {ct.RPC_PREFIX}issue_permit HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{port}\r\n"
                "Content-Type: application/json\r\nContent-Length: 10\r\n\r\n{"
            ).encode("ascii"))
        assert entered.wait(timeout=5.0)
        assert srv.active_worker_count == 1
        stopper = threading.Thread(target=lambda: result.setdefault("err", _capture_err(srv.shutdown)), daemon=True)
        stopper.start()
        assert interrupted.wait(timeout=2.0)
        assert srv.state == "DRAINING" and srv.lease_owned
        # Even while the worker is paused, cancellation may only interrupt
        # TCP. It must not close/recycle the descriptor or clear SSL state.
        assert observed["conn"].fileno() == observed["fd"] >= 0
        assert observed["conn"]._sslobj is observed["sslobj"] is not None
        resume.set()
        stopper.join(timeout=2.0)
        assert not stopper.is_alive() and result == {"err": None}
        srv.server_close()
        serve.join(timeout=2.0)
        assert not serve.is_alive()
        assert srv.state == "CLOSED" and srv.active_worker_count == 0 and not srv.lease_owned
        assert observed["conn"].fileno() == -1
        assert clab.custodian.verify_chain(run_id=clab.run_id, peer_id="a")["head_seq"] == 1
    finally:
        resume.set()
        client.close()
        if stopper is not None:
            stopper.join(timeout=6.0)
        if srv.state != "CLOSED":
            _stop_server(srv, serve)


def test_gate1_close_during_native_replay_tls_read_post_commit_and_bind_fail(tmp_path, base_source, monkeypatch):
    pki = _make_custodian_pki(tmp_path)

    # 1. Production mode refuses missing listener_state_dir.
    clab_p = CustodyLab(tmp_path / "g1_prod", base_source)
    with pytest.raises(c.OperatorError, match=cust.ERR_SCOPE):
        _start_server_cfg(
            clab_p.c_dir, pki, clab_p.run_id,
            endpoint="https://10.48.0.50:8443", allow_loopback_test=False, listener_state_dir=None,
        )

    # 2. Startup bind failure cleans up lease and does NOT advance owner_epoch or leak state.
    lease_dir = tmp_path / "lease_bind"
    lease_dir.mkdir(mode=0o700)
    blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    blocker.bind(("127.0.0.1", 0))
    blocker.listen(1)
    try:
        busy_port = blocker.getsockname()[1]
        with pytest.raises(c.OperatorError, match="ERR_OP_ENDPOINT"):
            _start_server_cfg(
                clab_p.c_dir, pki, clab_p.run_id,
                endpoint=f"https://127.0.0.1:{busy_port}", listener_state_dir=lease_dir,
            )
    finally:
        blocker.close()
    assert not (clab_p.c_dir / cust.LISTENER_STATE_FILE).exists()
    s_ok, t_ok, ep_ok = _start_server_cfg(clab_p.c_dir, pki, clab_p.run_id, listener_state_dir=lease_dir)
    assert s_ok.owner_epoch == 1
    _stop_server(s_ok, t_ok)

    # Missing rpc-listener.json after lock marker initialization fails closed (no epoch reset).
    (clab_p.c_dir / cust.LISTENER_STATE_FILE).unlink()
    with pytest.raises(c.OperatorError, match=cust.ERR_CORRUPT):
        _start_server_cfg(clab_p.c_dir, pki, clab_p.run_id, listener_state_dir=lease_dir)

    # 3. Close during TLS handshake / partial body read wakes worker promptly and leaves clean state.
    clab_io = CustodyLab(tmp_path / "g1_io", base_source)
    s_io, t_io, ep_io = _start_server_cfg(clab_io.c_dir, pki, clab_io.run_id, request_timeout_s=10.0)
    port_io = int(ep_io.rsplit(":", 1)[1])
    raw_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw_sock.connect(("127.0.0.1", port_io))
    try:
        deadline = time.monotonic() + 2.0
        while s_io.active_worker_count < 1 and time.monotonic() < deadline:
            time.sleep(0.01)
        assert s_io.active_worker_count == 1
        t0 = time.monotonic()
        _stop_server(s_io, t_io)
        assert time.monotonic() - t0 < 2.0
        assert s_io.state == "CLOSED" and s_io.active_worker_count == 0 and s_io.lease_owned is False
    finally:
        raw_sock.close()

    # 4. Close during native replay aborts at commit admission with ZERO mutation.
    clab_nr = CustodyLab(tmp_path / "g1_nr", base_source)
    b2, w2, _ = clab_nr.source["bundles"]["a2"]
    in_replay = threading.Event()
    go_replay = threading.Event()
    real_verify = cust._verify_bundle_extension

    def paused_verify(**kwargs):
        in_replay.set()
        go_replay.wait(timeout=10.0)
        return real_verify(**kwargs)

    s_nr, t_nr, ep_nr = _start_server_cfg(clab_nr.c_dir, pki, clab_nr.run_id, drain_timeout_s=0.3)
    wit_nr = ct.RemoteCustodianClient(
        _client_cfg(pki, ep_nr, "witness_a", clab_nr.pin.custodian_pub_hex),
        clab_nr.pin, state_dir=tmp_path / "wit_nr", create_state=True,
    )
    res_nr: dict[str, Any] = {}
    with monkeypatch.context() as m:
        m.setattr(cust, "_verify_bundle_extension", paused_verify)
        wt = threading.Thread(
            target=lambda: res_nr.setdefault("err", _capture_err(lambda: wit_nr.record_signed(clab_nr.peers["a"], w2, bundle_raw=b2, request_id="e" * 64))),
            daemon=True,
        )
        wt.start()
        assert in_replay.wait(timeout=5.0)
        with pytest.raises(c.OperatorError, match="ERR_OP_BUSY"):
            s_nr.shutdown()
        assert s_nr.state == "DRAINING" and s_nr.lease_owned is True
        go_replay.set()
        wt.join(timeout=10.0)
    t_nr.join(timeout=5.0)
    assert res_nr["err"] is not None
    assert clab_nr.custodian.verify_chain(run_id=clab_nr.run_id, peer_id="a")["head_seq"] == 1
    s_nr.server_close()
    assert s_nr.state == "CLOSED" and s_nr.lease_owned is False

    # 5. Shutdown after durable commit withholds HTTP 200; restart reconciles to the single commit.
    clab_pc = CustodyLab(tmp_path / "g1_pc", base_source)
    s_pc, t_pc, ep_pc = _start_server_cfg(clab_pc.c_dir, pki, clab_pc.run_id, drain_timeout_s=5.0)
    wit_pc_state = tmp_path / "wit_pc"
    wit_pc = ct.RemoteCustodianClient(
        _client_cfg(pki, ep_pc, "witness_a", clab_pc.pin.custodian_pub_hex),
        clab_pc.pin, state_dir=wit_pc_state, create_state=True,
    )
    real_rws = clab_pc.custodian.record_witness_signed
    committed_evt = threading.Event()
    resume_resp = threading.Event()

    def pause_after_commit(**kwargs):
        out = real_rws(**kwargs)
        committed_evt.set()
        resume_resp.wait(timeout=5.0)
        return out

    res_pc: dict[str, Any] = {}
    with monkeypatch.context() as m:
        m.setattr(s_pc._custodian, "record_witness_signed", pause_after_commit)
        wt = threading.Thread(
            target=lambda: res_pc.setdefault("val", _capture_val(lambda: wit_pc.record_signed(clab_pc.peers["a"], w2, bundle_raw=b2, request_id="f" * 64))),
            daemon=True,
        )
        wt.start()
        assert committed_evt.wait(timeout=10.0)
        shutdown_err: list[Any] = []
        st = threading.Thread(target=lambda: shutdown_err.append(_capture_err(s_pc.shutdown)), daemon=True)
        st.start()
        deadline = time.monotonic() + 2.0
        while s_pc.state != "DRAINING" and time.monotonic() < deadline:
            time.sleep(0.01)
        assert s_pc.state == "DRAINING"
        resume_resp.set()
        wt.join(timeout=5.0)
        st.join(timeout=5.0)
    assert shutdown_err == [None]
    s_pc.server_close()
    t_pc.join(timeout=5.0)
    assert res_pc["val"][0] == "err"  # HTTP 200 withheld after shutdown!
    assert clab_pc.custodian.verify_chain(run_id=clab_pc.run_id, peer_id="a")["head_seq"] == 2
    s_pc2, t_pc2, ep_pc2 = _start_server_cfg(clab_pc.c_dir, pki, clab_pc.run_id)
    try:
        wit_pc2 = ct.RemoteCustodianClient(
            _client_cfg(pki, ep_pc2, "witness_a", clab_pc.pin.custodian_pub_hex),
            clab_pc.pin, state_dir=wit_pc_state, create_state=False,
        )
        rec = wit_pc2.record_signed(clab_pc.peers["a"], w2, bundle_raw=b2, request_id="f" * 64)
        assert rec["record"]["seq"] == 2 and rec["record"]["request_id"] == "f" * 64
        assert clab_pc.custodian.verify_chain(run_id=clab_pc.run_id, peer_id="a")["head_seq"] == 2
    finally:
        _stop_server(s_pc2, t_pc2)

    # 6. Concurrent accept/shutdown stress leaves zero leaked workers/leases and intact chain.
    clab_st = CustodyLab(tmp_path / "g1_race", base_source)
    for _ in range(5):
        s_r, t_r, ep_r = _start_server_cfg(clab_st.c_dir, pki, clab_st.run_id, drain_timeout_s=5.0)
        cli_r = ct.RemoteCustodianClient(
            _client_cfg(pki, ep_r, "relying", clab_st.pin.custodian_pub_hex),
            clab_st.pin, state_dir=tmp_path / f"st_r_{secrets.token_hex(4)}", create_state=True,
        )
        threads = [
            threading.Thread(target=lambda: _capture_err(lambda: cli_r.fresh_read("a")), daemon=True)
            for _ in range(6)
        ]
        for th in threads:
            th.start()
        time.sleep(0.01)
        try:
            _stop_server(s_r, t_r)
        except c.OperatorError as exc:
            # Under concurrent TLS handshakes a shared runner can exhaust the
            # bounded 5s drain budget. Safety requires a fenced DRAINING
            # listener retaining ownership, not instantaneous deregistration.
            assert exc.code == "ERR_OP_BUSY", exc.detail
            assert s_r.state == "DRAINING" and s_r.lease_owned is True
            with pytest.raises(c.OperatorError, match="ERR_OP_BUSY"):
                _start_server_cfg(clab_st.c_dir, pki, clab_st.run_id)
            assert s_r.state == "DRAINING" and s_r.lease_owned is True
        for th in threads:
            th.join(timeout=10.0)
            assert not th.is_alive(), "client worker did not complete within its bounded budget"
        # The bounded second close must actually finish; never accept a
        # leaked worker or grant the lease to a successor while draining.
        s_r.server_close()
        t_r.join(timeout=5.0)
        assert not t_r.is_alive()
        assert s_r.state == "CLOSED" and s_r.active_worker_count == 0 and s_r.lease_owned is False
        # serve_forever on a CLOSED server exits immediately.
        s_r.serve_forever(poll_interval=0.05)
    assert clab_st.custodian.verify_chain(run_id=clab_st.run_id, peer_id="a")["head_seq"] == 1


def _capture_err(fn) -> str | None:
    try:
        fn()
        return None
    except Exception as exc:
        return getattr(exc, "code", type(exc).__name__)


def _capture_val(fn) -> tuple[str, Any]:
    try:
        return ("ok", fn())
    except Exception as exc:
        return ("err", getattr(exc, "code", type(exc).__name__))


def test_gate2_deadlines_lock_held_sqlite_locked_pagination_and_round_budget(tmp_path, base_source, monkeypatch):
    clab = CustodyLab(tmp_path / "g2", base_source)
    pki = _make_custodian_pki(tmp_path)
    srv, t, ep = _start_server_cfg(clab.c_dir, pki, clab.run_id, request_timeout_s=0.6)
    wit_be = ct.RemoteCustodianBackend(_client_cfg(pki, ep, "witness_a", clab.pin.custodian_pub_hex, read_timeout_s=0.9))
    rel_be = ct.RemoteCustodianBackend(_client_cfg(pki, ep, "relying", clab.pin.custodian_pub_hex, read_timeout_s=0.9))
    b2, w2, _ = clab.source["bundles"]["a2"]
    seq1_d = clab.pin.initial_receipts["a"]["record_digest"]
    env1, _, _, _ = clab.custodian.get_slot_state(run_id=clab.run_id, peer_id="a")
    w1_cp_d = clab.pin.initial_receipts["a"]["record"]["new_witness_head"]["checkpoint_digest"]
    init_raw = _make_init_sync_state(clab, env1, 1, w1_cp_d)

    try:
        # 1. Hold custodian directory_lock past both server & client deadlines:
        # ALL read and write RPCs expire with ZERO late mutation.
        witness_params = _witness_params(clab, b2, w2, seq1_d, "1" * 64)
        relying_params = _state_params(clab, init_raw, seq1_d, "2" * 64)
        # Issue each permit before holding the lock. Both live writes must
        # reach admission and expire waiting for the actual custodian gate.
        wit_permit = _issue_test_permit(wit_be, "record_witness_signed", witness_params, ttl_ms=600)
        rel_permit = _issue_test_permit(rel_be, "commit_state_transition", relying_params, ttl_ms=600)
        calls = {
            "wit_write": lambda: wit_be._call("record_witness_signed", witness_params, _permit_id=wit_permit["permit_id"]),
            "rel_write": lambda: rel_be._call("commit_state_transition", relying_params, _permit_id=rel_permit["permit_id"]),
            "read": lambda: rel_be.fresh_read_extended(
                run_id=clab.run_id, peer_id="a", challenge="3" * 64,
                from_seq=1, from_record_digest=seq1_d, max_steps=64,
            ),
            "lookup": lambda: rel_be.lookup_request(
                run_id=clab.run_id, peer_id="a", request_id="2" * 64, challenge="4" * 64,
            ),
            "enroll": lambda: rel_be.check_enrollment(run_id=clab.run_id, inventory=clab.approval),
            "slot": lambda: rel_be.get_slot_state(run_id=clab.run_id, peer_id="a"),
        }
        results: dict[str, Any] = {}
        with c.directory_lock(clab.c_dir):
            threads = []
            for name, fn in calls.items():
                th = threading.Thread(target=lambda n=name, f=fn: results.setdefault(n, _capture_err(f)), daemon=True)
                threads.append(th)
                th.start()
            time.sleep(1.1)
        for th in threads:
            th.join(timeout=5.0)
        time.sleep(0.5)
        for name in calls:
            expected = (ct.ERR_RPC_TIMEOUT, ct.ERR_RPC_UNAVAILABLE)
            if name in ("wit_write", "rel_write"):
                expected += (ct.ERR_RPC_PERMIT,)
            assert results[name] in expected, (name, results[name])
        assert clab.custodian.verify_chain(run_id=clab.run_id, peer_id="a")["head_seq"] == 1
        assert srv.active_worker_count == 0

        # 2. Hold SQLite BEGIN IMMEDIATE directly on custodian.db past deadline -> ZERO late mutation!
        import sqlite3
        db_conn = sqlite3.connect(str(clab.c_dir / "custodian.db"), isolation_level=None)
        try:
            db_conn.execute("BEGIN IMMEDIATE")
            err = _capture_err(lambda: rel_be.commit_state_transition(
                run_id=clab.run_id, peer_id="a", transition="state_sync",
                expected_seq=1, expected_record_digest=seq1_d, request_id="5" * 64,
                old_state_raw=None, new_state_raw=init_raw,
            ))
            # The server cannot deliver an authenticated timeout response
            # after its own deadline. EOF is unavailable, not proof that a
            # transaction rolled back; the journal assertion below is decisive.
            assert err in (ct.ERR_RPC_TIMEOUT, ct.ERR_RPC_UNAVAILABLE)
        finally:
            db_conn.execute("ROLLBACK")
            db_conn.close()
        time.sleep(0.5)
        assert clab.custodian.verify_chain(run_id=clab.run_id, peer_id="a")["head_seq"] == 1

        # 3. Direct verifier deadline exhaustion maps cleanly to ERR_CUSTODY_RPC_TIMEOUT with zero mutation.
        with pytest.raises(c.OperatorError, match=ct.ERR_RPC_TIMEOUT):
            clab.custodian.record_witness_signed(
                run_id=clab.run_id, peer_id="a", witness_envelope=w2, bundle_raw=b2,
                expected_seq=1, expected_record_digest=seq1_d, request_id="6" * 64,
                _deadline=time.monotonic() + 0.001,
            )
        assert clab.custodian.verify_chain(run_id=clab.run_id, peer_id="a")["head_seq"] == 1

        # 4. Normal successful witness replay is not a sub-second deadline
        # test. Close the intentionally short-budget listener and use an
        # ordinary configured timeout for building the multi-page proof.
        # The preceding tests still exercise the 0.6s pre-admission fence.
        _stop_server(srv, t)
        srv, t, ep = _start_server_cfg(clab.c_dir, pki, clab.run_id, request_timeout_s=10.0)
        wit_be = ct.RemoteCustodianBackend(_client_cfg(
            pki, ep, "witness_a", clab.pin.custodian_pub_hex, read_timeout_s=10.0))
        rel_be = ct.RemoteCustodianBackend(_client_cfg(
            pki, ep, "relying", clab.pin.custodian_pub_hex, read_timeout_s=10.0))

        # Paginated /2 proof traversal inherits a single absolute deadline (never resets per page).
        r2 = wit_be.record_witness_signed(
            run_id=clab.run_id, peer_id="a", witness_envelope=w2, bundle_raw=b2,
            expected_seq=1, expected_record_digest=seq1_d, request_id="7" * 64,
        )
        b3, w3, _ = clab.source["bundles"]["a3"]
        wit_be.record_witness_signed(
            run_id=clab.run_id, peer_id="a", witness_envelope=w3, bundle_raw=b3,
            expected_seq=2, expected_record_digest=r2["record_digest"], request_id="8" * 64,
        )
        page_cli = ct.RemoteCustodianClient(
            _client_cfg(pki, ep, "relying", clab.pin.custodian_pub_hex),
            clab.pin, state_dir=tmp_path / "page_state", create_state=True,
        )
        orig_fre = page_cli._backend.fresh_read_extended
        deadlines_seen: list[float | None] = []
        def slow_page(**kwargs):
            deadlines_seen.append(kwargs.get("_deadline"))
            time.sleep(0.15)
            return orig_fre(**kwargs)

        with monkeypatch.context() as m:
            m.setattr(cust, "MAX_PROOF_STEP", 1)
            m.setattr(page_cli._backend, "fresh_read_extended", slow_page)
            fixed_deadline = time.monotonic() + 0.20
            with pytest.raises(c.OperatorError, match=ct.ERR_RPC_TIMEOUT):
                page_cli.fresh_read("a", _deadline=fixed_deadline)
        assert len(deadlines_seen) >= 1 and all(d == fixed_deadline for d in deadlines_seen)

        # 5. RemoteCustodianBackend._call honors an already-expired caller deadline with zero socket calls.
        called = {"connect": False}
        def forbid_sock(*_a, **_kw):
            called["connect"] = True
            raise AssertionError("socket must not open after deadline")
        with monkeypatch.context() as m:
            m.setattr(ct.socket, "socket", forbid_sock)
            with pytest.raises(c.OperatorError, match=ct.ERR_RPC_TIMEOUT):
                rel_be.get_slot_state(run_id=clab.run_id, peer_id="a", _deadline=time.monotonic() - 0.1)
        assert called["connect"] is False
    finally:
        _stop_server(srv, t)


def test_gate2_sync_propagates_150s_round_deadline_to_remote_client(tmp_path, base_source, monkeypatch):
    clab = CustodyLab(tmp_path / "g2_sync", base_source)
    pki = _make_custodian_pki(tmp_path)
    srv, t, ep = _start_server_cfg(clab.c_dir, pki, clab.run_id)
    try:
        rel = ct.RemoteCustodianClient(
            _client_cfg(pki, ep, "relying", clab.pin.custodian_pub_hex),
            clab.pin, state_dir=tmp_path / "rel_sync_dl", create_state=True,
        )
        monkeypatch.setattr(sync, "time", clab.clock)
        monkeypatch.setattr(io, "fetch", clab.get)
        run = sync.open_run(
            clab.w, create=True, run_id=clab.run_id,
            expected_config_sha256=clab.approval["config_sha256"],
            expected_generation=2, authorize=True, disposable_test=False,
            reference=rel, custodian_pin=clab.pin,
        )
        seen: list[float | None] = []
        orig_replace = rel.replace
        def spy_replace(*args, **kwargs):
            seen.append(kwargs.get("_deadline"))
            # Finish the actual reservation first, then advance the synthetic
            # scheduler clock. This models expiry after an admitted reservation
            # without assuming that advancing the fixture clock also advances
            # the independent real monotonic clock used by the network backend.
            receipt = orig_replace(*args, **kwargs)
            if kwargs.get("transition") == "reserve_attempt":
                clab.clock.sleep(151)
            return receipt
        monkeypatch.setattr(rel, "replace", spy_replace)
        res = run.step("a")
        assert res["status"] == "held" and res["error"] == sync.DEADLINE, res
        assert any(d is not None for d in seen)
        assert clab.row("a")["version"] == 0
    finally:
        _stop_server(srv, t)


def test_gate3_tamper_pin_clients_marker_config_rollback_and_framing(tmp_path, base_source, monkeypatch):
    pki = _make_custodian_pki(tmp_path)

    # 1. Replacing server.pem (even restoring original bytes!) permanently fences listener.
    clab1 = CustodyLab(tmp_path / "g3_tls", base_source)
    s1, t1, ep1 = _start_server_cfg(clab1.c_dir, pki, clab1.run_id)
    cli1 = ct.RemoteCustodianClient(
        _client_cfg(pki, ep1, "relying", clab1.pin.custodian_pub_hex),
        clab1.pin, state_dir=tmp_path / "s1_state", create_state=True,
    )
    try:
        orig_cert = pki["server_cert"].read_bytes()
        assert cli1.fresh_read("a")["seq"] == 1
        c.atomic_replace_private(pki["server_cert"], orig_cert + b"\n")
        with pytest.raises(c.OperatorError, match=cust.ERR_CAS):
            cli1.fresh_read("a")
        # Restoring exact original bytes MUST NOT restore revoked admission on s1!
        c.atomic_replace_private(pki["server_cert"], orig_cert)
        with pytest.raises(c.OperatorError, match=ct.ERR_RPC_UNAVAILABLE):
            cli1.fresh_read("a")
    finally:
        _stop_server(s1, t1)

    # 2. Tampering clients.json file permanently fences listener.
    clab2 = CustodyLab(tmp_path / "g3_cli", base_source)
    clients_path = tmp_path / "clients.json"
    clients_doc = {
        "version": ct.RPC_VERSION,
        "clients": [
            {"client_id": "relying-w", "role": "relying", "spki_sha256": pki["clients"]["relying"]["spki"],
             "run_id": clab2.run_id, "peer_ids": ["a", "b"]},
        ],
    }
    c.atomic_write_new_mode(clients_path, cust._canon(clients_doc), 0o600)
    s2, t2, ep2 = _start_server_cfg(
        clab2.c_dir, pki, clab2.run_id,
        authorized_clients=ct._load_clients_file(clients_path),
        clients_file_path=clients_path,
    )
    cli2 = ct.RemoteCustodianClient(
        _client_cfg(pki, ep2, "relying", clab2.pin.custodian_pub_hex),
        clab2.pin, state_dir=tmp_path / "s2_state", create_state=True,
    )
    try:
        assert cli2.fresh_read("a")["seq"] == 1
        c.atomic_replace_private(clients_path, cust._canon({**clients_doc, "clients": []}))
        with pytest.raises(c.OperatorError, match=cust.ERR_CAS):
            cli2.fresh_read("a")
    finally:
        _stop_server(s2, t2)

    # 3. Tampering listener_state_dir/managed marker permanently fences listener;
    #    reverting config.json back to old generation 2 bytes cannot restore admission.
    clab3 = CustodyLab(tmp_path / "g3_cfg", base_source)
    lease3 = tmp_path / "lease_3"
    lease3.mkdir(mode=0o700)
    s3, t3, ep3 = _start_server_cfg(clab3.c_dir, pki, clab3.run_id, listener_state_dir=lease3)
    cli3 = ct.RemoteCustodianClient(
        _client_cfg(pki, ep3, "relying", clab3.pin.custodian_pub_hex),
        clab3.pin, state_dir=tmp_path / "s3_state", create_state=True,
    )
    try:
        orig_cfg = (clab3.c_dir / "config.json").read_bytes()
        assert cli3.fresh_read("a")["seq"] == 1
        clab3.custodian.set_enabled(enabled=False, expected_generation=2, reason="revoke")
        with pytest.raises(c.OperatorError, match=cust.ERR_DISABLED):
            cli3.fresh_read("a")
        # Even rolling config.json bytes back to generation 2 CANNOT revive revoked s3!
        c.atomic_replace_private(clab3.c_dir / "config.json", orig_cfg)
        with pytest.raises(c.OperatorError, match=ct.ERR_RPC_UNAVAILABLE):
            cli3.fresh_read("a")
    finally:
        _stop_server(s3, t3)

    clab4 = CustodyLab(tmp_path / "g3_mark", base_source)
    lease4 = tmp_path / "lease_4"
    lease4.mkdir(mode=0o700)
    s4, t4, ep4 = _start_server_cfg(clab4.c_dir, pki, clab4.run_id, listener_state_dir=lease4)
    cli4 = ct.RemoteCustodianClient(
        _client_cfg(pki, ep4, "relying", clab4.pin.custodian_pub_hex),
        clab4.pin, state_dir=tmp_path / "s4_state", create_state=True,
    )
    try:
        assert cli4.fresh_read("a")["seq"] == 1
        c.atomic_replace_private(lease4 / "managed", b"tampered\n")
        with pytest.raises(c.OperatorError, match=ct.ERR_RPC_UNAVAILABLE):
            cli4.fresh_read("a")
    finally:
        _stop_server(s4, t4)

    # 4. Leading-zero / huge Content-Length rejected cleanly, older idempotent receipt never regresses head.
    clab5 = CustodyLab(tmp_path / "g3_misc", base_source)
    s5, t5, ep5 = _start_server_cfg(clab5.c_dir, pki, clab5.run_id)
    try:
        for bad_cl in ("01", "9" * 5000, "000"):
            st, pl = _raw_tls_post(ep5, pki, "relying", "/custodian/v2/rpc/get_slot_state", b"{}", content_length_override=bad_cl)
            assert st == 400 and json.loads(pl)["error"] == ct.ERR_RPC_PROTOCOL
        assert s5.active_worker_count == 0

        wit5 = ct.RemoteCustodianClient(
            _client_cfg(pki, ep5, "witness_a", clab5.pin.custodian_pub_hex),
            clab5.pin, state_dir=tmp_path / "w5_state", create_state=True,
        )
        b2, w2, _ = clab5.source["bundles"]["a2"]
        b3, w3, _ = clab5.source["bundles"]["a3"]
        r2 = wit5.record_signed(clab5.peers["a"], w2, bundle_raw=b2, request_id="9" * 64)
        r3 = wit5.record_signed(clab5.peers["a"], w3, bundle_raw=b3, request_id="a" * 64)
        assert wit5.retained_head("a") == (3, r3["record_digest"])
        # Replaying older request_id from seq=2 returns r2 and NEVER regresses retained_head from seq=3!
        assert wit5.record_signed(clab5.peers["a"], w2, bundle_raw=b2, request_id="9" * 64) == r2
        assert wit5.retained_head("a") == (3, r3["record_digest"])
    finally:
        _stop_server(s5, t5)


# --- Phase 48E.1 RPC/2 owner-issued admission permits ---

def _issue_test_permit(backend, op, params, *, ttl_ms=1500):
    return backend._call("issue_permit", {
        **ct._mutation_binding(op, params),
        "challenge": secrets.token_hex(32), "ttl_ms": ttl_ms,
    })


def _witness_params(clab, bundle, witness, prior_digest, request_id):
    return {
        "run_id": clab.run_id, "peer_id": "a",
        "witness_envelope_b64": _b64(witness), "bundle_b64": _b64(bundle),
        "expected_seq": 1, "expected_record_digest": prior_digest, "request_id": request_id,
    }


def _state_params(clab, raw, prior_digest, request_id):
    return {
        "run_id": clab.run_id, "peer_id": "a", "transition": "state_sync",
        "expected_seq": 1, "expected_record_digest": prior_digest, "request_id": request_id,
        "old_state_b64": None, "new_state_b64": _b64(raw),
        "package_sha256": None, "decision_sha256": None, "reason": None,
    }


def test_admission_permit_exact_binding_single_use_roles_and_restart(tmp_path, base_source):
    clab = CustodyLab(tmp_path / "permit_lab", base_source)
    pki = _make_custodian_pki(tmp_path)
    # Both witness certificates are deliberately authorized for the same
    # synthetic peer in this fixture. The token still belongs to exactly
    # the SPKI that requested it, not anyone with equivalent permissions.
    bindings = (
        ct.ClientRoleBinding("witness-a", "witness", pki["clients"]["witness_a"]["spki"], clab.run_id, frozenset(("a",))),
        ct.ClientRoleBinding("witness-alt", "witness", pki["clients"]["witness_b"]["spki"], clab.run_id, frozenset(("a",))),
        ct.ClientRoleBinding("relying-w", "relying", pki["clients"]["relying"]["spki"], clab.run_id, frozenset(("a", "b"))),
    )
    srv, thread, ep = _start_server_cfg(clab.c_dir, pki, clab.run_id, authorized_clients=bindings)
    b2, w2, _ = clab.source["bundles"]["a2"]
    seq1 = clab.pin.initial_receipts["a"]["record_digest"]
    params = _witness_params(clab, b2, w2, seq1, "a" * 64)
    be = ct.RemoteCustodianBackend(_client_cfg(pki, ep, "witness_a", clab.pin.custodian_pub_hex))
    rel = ct.RemoteCustodianBackend(_client_cfg(pki, ep, "relying", clab.pin.custodian_pub_hex))
    try:
        with pytest.raises(c.OperatorError, match=ct.ERR_RPC_PERMIT):
            be._call("record_witness_signed", params)
        raw = cust._canon({"version": ct.RPC_VERSION, "op": "record_witness_signed", "params": params})
        st, pl = _raw_tls_post(ep, pki, "witness_a", ct.RPC_PREFIX + "record_witness_signed", raw)
        assert st == 400 and json.loads(pl)["error"] == ct.ERR_RPC_SCHEMA
        with pytest.raises(c.OperatorError, match=cust.ERR_AUTH):
            _issue_test_permit(rel, "record_witness_signed", params)
        permit = _issue_test_permit(be, "record_witness_signed", params, ttl_ms=4000)
        assert permit["owner_epoch"] == srv.owner_epoch and permit["ttl_ms"] <= 4000
        assert clab.custodian.verify_chain(run_id=clab.run_id, peer_id="a")["head_seq"] == 1
        # Altering even only the logical request ID fails; scope and body
        # binding are distinct from TLS authentication.
        with pytest.raises(c.OperatorError, match=ct.ERR_RPC_PERMIT):
            be._call("record_witness_signed", {**params, "request_id": "b" * 64}, _permit_id=permit["permit_id"])
        with pytest.raises(c.OperatorError, match=ct.ERR_RPC_PERMIT):
            be._call("record_witness_signed", {**params, "expected_record_digest": "f" * 64}, _permit_id=permit["permit_id"])
        foreign = ct.RemoteCustodianBackend(_client_cfg(pki, ep, "witness_b", clab.pin.custodian_pub_hex))
        with pytest.raises(c.OperatorError, match=ct.ERR_RPC_PERMIT):
            foreign._call("record_witness_signed", params, _permit_id=permit["permit_id"])
        assert clab.custodian.verify_chain(run_id=clab.run_id, peer_id="a")["head_seq"] == 1
        rec = be._call("record_witness_signed", params, _permit_id=permit["permit_id"])["receipt"]
        assert rec["record"]["seq"] == 2
        with pytest.raises(c.OperatorError, match=ct.ERR_RPC_PERMIT):
            be._call("record_witness_signed", params, _permit_id=permit["permit_id"])
        assert clab.custodian.verify_chain(run_id=clab.run_id, peer_id="a")["head_seq"] == 2
        # A new live permit for an exact logical retry does not change the
        # committed receipt or advance the journal.
        retry = _issue_test_permit(be, "record_witness_signed", params)
        assert be._call("record_witness_signed", params, _permit_id=retry["permit_id"])["receipt"] == rec
        old = _issue_test_permit(be, "record_witness_signed", params)
    finally:
        _stop_server(srv, thread)
    srv2, t2, ep2 = _start_server_cfg(clab.c_dir, pki, clab.run_id)
    try:
        assert srv2.owner_epoch > old["owner_epoch"]
        be2 = ct.RemoteCustodianBackend(_client_cfg(pki, ep2, "witness_a", clab.pin.custodian_pub_hex))
        with pytest.raises(c.OperatorError, match=ct.ERR_RPC_PERMIT):
            be2._call("record_witness_signed", params, _permit_id=old["permit_id"])
        assert clab.custodian.verify_chain(run_id=clab.run_id, peer_id="a")["head_seq"] == 2
    finally:
        _stop_server(srv2, t2)


@pytest.mark.parametrize("op", ["record_witness_signed", "commit_state_transition"])
def test_admission_permit_caller_expires_before_server_admission(rlab, monkeypatch, op):
    clab, pki, srv, ep = rlab
    # Use actual separately measured client/server budgets. Suspend the real
    # route after claim, before admission, until the shorter caller expires.
    b2, w2, _ = clab.source["bundles"]["a2"]
    seq1 = clab.pin.initial_receipts["a"]["record_digest"]
    if op == "record_witness_signed":
        be = ct.RemoteCustodianBackend(_client_cfg(pki, ep, "witness_a", clab.pin.custodian_pub_hex))
        params = _witness_params(clab, b2, w2, seq1, "c" * 64)
    else:
        env, _, _, _ = clab.custodian.get_slot_state(run_id=clab.run_id, peer_id="a")
        raw = _make_init_sync_state(clab, env, 1, clab.pin.initial_receipts["a"]["record"]["new_witness_head"]["checkpoint_digest"])
        be = ct.RemoteCustodianBackend(_client_cfg(pki, ep, "relying", clab.pin.custodian_pub_hex))
        params = _state_params(clab, raw, seq1, "d" * 64)
    entered, release, finished = threading.Event(), threading.Event(), threading.Event()
    original = ct.ROUTES[op]
    outcomes = {}
    def pause(*args):
        entered.set()
        assert release.wait(8)
        try:
            return original(*args)
        except c.OperatorError as exc:
            outcomes["server_error"] = exc.code
            raise
        finally:
            finished.set()
    monkeypatch.setitem(ct.ROUTES, op, pause)
    caller_deadline = time.monotonic() + 1.5
    def call():
        outcomes["client_error"] = _capture_err(lambda: be._mutate(op, params, _deadline=caller_deadline))
    worker = threading.Thread(target=call, daemon=True)
    worker.start()
    try:
        assert entered.wait(1.5), "test must reach real server mutation handler"
        worker.join(timeout=3)
        assert not worker.is_alive() and outcomes["client_error"] == ct.ERR_RPC_TIMEOUT
        assert clab.custodian.verify_chain(run_id=clab.run_id, peer_id="a")["head_seq"] == 1
    finally:
        release.set()
        worker.join(timeout=5)
    assert finished.wait(5)
    assert outcomes["server_error"] == ct.ERR_RPC_TIMEOUT
    assert clab.custodian.verify_chain(run_id=clab.run_id, peer_id="a")["head_seq"] == 1


def test_admission_permit_capacity_expiry_and_delayed_reply(rlab, monkeypatch):
    clab, pki, srv, ep = rlab
    b2, w2, _ = clab.source["bundles"]["a2"]
    seq1 = clab.pin.initial_receipts["a"]["record_digest"]
    params = _witness_params(clab, b2, w2, seq1, "e" * 64)
    be = ct.RemoteCustodianBackend(_client_cfg(pki, ep, "witness_a", clab.pin.custodian_pub_hex))
    monkeypatch.setattr(ct, "MAX_PERMITS_PER_CLIENT", 2)
    p1 = _issue_test_permit(be, "record_witness_signed", params, ttl_ms=1000)
    p2 = _issue_test_permit(be, "record_witness_signed", {**params, "request_id": "f" * 64}, ttl_ms=1000)
    assert p1["permit_id"] != p2["permit_id"]
    with pytest.raises(c.OperatorError, match=ct.ERR_RPC_UNAVAILABLE):
        _issue_test_permit(be, "record_witness_signed", params, ttl_ms=1000)
    # Advance past both observed lifetimes; no state/journal refund/advance.
    time.sleep(1.05)
    with pytest.raises(c.OperatorError, match=f"{ct.ERR_RPC_TIMEOUT}|{ct.ERR_RPC_PERMIT}"):
        be._call("record_witness_signed", params, _permit_id=p1["permit_id"])
    assert clab.custodian.verify_chain(run_id=clab.run_id, peer_id="a")["head_seq"] == 1
    # A delayed issue response that leaves insufficient caller budget must
    # never result in a mutation call (regardless of valid returned token).
    original = be._call
    calls = []
    deadline = time.monotonic() + 0.8
    def slow_reply(op, *args, **kwargs):
        calls.append(op)
        result = original(op, *args, **kwargs)
        if op == "issue_permit":
            time.sleep(max(0, deadline - time.monotonic() - 0.02))
        return result
    monkeypatch.setattr(be, "_call", slow_reply)
    with pytest.raises(c.OperatorError, match=ct.ERR_RPC_TIMEOUT):
        be._mutate("record_witness_signed", params, _deadline=deadline)
    assert calls == ["issue_permit"]
    assert clab.custodian.verify_chain(run_id=clab.run_id, peer_id="a")["head_seq"] == 1


@pytest.mark.parametrize("field,value", [
    ("challenge", "1" * 64),
    ("request_id", "2" * 64),
    ("params_sha256", "3" * 64),
    ("ttl_ms", ct.MAX_PERMIT_TTL_MS + 1),
])
def test_admission_permit_response_binding_refuses_mutation(rlab, monkeypatch, field, value):
    clab, pki, _, ep = rlab
    bundle, wit, _ = clab.source["bundles"]["a2"]
    prior = clab.pin.initial_receipts["a"]["record_digest"]
    params = _witness_params(clab, bundle, wit, prior, "a" * 64)
    backend = ct.RemoteCustodianBackend(_client_cfg(pki, ep, "witness_a", clab.pin.custodian_pub_hex))
    original = backend._call
    calls = []
    def tamper(op, *args, **kwargs):
        calls.append(op)
        reply = original(op, *args, **kwargs)
        if op == "issue_permit":
            return {**reply, field: value}
        return reply
    monkeypatch.setattr(backend, "_call", tamper)
    with pytest.raises(c.OperatorError, match=ct.ERR_RPC_PERMIT):
        backend._mutate("record_witness_signed", params)
    assert calls == ["issue_permit"]
    assert clab.custodian.verify_chain(run_id=clab.run_id, peer_id="a")["head_seq"] == 1
