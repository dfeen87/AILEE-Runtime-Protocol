"""Phase 47F adversarial hardening regression tests."""

from __future__ import annotations

import json
import os
import socket
import sqlite3
import ssl
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest
from ailee_interop.crypto import sha256_bytes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from pilots.execution_history import profile as h
from pilots.interchange import importer, store, transport
from pilots.interchange.contract import (
    FORMAT_VERSION,
    InterchangeError,
    decode_strict_cbor,
    encode_strict_cbor,
)
from pilots.interchange.exporter import export_package
from pilots.interchange.tests.support import VERIFY, run_interchange
from pilots.interchange.tests.test_transport import _make_tls_domain, _stop_proc
from pilots.interchange.transport import (
    INDEX_FORMAT,
    MAX_HEADER_BYTES,
    MAX_HEADERS,
    MAX_REQUEST_LINE_BYTES,
    PACKAGE_SUFFIX,
    ExchangeConfig,
    ExchangeServer,
    _list_outbox_entries,
    fetch_https_index,
    fetch_https_package,
    stage_package,
)

DATA = bytes.fromhex("1100000019000000")


def _client_ctx(ca_cert: Path, client_cert: Path, client_key: Path) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cafile=str(ca_cert))
    ctx.load_cert_chain(certfile=str(client_cert), keyfile=str(client_key))
    return ctx


def _server_ctx(ca_cert: Path, server_cert: Path, server_key: Path) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cafile=str(ca_cert))
    ctx.load_cert_chain(certfile=str(server_cert), keyfile=str(server_key))
    return ctx


def _start_raw_tls_server(
    tls, handler
) -> tuple[socket.socket, int, threading.Thread, threading.Event]:
    ctx = _server_ctx(tls.ca_cert, tls.server_cert, tls.server_key)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(16)
    sock.settimeout(0.2)
    port = int(sock.getsockname()[1])
    stop = threading.Event()

    def _serve() -> None:
        while not stop.is_set():
            try:
                raw_conn, _ = sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            try:
                with ctx.wrap_socket(raw_conn, server_side=True) as conn:
                    conn.settimeout(3.0)
                    handler(conn)
            except (OSError, ssl.SSLError):
                try:
                    raw_conn.close()
                except OSError:
                    pass

    thread = threading.Thread(target=_serve, daemon=True)
    thread.start()
    return sock, port, thread, stop


def _raw_exchange(port: int, ctx: ssl.SSLContext, payload: bytes, timeout: float = 3.0) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname="127.0.0.1") as conn:
            conn.settimeout(timeout)
            conn.sendall(payload)
            chunks = bytearray()
            while True:
                try:
                    chunk = conn.recv(4096)
                except (TimeoutError, ssl.SSLError, OSError):
                    break
                if not chunk:
                    break
                chunks.extend(chunk)
            return bytes(chunks)


def _status_code(resp: bytes) -> int:
    head = resp.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
    parts = head.split(" ")
    assert len(parts) >= 2 and parts[0] == "HTTP/1.1", f"unexpected status line: {head!r}"
    return int(parts[1])


def _make_package(tmp_path: Path, name: str, nonce: str = "aa" * 16) -> tuple[Path, dict[str, Any], Path]:
    op = tmp_path / name
    info = run_interchange("operator-provision", "--directory", str(op), "--history-id", "51" * 16)
    run_interchange(
        "operator-run",
        "--directory", str(op),
        "--trust-sha256", info["trust_sha256"],
        "--nonce", nonce,
        "--input-hex", DATA.hex(),
        "--module", "add",
        "--bundle-out", str(op / "e1.cbor"),
        "--witness-out", str(op / "e1.sig"),
    )
    pkg = op / "pkg.cbor"
    exp = run_interchange(
        "export",
        "--trust", str(op / "roles/trust.cbor"),
        "--trust-sha256", info["trust_sha256"],
        "--state", str(op / "local_state.db"),
        "--witness", str(op / "e1.sig"),
        "--witness-key", info["witness_key"],
        "--out", str(pkg),
    )
    return pkg, {**info, **exp}, op


def _start_exchange_thread(
    outbox: Path,
    tls_a,
    tls_b,
    *,
    request_timeout_s: float = 0.7,
    max_concurrent: int = 1,
    rate_limit_requests: int = 4,
    rate_limit_window_s: float = 10.0,
) -> tuple[ExchangeServer, int, threading.Thread]:
    srv = ExchangeServer(
        ExchangeConfig(
            host="127.0.0.1",
            port=0,
            outbox_dir=outbox,
            server_cert=tls_a.server_cert,
            server_key=tls_a.server_key,
            client_ca=tls_b.ca_cert,
            allowed_client_spki_sha256=(tls_b.client_spki,),
            bearer_token_file=tls_a.bearer_file,
            request_timeout_s=request_timeout_s,
            rate_limit_requests=rate_limit_requests,
            rate_limit_window_s=rate_limit_window_s,
            max_concurrent=max_concurrent,
            enabled=True,
        )
    )
    port = int(srv.server_address[1])
    thread = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    return srv, port, thread


def test_server_slow_drip_saturation_recovery_and_thread_start_failure(tmp_path: Path, monkeypatch):
    pkg, meta, op = _make_package(tmp_path, "srv-op")
    stage_package(outbox_dir=op / "outbox", package_path=pkg)
    tls_a = _make_tls_domain(tmp_path / "tls-a", "47f-a")
    tls_b = _make_tls_domain(tmp_path / "tls-b", "47f-b")
    cctx = _client_ctx(tls_a.ca_cert, tls_b.client_cert, tls_b.client_key)
    bearer = tls_a.bearer_file.read_text(encoding="ascii")

    srv, port, thread = _start_exchange_thread(
        op / "outbox", tls_a, tls_b, request_timeout_s=0.6, max_concurrent=1, rate_limit_requests=10
    )
    try:
        # 1. Slow-drip client sends 1 byte every 0.2s (< 0.6s idle timeout) across > 0.6s total.
        #    Absolute monotonic deadline must drop the client and release the sole worker slot.
        t0 = time.monotonic()
        with socket.create_connection(("127.0.0.1", port), timeout=2.0) as raw:
            with cctx.wrap_socket(raw, server_hostname="127.0.0.1") as conn:
                conn.settimeout(1.5)
                drip = b"GET /interchange/v1/index HTTP/1.1\r\n"
                dropped = False
                for i in range(12):
                    try:
                        conn.sendall(drip[i : i + 1])
                    except (OSError, ssl.SSLError):
                        dropped = True
                        break
                    time.sleep(0.18)
                elapsed = time.monotonic() - t0
                if not dropped:
                    assert conn.recv(1024) == b""
                assert elapsed < 2.0, f"slow-drip held slot too long: {elapsed:.2f}s"

        # 2. Immediately confirm worker slot was released and recovery works cleanly.
        idx = fetch_https_index(
            endpoint=f"https://127.0.0.1:{port}",
            ca_cert=tls_a.ca_cert,
            client_cert=tls_b.client_cert,
            client_key=tls_b.client_key,
            server_spki_sha256=tls_a.server_spki,
            bearer_token_file=tls_a.bearer_file,
            connect_timeout_s=1.0,
            read_timeout_s=1.0,
        )
        assert len(idx["packages"]) == 1 and idx["packages"][0]["package_sha256"] == meta["package_sha256"]

        # 3. Worker saturation: 1 stalled client holds max_concurrent=1; 2nd client fails immediately.
        with socket.create_connection(("127.0.0.1", port), timeout=1.0) as stall_raw:
            with cctx.wrap_socket(stall_raw, server_hostname="127.0.0.1") as stall:
                stall.settimeout(1.0)
                time.sleep(0.05)
                with pytest.raises(InterchangeError, match="ERR_TRANSPORT_UNAVAILABLE"):
                    fetch_https_index(
                        endpoint=f"https://127.0.0.1:{port}",
                        ca_cert=tls_a.ca_cert,
                        client_cert=tls_b.client_cert,
                        client_key=tls_b.client_key,
                        server_spki_sha256=tls_a.server_spki,
                        bearer_token_file=tls_a.bearer_file,
                        connect_timeout_s=0.5,
                        read_timeout_s=0.5,
                    )
        # Wait past stalled client deadline; server must recover cleanly.
        time.sleep(0.75)
        res = fetch_https_package(
            endpoint=f"https://127.0.0.1:{port}",
            package_sha256=meta["package_sha256"],
            out_path=tmp_path / "recovered.cbor",
            ca_cert=tls_a.ca_cert,
            client_cert=tls_b.client_cert,
            client_key=tls_b.client_key,
            server_spki_sha256=tls_a.server_spki,
            bearer_token_file=tls_a.bearer_file,
            connect_timeout_s=1.0,
            read_timeout_s=1.0,
        )
        assert res["package_sha256"] == meta["package_sha256"]

        # 4. Thread.start failure must release slot instead of leaking it permanently.
        real_start = threading.Thread.start
        failed = {"done": False}

        def _fail_once(self: threading.Thread) -> None:
            if not failed["done"] and self._target == srv._handle_connection:  # type: ignore[attr-defined]
                failed["done"] = True
                raise RuntimeError("simulated thread exhaustion")
            return real_start(self)

        monkeypatch.setattr(threading.Thread, "start", _fail_once)
        with pytest.raises(InterchangeError, match="ERR_TRANSPORT_UNAVAILABLE"):
            fetch_https_index(
                endpoint=f"https://127.0.0.1:{port}",
                ca_cert=tls_a.ca_cert,
                client_cert=tls_b.client_cert,
                client_key=tls_b.client_key,
                server_spki_sha256=tls_a.server_spki,
                bearer_token_file=tls_a.bearer_file,
                connect_timeout_s=1.0,
                read_timeout_s=1.0,
            )
        assert failed["done"] is True
        monkeypatch.setattr(threading.Thread, "start", real_start)
        assert len(
            fetch_https_index(
                endpoint=f"https://127.0.0.1:{port}",
                ca_cert=tls_a.ca_cert,
                client_cert=tls_b.client_cert,
                client_key=tls_b.client_key,
                server_spki_sha256=tls_a.server_spki,
                bearer_token_file=tls_a.bearer_file,
                connect_timeout_s=1.0,
                read_timeout_s=1.0,
            )["packages"]
        ) == 1

        # 5. Auth header still intact check (unused var guard).
        assert bearer
    finally:
        srv.shutdown()
        thread.join(timeout=2.0)
        srv.server_close()


def test_server_bounded_http_parsing_auth_fail_limiter_and_redaction(tmp_path: Path):
    pkg, meta, op = _make_package(tmp_path, "hdr-op")
    stage_package(outbox_dir=op / "outbox", package_path=pkg)
    tls_a = _make_tls_domain(tmp_path / "tls-a", "hdr-a")
    tls_b = _make_tls_domain(tmp_path / "tls-b", "hdr-b")
    cctx = _client_ctx(tls_a.ca_cert, tls_b.client_cert, tls_b.client_key)
    rogue_ctx = _client_ctx(tls_a.ca_cert, tls_b.rogue_client_cert, tls_b.rogue_client_key)
    bearer = tls_a.bearer_file.read_text(encoding="ascii")

    srv, port, thread = _start_exchange_thread(
        op / "outbox", tls_a, tls_b, request_timeout_s=2.0, max_concurrent=4, rate_limit_requests=2
    )
    try:
        host = f"127.0.0.1:{port}".encode("ascii")
        auth = f"Bearer {bearer}".encode("ascii")
        cases: list[tuple[bytes, int]] = [
            (b"GET /" + b"a" * MAX_REQUEST_LINE_BYTES + b" HTTP/1.1\r\nHost: " + host + b"\r\n\r\n", 431),
            (
                b"GET /interchange/v1/index HTTP/1.1\r\nHost: " + host
                + b"\r\nX-Big: " + b"x" * MAX_HEADER_BYTES + b"\r\n\r\n",
                431,
            ),
            (
                b"GET /interchange/v1/index HTTP/1.1\r\nHost: " + host + b"\r\n"
                + b"".join(f"X-H{i}: v\r\n".encode("ascii") for i in range(MAX_HEADERS))
                + b"\r\n",
                431,
            ),
            (b"GET /interchange/v1/index HTTP/1.1\r\nHost: " + host + b"\r\n folded: value\r\n\r\n", 400),
            (b"GET /interchange/v1/index HTTP/1.1\nHost: " + host + b"\n\n", 400),
            (b"GET /interchange/v1/index HTTP/1.1\r\nHost: " + host + b"\r\nContent-Length : 5\r\n\r\n", 400),
            (b"GET /interchange/v1/\x07bad HTTP/1.1\r\nHost: " + host + b"\r\n\r\n", 400),
            (b"GET /interchange/v1/index HTTP/1.1\r\nAuthorization: " + auth + b"\r\n\r\n", 400),
            (b"GET /interchange/v1/index HTTP/1.1\r\nHost: " + host + b"\r\nHost: " + host + b"\r\n\r\n", 400),
            (b"GET /interchange/v1/index HTTP/1.0\r\nHost: " + host + b"\r\n\r\n", 400),
            (b"PUT /interchange/v1/index HTTP/1.1\r\nHost: " + host + b"\r\nAuthorization: " + auth + b"\r\n\r\n", 405),
            (
                b"GET /interchange/v1/index HTTP/1.1\r\nHost: " + host
                + b"\r\nAuthorization: " + auth
                + b"\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n",
                400,
            ),
            (
                b"GET /interchange/v1/index HTTP/1.1\r\nHost: " + host
                + b"\r\nAuthorization: " + auth
                + b"\r\nTransfer-Encoding: chunked\r\n\r\n",
                400,
            ),
        ]
        for payload, expected in cases:
            resp = _raw_exchange(port, cctx, payload)
            assert _status_code(resp) == expected, f"expected {expected} for {payload[:60]!r}, got {resp[:120]!r}"
            if expected == 405:
                assert b"Allow: GET\r\n" in resp

        # Brute-force auth failures (disallowed SPKI, wrong bearer, missing bearer) trigger 429
        # via auth_fail_limiter (max(2, 10) = 10) WITHOUT consuming the valid client's quota (2).
        req_valid = (
            b"GET /interchange/v1/index HTTP/1.1\r\nHost: " + host
            + b"\r\nAuthorization: " + auth + b"\r\n\r\n"
        )
        req_bad_bearer = (
            b"GET /interchange/v1/index HTTP/1.1\r\nHost: " + host
            + b"\r\nAuthorization: Bearer " + b"z" * 36 + b"\r\n\r\n"
        )
        req_no_bearer = b"GET /interchange/v1/index HTTP/1.1\r\nHost: " + host + b"\r\n\r\n"
        for _ in range(10):
            assert _status_code(_raw_exchange(port, rogue_ctx, req_valid)) == 403
        assert _status_code(_raw_exchange(port, rogue_ctx, req_valid)) == 429

        for _ in range(5):
            assert _status_code(_raw_exchange(port, cctx, req_bad_bearer)) == 401
        for _ in range(5):
            assert _status_code(_raw_exchange(port, cctx, req_no_bearer)) == 401
        assert _status_code(_raw_exchange(port, cctx, req_bad_bearer)) == 429

        # Valid client still gets its full quota of 2 successful requests.
        assert _status_code(_raw_exchange(port, cctx, req_valid)) == 200
        assert _status_code(_raw_exchange(port, cctx, req_valid)) == 200
        assert _status_code(_raw_exchange(port, cctx, req_valid)) == 429

        # Redaction check: corrupt outbox with stray temp file and verify no filesystem path leaks.
        srv.rate_limiter = transport._SlidingRateLimiter(10, 10.0)
        stray = op / "outbox" / ".leftover.tmp-deadbeef"
        stray.write_bytes(b"partial")
        err_resp = _raw_exchange(port, cctx, req_valid)
        assert _status_code(err_resp) == 503
        assert str(op / "outbox").encode("utf-8") not in err_resp
        assert b"outbox unavailable" in err_resp
        stray.unlink()
    finally:
        srv.shutdown()
        thread.join(timeout=2.0)
        srv.server_close()


def test_client_slow_drip_malformed_headers_strict_index_and_float_config(tmp_path: Path):
    pkg, meta, _ = _make_package(tmp_path, "cli-op")
    pkg_bytes = pkg.read_bytes()
    pkg_sha = meta["package_sha256"]
    tls = _make_tls_domain(tmp_path / "tls-m", "47f-m")
    mode_box: dict[str, str] = {"mode": "drip"}

    def _handler(conn: ssl.SSLSocket) -> None:
        conn.recv(4096)
        mode = mode_box["mode"]
        if mode == "drip":
            data = (
                f"HTTP/1.1 200 OK\r\nContent-Type: application/cbor\r\nContent-Length: {len(pkg_bytes)}\r\n"
                f"X-AILEE-Interchange-Format: {FORMAT_VERSION}\r\nX-AILEE-Package-SHA256: {pkg_sha}\r\n\r\n"
            ).encode("ascii") + pkg_bytes
            for i in range(len(data)):
                conn.sendall(data[i : i + 1])
                time.sleep(0.15)
        elif mode == "oversized_hdr":
            conn.sendall(b"HTTP/1.1 200 OK\r\nX-Pad: " + b"x" * (MAX_HEADER_BYTES + 10) + b"\r\n\r\n")
        elif mode == "too_many_hdr":
            hdrs = b"".join(f"X-H{i}: v\r\n".encode("ascii") for i in range(MAX_HEADERS + 1))
            conn.sendall(b"HTTP/1.1 200 OK\r\n" + hdrs + b"\r\n")
        elif mode == "obs_fold":
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/cbor\r\n cont\r\nContent-Length: 1\r\n\r\nx")
        elif mode == "bare_lf":
            conn.sendall(b"HTTP/1.1 200 OK\nContent-Type: application/cbor\nContent-Length: 1\n\nx")
        elif mode == "dup_ct":
            conn.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/cbor\r\nContent-Type: application/cbor\r\n"
                b"Content-Length: 1\r\n\r\nx"
            )
        elif mode == "dup_sha":
            conn.sendall(
                f"HTTP/1.1 200 OK\r\nContent-Type: application/cbor\r\nContent-Length: {len(pkg_bytes)}\r\n"
                f"X-AILEE-Interchange-Format: {FORMAT_VERSION}\r\n"
                f"X-AILEE-Package-SHA256: {pkg_sha}\r\nX-AILEE-Package-SHA256: {pkg_sha}\r\n\r\n".encode("ascii")
            )
        elif mode == "http10":
            conn.sendall(b"HTTP/1.0 200 OK\r\nContent-Type: application/cbor\r\nContent-Length: 1\r\n\r\nx")
        elif mode == "status_100":
            conn.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
        elif mode == "idx_float":
            body = json.dumps({"format": INDEX_FORMAT, "metadata_is_untrusted": True, "max_packages": 64.0, "packages": []}).encode()
            conn.sendall(f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body)
        elif mode == "idx_nan":
            body = b'{"format":"ailee-history-interchange-index/1","metadata_is_untrusted":true,"max_packages":NaN,"packages":[]}'
            conn.sendall(f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body)
        elif mode == "idx_dup":
            body = b'{"format":"ailee-history-interchange-index/1","format":"ailee-history-interchange-index/1","metadata_is_untrusted":true,"max_packages":64,"packages":[]}'
            conn.sendall(f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body)
        elif mode == "idx_extra":
            body = json.dumps({"format": INDEX_FORMAT, "metadata_is_untrusted": True, "max_packages": 64, "packages": [], "redirect_to": "https://evil"}).encode()
            conn.sendall(f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body)
        elif mode == "idx_bad_entry":
            body = json.dumps({
                "format": INDEX_FORMAT, "metadata_is_untrusted": True, "max_packages": 64,
                "packages": [{
                    "package_sha256": "Z" * 64, "bytes": 10, "history_id": "11" * 16,
                    "history_profile": "ailee-runtime-execution/operator-v1", "epoch": 1,
                    "event_count": 1, "checkpoint_digest": "0" * 64, "witness_included": False,
                }],
            }).encode()
            conn.sendall(f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body)

    sock, port, thread, stop = _start_raw_tls_server(tls, _handler)
    try:
        ep = f"https://127.0.0.1:{port}"
        common = dict(endpoint=ep, ca_cert=tls.ca_cert, client_cert=tls.client_cert, client_key=tls.client_key, server_spki_sha256=tls.server_spki)

        # Non-finite float configuration rejected.
        for bad_f in (float("nan"), float("inf"), float("-inf")):
            with pytest.raises(InterchangeError, match="ERR_TRANSPORT_CONFIG"):
                fetch_https_index(**common, read_timeout_s=bad_f)
            with pytest.raises(InterchangeError, match="ERR_TRANSPORT_CONFIG"):
                fetch_https_index(**common, connect_timeout_s=bad_f)
            with pytest.raises(InterchangeError, match="ERR_TRANSPORT_CONFIG"):
                fetch_https_index(**common, retry_backoff_s=bad_f)

        # Slow-drip response hits absolute read deadline promptly.
        mode_box["mode"] = "drip"
        out_drip = tmp_path / "drip.cbor"
        t0 = time.monotonic()
        with pytest.raises(InterchangeError, match="ERR_TRANSPORT_UNAVAILABLE"):
            fetch_https_package(**common, package_sha256=pkg_sha, out_path=out_drip, read_timeout_s=0.55)
        assert time.monotonic() - t0 < 2.0 and not out_drip.exists()

        for mode in ("oversized_hdr", "too_many_hdr", "obs_fold", "bare_lf", "dup_ct", "dup_sha", "http10", "status_100"):
            mode_box["mode"] = mode
            out = tmp_path / f"{mode}.cbor"
            with pytest.raises(InterchangeError, match="ERR_TRANSPORT_RESPONSE"):
                fetch_https_package(**common, package_sha256=pkg_sha, out_path=out, read_timeout_s=1.5)
            assert not out.exists()

        for mode in ("idx_float", "idx_nan", "idx_dup", "idx_extra", "idx_bad_entry"):
            mode_box["mode"] = mode
            with pytest.raises(InterchangeError, match="ERR_TRANSPORT_RESPONSE"):
                fetch_https_index(**common, read_timeout_s=1.5)
    finally:
        stop.set()
        sock.close()
        thread.join(timeout=2.0)


def test_outbox_locking_cap_race_same_digest_and_cleanup(tmp_path: Path, monkeypatch):
    pkgs = []
    for i in range(5):
        p, m, _ = _make_package(tmp_path, f"ob-{i}", nonce=f"{i + 1:02x}" * 16)
        pkgs.append((p, m["package_sha256"]))
    outbox = tmp_path / "outbox"
    outbox.mkdir(mode=0o700)

    # 1. Concurrent same-digest staging: all succeed idempotently, 1 staged=True, 3 already_staged=True.
    barrier = threading.Barrier(4)
    same_results: list[dict[str, Any]] = []
    same_errors: list[Exception] = []
    lock = threading.Lock()

    def _stage_same() -> None:
        try:
            barrier.wait()
            r = stage_package(outbox_dir=outbox, package_path=pkgs[0][0])
            with lock:
                same_results.append(r)
        except Exception as exc:
            with lock:
                same_errors.append(exc)

    threads = [threading.Thread(target=_stage_same) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not same_errors
    assert sum(1 for r in same_results if r["staged"]) == 1
    assert sum(1 for r in same_results if r["already_staged"]) == 3
    assert len(os.listdir(outbox)) == 1

    # 2. Outbox cap race: cap=2, 1 already staged, 4 threads race distinct digests -> strictly <= 2 staged.
    monkeypatch.setattr(transport, "MAX_OUTBOX_PACKAGES", 2)
    cap_barrier = threading.Barrier(4)
    cap_ok: list[dict[str, Any]] = []
    cap_err: list[str] = []

    def _stage_distinct(path: Path) -> None:
        try:
            cap_barrier.wait()
            r = stage_package(outbox_dir=outbox, package_path=path)
            with lock:
                cap_ok.append(r)
        except InterchangeError as exc:
            with lock:
                cap_err.append(exc.code)

    threads = [threading.Thread(target=_stage_distinct, args=(pkgs[i][0],)) for i in range(1, 5)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(cap_ok) == 1 and cap_err == ["ERR_TRANSPORT_OUTBOX"] * 3
    assert len(os.listdir(outbox)) == 2

    # 3. Concurrent stage + reader under lock never observes an in-flight temp file.
    monkeypatch.setattr(transport, "MAX_OUTBOX_PACKAGES", 10)
    read_errors: list[Exception] = []
    done = threading.Event()

    def _reader() -> None:
        while not done.is_set():
            try:
                _list_outbox_entries(outbox)
            except Exception as exc:
                read_errors.append(exc)

    rt = threading.Thread(target=_reader, daemon=True)
    rt.start()
    try:
        for i in range(2, 5):
            stage_package(outbox_dir=outbox, package_path=pkgs[i][0])
    finally:
        done.set()
        rt.join(timeout=2.0)
    assert not read_errors

    # 4. Leftover .tmp-* and unexpected files still fail closed.
    stray_tmp = outbox / f".{pkgs[0][1]}{PACKAGE_SUFFIX}.tmp-1234"
    stray_tmp.write_bytes(b"half")
    with pytest.raises(InterchangeError, match="ERR_TRANSPORT_OUTBOX"):
        _list_outbox_entries(outbox)
    with pytest.raises(InterchangeError, match="ERR_TRANSPORT_OUTBOX"):
        stage_package(outbox_dir=outbox, package_path=pkgs[0][0])
    stray_tmp.unlink()
    unexpected = outbox / "notes.txt"
    unexpected.write_bytes(b"oops")
    with pytest.raises(InterchangeError, match="ERR_TRANSPORT_OUTBOX"):
        _list_outbox_entries(outbox)
    unexpected.unlink()


def test_store_sealed_row_defense_in_depth_cas_guards_and_symlink_db(tmp_path: Path):
    pkg, meta, op_a = _make_package(tmp_path, "st-a")
    op_b = tmp_path / "st-b"
    run_interchange("operator-provision", "--directory", str(op_b), "--history-id", "52" * 16)
    peer_dir = op_b / "peer_store"
    run_interchange(
        "pin-peer", "--directory", str(peer_dir),
        "--trust", str(op_a / "roles/trust.cbor"), "--trust-sha256", meta["trust_sha256"],
        "--witness-key", meta["witness_key"], "--require-witness",
    )
    run_interchange(
        "import", "--directory", str(peer_dir), "--package", str(pkg),
        "--peer-trust-sha256", meta["trust_sha256"], "--history-id", "51" * 16,
        "--verifier-bin", str(VERIFY),
    )

    # CAS guards: non-advancing count and row_version == u64::MAX must fail.
    snap = store.read_peer_snapshot(peer_dir, meta["trust_sha256"], "51" * 16)
    with pytest.raises(InterchangeError, match="ERR_HISTORY_ROLLBACK"):
        store.cas_advance_peer_state(
            peer_dir, snap, count=1, head=snap.state["head"],
            package_sha256=snap.state["package_sha256"], checkpoint_cbor=snap.state["checkpoint_cbor"],
            checkpoint_digest=snap.state["checkpoint_digest"], decision_sha256=snap.state["decision_sha256"],
            verdict=json.loads(snap.state["recorded_verdict_json"].decode("utf-8")),
        )
    max_snap = store.PeerSnapshot(
        pin_key=snap.pin_key, pin=snap.pin, local_policy_sha256=snap.local_policy_sha256,
        row_version=store._U64_MAX, raw_state=snap.raw_state, sig_state=snap.sig_state, state=snap.state,
    )
    with pytest.raises(InterchangeError, match="ERR_INTERCHANGE_SIZE"):
        store.cas_advance_peer_state(
            peer_dir, max_snap, count=2, head=snap.state["head"],
            package_sha256=snap.state["package_sha256"], checkpoint_cbor=snap.state["checkpoint_cbor"],
            checkpoint_digest=snap.state["checkpoint_digest"], decision_sha256=snap.state["decision_sha256"],
            verdict=json.loads(snap.state["recorded_verdict_json"].decode("utf-8")),
        )

    # Even re-signed with the real store.key, malformed sealed verdict JSON and checkpoint CBOR fail closed.
    seal_key = Ed25519PrivateKey.from_bytes((peer_dir / store.STORE_KEY_NAME).read_bytes()) if hasattr(Ed25519PrivateKey, "from_bytes") else Ed25519PrivateKey.from_private_bytes((peer_dir / store.STORE_KEY_NAME).read_bytes())
    db_path = peer_dir / store.STORE_DB_NAME
    orig_db = db_path.read_bytes()

    def _rewrite_state(mutator) -> None:
        db_path.write_bytes(orig_db)
        with sqlite3.connect(db_path) as db:
            st = dict(snap.state)
            mutator(st)
            raw, sig = store._sign(seal_key, store._STATE_DOMAIN, st, max_bytes=65_536, max_array_items=32)
            db.execute("UPDATE peer_states SET snapshot=?, signature=? WHERE pin_key=?", (raw, sig, snap.pin_key))
            db.commit()

    bad_verdicts = [
        b"{not json",
        b'{"local_execution_authorized":false,"local_execution_authorized":false}',
        json.dumps({**json.loads(snap.state["recorded_verdict_json"].decode()), "verified": True}).encode(),
    ]
    for bad_v in bad_verdicts:
        _rewrite_state(lambda s, v=bad_v: s.__setitem__("recorded_verdict_json", v))
        with pytest.raises(InterchangeError, match="ERR_INTERCHANGE_STATE_CORRUPT"):
            store.read_peer_snapshot(peer_dir, meta["trust_sha256"], "51" * 16)

    def _bad_cp(s: dict[str, Any]) -> None:
        s["checkpoint_cbor"] = encode_strict_cbor({"bogus": 1}, max_bytes=128)

    _rewrite_state(_bad_cp)
    with pytest.raises(InterchangeError, match="ERR_INTERCHANGE_STATE_CORRUPT"):
        store.read_peer_snapshot(peer_dir, meta["trust_sha256"], "51" * 16)

    # Restore and verify symlinked peer_store.db fails closed.
    db_path.write_bytes(orig_db)
    alt = tmp_path / "alt.db"
    alt.write_bytes(orig_db)
    db_path.unlink()
    db_path.symlink_to(alt)
    with pytest.raises(InterchangeError, match="ERR_INTERCHANGE_STATE_CORRUPT"):
        store.read_peer_snapshot(peer_dir, meta["trust_sha256"], "51" * 16)


def test_verifier_subprocess_bounds_schema_timeout_world_writable_and_cli_errors(tmp_path: Path, monkeypatch):
    pkg, meta, op_a = _make_package(tmp_path, "vf-a")
    op_b = tmp_path / "vf-b"
    run_interchange("operator-provision", "--directory", str(op_b), "--history-id", "53" * 16)
    peer_dir = op_b / "peer_store"
    run_interchange(
        "pin-peer", "--directory", str(peer_dir),
        "--trust", str(op_a / "roles/trust.cbor"), "--trust-sha256", meta["trust_sha256"],
        "--witness-key", meta["witness_key"], "--require-witness",
    )

    def _fake_bin(name: str, body: str, mode: int = 0o755) -> Path:
        script = tmp_path / name
        script.write_text(f"#!{sys.executable}\n{body}\n", encoding="utf-8")
        script.chmod(mode)
        return script

    # 1. World-writable verifier binary rejected.
    ww = _fake_bin("ww_verify.py", "print('{}')", mode=0o777)
    with pytest.raises(InterchangeError, match="ERR_INTERCHANGE_VERIFIER_BIN"):
        importer.import_package(
            directory=peer_dir, package_path=pkg, peer_trust_sha256=meta["trust_sha256"],
            history_id="51" * 16, verifier_bin=ww,
        )

    # 2. Oversized stdout (ignoring SIGPIPE and stalling) is killed promptly and rejected as mismatch.
    flood = _fake_bin(
        "flood_verify.py",
        "import signal, sys, time\n"
        "signal.signal(signal.SIGPIPE, signal.SIG_IGN)\n"
        "try:\n"
        "    sys.stdout.write('A' * 300000)\n"
        "    sys.stdout.flush()\n"
        "except OSError:\n"
        "    pass\n"
        "time.sleep(10)\n",
    )
    t0 = time.monotonic()
    with pytest.raises(InterchangeError, match="ERR_INTERCHANGE_VERIFIER_MISMATCH"):
        importer.import_package(
            directory=peer_dir, package_path=pkg, peer_trust_sha256=meta["trust_sha256"],
            history_id="51" * 16, verifier_bin=flood,
        )
    assert time.monotonic() - t0 < 3.0

    # 3. Duplicate key, float, and NaN stdout JSON rejected.
    for idx, payload in enumerate((
        '{"mode":"offline_operator","mode":"offline_operator"}',
        '{"count":1.0}',
        '{"count":NaN}',
    )):
        bad_json = _fake_bin(f"bad_json_{idx}.py", f"import sys; sys.stdout.write({payload!r})")
        with pytest.raises(InterchangeError, match="ERR_INTERCHANGE_VERIFIER_MISMATCH"):
            importer.import_package(
                directory=peer_dir, package_path=pkg, peer_trust_sha256=meta["trust_sha256"],
                history_id="51" * 16, verifier_bin=bad_json,
            )

    # 4. Report semantic checks: mismatched reported/replayed output and non-contiguous sequence.
    snap = store.read_peer_snapshot(peer_dir, meta["trust_sha256"], "51" * 16)
    parsed = importer.parse_package(pkg.read_bytes())
    good_report = importer._invoke_verifier(VERIFY, parsed, snap, event_index=None, event_digest=None)
    bad_out = json.loads(json.dumps(good_report))
    bad_out["assertions"][0]["replayed_output_hex"] = "00000000"
    with pytest.raises(InterchangeError, match="ERR_INTERCHANGE_VERIFIER_MISMATCH"):
        importer._check_verifier_report(
            bad_out, parsed, snap, use_witness=True, use_bitcoin=False, event_index=None, event_digest=None
        )
    bad_seq = json.loads(json.dumps(good_report))
    bad_seq["assertions"][0]["sequence"] = 2
    with pytest.raises(InterchangeError, match="ERR_INTERCHANGE_VERIFIER_MISMATCH"):
        importer._check_verifier_report(
            bad_seq, parsed, snap, use_witness=True, use_bitcoin=False, event_index=None, event_digest=None
        )
    bad_head = json.loads(json.dumps(good_report))
    bad_head["assertions"][0]["event_digest"] = "00" * 32
    with pytest.raises(InterchangeError, match="ERR_INTERCHANGE_VERIFIER_MISMATCH"):
        importer._check_verifier_report(
            bad_head, parsed, snap, use_witness=True, use_bitcoin=False, event_index=None, event_digest=None
        )

    # 5. Subprocess timeout cleanly returns ERR_INTERCHANGE_VERIFIER_BIN.
    monkeypatch.setattr(importer, "VERIFIER_TIMEOUT_S", 0.3)
    sleeper = _fake_bin("sleep_verify.py", "import time; time.sleep(5)")
    with pytest.raises(InterchangeError, match="ERR_INTERCHANGE_VERIFIER_BIN"):
        importer.import_package(
            directory=peer_dir, package_path=pkg, peer_trust_sha256=meta["trust_sha256"],
            history_id="51" * 16, verifier_bin=sleeper,
        )

    # 6. Exporter missing/corrupt state mapping and redaction.
    with pytest.raises(InterchangeError, match="ERR_INTERCHANGE_STATE_MISSING"):
        export_package(
            trust_path=op_a / "roles/trust.cbor",
            trust_sha256=meta["trust_sha256"],
            state_path=tmp_path / "does_not_exist.db",
            out_path=tmp_path / "exp_miss.cbor",
        )
    corrupt_db = tmp_path / "corrupt_local.db"
    corrupt_db.write_bytes(b"not sqlite")
    with pytest.raises(InterchangeError) as exc_info:
        export_package(
            trust_path=op_a / "roles/trust.cbor",
            trust_sha256=meta["trust_sha256"],
            state_path=corrupt_db,
            out_path=tmp_path / "exp_corrupt.cbor",
        )
    assert exc_info.value.code == "ERR_INTERCHANGE_STATE_CORRUPT"
    assert str(corrupt_db) not in exc_info.value.detail

    # 7. CLI missing parent dir returns redacted structured JSON error (no traceback, no path leak).
    missing_target = tmp_path / "no-such-parent" / "op"
    proc = subprocess.run(
        [sys.executable, "-B", "-m", "pilots.interchange", "operator-provision", "--directory", str(missing_target), "--history-id", "54" * 16],
        capture_output=True,
        check=False,
        timeout=10,
    )
    assert proc.returncode == 1 and not proc.stdout
    err_doc = json.loads(proc.stderr.decode("utf-8"))
    assert err_doc["error"] == "ERR_INTERCHANGE_FILE"
    assert err_doc["local_execution_authorized"] is False
    assert str(missing_target) not in err_doc["detail"]
    assert "Traceback" not in proc.stderr.decode("utf-8")
