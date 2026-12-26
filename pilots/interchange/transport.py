"""Phase 47C default-off bounded peer transport (local file staging & mTLS HTTPS).

Strictly pull-only and content-addressed. Transport authentication (TLS 1.3 mTLS,
optional SPKI pins, optional bearer token file) is kept separate from evidence
authentication (offline ailee-verify against independently pinned trust roots).
No discovery, gossip, consensus, caller-supplied file paths, redirects, proxies,
or outbound requests driven by untrusted evidence.
"""

from __future__ import annotations

import hmac
import http.client
import json
import os
import re
import socket
import ssl
import stat
import threading
import time
from collections import deque
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from ailee_interop.crypto import sha256_bytes
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .contract import (
    FORMAT_VERSION,
    MAX_PACKAGE_BYTES,
    InterchangeError,
    atomic_write_new,
    is_hex,
    parse_package,
    read_regular_file,
    require,
)

INDEX_FORMAT = "ailee-history-interchange-index/1"
PACKAGE_SUFFIX = ".ailee-ih1.cbor"
ENABLE_ENV_VAR = "AILEE_INTERCHANGE_TRANSPORT_ENABLED"

MAX_OUTBOX_PACKAGES = 64
MAX_INDEX_BYTES = 65_536
MAX_BEARER_BYTES = 256
MIN_BEARER_BYTES = 32
MAX_CERT_BYTES = 65_536
MAX_KEY_BYTES = 16_384
MAX_REQUEST_LINE_BYTES = 2_048
MAX_HEADER_BYTES = 8_192
MAX_HEADERS = 32
MAX_RATE_CLIENTS = 1_024
DEFAULT_RATE_LIMIT = 20
DEFAULT_RATE_WINDOW_S = 10.0
DEFAULT_MAX_CONCURRENT = 8
MAX_CONCURRENT_LIMIT = 32
DEFAULT_TIMEOUT_S = 5.0
MIN_TIMEOUT_S = 0.5
MAX_TIMEOUT_S = 30.0
MAX_RETRIES_LIMIT = 3
MAX_RETRY_BACKOFF_S = 2.0

_PACKAGE_ROUTE_RE = re.compile(r"^/interchange/v1/packages/([0-9a-f]{64})$")
_INDEX_ROUTE = "/interchange/v1/index"
_BEARER_RE = re.compile(r"^[!-~]{32,256}$")
_DIGITS_RE = re.compile(r"^[0-9]+$")


def _check_private_dir(path: Path, code: str = "ERR_TRANSPORT_OUTBOX") -> None:
    try:
        info = path.lstat()
    except OSError as exc:
        raise InterchangeError(code, f"directory unavailable: {exc}") from exc
    require(
        stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700,
        code,
        "directory must be non-symlink, owned by current user, and mode 0700",
    )


def _check_secret_file(path: Path, limit: int, code: str = "ERR_TRANSPORT_CONFIG") -> bytes:
    try:
        return read_regular_file(path, limit, secret=True)
    except InterchangeError as exc:
        raise InterchangeError(code, f"unsafe secret file {path.name}: {exc.detail}") from exc


def _check_public_file(path: Path, limit: int, code: str = "ERR_TRANSPORT_CONFIG") -> bytes:
    try:
        return read_regular_file(path, limit, secret=False)
    except InterchangeError as exc:
        raise InterchangeError(code, f"unsafe file {path.name}: {exc.detail}") from exc


def load_bearer_token(path: Path) -> str:
    raw = _check_secret_file(path, MAX_BEARER_BYTES, "ERR_TRANSPORT_CONFIG")
    try:
        token = raw.decode("ascii", errors="strict")
    except UnicodeDecodeError as exc:
        raise InterchangeError("ERR_TRANSPORT_CONFIG", "bearer token must be ASCII") from exc
    require(
        MIN_BEARER_BYTES <= len(token) <= MAX_BEARER_BYTES and _BEARER_RE.fullmatch(token) is not None,
        "ERR_TRANSPORT_CONFIG",
        "bearer token must be 32..256 printable non-whitespace ASCII characters",
    )
    return token


def _compare_bearer(actual: str, expected: str) -> bool:
    return hmac.compare_digest(actual.encode("utf-8", "surrogatepass"), expected.encode("utf-8", "surrogatepass"))


def cert_spki_sha256_from_der(der_bytes: bytes) -> str:
    try:
        cert = x509.load_der_x509_certificate(der_bytes)
        spki_der = cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    except Exception as exc:
        raise InterchangeError("ERR_TRANSPORT_TLS", f"invalid X.509 certificate: {exc}") from exc
    return sha256_bytes(spki_der).hex()


def cert_spki_sha256_from_pem_file(path: Path) -> str:
    raw = _check_public_file(path, MAX_CERT_BYTES, "ERR_TRANSPORT_CONFIG")
    try:
        cert = x509.load_pem_x509_certificate(raw)
        spki_der = cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    except Exception as exc:
        raise InterchangeError("ERR_TRANSPORT_CONFIG", f"invalid PEM certificate: {exc}") from exc
    return sha256_bytes(spki_der).hex()


def _parse_spki_pins(pins: tuple[str, ...] | list[str]) -> frozenset[str]:
    out = set()
    for pin in pins:
        require(is_hex(pin, 64), "ERR_TRANSPORT_CONFIG", "SPKI pin must be 64 lowercase hex characters")
        out.add(pin)
    return frozenset(out)


def _check_enabled(enabled_flag: bool) -> None:
    if enabled_flag:
        return
    raw = os.environ.get(ENABLE_ENV_VAR, "0")
    require(raw in ("0", "1"), "ERR_TRANSPORT_DISABLED", f"{ENABLE_ENV_VAR} must be '0' or '1'")
    require(raw == "1", "ERR_TRANSPORT_DISABLED", "peer transport is default-off")


def _check_timeout(value: float, name: str) -> float:
    require(
        type(value) in (int, float) and MIN_TIMEOUT_S <= float(value) <= MAX_TIMEOUT_S,
        "ERR_TRANSPORT_CONFIG",
        f"{name} must be in [{MIN_TIMEOUT_S}, {MAX_TIMEOUT_S}] seconds",
    )
    return float(value)


def _read_outbox_package(outbox_dir: Path, digest: str) -> tuple[bytes, Any]:
    _check_private_dir(outbox_dir, "ERR_TRANSPORT_OUTBOX")
    require(is_hex(digest, 64), "ERR_TRANSPORT_CONFIG", "package_sha256 must be 64 lowercase hex characters")
    path = outbox_dir / f"{digest}{PACKAGE_SUFFIX}"
    try:
        info = path.lstat()
    except FileNotFoundError as exc:
        raise InterchangeError("ERR_TRANSPORT_NOT_FOUND", "package not found in outbox") from exc
    except OSError as exc:
        raise InterchangeError("ERR_TRANSPORT_OUTBOX", f"cannot stat outbox entry: {exc}") from exc
    require(
        stat.S_ISREG(info.st_mode)
        and info.st_uid == os.geteuid()
        and info.st_nlink == 1
        and stat.S_IMODE(info.st_mode) == 0o600
        and 1 <= info.st_size <= MAX_PACKAGE_BYTES,
        "ERR_TRANSPORT_OUTBOX",
        "unsafe outbox package file",
    )
    try:
        raw = read_regular_file(path, MAX_PACKAGE_BYTES, secret=True)
    except InterchangeError as exc:
        raise InterchangeError("ERR_TRANSPORT_OUTBOX", exc.detail) from exc
    actual = sha256_bytes(raw).hex()
    require(actual == digest, "ERR_TRANSPORT_OUTBOX", "outbox package digest mismatch")
    try:
        parsed = parse_package(raw)
    except InterchangeError as exc:
        raise InterchangeError("ERR_TRANSPORT_OUTBOX", f"invalid staged package: {exc.code}") from exc
    return raw, parsed


def _list_outbox_entries(outbox_dir: Path) -> list[dict[str, Any]]:
    _check_private_dir(outbox_dir, "ERR_TRANSPORT_OUTBOX")
    names = sorted(os.listdir(outbox_dir))
    entries = []
    for name in names:
        if name.startswith(".") and ".tmp-" in name:
            raise InterchangeError("ERR_TRANSPORT_OUTBOX", "incomplete temp file found in outbox")
        require(name.endswith(PACKAGE_SUFFIX), "ERR_TRANSPORT_OUTBOX", "unexpected file in outbox")
        digest = name[: -len(PACKAGE_SUFFIX)]
        require(is_hex(digest, 64), "ERR_TRANSPORT_OUTBOX", "invalid outbox filename")
        raw, parsed = _read_outbox_package(outbox_dir, digest)
        entries.append(
            {
                "package_sha256": digest,
                "bytes": len(raw),
                "history_id": parsed.history_id,
                "history_profile": parsed.history_profile,
                "epoch": parsed.epoch,
                "event_count": parsed.event_count,
                "checkpoint_digest": parsed.checkpoint_digest.hex(),
                "witness_included": parsed.witness_raw is not None,
            }
        )
        require(len(entries) <= MAX_OUTBOX_PACKAGES, "ERR_TRANSPORT_OUTBOX", "outbox exceeds maximum package count")
    return entries


def stage_package(*, outbox_dir: Path, package_path: Path) -> dict[str, Any]:
    """Validate and stage an exported interchange package by content digest into a 0700 outbox."""
    _check_private_dir(outbox_dir, "ERR_TRANSPORT_OUTBOX")
    raw = _check_public_file(package_path, MAX_PACKAGE_BYTES, "ERR_TRANSPORT_CONFIG")
    parsed = parse_package(raw)
    digest = parsed.package_sha256
    existing_entries = [n for n in os.listdir(outbox_dir) if n.endswith(PACKAGE_SUFFIX)]
    dest = outbox_dir / f"{digest}{PACKAGE_SUFFIX}"
    if dest.exists() or dest.is_symlink():
        existing_raw, _ = _read_outbox_package(outbox_dir, digest)
        require(existing_raw == raw, "ERR_TRANSPORT_OUTBOX", "conflicting file at staged digest")
        return {
            "package_sha256": digest,
            "bytes": len(raw),
            "staged": False,
            "already_staged": True,
            "history_id": parsed.history_id,
            "event_count": parsed.event_count,
        }
    require(len(existing_entries) < MAX_OUTBOX_PACKAGES, "ERR_TRANSPORT_OUTBOX", "outbox package cap reached")
    try:
        atomic_write_new(dest, raw)
    except InterchangeError as exc:
        raise InterchangeError("ERR_TRANSPORT_EXISTS", exc.detail) from exc
    return {
        "package_sha256": digest,
        "bytes": len(raw),
        "staged": True,
        "already_staged": False,
        "history_id": parsed.history_id,
        "event_count": parsed.event_count,
    }


def fetch_file_package(*, source_dir: Path, package_sha256: str, out_path: Path) -> dict[str, Any]:
    """Content-addressed local file transfer; never accepts caller-supplied filenames."""
    raw, parsed = _read_outbox_package(source_dir, package_sha256)
    require(not out_path.exists() and not out_path.is_symlink(), "ERR_TRANSPORT_EXISTS", "output path already exists")
    try:
        atomic_write_new(out_path, raw)
    except InterchangeError as exc:
        raise InterchangeError("ERR_TRANSPORT_EXISTS", exc.detail) from exc
    return {
        "transport": "local_file",
        "package_sha256": package_sha256,
        "bytes": len(raw),
        "history_id": parsed.history_id,
        "history_profile": parsed.history_profile,
        "epoch": parsed.epoch,
        "event_count": parsed.event_count,
        "evidence_verified": False,
        "offline_import_required": True,
    }


def _parse_endpoint(endpoint: str) -> tuple[str, int]:
    require(type(endpoint) is str and 8 <= len(endpoint) <= 256, "ERR_TRANSPORT_CONFIG", "invalid endpoint")
    parts = urlsplit(endpoint)
    require(parts.scheme == "https", "ERR_TRANSPORT_CONFIG", "only https:// endpoints are permitted")
    require(parts.username is None and parts.password is None, "ERR_TRANSPORT_CONFIG", "userinfo in endpoint forbidden")
    require(parts.query == "" and parts.fragment == "", "ERR_TRANSPORT_CONFIG", "query/fragment in endpoint forbidden")
    require(parts.path in ("", "/"), "ERR_TRANSPORT_CONFIG", "endpoint must not include a base path")
    host = parts.hostname
    require(host is not None and len(host) > 0, "ERR_TRANSPORT_CONFIG", "missing endpoint host")
    try:
        port = parts.port
    except ValueError as exc:
        raise InterchangeError("ERR_TRANSPORT_CONFIG", "invalid endpoint port") from exc
    require(port is not None and 1 <= port <= 65535, "ERR_TRANSPORT_CONFIG", "explicit endpoint port 1..65535 required")
    return host, port


class _SlidingRateLimiter:
    def __init__(self, max_requests: int, window_s: float) -> None:
        self._max_requests = max_requests
        self._window_s = window_s
        self._lock = threading.Lock()
        self._hits: dict[str, deque[float]] = {}

    def allow(self, key: str) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - self._window_s
        with self._lock:
            if key not in self._hits:
                if len(self._hits) >= MAX_RATE_CLIENTS:
                    # Prune expired entries first; fail closed if still saturated.
                    expired = [k for k, dq in self._hits.items() if not dq or dq[-1] <= cutoff]
                    for k in expired:
                        del self._hits[k]
                    if len(self._hits) >= MAX_RATE_CLIENTS:
                        return False, 1
                self._hits[key] = deque()
            dq = self._hits[key]
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= self._max_requests:
                retry_after = max(1, int(self._window_s - (now - dq[0])) + 1)
                return False, retry_after
            dq.append(now)
            return True, 0


@dataclass(frozen=True)
class ExchangeConfig:
    host: str
    port: int
    outbox_dir: Path
    server_cert: Path
    server_key: Path
    client_ca: Path
    allowed_client_spki_sha256: tuple[str, ...] = ()
    bearer_token_file: Path | None = None
    request_timeout_s: float = DEFAULT_TIMEOUT_S
    rate_limit_requests: int = DEFAULT_RATE_LIMIT
    rate_limit_window_s: float = DEFAULT_RATE_WINDOW_S
    max_concurrent: int = DEFAULT_MAX_CONCURRENT
    enabled: bool = False


class ExchangeServer(ThreadingHTTPServer):
    """Default-off TLS 1.3 mTLS read-only content-addressed interchange server."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, config: ExchangeConfig) -> None:
        _check_enabled(config.enabled)
        _check_private_dir(config.outbox_dir, "ERR_TRANSPORT_OUTBOX")
        _check_public_file(config.server_cert, MAX_CERT_BYTES, "ERR_TRANSPORT_CONFIG")
        _check_secret_file(config.server_key, MAX_KEY_BYTES, "ERR_TRANSPORT_CONFIG")
        _check_public_file(config.client_ca, MAX_CERT_BYTES, "ERR_TRANSPORT_CONFIG")
        require(type(config.host) is str and len(config.host) > 0, "ERR_TRANSPORT_CONFIG", "invalid host")
        require(type(config.port) is int and 0 <= config.port <= 65535, "ERR_TRANSPORT_CONFIG", "invalid port")
        timeout_s = _check_timeout(config.request_timeout_s, "request_timeout_s")
        require(type(config.rate_limit_requests) is int and 1 <= config.rate_limit_requests <= 10_000, "ERR_TRANSPORT_CONFIG", "invalid rate_limit_requests")
        require(type(config.rate_limit_window_s) in (int, float) and 0.1 <= float(config.rate_limit_window_s) <= 3600.0, "ERR_TRANSPORT_CONFIG", "invalid rate_limit_window_s")
        require(type(config.max_concurrent) is int and 1 <= config.max_concurrent <= MAX_CONCURRENT_LIMIT, "ERR_TRANSPORT_CONFIG", "invalid max_concurrent")

        self.config = config
        self.request_timeout_s = timeout_s
        self.allowed_client_spkis = _parse_spki_pins(config.allowed_client_spki_sha256)
        self.bearer_token = load_bearer_token(config.bearer_token_file) if config.bearer_token_file is not None else None
        self.rate_limiter = _SlidingRateLimiter(config.rate_limit_requests, float(config.rate_limit_window_s))
        self._slots = threading.BoundedSemaphore(config.max_concurrent)

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        ctx.verify_mode = ssl.CERT_REQUIRED
        try:
            ctx.load_verify_locations(cafile=str(config.client_ca))
            ctx.load_cert_chain(certfile=str(config.server_cert), keyfile=str(config.server_key))
        except (OSError, ssl.SSLError) as exc:
            raise InterchangeError("ERR_TRANSPORT_TLS", f"TLS context setup failed: {exc}") from exc
        self._ssl_ctx = ctx

        # Validate existing outbox contents eagerly at startup.
        _list_outbox_entries(config.outbox_dir)

        try:
            super().__init__((config.host, config.port), _ExchangeHandler)
        except OSError as exc:
            raise InterchangeError("ERR_TRANSPORT_CONFIG", f"bind failed: {exc}") from exc
        self.socket = self._ssl_ctx.wrap_socket(self.socket, server_side=True, do_handshake_on_connect=False)

    def _drop_saturated(self, request: Any) -> None:
        # Close immediately without blocking the accept loop on a client TLS handshake.
        self.shutdown_request(request)

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._slots.acquire(blocking=False):
            self._drop_saturated(request)
            return
        thread = threading.Thread(
            target=self._bounded_process_request_thread,
            args=(request, client_address),
            daemon=True,
        )
        thread.start()

    def _bounded_process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            request.settimeout(self.request_timeout_s)
            if isinstance(request, ssl.SSLSocket):
                request.do_handshake()
            self.finish_request(request, client_address)
        except (OSError, ssl.SSLError):
            pass
        except Exception:
            self.handle_error(request, client_address)
        finally:
            self.shutdown_request(request)
            self._slots.release()

    def handle_error(self, request: Any, client_address: Any) -> None:
        # Suppress tracebacks that could expose internal paths or request metadata.
        pass


class _ExchangeHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "ailee-interchange"
    sys_version = ""

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def setup(self) -> None:
        self.timeout = self.server.request_timeout_s  # type: ignore[attr-defined]
        super().setup()

    def _send_json_error(self, status: int, code: str, detail: str, *, extra_headers: dict[str, str] | None = None) -> None:
        body = json.dumps({"error": code, "detail": detail}).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Connection", "close")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def _send_bytes(self, status: int, content_type: str, body: bytes, *, extra_headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Connection", "close")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def handle_one_request(self) -> None:
        self.close_connection = True
        try:
            raw_line = self.rfile.readline(MAX_REQUEST_LINE_BYTES + 1)
            if not raw_line:
                return
            if len(raw_line) > MAX_REQUEST_LINE_BYTES or not raw_line.endswith(b"\n"):
                self.requestline = ""
                self.request_version = "HTTP/1.1"
                self.command = ""
                self._send_json_error(431, "ERR_TRANSPORT_RESPONSE", "request line too large")
                return
            self.raw_requestline = raw_line
            if not self.parse_request():
                return
            # Bound total header count and bytes manually (re-checked via headers).
            header_items = self.headers.items()
            total_hdr = sum(len(k) + len(v) + 4 for k, v in header_items)
            if len(header_items) > MAX_HEADERS or total_hdr > MAX_HEADER_BYTES:
                self._send_json_error(431, "ERR_TRANSPORT_RESPONSE", "request headers exceed bound")
                return
            if self.command != "GET":
                self._send_json_error(405, "ERR_TRANSPORT_RESPONSE", "only GET is permitted")
                return
            self.do_GET()
            self.wfile.flush()
        except (OSError, ssl.SSLError):
            return

    def _authenticate_transport(self) -> str | None:
        srv: ExchangeServer = self.server  # type: ignore[assignment]
        peer_der = self.connection.getpeercert(binary_form=True)
        if not peer_der:
            self._send_json_error(401, "ERR_TRANSPORT_AUTH", "client certificate required")
            return None
        client_spki = cert_spki_sha256_from_der(peer_der)
        if srv.allowed_client_spkis and client_spki not in srv.allowed_client_spkis:
            self._send_json_error(403, "ERR_TRANSPORT_AUTH", "client certificate SPKI not allowlisted")
            return None
        if srv.bearer_token is not None:
            auth_headers = self.headers.get_all("Authorization") or []
            if len(auth_headers) != 1:
                self._send_json_error(401, "ERR_TRANSPORT_AUTH", "missing or duplicate authorization header")
                return None
            scheme, sep, token = auth_headers[0].partition(" ")
            if sep != " " or scheme != "Bearer" or not _compare_bearer(token, srv.bearer_token):
                self._send_json_error(401, "ERR_TRANSPORT_AUTH", "invalid bearer credential")
                return None
        return client_spki

    def do_GET(self) -> None:
        srv: ExchangeServer = self.server  # type: ignore[assignment]
        client_id = self._authenticate_transport()
        if client_id is None:
            return
        allowed, retry_after = srv.rate_limiter.allow(client_id)
        if not allowed:
            self._send_json_error(
                429,
                "ERR_TRANSPORT_RATE_LIMITED",
                "rate limit exceeded",
                extra_headers={"Retry-After": str(retry_after)},
            )
            return
        # Reject unexpected request bodies or ambiguous framing on GET.
        if self.headers.get("Transfer-Encoding") is not None:
            self._send_json_error(400, "ERR_TRANSPORT_RESPONSE", "Transfer-Encoding forbidden on GET")
            return
        cl_values = self.headers.get_all("Content-Length") or []
        if cl_values:
            if len(cl_values) != 1 or cl_values[0] != "0":
                self._send_json_error(400, "ERR_TRANSPORT_RESPONSE", "request body forbidden on GET")
                return
        # Strictly reject query strings, fragments, and non-normalized paths.
        if "?" in self.path or "#" in self.path or "\\" in self.path or ".." in self.path or "%" in self.path:
            self._send_json_error(404, "ERR_TRANSPORT_NOT_FOUND", "invalid route")
            return
        if self.path == _INDEX_ROUTE:
            try:
                entries = _list_outbox_entries(srv.config.outbox_dir)
            except InterchangeError as exc:
                self._send_json_error(503, exc.code, exc.detail)
                return
            payload = json.dumps(
                {
                    "format": INDEX_FORMAT,
                    "metadata_is_untrusted": True,
                    "max_packages": MAX_OUTBOX_PACKAGES,
                    "packages": entries,
                },
                sort_keys=True,
            ).encode("utf-8")
            if len(payload) > MAX_INDEX_BYTES:
                self._send_json_error(503, "ERR_TRANSPORT_OUTBOX", "index exceeds maximum bound")
                return
            self._send_bytes(200, "application/json", payload)
            return

        match = _PACKAGE_ROUTE_RE.fullmatch(self.path)
        if match is None:
            self._send_json_error(404, "ERR_TRANSPORT_NOT_FOUND", "unknown route")
            return
        digest = match.group(1)
        try:
            raw, _ = _read_outbox_package(srv.config.outbox_dir, digest)
        except InterchangeError as exc:
            status = 404 if exc.code == "ERR_TRANSPORT_NOT_FOUND" else 503
            self._send_json_error(status, exc.code, exc.detail)
            return
        self._send_bytes(
            200,
            "application/cbor",
            raw,
            extra_headers={
                "X-AILEE-Interchange-Format": FORMAT_VERSION,
                "X-AILEE-Package-SHA256": digest,
            },
        )


def _build_client_ssl(ca_cert: Path, client_cert: Path, client_key: Path) -> ssl.SSLContext:
    _check_public_file(ca_cert, MAX_CERT_BYTES, "ERR_TRANSPORT_CONFIG")
    _check_public_file(client_cert, MAX_CERT_BYTES, "ERR_TRANSPORT_CONFIG")
    _check_secret_file(client_key, MAX_KEY_BYTES, "ERR_TRANSPORT_CONFIG")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True
    try:
        ctx.load_verify_locations(cafile=str(ca_cert))
        ctx.load_cert_chain(certfile=str(client_cert), keyfile=str(client_key))
    except (OSError, ssl.SSLError) as exc:
        raise InterchangeError("ERR_TRANSPORT_TLS", f"client TLS setup failed: {exc}") from exc
    return ctx


def _read_exact_bounded(resp: http.client.HTTPResponse, *, max_bytes: int, require_non_empty: bool) -> bytes:
    if resp.getheader("Transfer-Encoding") is not None:
        raise InterchangeError("ERR_TRANSPORT_RESPONSE", "Transfer-Encoding not permitted")
    cl_headers = resp.headers.get_all("Content-Length") or []
    require(len(cl_headers) == 1 and _DIGITS_RE.fullmatch(cl_headers[0]) is not None, "ERR_TRANSPORT_RESPONSE", "missing or invalid Content-Length")
    expected_len = int(cl_headers[0])
    min_len = 1 if require_non_empty else 0
    require(min_len <= expected_len <= max_bytes, "ERR_TRANSPORT_RESPONSE", "Content-Length outside allowed bound")
    body = resp.read(max_bytes + 1)
    require(len(body) == expected_len, "ERR_TRANSPORT_RESPONSE", "response length mismatch")
    return body


def _https_get(
    *,
    endpoint: str,
    route: str,
    expected_content_type: str,
    max_bytes: int,
    require_non_empty: bool,
    ca_cert: Path,
    client_cert: Path,
    client_key: Path,
    server_spki_sha256: str | None,
    bearer_token_file: Path | None,
    connect_timeout_s: float,
    read_timeout_s: float,
    max_retries: int,
    retry_backoff_s: float,
) -> tuple[bytes, dict[str, str]]:
    host, port = _parse_endpoint(endpoint)
    c_timeout = _check_timeout(connect_timeout_s, "connect_timeout_s")
    r_timeout = _check_timeout(read_timeout_s, "read_timeout_s")
    require(type(max_retries) is int and 0 <= max_retries <= MAX_RETRIES_LIMIT, "ERR_TRANSPORT_CONFIG", "invalid max_retries")
    require(type(retry_backoff_s) in (int, float) and 0.0 <= float(retry_backoff_s) <= MAX_RETRY_BACKOFF_S, "ERR_TRANSPORT_CONFIG", "invalid retry_backoff_s")
    if server_spki_sha256 is not None:
        require(is_hex(server_spki_sha256, 64), "ERR_TRANSPORT_CONFIG", "invalid server_spki_sha256")
    bearer = load_bearer_token(bearer_token_file) if bearer_token_file is not None else None
    ctx = _build_client_ssl(ca_cert, client_cert, client_key)

    headers = {"Accept": expected_content_type, "Connection": "close"}
    if bearer is not None:
        headers["Authorization"] = f"Bearer {bearer}"

    last_error: InterchangeError | None = None
    for attempt in range(max_retries + 1):
        conn = http.client.HTTPSConnection(host, port, timeout=c_timeout, context=ctx)
        try:
            try:
                conn.connect()
            except (ssl.SSLError, socket.gaierror) as exc:
                if isinstance(exc, ssl.SSLError):
                    raise InterchangeError("ERR_TRANSPORT_TLS", f"TLS handshake failed: {exc}") from exc
                raise InterchangeError("ERR_TRANSPORT_UNAVAILABLE", f"connect failed: {exc}") from exc
            except (OSError, TimeoutError) as exc:
                raise InterchangeError("ERR_TRANSPORT_UNAVAILABLE", f"connect failed: {exc}") from exc

            # Verify optional server SPKI pin BEFORE sending the HTTP request or bearer token.
            if server_spki_sha256 is not None:
                peer_der = conn.sock.getpeercert(binary_form=True)  # type: ignore[union-attr]
                require(peer_der is not None, "ERR_TRANSPORT_TLS", "missing peer certificate")
                actual_spki = cert_spki_sha256_from_der(peer_der)
                require(actual_spki == server_spki_sha256, "ERR_TRANSPORT_TLS", "server certificate SPKI mismatch")

            conn.sock.settimeout(r_timeout)  # type: ignore[union-attr]
            try:
                conn.putrequest("GET", route, skip_accept_encoding=True)
                for k, v in headers.items():
                    conn.putheader(k, v)
                conn.endheaders()
                resp = conn.getresponse()
            except ssl.SSLError as exc:
                raise InterchangeError("ERR_TRANSPORT_TLS", f"TLS error during request: {exc}") from exc
            except (OSError, http.client.HTTPException, TimeoutError) as exc:
                raise InterchangeError("ERR_TRANSPORT_UNAVAILABLE", f"request failed: {exc}") from exc

            status = resp.status
            if 300 <= status < 400:
                raise InterchangeError("ERR_TRANSPORT_REDIRECT", f"redirect {status} refused")
            if status in (401, 403):
                raise InterchangeError("ERR_TRANSPORT_AUTH", f"transport auth failed ({status})")
            if status == 404:
                raise InterchangeError("ERR_TRANSPORT_NOT_FOUND", "package not found on peer")
            if status == 429:
                last_error = InterchangeError("ERR_TRANSPORT_RATE_LIMITED", "peer rate limit exceeded")
                if attempt < max_retries:
                    time.sleep(float(retry_backoff_s) * (attempt + 1))
                    continue
                raise last_error
            if status >= 500:
                last_error = InterchangeError("ERR_TRANSPORT_UNAVAILABLE", f"peer server error ({status})")
                if attempt < max_retries:
                    time.sleep(float(retry_backoff_s) * (attempt + 1))
                    continue
                raise last_error
            if status != 200:
                raise InterchangeError("ERR_TRANSPORT_RESPONSE", f"unexpected HTTP status {status}")

            ct_headers = resp.headers.get_all("Content-Type") or []
            require(
                len(ct_headers) == 1 and ct_headers[0] == expected_content_type,
                "ERR_TRANSPORT_RESPONSE",
                f"unexpected Content-Type: {ct_headers}",
            )
            body = _read_exact_bounded(resp, max_bytes=max_bytes, require_non_empty=require_non_empty)
            resp_headers = {
                "X-AILEE-Interchange-Format": resp.getheader("X-AILEE-Interchange-Format") or "",
                "X-AILEE-Package-SHA256": resp.getheader("X-AILEE-Package-SHA256") or "",
            }
            return body, resp_headers
        except InterchangeError as exc:
            # Never retry TLS, SPKI, auth, redirect, response-shape, or not-found errors.
            if exc.code == "ERR_TRANSPORT_UNAVAILABLE" and attempt < max_retries:
                last_error = exc
                time.sleep(float(retry_backoff_s) * (attempt + 1))
                continue
            raise
        finally:
            conn.close()

    assert last_error is not None
    raise last_error


def fetch_https_package(
    *,
    endpoint: str,
    package_sha256: str,
    out_path: Path,
    ca_cert: Path,
    client_cert: Path,
    client_key: Path,
    server_spki_sha256: str | None = None,
    bearer_token_file: Path | None = None,
    connect_timeout_s: float = DEFAULT_TIMEOUT_S,
    read_timeout_s: float = DEFAULT_TIMEOUT_S,
    max_retries: int = 0,
    retry_backoff_s: float = 0.1,
) -> dict[str, Any]:
    """Fetch a content-addressed package over TLS 1.3 mTLS HTTPS; verify offline via import."""
    require(is_hex(package_sha256, 64), "ERR_TRANSPORT_CONFIG", "package_sha256 must be 64 lowercase hex characters")
    require(not out_path.exists() and not out_path.is_symlink(), "ERR_TRANSPORT_EXISTS", "output path already exists")
    body, resp_headers = _https_get(
        endpoint=endpoint,
        route=f"/interchange/v1/packages/{package_sha256}",
        expected_content_type="application/cbor",
        max_bytes=MAX_PACKAGE_BYTES,
        require_non_empty=True,
        ca_cert=ca_cert,
        client_cert=client_cert,
        client_key=client_key,
        server_spki_sha256=server_spki_sha256,
        bearer_token_file=bearer_token_file,
        connect_timeout_s=connect_timeout_s,
        read_timeout_s=read_timeout_s,
        max_retries=max_retries,
        retry_backoff_s=retry_backoff_s,
    )
    require(
        resp_headers["X-AILEE-Interchange-Format"] == FORMAT_VERSION,
        "ERR_TRANSPORT_RESPONSE",
        "missing or invalid X-AILEE-Interchange-Format header",
    )
    require(
        resp_headers["X-AILEE-Package-SHA256"] == package_sha256,
        "ERR_TRANSPORT_DIGEST_MISMATCH",
        "X-AILEE-Package-SHA256 header mismatch",
    )
    actual_sha = sha256_bytes(body).hex()
    require(actual_sha == package_sha256, "ERR_TRANSPORT_DIGEST_MISMATCH", "body SHA-256 differs from requested digest")
    parsed = parse_package(body)
    try:
        atomic_write_new(out_path, body)
    except InterchangeError as exc:
        raise InterchangeError("ERR_TRANSPORT_EXISTS", exc.detail) from exc
    return {
        "transport": "https_mtls",
        "package_sha256": package_sha256,
        "bytes": len(body),
        "history_id": parsed.history_id,
        "history_profile": parsed.history_profile,
        "epoch": parsed.epoch,
        "event_count": parsed.event_count,
        "evidence_verified": False,
        "offline_import_required": True,
    }


def fetch_https_index(
    *,
    endpoint: str,
    ca_cert: Path,
    client_cert: Path,
    client_key: Path,
    server_spki_sha256: str | None = None,
    bearer_token_file: Path | None = None,
    connect_timeout_s: float = DEFAULT_TIMEOUT_S,
    read_timeout_s: float = DEFAULT_TIMEOUT_S,
    max_retries: int = 0,
    retry_backoff_s: float = 0.1,
) -> dict[str, Any]:
    """Fetch bounded untrusted outbox index metadata over TLS 1.3 mTLS HTTPS."""
    body, _ = _https_get(
        endpoint=endpoint,
        route=_INDEX_ROUTE,
        expected_content_type="application/json",
        max_bytes=MAX_INDEX_BYTES,
        require_non_empty=True,
        ca_cert=ca_cert,
        client_cert=client_cert,
        client_key=client_key,
        server_spki_sha256=server_spki_sha256,
        bearer_token_file=bearer_token_file,
        connect_timeout_s=connect_timeout_s,
        read_timeout_s=read_timeout_s,
        max_retries=max_retries,
        retry_backoff_s=retry_backoff_s,
    )
    def _no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise InterchangeError("ERR_TRANSPORT_RESPONSE", f"duplicate index JSON key: {k}")
            out[k] = v
        return out

    try:
        doc = json.loads(body.decode("utf-8", errors="strict"), object_pairs_hook=_no_dups)
    except InterchangeError:
        raise
    except (UnicodeDecodeError, ValueError) as exc:
        raise InterchangeError("ERR_TRANSPORT_RESPONSE", f"invalid index JSON: {exc}") from exc
    require(
        type(doc) is dict
        and doc.get("format") == INDEX_FORMAT
        and doc.get("metadata_is_untrusted") is True
        and doc.get("max_packages") == MAX_OUTBOX_PACKAGES
        and type(doc.get("packages")) is list
        and len(doc["packages"]) <= MAX_OUTBOX_PACKAGES,
        "ERR_TRANSPORT_RESPONSE",
        "unexpected index payload",
    )
    return doc
