"""Phase 47C/47F default-off bounded peer transport (local file staging & mTLS HTTPS).

Strictly pull-only and content-addressed. Transport authentication (TLS 1.3 mTLS,
optional SPKI pins, optional bearer token file) is kept separate from evidence
authentication (offline ailee-verify against independently pinned trust roots).
No discovery, gossip, consensus, caller-supplied file paths, redirects, proxies,
or outbound requests driven by untrusted evidence.

Phase 47F hardening:
- Absolute monotonic deadlines across TLS handshake, header ingestion, body reads,
  and server writes (not just per-operation socket idle timeouts).
- Custom bounded raw HTTP/1.1 request and response parsers enforcing line/byte/count
  limits during ingestion, rejecting obs-fold, bare LF, invalid header tokens, and
  ambiguous/duplicate framing headers.
- Advisory directory locking (fcntl.flock) for outbox staging/reads.
- Redacted static HTTP error details and separate auth-failure rate limiting.
- Strict schema validation of untrusted index JSON payloads.
"""

from __future__ import annotations

import errno
import fcntl
import hmac
import json
import math
import os
import re
import socket
import ssl
import stat
import threading
import time
from collections import deque
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from ailee_interop.crypto import sha256_bytes
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .contract import (
    FORMAT_VERSION,
    MAX_PACKAGE_BYTES,
    SINGLE_PROFILE,
    CATALOG_PROFILE,
    EXPECTED_EPOCH,
    InterchangeError,
    OutputExistsError,
    sync_directory,
    atomic_write_new,
    is_hex,
    is_strict_int,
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
MAX_STATUS_LINE_BYTES = 1_024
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
MAX_RECV_CHUNK = 16_384
MAX_HEADER_CHUNK = 512

_PACKAGE_ROUTE_RE = re.compile(r"^/interchange/v1/packages/([0-9a-f]{64})$")
_INDEX_ROUTE = "/interchange/v1/index"
_BEARER_RE = re.compile(r"^[!-~]{32,256}$")
_DIGITS_RE = re.compile(r"^[0-9]+$")
_STATUS_CODE_RE = re.compile(r"^[0-9]{3}$")
_TCHAR_RE = re.compile(rb"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_INDEX_TOP_KEYS = frozenset(("format", "metadata_is_untrusted", "max_packages", "packages"))
_INDEX_ENTRY_KEYS = frozenset(
    (
        "package_sha256",
        "bytes",
        "history_id",
        "history_profile",
        "epoch",
        "event_count",
        "checkpoint_digest",
        "witness_included",
    )
)
_KNOWN_PROFILES = frozenset((SINGLE_PROFILE, CATALOG_PROFILE))


def _check_private_dir(path: Path, code: str = "ERR_TRANSPORT_OUTBOX") -> None:
    try:
        info = path.lstat()
    except OSError as exc:
        raise InterchangeError(code, "directory unavailable") from exc
    require(
        stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700,
        code,
        "directory must be non-symlink, owned by current user, and mode 0700",
    )


def _outbox_budget(deadline: float) -> float:
    left = deadline - time.monotonic()
    require(left > 0, "ERR_TRANSPORT_UNAVAILABLE", "outbox deadline exceeded")
    return left


@contextmanager
def _outbox_lock(outbox_dir: Path, *, exclusive: bool, deadline: float | None = None):
    if deadline is None:
        deadline = time.monotonic() + DEFAULT_TIMEOUT_S
    _check_private_dir(outbox_dir, "ERR_TRANSPORT_OUTBOX")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        dir_fd = os.open(outbox_dir, flags)
    except OSError as exc:
        raise InterchangeError("ERR_TRANSPORT_OUTBOX", "outbox directory unavailable") from exc
    try:
        info = os.fstat(dir_fd)
        require(
            stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700,
            "ERR_TRANSPORT_OUTBOX",
            "directory must be non-symlink, owned by current user, and mode 0700",
        )
        mode = fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH
        while True:
            _outbox_budget(deadline)
            try:
                fcntl.flock(dir_fd, mode | fcntl.LOCK_NB)
                break
            except OSError as exc:
                if exc.errno not in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EINTR):
                    raise InterchangeError("ERR_TRANSPORT_OUTBOX", "outbox lock failed") from exc
                time.sleep(min(0.01, _outbox_budget(deadline)))
        try:
            _outbox_budget(deadline)
            yield
        finally:
            fcntl.flock(dir_fd, fcntl.LOCK_UN)
    finally:
        os.close(dir_fd)


def _check_secret_file(path: Path, limit: int, code: str = "ERR_TRANSPORT_CONFIG") -> bytes:
    try:
        return read_regular_file(path, limit, secret=True)
    except InterchangeError as exc:
        raise InterchangeError(code, f"unsafe secret file: {exc.code}") from exc


def _check_public_file(path: Path, limit: int, code: str = "ERR_TRANSPORT_CONFIG") -> bytes:
    try:
        return read_regular_file(path, limit, secret=False)
    except InterchangeError as exc:
        raise InterchangeError(code, f"unsafe file: {exc.code}") from exc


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
        raise InterchangeError("ERR_TRANSPORT_TLS", "invalid X.509 certificate") from exc
    return sha256_bytes(spki_der).hex()


def cert_spki_sha256_from_pem_file(path: Path) -> str:
    raw = _check_public_file(path, MAX_CERT_BYTES, "ERR_TRANSPORT_CONFIG")
    try:
        cert = x509.load_pem_x509_certificate(raw)
        spki_der = cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    except Exception as exc:
        raise InterchangeError("ERR_TRANSPORT_CONFIG", "invalid PEM certificate") from exc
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


def _check_bounded_float(value: Any, low: float, high: float, name: str) -> float:
    require(type(value) in (int, float), "ERR_TRANSPORT_CONFIG", f"{name} must be numeric")
    fval = float(value)
    require(math.isfinite(fval) and low <= fval <= high, "ERR_TRANSPORT_CONFIG", f"{name} must be in [{low}, {high}]")
    return fval


def _check_timeout(value: float, name: str) -> float:
    return _check_bounded_float(value, MIN_TIMEOUT_S, MAX_TIMEOUT_S, name)


def _remaining_timeout(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0.0:
        raise TimeoutError("deadline exceeded")
    return remaining


def _read_outbox_package_locked(outbox_dir: Path, digest: str) -> tuple[bytes, Any]:
    require(is_hex(digest, 64), "ERR_TRANSPORT_CONFIG", "package_sha256 must be 64 lowercase hex characters")
    path = outbox_dir / f"{digest}{PACKAGE_SUFFIX}"
    try:
        info = path.lstat()
    except FileNotFoundError as exc:
        raise InterchangeError("ERR_TRANSPORT_NOT_FOUND", "package not found in outbox") from exc
    except OSError as exc:
        raise InterchangeError("ERR_TRANSPORT_OUTBOX", "cannot stat outbox entry") from exc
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
        raise InterchangeError("ERR_TRANSPORT_OUTBOX", exc.code) from exc
    actual = sha256_bytes(raw).hex()
    require(actual == digest, "ERR_TRANSPORT_OUTBOX", "outbox package digest mismatch")
    try:
        parsed = parse_package(raw)
    except InterchangeError as exc:
        raise InterchangeError("ERR_TRANSPORT_OUTBOX", f"invalid staged package: {exc.code}") from exc
    return raw, parsed


def _read_outbox_package(
    outbox_dir: Path, digest: str, *, deadline: float | None = None
) -> tuple[bytes, Any]:
    if deadline is None:
        deadline = time.monotonic() + DEFAULT_TIMEOUT_S
    with _outbox_lock(outbox_dir, exclusive=False, deadline=deadline):
        result = _read_outbox_package_locked(outbox_dir, digest)
        _outbox_budget(deadline)
        return result


def _outbox_names(outbox_dir: Path, deadline: float, *, allow_temp: bool = False) -> list[str]:
    limit = MAX_OUTBOX_PACKAGES + int(allow_temp)
    names = []
    with os.scandir(outbox_dir) as entries:
        for entry in entries:
            _outbox_budget(deadline)
            require(len(names) < limit, "ERR_TRANSPORT_OUTBOX", "outbox exceeds maximum package count")
            names.append(entry.name)
    return sorted(names)


def _list_outbox_entries_locked(outbox_dir: Path, deadline: float) -> list[dict[str, Any]]:
    names = _outbox_names(outbox_dir, deadline)
    entries = []
    for name in names:
        _outbox_budget(deadline)
        if name.startswith(".") and ".tmp-" in name:
            raise InterchangeError("ERR_TRANSPORT_OUTBOX", "incomplete temp file found in outbox")
        require(name.endswith(PACKAGE_SUFFIX), "ERR_TRANSPORT_OUTBOX", "unexpected file in outbox")
        digest = name[: -len(PACKAGE_SUFFIX)]
        require(is_hex(digest, 64), "ERR_TRANSPORT_OUTBOX", "invalid outbox filename")
        raw, parsed = _read_outbox_package_locked(outbox_dir, digest)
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
    _outbox_budget(deadline)
    return entries


def _list_outbox_entries(outbox_dir: Path, *, deadline: float | None = None) -> list[dict[str, Any]]:
    if deadline is None:
        deadline = time.monotonic() + DEFAULT_TIMEOUT_S
    with _outbox_lock(outbox_dir, exclusive=False, deadline=deadline):
        return _list_outbox_entries_locked(outbox_dir, deadline)


def _recover_stage_locked(temp: Path, dest: Path, raw: bytes) -> None:
    """An explicit same-package retry can reconcile the two link cut points.

    Never promote an orphan. The caller holds LOCK_EX and supplies the
    independently parsed source bytes. A second link must be the destination.
    """
    code = "ERR_TRANSPORT_OUTBOX"
    info = temp.lstat()
    require(
        stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
        and stat.S_IMODE(info.st_mode) == 0o600 and info.st_size == len(raw),
        code, "unsafe staging residue",
    )
    try:
        published = dest.lstat()
    except FileNotFoundError:
        require(info.st_nlink == 1, code, "unexpected staging link")
    else:
        require(info.st_nlink == 2 and os.path.samestat(info, published), code, "ambiguous staging links")
    require(read_regular_file(temp, MAX_PACKAGE_BYTES) == raw, code, "staging bytes differ")
    require(os.path.samestat(info, temp.lstat()), code, "staging file changed")
    temp.unlink()
    sync_directory(dest.parent)


def stage_package(*, outbox_dir: Path, package_path: Path) -> dict[str, Any]:
    """Validate and stage an exported interchange package by content digest into a 0700 outbox."""
    raw = _check_public_file(package_path, MAX_PACKAGE_BYTES, "ERR_TRANSPORT_CONFIG")
    parsed = parse_package(raw)
    digest = parsed.package_sha256
    deadline = time.monotonic() + DEFAULT_TIMEOUT_S
    with _outbox_lock(outbox_dir, exclusive=True, deadline=deadline):
        dest = outbox_dir / f"{digest}{PACKAGE_SUFFIX}"
        temp_pattern = re.compile(r"\." + re.escape(dest.name) + r"\.tmp-[0-9a-f]{16}")
        temp = None
        packages = 0
        try:
            for name in _outbox_names(outbox_dir, deadline, allow_temp=True):
                if temp is None and temp_pattern.fullmatch(name):
                    temp = outbox_dir / name
                    continue
                require(
                    name.endswith(PACKAGE_SUFFIX) and is_hex(name[: -len(PACKAGE_SUFFIX)], 64),
                    "ERR_TRANSPORT_OUTBOX", "unexpected file in outbox",
                )
                packages += 1
            existing = dest.exists() or dest.is_symlink()
            require(packages + int(not existing) <= MAX_OUTBOX_PACKAGES,
                    "ERR_TRANSPORT_OUTBOX", "outbox package cap reached")
            if temp is not None:
                _recover_stage_locked(temp, dest, raw)
            if not existing:
                try:
                    atomic_write_new(dest, raw)
                except OutputExistsError:
                    existing = True
            if existing:
                existing_raw, _ = _read_outbox_package_locked(outbox_dir, digest)
                require(existing_raw == raw, "ERR_TRANSPORT_OUTBOX", "conflicting file at staged digest")
                # A prior link may have succeeded but its directory sync failed.
                sync_directory(outbox_dir)
        except (OSError, InterchangeError) as exc:
            if isinstance(exc, InterchangeError) and exc.code != "ERR_INTERCHANGE_FILE":
                raise
            raise InterchangeError("ERR_TRANSPORT_OUTBOX", "outbox publication failed") from exc
    return {
        "package_sha256": digest,
        "bytes": len(raw),
        "staged": not existing,
        "already_staged": existing,
        "history_id": parsed.history_id,
        "event_count": parsed.event_count,
    }


def fetch_file_package(*, source_dir: Path, package_sha256: str, out_path: Path) -> dict[str, Any]:
    """Content-addressed local file transfer; never accepts caller-supplied filenames."""
    raw, parsed = _read_outbox_package(source_dir, package_sha256)
    require(not out_path.exists() and not out_path.is_symlink(), "ERR_TRANSPORT_EXISTS", "output path already exists")
    try:
        atomic_write_new(out_path, raw)
    except OutputExistsError as exc:
        raise InterchangeError("ERR_TRANSPORT_EXISTS", "output path already exists") from exc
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


class _DeadlineSocketReader:
    """Bounded socket reader enforcing an absolute monotonic deadline before every recv()."""

    def __init__(self, sock: socket.socket, deadline: float) -> None:
        self._sock = sock
        self._deadline = deadline
        self._buf = bytearray()

    def _fill(self, max_chunk: int) -> bool:
        self._sock.settimeout(_remaining_timeout(self._deadline))
        chunk = self._sock.recv(max_chunk)
        if not chunk:
            return False
        self._buf.extend(chunk)
        return True

    def read_crlf_line(self, max_bytes: int, *, too_long_code: str) -> bytes:
        while True:
            nl = self._buf.find(b"\n")
            if nl != -1:
                if nl + 1 > max_bytes:
                    raise _HttpParseError(431, too_long_code, "line exceeds bound")
                line = bytes(self._buf[: nl + 1])
                del self._buf[: nl + 1]
                if not line.endswith(b"\r\n"):
                    raise _HttpParseError(400, too_long_code, "bare LF forbidden")
                payload = line[:-2]
                if b"\r" in payload or b"\x00" in payload:
                    raise _HttpParseError(400, too_long_code, "control character in line")
                return payload
            if len(self._buf) >= max_bytes:
                raise _HttpParseError(431, too_long_code, "line exceeds bound")
            need = min(MAX_HEADER_CHUNK, max_bytes - len(self._buf))
            if not self._fill(need):
                if self._buf:
                    raise _HttpParseError(400, too_long_code, "truncated line")
                return _EOF_MARKER

    def read_exact(self, length: int, *, max_bytes: int) -> bytes:
        if length < 0 or length > max_bytes:
            raise _HttpParseError(400, "ERR_TRANSPORT_RESPONSE", "body length outside bound")
        if length == 0:
            return b""
        out = bytearray()
        if self._buf:
            take = min(length, len(self._buf))
            out.extend(self._buf[:take])
            del self._buf[:take]
        while len(out) < length:
            need = min(MAX_RECV_CHUNK, length - len(out))
            self._sock.settimeout(_remaining_timeout(self._deadline))
            chunk = self._sock.recv(need)
            if not chunk:
                raise _HttpParseError(400, "ERR_TRANSPORT_RESPONSE", "truncated body")
            out.extend(chunk)
        return bytes(out)


_EOF_MARKER = b"\x00EOF\x00"


class _HttpParseError(Exception):
    def __init__(self, status: int, code: str, detail: str) -> None:
        super().__init__(detail)
        self.status = status
        self.code = code
        self.detail = detail


def _parse_headers_bounded(reader: _DeadlineSocketReader, *, error_code: str) -> dict[str, list[str]]:
    headers: dict[str, list[str]] = {}
    total_bytes = 0
    count = 0
    while True:
        remaining = (MAX_HEADER_BYTES - total_bytes) + 2
        line = reader.read_crlf_line(remaining, too_long_code=error_code)
        if line is _EOF_MARKER:
            raise _HttpParseError(400, error_code, "truncated headers")
        if line == b"":
            return headers
        total_bytes += len(line) + 2
        if total_bytes > MAX_HEADER_BYTES:
            raise _HttpParseError(431, error_code, "headers exceed byte limit")
        count += 1
        if count > MAX_HEADERS:
            raise _HttpParseError(431, error_code, "too many headers")
        # Reject legacy obs-fold header continuation lines strictly.
        if line[0:1] in (b" ", b"\t"):
            raise _HttpParseError(400, error_code, "folded headers forbidden")
        colon = line.find(b":")
        if colon <= 0:
            raise _HttpParseError(400, error_code, "malformed header line")
        raw_name = line[:colon]
        if _TCHAR_RE.fullmatch(raw_name) is None:
            raise _HttpParseError(400, error_code, "invalid header name token")
        raw_val = line[colon + 1 :]
        for byte in raw_val:
            if (byte < 0x20 and byte != 0x09) or byte == 0x7F:
                raise _HttpParseError(400, error_code, "control character in header value")
        name = raw_name.decode("ascii").lower()
        value = raw_val.strip(b" \t").decode("latin-1")
        headers.setdefault(name, []).append(value)


def _send_all_deadline(sock: socket.socket, data: bytes, deadline: float) -> None:
    view = memoryview(data)
    sent = 0
    while sent < len(data):
        sock.settimeout(_remaining_timeout(deadline))
        n = sock.send(view[sent : sent + MAX_RECV_CHUNK])
        if n <= 0:
            raise OSError("socket send returned 0")
        sent += n


def _http_reason(status: int) -> str:
    return {
        200: "OK",
        400: "Bad Request",
        401: "Unauthorized",
        403: "Forbidden",
        404: "Not Found",
        405: "Method Not Allowed",
        408: "Request Timeout",
        429: "Too Many Requests",
        431: "Request Header Fields Too Large",
        503: "Service Unavailable",
    }.get(status, "Error")


def _format_http_response(
    status: int,
    content_type: str,
    body: bytes,
    *,
    extra_headers: dict[str, str] | None = None,
) -> bytes:
    lines = [
        f"HTTP/1.1 {status} {_http_reason(status)}",
        "Server: ailee-interchange",
        f"Content-Type: {content_type}",
        f"Content-Length: {len(body)}",
        "Cache-Control: no-store",
        "X-Content-Type-Options: nosniff",
        "Connection: close",
    ]
    if extra_headers:
        for k, v in extra_headers.items():
            lines.append(f"{k}: {v}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + body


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


class ExchangeServer:
    """Default-off TLS 1.3 mTLS read-only content-addressed interchange server."""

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
        window_s = _check_bounded_float(config.rate_limit_window_s, 0.1, 3600.0, "rate_limit_window_s")
        require(type(config.max_concurrent) is int and 1 <= config.max_concurrent <= MAX_CONCURRENT_LIMIT, "ERR_TRANSPORT_CONFIG", "invalid max_concurrent")

        self.config = config
        self.request_timeout_s = timeout_s
        self.allowed_client_spkis = _parse_spki_pins(config.allowed_client_spki_sha256)
        self.bearer_token = load_bearer_token(config.bearer_token_file) if config.bearer_token_file is not None else None
        self.rate_limiter = _SlidingRateLimiter(config.rate_limit_requests, window_s)
        self.auth_fail_limiter = _SlidingRateLimiter(max(config.rate_limit_requests, 10), window_s)
        self._slots = threading.BoundedSemaphore(config.max_concurrent)
        self._stop_event = threading.Event()

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        ctx.verify_mode = ssl.CERT_REQUIRED
        try:
            ctx.load_verify_locations(cafile=str(config.client_ca))
            ctx.load_cert_chain(certfile=str(config.server_cert), keyfile=str(config.server_key))
        except (OSError, ssl.SSLError) as exc:
            raise InterchangeError("ERR_TRANSPORT_TLS", "TLS context setup failed") from exc
        self._ssl_ctx = ctx

        # Validate existing outbox contents eagerly at startup.
        _list_outbox_entries(config.outbox_dir, deadline=time.monotonic() + timeout_s)

        try:
            infos = socket.getaddrinfo(config.host, config.port, type=socket.SOCK_STREAM)
            family, socktype, proto, _, sockaddr = infos[0]
            raw_sock = socket.socket(family, socktype, proto)
            raw_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            raw_sock.bind(sockaddr)
            raw_sock.listen(min(config.max_concurrent * 2, 64))
        except OSError as exc:
            raise InterchangeError("ERR_TRANSPORT_CONFIG", "bind failed") from exc
        self._raw_sock = raw_sock
        self.server_address = raw_sock.getsockname()
        self.socket = self._ssl_ctx.wrap_socket(raw_sock, server_side=True, do_handshake_on_connect=False)

    def serve_forever(self, poll_interval: float = 0.2) -> None:
        self._stop_event.clear()
        self.socket.settimeout(poll_interval)
        while not self._stop_event.is_set():
            try:
                conn, client_addr = self.socket.accept()
            except TimeoutError:
                continue
            except OSError:
                if self._stop_event.is_set():
                    break
                continue
            self._dispatch_connection(conn, client_addr)

    def shutdown(self) -> None:
        self._stop_event.set()

    def server_close(self) -> None:
        self._stop_event.set()
        try:
            self.socket.close()
        except OSError:
            pass

    def _safe_close(self, conn: socket.socket) -> None:
        try:
            conn.close()
        except OSError:
            pass

    def _dispatch_connection(self, conn: ssl.SSLSocket, client_addr: Any) -> None:
        if not self._slots.acquire(blocking=False):
            # Drop immediately when saturated; never block accept loop or spawn unbounded threads.
            self._safe_close(conn)
            return
        try:
            thread = threading.Thread(
                target=self._handle_connection,
                args=(conn, client_addr),
                daemon=True,
            )
            thread.start()
        except BaseException:
            self._safe_close(conn)
            self._slots.release()

    def _send_error(
        self,
        conn: ssl.SSLSocket,
        deadline: float,
        status: int,
        code: str,
        detail: str,
        *,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        body = json.dumps({"error": code, "detail": detail}).encode("utf-8")
        raw = _format_http_response(status, "application/json", body, extra_headers=extra_headers)
        _send_all_deadline(conn, raw, deadline)

    def _handle_connection(self, conn: ssl.SSLSocket, client_addr: Any) -> None:
        deadline = time.monotonic() + self.request_timeout_s
        try:
            conn.settimeout(_remaining_timeout(deadline))
            conn.do_handshake()
            reader = _DeadlineSocketReader(conn, deadline)
            req_line = reader.read_crlf_line(MAX_REQUEST_LINE_BYTES, too_long_code="ERR_TRANSPORT_RESPONSE")
            if req_line is _EOF_MARKER or req_line == b"":
                return
            parts = req_line.split(b" ")
            if len(parts) != 3 or not all(parts):
                self._send_error(conn, deadline, 400, "ERR_TRANSPORT_RESPONSE", "malformed request line")
                return
            method_b, target_b, version_b = parts
            if _TCHAR_RE.fullmatch(method_b) is None:
                self._send_error(conn, deadline, 400, "ERR_TRANSPORT_RESPONSE", "invalid method token")
                return
            if version_b != b"HTTP/1.1":
                self._send_error(conn, deadline, 400, "ERR_TRANSPORT_RESPONSE", "HTTP/1.1 required")
                return
            try:
                method = method_b.decode("ascii")
                path = target_b.decode("ascii")
            except UnicodeDecodeError:
                self._send_error(conn, deadline, 400, "ERR_TRANSPORT_RESPONSE", "non-ASCII request line")
                return
            if not path.startswith("/") or any(b <= 0x20 or b >= 0x7F for b in target_b):
                self._send_error(conn, deadline, 400, "ERR_TRANSPORT_RESPONSE", "invalid request target")
                return

            headers = _parse_headers_bounded(reader, error_code="ERR_TRANSPORT_RESPONSE")
            if method != "GET":
                self._send_error(
                    conn, deadline, 405, "ERR_TRANSPORT_RESPONSE", "only GET is permitted", extra_headers={"Allow": "GET"}
                )
                return
            if len(headers.get("host", [])) != 1:
                self._send_error(conn, deadline, 400, "ERR_TRANSPORT_RESPONSE", "exact single Host header required")
                return

            client_id = self._authenticate(conn, deadline, headers, client_addr)
            if client_id is None:
                return
            if "transfer-encoding" in headers:
                self._send_error(conn, deadline, 400, "ERR_TRANSPORT_RESPONSE", "Transfer-Encoding forbidden on GET")
                return
            cl_values = headers.get("content-length", [])
            if cl_values and (len(cl_values) != 1 or cl_values[0] != "0"):
                self._send_error(conn, deadline, 400, "ERR_TRANSPORT_RESPONSE", "request body forbidden on GET")
                return
            allowed, retry_after = self.rate_limiter.allow(client_id)
            if not allowed:
                self._send_error(
                    conn, deadline, 429, "ERR_TRANSPORT_RATE_LIMITED", "rate limit exceeded",
                    extra_headers={"Retry-After": str(retry_after)},
                )
                return

            if "?" in path or "#" in path or "\\" in path or ".." in path or "%" in path:
                self._send_error(conn, deadline, 404, "ERR_TRANSPORT_NOT_FOUND", "invalid route")
                return

            if path == _INDEX_ROUTE:
                try:
                    entries = _list_outbox_entries(self.config.outbox_dir, deadline=deadline)
                except InterchangeError as exc:
                    self._send_error(conn, deadline, 503, exc.code, "outbox unavailable")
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
                    self._send_error(conn, deadline, 503, "ERR_TRANSPORT_OUTBOX", "index exceeds maximum bound")
                    return
                _send_all_deadline(conn, _format_http_response(200, "application/json", payload), deadline)
                return

            match = _PACKAGE_ROUTE_RE.fullmatch(path)
            if match is None:
                self._send_error(conn, deadline, 404, "ERR_TRANSPORT_NOT_FOUND", "unknown route")
                return
            digest = match.group(1)
            try:
                raw, _ = _read_outbox_package(self.config.outbox_dir, digest, deadline=deadline)
            except InterchangeError as exc:
                status = 404 if exc.code == "ERR_TRANSPORT_NOT_FOUND" else 503
                msg = "package not found" if status == 404 else "outbox unavailable"
                self._send_error(conn, deadline, status, exc.code, msg)
                return
            resp = _format_http_response(
                200,
                "application/cbor",
                raw,
                extra_headers={
                    "X-AILEE-Interchange-Format": FORMAT_VERSION,
                    "X-AILEE-Package-SHA256": digest,
                },
            )
            _send_all_deadline(conn, resp, deadline)
        except _HttpParseError as exc:
            try:
                self._send_error(conn, deadline, exc.status, exc.code, exc.detail)
            except (OSError, ssl.SSLError):
                pass
        except (OSError, ssl.SSLError):
            pass
        except Exception:
            try:
                self._send_error(conn, deadline, 503, "ERR_TRANSPORT_UNAVAILABLE", "internal transport error")
            except (OSError, ssl.SSLError):
                pass
        finally:
            self._safe_close(conn)
            self._slots.release()

    def _authenticate(
        self, conn: ssl.SSLSocket, deadline: float, headers: dict[str, list[str]], client_addr: Any
    ) -> str | None:
        peer_der = conn.getpeercert(binary_form=True)
        if not peer_der:
            self._send_error(conn, deadline, 401, "ERR_TRANSPORT_AUTH", "client certificate required")
            return None
        client_spki = cert_spki_sha256_from_der(peer_der)
        if self.allowed_client_spkis and client_spki not in self.allowed_client_spkis:
            allowed_fail, retry_after = self.auth_fail_limiter.allow(f"spki:{client_spki}")
            if not allowed_fail:
                self._send_error(
                    conn, deadline, 429, "ERR_TRANSPORT_RATE_LIMITED", "rate limit exceeded",
                    extra_headers={"Retry-After": str(retry_after)},
                )
                return None
            self._send_error(conn, deadline, 403, "ERR_TRANSPORT_AUTH", "client certificate SPKI not allowlisted")
            return None
        if self.bearer_token is not None:
            auth_headers = headers.get("authorization", [])
            if len(auth_headers) != 1:
                allowed_fail, retry_after = self.auth_fail_limiter.allow(f"auth:{client_spki}")
                if not allowed_fail:
                    self._send_error(
                        conn, deadline, 429, "ERR_TRANSPORT_RATE_LIMITED", "rate limit exceeded",
                        extra_headers={"Retry-After": str(retry_after)},
                    )
                    return None
                self._send_error(conn, deadline, 401, "ERR_TRANSPORT_AUTH", "missing or duplicate authorization header")
                return None
            scheme, sep, token = auth_headers[0].partition(" ")
            if sep != " " or scheme != "Bearer" or not _compare_bearer(token, self.bearer_token):
                allowed_fail, retry_after = self.auth_fail_limiter.allow(f"auth:{client_spki}")
                if not allowed_fail:
                    self._send_error(
                        conn, deadline, 429, "ERR_TRANSPORT_RATE_LIMITED", "rate limit exceeded",
                        extra_headers={"Retry-After": str(retry_after)},
                    )
                    return None
                self._send_error(conn, deadline, 401, "ERR_TRANSPORT_AUTH", "invalid bearer credential")
                return None
        return client_spki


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
        raise InterchangeError("ERR_TRANSPORT_TLS", "client TLS setup failed") from exc
    return ctx


def _read_bounded_http_response(
    sock: ssl.SSLSocket,
    deadline: float,
    *,
    expected_content_type: str,
    max_bytes: int,
    require_non_empty: bool,
) -> tuple[bytes, dict[str, str]]:
    reader = _DeadlineSocketReader(sock, deadline)
    try:
        status_line = reader.read_crlf_line(MAX_STATUS_LINE_BYTES, too_long_code="ERR_TRANSPORT_RESPONSE")
        if status_line is _EOF_MARKER or status_line == b"":
            raise InterchangeError("ERR_TRANSPORT_RESPONSE", "empty HTTP response")
        parts = status_line.split(b" ", 2)
        if len(parts) < 2 or parts[0] != b"HTTP/1.1" or _STATUS_CODE_RE.fullmatch(parts[1].decode("ascii", "ignore")) is None:
            raise InterchangeError("ERR_TRANSPORT_RESPONSE", "malformed HTTP status line")
        status = int(parts[1].decode("ascii"))
        headers = _parse_headers_bounded(reader, error_code="ERR_TRANSPORT_RESPONSE")
    except _HttpParseError as exc:
        raise InterchangeError(exc.code, exc.detail) from exc
    except ssl.SSLError as exc:
        raise InterchangeError("ERR_TRANSPORT_TLS", "TLS error reading response") from exc
    except (TimeoutError, OSError) as exc:
        raise InterchangeError("ERR_TRANSPORT_UNAVAILABLE", "response timed out or connection dropped") from exc

    if 300 <= status < 400:
        raise InterchangeError("ERR_TRANSPORT_REDIRECT", f"redirect {status} refused")
    if status in (401, 403):
        raise InterchangeError("ERR_TRANSPORT_AUTH", f"transport auth failed ({status})")
    if status == 404:
        raise InterchangeError("ERR_TRANSPORT_NOT_FOUND", "package not found on peer")
    if status == 429:
        raise InterchangeError("ERR_TRANSPORT_RATE_LIMITED", "peer rate limit exceeded")
    if status >= 500:
        raise InterchangeError("ERR_TRANSPORT_UNAVAILABLE", f"peer server error ({status})")
    if status != 200:
        raise InterchangeError("ERR_TRANSPORT_RESPONSE", f"unexpected HTTP status {status}")

    ct_headers = headers.get("content-type", [])
    require(len(ct_headers) == 1 and ct_headers[0] == expected_content_type, "ERR_TRANSPORT_RESPONSE", "unexpected Content-Type")
    require("transfer-encoding" not in headers, "ERR_TRANSPORT_RESPONSE", "Transfer-Encoding not permitted")
    cl_headers = headers.get("content-length", [])
    require(
        len(cl_headers) == 1 and _DIGITS_RE.fullmatch(cl_headers[0]) is not None,
        "ERR_TRANSPORT_RESPONSE",
        "missing or invalid Content-Length",
    )
    expected_len = int(cl_headers[0])
    min_len = 1 if require_non_empty else 0
    require(min_len <= expected_len <= max_bytes, "ERR_TRANSPORT_RESPONSE", "Content-Length outside allowed bound")
    fmt_headers = headers.get("x-ailee-interchange-format", [])
    sha_headers = headers.get("x-ailee-package-sha256", [])
    require(len(fmt_headers) <= 1 and len(sha_headers) <= 1, "ERR_TRANSPORT_RESPONSE", "duplicate interchange headers")

    try:
        body = reader.read_exact(expected_len, max_bytes=max_bytes)
    except _HttpParseError as exc:
        raise InterchangeError(exc.code, exc.detail) from exc
    except ssl.SSLError as exc:
        raise InterchangeError("ERR_TRANSPORT_TLS", "TLS error reading response body") from exc
    except (TimeoutError, OSError) as exc:
        raise InterchangeError("ERR_TRANSPORT_UNAVAILABLE", "response body timed out or connection dropped") from exc

    return body, {
        "X-AILEE-Interchange-Format": fmt_headers[0] if fmt_headers else "",
        "X-AILEE-Package-SHA256": sha_headers[0] if sha_headers else "",
    }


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
    backoff = _check_bounded_float(retry_backoff_s, 0.0, MAX_RETRY_BACKOFF_S, "retry_backoff_s")
    if server_spki_sha256 is not None:
        require(is_hex(server_spki_sha256, 64), "ERR_TRANSPORT_CONFIG", "invalid server_spki_sha256")
    bearer = load_bearer_token(bearer_token_file) if bearer_token_file is not None else None
    ctx = _build_client_ssl(ca_cert, client_cert, client_key)

    host_header = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    req_lines = [
        f"GET {route} HTTP/1.1",
        f"Host: {host_header}",
        f"Accept: {expected_content_type}",
        "Connection: close",
    ]
    if bearer is not None:
        req_lines.append(f"Authorization: Bearer {bearer}")
    req_bytes = ("\r\n".join(req_lines) + "\r\n\r\n").encode("ascii")

    last_error: InterchangeError | None = None
    for attempt in range(max_retries + 1):
        raw_sock: socket.socket | None = None
        tls_sock: ssl.SSLSocket | None = None
        try:
            connect_deadline = time.monotonic() + c_timeout
            try:
                raw_sock = socket.create_connection((host, port), timeout=_remaining_timeout(connect_deadline))
                tls_sock = ctx.wrap_socket(raw_sock, server_hostname=host, do_handshake_on_connect=False)
                raw_sock = None
                tls_sock.settimeout(_remaining_timeout(connect_deadline))
                tls_sock.do_handshake()
            except ssl.SSLEOFError as exc:
                # Server dropped connection before completing TLS handshake (e.g., saturation/restart);
                # no credentials or request bytes have been sent yet.
                raise InterchangeError("ERR_TRANSPORT_UNAVAILABLE", "TLS handshake closed by peer") from exc
            except ssl.SSLError as exc:
                raise InterchangeError("ERR_TRANSPORT_TLS", "TLS handshake failed") from exc
            except (OSError, TimeoutError) as exc:
                raise InterchangeError("ERR_TRANSPORT_UNAVAILABLE", "connect failed") from exc

            # Verify TLS 1.3 and optional server SPKI pin BEFORE sending the HTTP request or bearer token.
            require(tls_sock.version() == "TLSv1.3", "ERR_TRANSPORT_TLS", "TLS 1.3 required")
            if server_spki_sha256 is not None:
                peer_der = tls_sock.getpeercert(binary_form=True)
                require(peer_der is not None, "ERR_TRANSPORT_TLS", "missing peer certificate")
                actual_spki = cert_spki_sha256_from_der(peer_der)
                require(actual_spki == server_spki_sha256, "ERR_TRANSPORT_TLS", "server certificate SPKI mismatch")

            req_deadline = time.monotonic() + r_timeout
            try:
                _send_all_deadline(tls_sock, req_bytes, req_deadline)
            except ssl.SSLError as exc:
                raise InterchangeError("ERR_TRANSPORT_TLS", "TLS error sending request") from exc
            except (OSError, TimeoutError) as exc:
                raise InterchangeError("ERR_TRANSPORT_UNAVAILABLE", "request send failed") from exc

            return _read_bounded_http_response(
                tls_sock,
                req_deadline,
                expected_content_type=expected_content_type,
                max_bytes=max_bytes,
                require_non_empty=require_non_empty,
            )
        except InterchangeError as exc:
            # Retry ONLY transient connection/timeout/5xx/429 errors; never TLS/SPKI/auth/redirect/response errors.
            if exc.code in ("ERR_TRANSPORT_UNAVAILABLE", "ERR_TRANSPORT_RATE_LIMITED") and attempt < max_retries:
                last_error = exc
                time.sleep(backoff * (attempt + 1))
                continue
            raise
        finally:
            if tls_sock is not None:
                try:
                    tls_sock.close()
                except OSError:
                    pass
            if raw_sock is not None:
                try:
                    raw_sock.close()
                except OSError:
                    pass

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
    except OutputExistsError as exc:
        raise InterchangeError("ERR_TRANSPORT_EXISTS", "output path already exists") from exc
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


def _reject_index_float(_: str) -> Any:
    raise InterchangeError("ERR_TRANSPORT_RESPONSE", "floats forbidden in index JSON")


def _reject_index_constant(_: str) -> Any:
    raise InterchangeError("ERR_TRANSPORT_RESPONSE", "non-finite constants forbidden in index JSON")


def _validate_index_entry(entry: Any) -> None:
    require(type(entry) is dict and set(entry.keys()) == _INDEX_ENTRY_KEYS, "ERR_TRANSPORT_RESPONSE", "invalid index entry fields")
    require(is_hex(entry["package_sha256"], 64), "ERR_TRANSPORT_RESPONSE", "invalid index package_sha256")
    require(is_strict_int(entry["bytes"], 1, MAX_PACKAGE_BYTES), "ERR_TRANSPORT_RESPONSE", "invalid index bytes")
    require(is_hex(entry["history_id"], 32), "ERR_TRANSPORT_RESPONSE", "invalid index history_id")
    require(entry["history_profile"] in _KNOWN_PROFILES, "ERR_TRANSPORT_RESPONSE", "invalid index history_profile")
    require(is_strict_int(entry["epoch"], EXPECTED_EPOCH, EXPECTED_EPOCH), "ERR_TRANSPORT_RESPONSE", "invalid index epoch")
    require(is_strict_int(entry["event_count"], 1, 16), "ERR_TRANSPORT_RESPONSE", "invalid index event_count")
    require(is_hex(entry["checkpoint_digest"], 64), "ERR_TRANSPORT_RESPONSE", "invalid index checkpoint_digest")
    require(type(entry["witness_included"]) is bool, "ERR_TRANSPORT_RESPONSE", "invalid index witness_included")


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
        doc = json.loads(
            body.decode("utf-8", errors="strict"),
            object_pairs_hook=_no_dups,
            parse_float=_reject_index_float,
            parse_constant=_reject_index_constant,
        )
    except InterchangeError:
        raise
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise InterchangeError("ERR_TRANSPORT_RESPONSE", "invalid index JSON") from exc
    require(
        type(doc) is dict
        and set(doc.keys()) == _INDEX_TOP_KEYS
        and doc["format"] == INDEX_FORMAT
        and doc["metadata_is_untrusted"] is True
        and is_strict_int(doc["max_packages"], MAX_OUTBOX_PACKAGES, MAX_OUTBOX_PACKAGES)
        and type(doc["packages"]) is list
        and len(doc["packages"]) <= MAX_OUTBOX_PACKAGES,
        "ERR_TRANSPORT_RESPONSE",
        "unexpected index payload",
    )
    for entry in doc["packages"]:
        _validate_index_entry(entry)
    return doc
