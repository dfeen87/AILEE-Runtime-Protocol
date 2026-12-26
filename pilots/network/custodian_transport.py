"""Phase 48E.1 private mTLS 1.3 RPC transport for the 48D continuity custodian.

Versioned independently (`ailee-custodian-rpc/2`). Existing signed artifact
versions (`ailee-continuity-*`, `ailee-history-interchange/1`,
`ailee-signing-handoff-response/2`) remain unchanged.

Security properties:
- TLS 1.3 only, dedicated pinned server/client CAs and leaf SPKI pins in both
  directions, certificate validity/BasicConstraints/EKU/IP-SAN checks, zero
  system CA fallback, zero DNS, zero proxies, zero redirects, zero connection
  pooling, and zero implicit retries.
- Production mode permits only canonical RFC1918 IPv4 literals. Loopback
  (`127.0.0.1`) requires explicit `allow_loopback_test=True`.
- Fixed `ROUTES` dispatch table (never `getattr`), closed canonical JSON
  schemas, strict canonical RFC 4648 base64 binary fields, per-operation byte
  caps enforced before body allocation, role/run/peer authorization bound to
  pinned client certificate SPKI.
- Reuses `custodian._CustodianClientCore` without duplicating durable pin,
  extension proof, CAS, retry, or receipt-verification logic.

Honesty boundary: Phase 48E.1 qualifies transport mechanics on a single host.
Phase 48E.2 remains BLOCKED pending genuinely separate hosts, administrators,
credential/restore domains, countersigned evidence, and real power-loss tests.
"""

from __future__ import annotations

import argparse
import base64
import json
import math
import os
import re
import secrets
import signal
import socket
import ssl
import stat
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from ipaddress import IPv4Address
from pathlib import Path
from types import MappingProxyType
from typing import Any, Callable

from cryptography import x509

from pilots.interchange import contract, transport
from pilots.network import components as c, custodian as cust
from pilots.network.components import OperatorError, require

RPC_VERSION = "ailee-custodian-rpc/2"
RPC_PREFIX = "/custodian/v2/rpc/"
LISTENER_LEASE_MARKER = cust.LISTENER_LOCK_MARKER
_STATE_STARTING = "STARTING"
_STATE_RUNNING = "RUNNING"
_STATE_DRAINING = "DRAINING"
_STATE_CLOSED = "CLOSED"
_MAX_CONTENT_LENGTH_DIGITS = 10

# Error codes
ERR_RPC_DISABLED = "ERR_CUSTODY_RPC_DISABLED"
ERR_RPC_VERSION = "ERR_CUSTODY_RPC_VERSION"
ERR_RPC_ROUTE = "ERR_CUSTODY_RPC_ROUTE"
ERR_RPC_SCHEMA = "ERR_CUSTODY_RPC_SCHEMA"
ERR_RPC_SIZE = "ERR_CUSTODY_RPC_SIZE"
ERR_RPC_PROTOCOL = "ERR_CUSTODY_RPC_PROTOCOL"
ERR_RPC_TIMEOUT = cust.ERR_RPC_TIMEOUT
ERR_RPC_UNAVAILABLE = cust.ERR_RPC_UNAVAILABLE
ERR_TLS = "ERR_CUSTODY_TRANSPORT_TLS"
ERR_RPC_PERMIT = "ERR_CUSTODY_RPC_PERMIT"

# Server-local finite authority. The 1.01 bound is a declared relative
# monotonic clock-rate assumption, not synchronization or physical time proof.
MAX_PERMIT_TTL_MS = 5_000
MIN_PERMIT_TTL_MS = 20
MAX_LIVE_PERMITS = 64
MAX_PERMITS_PER_CLIENT = 8
PERMIT_RATE_RATIO_MAX = 1.01
PERMIT_MARGIN_S = 0.025
_MUTATION_OPS = frozenset(("record_witness_signed", "commit_state_transition"))
_PERMIT_BINDING_FIELDS = frozenset((
    "mutation_op", "run_id", "peer_id", "request_id",
    "expected_seq", "expected_record_digest", "params_sha256",
))
_PERMIT_REQUEST_FIELDS = _PERMIT_BINDING_FIELDS | {"challenge", "ttl_ms"}
_PERMIT_RESULT_FIELDS = _PERMIT_REQUEST_FIELDS | {"permit_id", "owner_epoch"}


_STATE_TRANSITIONS = frozenset((
    "reserve_attempt", "intent", "commit_complete", "state_sync", "disable", "reenable",
))
_ALLOWED_ROLES = frozenset(("witness", "relying"))
_ROLE_OPS = {
    "witness": frozenset(("read_extended", "lookup_request", "issue_permit", "record_witness_signed")),
    "relying": frozenset((
        "read_extended", "lookup_request", "check_enrollment",
        "get_slot_state", "issue_permit", "commit_state_transition",
    )),
}
_INVENTORY_KEYS = frozenset(("config_sha256", "generation", "topology", "seal", "store_meta", "routes"))
_REQ_ENVELOPE_KEYS = frozenset(("version", "op", "params"))
_OK_ENVELOPE_KEYS = frozenset(("version", "op", "ok", "result"))
_ERR_ENVELOPE_KEYS = frozenset(("version", "op", "ok", "error"))
_CLIENTS_FILE_KEYS = frozenset(("version", "clients"))
_CLIENT_BINDING_KEYS = frozenset(("client_id", "role", "spki_sha256", "run_id", "peer_ids"))
_ERR_CODE_RE = re.compile(r"^ERR_[A-Z0-9_]{1,64}$")
_DIGITS_RE = re.compile(r"^[0-9]+$")
_ENDPOINT_RE = re.compile(r"^https://([0-9.]{7,15}):([0-9]{1,5})$")
_MAX_ERR_BODY_BYTES = 1_024
_MAX_CLIENTS_FILE_BYTES = 65_536
_MAX_AUTHORIZED_CLIENTS = 64


def _b64_len(raw_len: int) -> int:
    return ((raw_len + 2) // 3) * 4


MAX_REQ_BYTES: dict[str, int] = {
    "issue_permit": 2_048,
    "read_extended": 2_048,
    "lookup_request": 2_048,
    "check_enrollment": cust.MAX_ENROLLMENT_BYTES + 2_048,
    "get_slot_state": 1_024,
    "record_witness_signed": _b64_len(contract.MAX_WITNESS_BYTES) + _b64_len(contract.MAX_BUNDLE_BYTES) + 2_048,
    "commit_state_transition": 2 * _b64_len(cust.MAX_STATE_BYTES) + 4_096,
}
MAX_RESP_BYTES: dict[str, int] = {
    "issue_permit": 2_048,
    "read_extended": cust.MAX_EXTENDED_READ_BYTES + 1_024,
    "lookup_request": cust.MAX_LOOKUP_BYTES + 1_024,
    "check_enrollment": 2_048,
    "get_slot_state": _b64_len(contract.MAX_WITNESS_BYTES) + _b64_len(cust.MAX_STATE_BYTES) + 2_048,
    "record_witness_signed": cust.MAX_RECEIPT_BYTES + 1_024,
    "commit_state_transition": cust.MAX_RECEIPT_BYTES + 1_024,
}


def _mutation_binding(op: str, params: dict[str, Any]) -> dict[str, Any]:
    """Bind canonical mutation bytes, not the disposable permit or TCP connection."""
    require(op in _MUTATION_OPS and type(params) is dict, ERR_RPC_SCHEMA, "invalid mutation")
    require(
        {"run_id", "peer_id", "request_id", "expected_seq", "expected_record_digest"}.issubset(params),
        ERR_RPC_SCHEMA, "missing mutation binding",
    )
    binding = {
        "mutation_op": op,
        **{k: params[k] for k in ("run_id", "peer_id", "request_id", "expected_seq", "expected_record_digest")},
        "params_sha256": cust.sha256_bytes(
            b"ailee-custodian-rpc/2/mutation\x00" + cust._canon({"op": op, "params": params})
        ).hex(),
    }
    _validate_permit_binding(binding)
    return binding


def _validate_permit_binding(binding: dict[str, Any]) -> None:
    require(type(binding) is dict and binding.keys() == _PERMIT_BINDING_FIELDS, ERR_RPC_SCHEMA, "invalid permit binding fields")
    require(type(binding["mutation_op"]) is str and binding["mutation_op"] in _MUTATION_OPS, ERR_RPC_SCHEMA, "invalid permit mutation")
    for k in ("run_id", "request_id", "expected_record_digest", "params_sha256"):
        require(cust._is_hex64_nz(binding[k]), ERR_RPC_SCHEMA, f"invalid permit {k}")
    require(type(binding["peer_id"]) is str and c._NODE_ID_RE.fullmatch(binding["peer_id"]) is not None, ERR_RPC_SCHEMA, "invalid permit peer")
    require(contract.is_strict_int(binding["expected_seq"], 1, cust.MAX_CHAIN_SEQ - 1), ERR_RPC_SCHEMA, "invalid permit sequence")


@dataclass(frozen=True)
class _AdmissionPermit:
    client_spki: str
    owner_epoch: int
    binding_bytes: bytes
    expires_at: float


def _check_custodian_endpoint(
    endpoint: Any,
    *,
    allow_loopback_test: bool,
    allow_port_zero: bool = False,
) -> tuple[str, int]:
    require(type(allow_loopback_test) is bool, cust.ERR_SCOPE, "allow_loopback_test must be boolean")
    if not allow_loopback_test:
        return c._check_private_endpoint(endpoint)
    match = isinstance(endpoint, str) and _ENDPOINT_RE.fullmatch(endpoint)
    require(bool(match), "ERR_OP_ENDPOINT", "invalid loopback test endpoint")
    host_str, port_str = match.group(1), match.group(2)
    require(port_str == "0" or not port_str.startswith("0"), "ERR_OP_ENDPOINT", "invalid port literal")
    port = int(port_str)
    min_port = 0 if allow_port_zero else 1
    require(min_port <= port <= 65_535, "ERR_OP_ENDPOINT", "port out of range")
    try:
        host = IPv4Address(host_str)
    except ValueError as exc:
        raise OperatorError("ERR_OP_ENDPOINT", "invalid IPv4 literal") from exc
    require(str(host) == host_str, "ERR_OP_ENDPOINT", "non-canonical IPv4 literal")
    if host_str == "127.0.0.1":
        return host_str, port
    require(port >= 1, "ERR_OP_ENDPOINT", "port 0 permitted only for loopback test bind")
    return c._check_private_endpoint(endpoint)


def _check_timeout(value: Any, label: str) -> float:
    require(type(value) in (int, float), cust.ERR_SCOPE, f"{label} must be numeric")
    try:
        return transport._check_timeout(float(value), label)
    except contract.InterchangeError as exc:
        raise OperatorError(cust.ERR_SCOPE, exc.detail) from exc


def _remaining(deadline: float) -> float:
    left = deadline - time.monotonic()
    if left <= 0.0:
        raise OperatorError(ERR_RPC_TIMEOUT, "RPC monotonic deadline exceeded")
    return left


def _stat_identity(info: os.stat_result) -> tuple[int, ...]:
    return (info.st_dev, info.st_ino, info.st_size, stat.S_IMODE(info.st_mode), info.st_mtime_ns, info.st_ctime_ns)


def _file_snapshot(path: Path, limit: int, *, secret: bool = False, code: str = ERR_TLS) -> tuple[tuple[int, ...], str]:
    raw, info = c.read_checked_file(path, limit, secret=secret, code=code)
    return _stat_identity(info), cust.sha256_bytes(raw).hex()


def _parse_content_length(cl_headers: list[str], *, code: str) -> int:
    require(
        len(cl_headers) == 1
        and 1 <= len(cl_headers[0]) <= _MAX_CONTENT_LENGTH_DIGITS
        and _DIGITS_RE.fullmatch(cl_headers[0]) is not None
        and (cl_headers[0] == "0" or not cl_headers[0].startswith("0")),
        code, "invalid Content-Length header",
    )
    return int(cl_headers[0])


def _parse_canonical_json(raw: bytes, *, max_bytes: int, code: str = ERR_RPC_SCHEMA) -> dict[str, Any]:
    require(type(raw) is bytes and 1 <= len(raw) <= max_bytes, code, "invalid JSON payload length")
    doc = c.parse_strict_json(raw, max_bytes=max_bytes, code=code)
    require(raw == cust._canon(doc), code, "non-canonical JSON encoding")
    return doc


def _encode_b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _decode_b64(value: Any, *, max_bytes: int, min_bytes: int = 1, code: str = ERR_RPC_SCHEMA) -> bytes:
    require(type(value) is str and _b64_len(min_bytes) <= len(value) <= _b64_len(max_bytes), code, "invalid base64 length")
    try:
        raw_ascii = value.encode("ascii", errors="strict")
        raw = base64.b64decode(raw_ascii, validate=True)
    except (UnicodeEncodeError, ValueError) as exc:
        raise OperatorError(code, "invalid base64 encoding") from exc
    require(base64.b64encode(raw).decode("ascii") == value, code, "non-canonical base64 encoding")
    require(min_bytes <= len(raw) <= max_bytes, code, "decoded binary length out of bound")
    return raw


def _validate_peer_cert_der(
    der_bytes: bytes | None,
    ca_cert: x509.Certificate,
    *,
    role: str,
    expected_ip: str | None = None,
    expected_spki: str | None = None,
    err_code: str = ERR_TLS,
) -> str:
    require(type(der_bytes) is bytes and len(der_bytes) > 0, err_code, "missing peer certificate")
    try:
        cert = x509.load_der_x509_certificate(der_bytes)
        actual_spki = transport.cert_spki_sha256_from_der(der_bytes)
    except Exception as exc:
        raise OperatorError(err_code, "invalid peer X.509 certificate") from exc
    want_spki = expected_spki if expected_spki is not None else actual_spki
    try:
        c._validate_leaf_cert(
            cert,
            ca_cert,
            expected_spki=want_spki,
            actual_spki=actual_spki,
            role=role,
            expected_ip=expected_ip,
        )
    except OperatorError as exc:
        raise OperatorError(err_code, exc.detail) from exc
    return actual_spki


def _load_tls_files(
    *,
    side: str,
    endpoint: str,
    server_ca_path: Path,
    client_ca_path: Path,
    leaf_cert_path: Path,
    leaf_key_path: Path,
    server_ca_sha256: str,
    client_ca_sha256: str,
    server_spki_sha256: str,
    client_spki_sha256: str | None,
    allow_loopback_test: bool,
    allow_port_zero: bool = False,
) -> dict[str, Any]:
    host, port = _check_custodian_endpoint(
        endpoint, allow_loopback_test=allow_loopback_test, allow_port_zero=allow_port_zero
    )
    pins = [server_ca_sha256, client_ca_sha256, server_spki_sha256]
    if client_spki_sha256 is not None:
        pins.append(client_spki_sha256)
    for p in pins:
        c._check_hex64_nonzero(p, "TLS pin")
    require(len(set(pins)) == len(pins), "ERR_OP_CREDENTIAL_REUSE", "custodian TLS pins must be distinct")

    srv_ca_raw, srv_ca_cert, _, srv_ca_spki = c._load_single_pem_cert(server_ca_path, server_ca_sha256)
    cli_ca_raw, cli_ca_cert, _, cli_ca_spki = c._load_single_pem_cert(client_ca_path, client_ca_sha256)
    c._validate_ca_cert(srv_ca_cert, "server_ca")
    c._validate_ca_cert(cli_ca_cert, "client_ca")
    require(srv_ca_spki != cli_ca_spki, "ERR_OP_CREDENTIAL_REUSE", "server CA and client CA share a key")

    leaf_raw, leaf_cert, _, leaf_spki = c._load_single_pem_cert(leaf_cert_path)
    key_raw, key_spki, _ = c._load_private_key_spki(leaf_key_path)
    if side == "server":
        c._validate_leaf_cert(
            leaf_cert, srv_ca_cert,
            expected_spki=server_spki_sha256, actual_spki=leaf_spki,
            role="server", expected_ip=host, key_spki=key_spki,
        )
    else:
        require(client_spki_sha256 is not None, cust.ERR_SCOPE, "client_spki_sha256 required")
        c._validate_leaf_cert(
            leaf_cert, cli_ca_cert,
            expected_spki=client_spki_sha256, actual_spki=leaf_spki,
            role="client", key_spki=key_spki,
        )
    require(leaf_spki not in (srv_ca_spki, cli_ca_spki), "ERR_OP_CREDENTIAL_REUSE", "leaf certificate reuses CA key")
    return {
        "host": host,
        "port": port,
        "server_ca_raw": srv_ca_raw,
        "server_ca_cert": srv_ca_cert,
        "client_ca_raw": cli_ca_raw,
        "client_ca_cert": cli_ca_cert,
        "leaf_raw": leaf_raw,
        "key_raw": key_raw,
        "ca_spkis": (srv_ca_spki, cli_ca_spki),
        "leaf_spki": leaf_spki,
    }


def _build_ssl_context(side: str, material: dict[str, Any]) -> ssl.SSLContext:
    purpose = ssl.PROTOCOL_TLS_SERVER if side == "server" else ssl.PROTOCOL_TLS_CLIENT
    ctx = ssl.SSLContext(purpose)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.verify_mode = ssl.CERT_REQUIRED
    if side == "client":
        ctx.check_hostname = True
    ca_raw = material["client_ca_raw"] if side == "server" else material["server_ca_raw"]
    with tempfile.TemporaryDirectory(prefix="ailee-cust-tls-") as tmp_name:
        tmp = Path(tmp_name)
        os.chmod(tmp, 0o700)
        ca_f = tmp / "ca.pem"
        cert_f = tmp / "leaf.pem"
        key_f = tmp / "leaf.key"
        c.atomic_write_new_mode(ca_f, ca_raw, 0o600)
        c.atomic_write_new_mode(cert_f, material["leaf_raw"], 0o600)
        c.atomic_write_new_mode(key_f, material["key_raw"], 0o600)
        try:
            ctx.load_verify_locations(cafile=str(ca_f))
            ctx.load_cert_chain(certfile=str(cert_f), keyfile=str(key_f))
        except (OSError, ssl.SSLError) as exc:
            raise OperatorError(ERR_TLS, "TLS 1.3 context setup failed") from exc
    return ctx


@dataclass(frozen=True)
class ClientRoleBinding:
    """Explicit server-side binding from client leaf SPKI to role and scope."""

    client_id: str
    role: str
    spki_sha256: str
    run_id: str
    peer_ids: frozenset[str]

    def validate(self) -> None:
        c._check_node_id(self.client_id, "client_id")
        require(type(self.role) is str and self.role in _ALLOWED_ROLES, cust.ERR_AUTH, "unsupported client role")
        c._check_hex64_nonzero(self.spki_sha256, "client spki_sha256")
        c._check_hex64_nonzero(self.run_id, "client run_id")
        require(type(self.peer_ids) is frozenset and len(self.peer_ids) >= 1, cust.ERR_SCOPE, "empty client peer_ids")
        for pid in self.peer_ids:
            c._check_node_id(pid, "peer_id")
        if self.role == "witness":
            require(len(self.peer_ids) == 1, cust.ERR_SCOPE, "witness client must bind exactly one peer_id")
        else:
            require(len(self.peer_ids) <= 2, cust.ERR_SCOPE, "relying client peer_ids bound exceeded")


@dataclass(frozen=True)
class RemoteCustodianConfig:
    """Explicitly configured client parameters for private TLS 1.3 mTLS RPC."""

    endpoint: str
    server_ca_path: Path
    client_ca_path: Path
    client_cert_path: Path
    client_key_path: Path
    server_ca_sha256: str
    client_ca_sha256: str
    server_spki_sha256: str
    client_spki_sha256: str
    custodian_pub_hex: str
    connect_timeout_s: float = 5.0
    read_timeout_s: float = 5.0
    max_retries: int = 0
    allow_loopback_test: bool = False

    def validate(self) -> dict[str, Any]:
        c.require_non_root()
        require(self.max_retries == 0, cust.ERR_SCOPE, "transport retries forbidden; caller owns retry budget")
        _check_timeout(self.connect_timeout_s, "connect_timeout_s")
        _check_timeout(self.read_timeout_s, "read_timeout_s")
        c._check_hex64_nonzero(self.custodian_pub_hex, "custodian_pub_hex")
        return _load_tls_files(
            side="client",
            endpoint=self.endpoint,
            server_ca_path=self.server_ca_path,
            client_ca_path=self.client_ca_path,
            leaf_cert_path=self.client_cert_path,
            leaf_key_path=self.client_key_path,
            server_ca_sha256=self.server_ca_sha256,
            client_ca_sha256=self.client_ca_sha256,
            server_spki_sha256=self.server_spki_sha256,
            client_spki_sha256=self.client_spki_sha256,
            allow_loopback_test=self.allow_loopback_test,
        )


def _check_response_headers_and_read(
    sock: ssl.SSLSocket,
    deadline: float,
    *,
    op: str,
    max_bytes: int,
) -> tuple[int, dict[str, Any]]:
    reader = transport._DeadlineSocketReader(sock, deadline)
    try:
        status_line = reader.read_crlf_line(transport.MAX_STATUS_LINE_BYTES, too_long_code=ERR_RPC_PROTOCOL)
        if status_line is transport._EOF_MARKER:
            # A peer that closes without a response may have stopped or
            # expired. Nothing authenticates why it closed; never interpret
            # that as successful delivery or a definite pre-commit failure.
            raise OperatorError(ERR_RPC_UNAVAILABLE, "connection closed before RPC response")
        if status_line == b"":
            raise OperatorError(ERR_RPC_PROTOCOL, "empty RPC status line")
        parts = status_line.split(b" ", 2)
        if len(parts) < 2 or parts[0] != b"HTTP/1.1" or transport._STATUS_CODE_RE.fullmatch(parts[1].decode("ascii", "ignore")) is None:
            raise OperatorError(ERR_RPC_PROTOCOL, "malformed HTTP status line")
        status = int(parts[1].decode("ascii"))
        headers = transport._parse_headers_bounded(reader, error_code=ERR_RPC_PROTOCOL)
    except transport._HttpParseError as exc:
        raise OperatorError(ERR_RPC_PROTOCOL, exc.detail) from exc
    except TimeoutError as exc:
        raise OperatorError(ERR_RPC_TIMEOUT, "RPC response header timeout") from exc
    except ssl.SSLError as exc:
        raise OperatorError(ERR_TLS, "TLS error reading RPC response") from exc
    except OSError as exc:
        raise OperatorError(ERR_RPC_UNAVAILABLE, "connection dropped reading RPC response") from exc

    if 300 <= status < 400:
        raise OperatorError(ERR_RPC_PROTOCOL, "redirects refused")
    require("transfer-encoding" not in headers, ERR_RPC_PROTOCOL, "Transfer-Encoding forbidden")
    ct_headers = headers.get("content-type", [])
    expected_len = _parse_content_length(headers.get("content-length", []), code=ERR_RPC_PROTOCOL)
    limit = max_bytes if status == 200 else _MAX_ERR_BODY_BYTES
    if expected_len > limit:
        raise OperatorError(ERR_RPC_SIZE, "RPC response exceeds byte bound")
    if status != 200 and expected_len == 0:
        if status == 408:
            raise OperatorError(ERR_RPC_TIMEOUT, "server reported timeout")
        if status in (401, 403):
            raise OperatorError(cust.ERR_AUTH, "RPC authentication refused")
        raise OperatorError(ERR_RPC_UNAVAILABLE, f"RPC failed with HTTP {status}")
    require(len(ct_headers) == 1 and ct_headers[0] == "application/json", ERR_RPC_PROTOCOL, "unexpected Content-Type")
    require(expected_len >= 1, ERR_RPC_PROTOCOL, "empty RPC JSON body")
    try:
        body = reader.read_exact(expected_len, max_bytes=limit)
    except transport._HttpParseError as exc:
        raise OperatorError(ERR_RPC_PROTOCOL, exc.detail) from exc
    except TimeoutError as exc:
        raise OperatorError(ERR_RPC_TIMEOUT, "RPC response body timeout") from exc
    except ssl.SSLError as exc:
        raise OperatorError(ERR_TLS, "TLS error reading RPC body") from exc
    except OSError as exc:
        raise OperatorError(ERR_RPC_UNAVAILABLE, "connection dropped reading RPC body") from exc

    doc = _parse_canonical_json(body, max_bytes=limit, code=ERR_RPC_PROTOCOL)
    require(doc.get("version") == RPC_VERSION, ERR_RPC_VERSION, "unexpected RPC response version")
    if status == 200:
        require(
            doc.keys() == _OK_ENVELOPE_KEYS and doc["ok"] is True and doc["op"] == op and type(doc["result"]) is dict,
            ERR_RPC_PROTOCOL, "invalid RPC success envelope",
        )
        return status, doc["result"]
    require(
        doc.keys() == _ERR_ENVELOPE_KEYS
        and doc["ok"] is False
        and doc["op"] in (op, None)
        and type(doc["error"]) is str
        and _ERR_CODE_RE.fullmatch(doc["error"]) is not None,
        ERR_RPC_PROTOCOL, "invalid RPC error envelope",
    )
    raise OperatorError(doc["error"], f"custodian RPC rejected request ({status})")


class RemoteCustodianBackend:
    """Strict typed RPC client implementing `CustodianBackend`.

    One authenticated TLS 1.3 mTLS request per call; zero internal retries,
    zero pooling, zero redirects, zero proxies, zero DNS, zero dynamic dispatch.
    """

    def __init__(self, config: RemoteCustodianConfig) -> None:
        require(type(config) is RemoteCustodianConfig, cust.ERR_SCOPE, "RemoteCustodianConfig required")
        config.validate()
        self.config = config

    def _call(
        self, op: str, params: dict[str, Any], *,
        _deadline: float | None = None, _permit_id: str | None = None,
    ) -> dict[str, Any]:
        require(op in MAX_REQ_BYTES, ERR_RPC_ROUTE, "disallowed RPC operation")
        start = time.monotonic()
        rpc_deadline = start + float(self.config.read_timeout_s)
        if _deadline is not None:
            rpc_deadline = min(rpc_deadline, _deadline)
        _remaining(rpc_deadline)
        connect_deadline = min(start + float(self.config.connect_timeout_s), rpc_deadline)

        material = self.config.validate()
        _remaining(rpc_deadline)
        host, port = material["host"], material["port"]
        envelope = {"version": RPC_VERSION, "op": op, "params": params}
        if op in _MUTATION_OPS:
            require(cust._is_hex64_nz(_permit_id), ERR_RPC_PERMIT, "a live admission permit is required")
            envelope["permit_id"] = _permit_id
        else:
            require(_permit_id is None, ERR_RPC_SCHEMA, "permit only accepted on mutation")
        payload = cust._canon(envelope)
        require(len(payload) <= MAX_REQ_BYTES[op], ERR_RPC_SIZE, "RPC request exceeds per-operation cap")
        ctx = _build_ssl_context("client", material)
        _remaining(rpc_deadline)
        req_head = (
            f"POST {RPC_PREFIX}{op} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: {len(payload)}\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")

        raw_sock: socket.socket | None = None
        tls_sock: ssl.SSLSocket | None = None
        try:
            try:
                raw_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                raw_sock.settimeout(_remaining(connect_deadline))
                raw_sock.connect((host, port))
                tls_sock = ctx.wrap_socket(raw_sock, server_hostname=host, do_handshake_on_connect=False)
                raw_sock = None
                tls_sock.settimeout(_remaining(connect_deadline))
                tls_sock.do_handshake()
            except TimeoutError as exc:
                raise OperatorError(ERR_RPC_TIMEOUT, "TLS connect/handshake timed out") from exc
            except ssl.SSLEOFError as exc:
                # A draining or revoked listener may close before handshake.
                # No authentication succeeded, and no RPC was sent.
                raise OperatorError(ERR_RPC_UNAVAILABLE, "connection closed during TLS handshake") from exc
            except ssl.SSLError as exc:
                raise OperatorError(ERR_TLS, "TLS 1.3 mTLS handshake failed") from exc
            except OSError as exc:
                raise OperatorError(ERR_RPC_UNAVAILABLE, "connection to custodian failed") from exc

            require(tls_sock.version() == "TLSv1.3", ERR_TLS, "TLS 1.3 required")
            _validate_peer_cert_der(
                tls_sock.getpeercert(binary_form=True),
                material["server_ca_cert"],
                role="server",
                expected_ip=host,
                expected_spki=self.config.server_spki_sha256,
                err_code=ERR_TLS,
            )

            _remaining(rpc_deadline)
            try:
                transport._send_all_deadline(tls_sock, req_head + payload, rpc_deadline)
            except TimeoutError as exc:
                raise OperatorError(ERR_RPC_TIMEOUT, "RPC request send timed out") from exc
            except ssl.SSLError as exc:
                raise OperatorError(ERR_TLS, "TLS error sending RPC request") from exc
            except OSError as exc:
                raise OperatorError(ERR_RPC_UNAVAILABLE, "connection dropped sending RPC request") from exc

            _, result = _check_response_headers_and_read(
                tls_sock, rpc_deadline, op=op, max_bytes=MAX_RESP_BYTES[op]
            )
            return result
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

    def _mutate(
        self, op: str, params: dict[str, Any], *, _deadline: float | None = None,
    ) -> dict[str, Any]:
        # Use one client-side absolute budget for the entire permit/write pair.
        # A permit minted before its authenticated response was received can
        # last at most its advertised lifetime from receipt, under the stated
        # relative monotonic rate bound. Never send if that upper bound will
        # not fit the remaining local deadline.
        deadline = time.monotonic() + float(self.config.read_timeout_s)
        if _deadline is not None:
            deadline = min(deadline, _deadline)
        binding = _mutation_binding(op, params)
        available = _remaining(deadline)
        ttl_ms = min(MAX_PERMIT_TTL_MS, int(max(0.0, available - PERMIT_MARGIN_S) * 500 / PERMIT_RATE_RATIO_MAX))
        require(ttl_ms >= MIN_PERMIT_TTL_MS, ERR_RPC_TIMEOUT, "insufficient budget for admission permit")
        request = {**binding, "challenge": secrets.token_hex(32), "ttl_ms": ttl_ms}
        permit = self._call("issue_permit", request, _deadline=deadline)
        require(type(permit) is dict and permit.keys() == _PERMIT_RESULT_FIELDS, ERR_RPC_PROTOCOL, "invalid admission permit response")
        require(
            all(permit[k] == request[k] for k in _PERMIT_REQUEST_FIELDS - {"ttl_ms"})
            and contract.is_strict_int(permit["ttl_ms"], MIN_PERMIT_TTL_MS, ttl_ms)
            and contract.is_strict_int(permit["owner_epoch"], 1, (1 << 63) - 1)
            and cust._is_hex64_nz(permit["permit_id"]),
            ERR_RPC_PERMIT, "admission permit binding mismatch",
        )
        upper_bound = permit["ttl_ms"] / 1_000 * PERMIT_RATE_RATIO_MAX + PERMIT_MARGIN_S
        require(_remaining(deadline) > upper_bound, ERR_RPC_TIMEOUT, "permit lifetime cannot fit caller budget")
        return self._call(op, params, _deadline=deadline, _permit_id=permit["permit_id"])

    def fresh_read_extended(
        self,
        *,
        run_id: str,
        peer_id: str,
        challenge: str,
        from_seq: int,
        from_record_digest: str,
        max_steps: int = cust.MAX_PROOF_STEP,
        _deadline: float | None = None,
    ) -> dict[str, Any]:
        result = self._call("read_extended", {
            "run_id": run_id,
            "peer_id": peer_id,
            "challenge": challenge,
            "from_seq": from_seq,
            "from_record_digest": from_record_digest,
            "max_steps": max_steps,
        }, _deadline=_deadline)
        require(result.keys() == {"response"} and type(result["response"]) is dict, ERR_RPC_PROTOCOL, "invalid read_extended result")
        return result["response"]

    def lookup_request(
        self,
        *,
        run_id: str,
        peer_id: str,
        request_id: str,
        challenge: str,
        _deadline: float | None = None,
    ) -> dict[str, Any]:
        result = self._call("lookup_request", {
            "run_id": run_id,
            "peer_id": peer_id,
            "request_id": request_id,
            "challenge": challenge,
        }, _deadline=_deadline)
        require(result.keys() == {"response"} and type(result["response"]) is dict, ERR_RPC_PROTOCOL, "invalid lookup_request result")
        return result["response"]

    def check_enrollment(self, *, run_id: str, inventory: dict[str, Any], _deadline: float | None = None) -> str:
        result = self._call("check_enrollment", {"run_id": run_id, "inventory": inventory}, _deadline=_deadline)
        require(result.keys() == {"enrollment_digest"}, ERR_RPC_PROTOCOL, "invalid check_enrollment result")
        return cust._check_hex64(result["enrollment_digest"], "enrollment_digest")

    def get_slot_state(self, *, run_id: str, peer_id: str, _deadline: float | None = None) -> tuple[bytes, bytes | None, int, str]:
        result = self._call("get_slot_state", {"run_id": run_id, "peer_id": peer_id}, _deadline=_deadline)
        require(
            result.keys() == {"signed_envelope_b64", "state_blob_b64", "seq", "record_digest"},
            ERR_RPC_PROTOCOL, "invalid get_slot_state result",
        )
        env = _decode_b64(result["signed_envelope_b64"], max_bytes=contract.MAX_WITNESS_BYTES, code=ERR_RPC_PROTOCOL)
        blob = (
            None if result["state_blob_b64"] is None
            else _decode_b64(result["state_blob_b64"], max_bytes=cust.MAX_STATE_BYTES, code=ERR_RPC_PROTOCOL)
        )
        require(contract.is_strict_int(result["seq"], 1, cust.MAX_CHAIN_SEQ), ERR_RPC_PROTOCOL, "invalid slot seq")
        digest = cust._check_hex64(result["record_digest"], "record_digest")
        return env, blob, int(result["seq"]), digest

    def record_witness_signed(
        self,
        *,
        run_id: str,
        peer_id: str,
        witness_envelope: bytes,
        bundle_raw: bytes,
        expected_seq: int,
        expected_record_digest: str,
        request_id: str,
        _deadline: float | None = None,
    ) -> dict[str, Any]:
        require(type(witness_envelope) is bytes and 1 <= len(witness_envelope) <= contract.MAX_WITNESS_BYTES, cust.ERR_SCOPE, "invalid witness_envelope")
        require(type(bundle_raw) is bytes and 1 <= len(bundle_raw) <= contract.MAX_BUNDLE_BYTES, cust.ERR_SCOPE, "invalid bundle_raw")
        result = self._mutate("record_witness_signed", {
            "run_id": run_id,
            "peer_id": peer_id,
            "witness_envelope_b64": _encode_b64(witness_envelope),
            "bundle_b64": _encode_b64(bundle_raw),
            "expected_seq": expected_seq,
            "expected_record_digest": expected_record_digest,
            "request_id": request_id,
        }, _deadline=_deadline)
        require(result.keys() == {"receipt"} and type(result["receipt"]) is dict, ERR_RPC_PROTOCOL, "invalid record_witness_signed result")
        return result["receipt"]

    def commit_state_transition(
        self,
        *,
        run_id: str,
        peer_id: str,
        transition: str,
        expected_seq: int,
        expected_record_digest: str,
        request_id: str,
        old_state_raw: bytes | None,
        new_state_raw: bytes,
        package_sha256: str | None = None,
        decision_sha256: str | None = None,
        reason: str | None = None,
        _deadline: float | None = None,
    ) -> dict[str, Any]:
        if old_state_raw is not None:
            require(type(old_state_raw) is bytes and 1 <= len(old_state_raw) <= cust.MAX_STATE_BYTES, cust.ERR_QUOTA, "invalid old_state_raw")
        require(type(new_state_raw) is bytes and 1 <= len(new_state_raw) <= cust.MAX_STATE_BYTES, cust.ERR_QUOTA, "invalid new_state_raw")
        result = self._mutate("commit_state_transition", {
            "run_id": run_id,
            "peer_id": peer_id,
            "transition": transition,
            "expected_seq": expected_seq,
            "expected_record_digest": expected_record_digest,
            "request_id": request_id,
            "old_state_b64": None if old_state_raw is None else _encode_b64(old_state_raw),
            "new_state_b64": _encode_b64(new_state_raw),
            "package_sha256": package_sha256,
            "decision_sha256": decision_sha256,
            "reason": reason,
        }, _deadline=_deadline)
        require(result.keys() == {"receipt"} and type(result["receipt"]) is dict, ERR_RPC_PROTOCOL, "invalid commit_state_transition result")
        return result["receipt"]


class RemoteCustodianClient(cust._CustodianClientCore):
    """Audited remote mTLS custodian client reusing `_CustodianClientCore`.

    Never instantiates a local `Custodian`, never reads `custodian.key`, and
    never requires access to C's filesystem.
    """

    is_disposable = False
    mode = "remote_custodian_mtls_48e1"

    def __init__(
        self,
        config: RemoteCustodianConfig,
        pin: cust.CustodianPin,
        *,
        state_dir: Path,
        create_state: bool = False,
    ) -> None:
        require(type(config) is RemoteCustodianConfig, cust.ERR_SCOPE, "RemoteCustodianConfig required")
        require(type(pin) is cust.CustodianPin, cust.ERR_SCOPE, "valid CustodianPin required")
        require(config.custodian_pub_hex == pin.custodian_pub_hex, cust.ERR_AUTH, "config custodian_pub_hex disagrees with pin")
        self.endpoint = config.endpoint
        self.allow_loopback_test = config.allow_loopback_test
        backend = RemoteCustodianBackend(config)
        super().__init__(backend, pin, state_dir=state_dir, create_state=create_state)


def _authorize_scope(binding: ClientRoleBinding, op: str, run_id: str, peer_id: str | None = None) -> None:
    require(op in _ROLE_OPS[binding.role], cust.ERR_AUTH, "client role not authorized for operation")
    require(run_id == binding.run_id, cust.ERR_AUTH, "client not authorized for run_id")
    if peer_id is not None:
        require(peer_id in binding.peer_ids, cust.ERR_AUTH, "client not authorized for peer_id")


def _check_opt_hex64(value: Any, label: str) -> str | None:
    if value is None:
        return None
    require(cust._is_hex64_nz(value), ERR_RPC_SCHEMA, f"invalid {label}")
    return value


def handle_read_extended(
    custodian: cust.Custodian,
    binding: ClientRoleBinding,
    params: dict[str, Any],
    rpc_guard: cust.RpcGuard,
    deadline: float,
) -> dict[str, Any]:
    require(
        params.keys() == {"run_id", "peer_id", "challenge", "from_seq", "from_record_digest", "max_steps"},
        ERR_RPC_SCHEMA, "invalid read_extended params",
    )
    require(cust._is_hex64_nz(params["run_id"]), ERR_RPC_SCHEMA, "invalid run_id")
    require(type(params["peer_id"]) is str and c._NODE_ID_RE.fullmatch(params["peer_id"]) is not None, ERR_RPC_SCHEMA, "invalid peer_id")
    require(cust._is_hex64_nz(params["challenge"]), ERR_RPC_SCHEMA, "invalid challenge")
    require(contract.is_strict_int(params["from_seq"], 1, cust.MAX_CHAIN_SEQ), ERR_RPC_SCHEMA, "invalid from_seq")
    require(cust._is_hex64_nz(params["from_record_digest"]), ERR_RPC_SCHEMA, "invalid from_record_digest")
    require(contract.is_strict_int(params["max_steps"], 0, cust.MAX_PROOF_STEP), ERR_RPC_SCHEMA, "invalid max_steps")
    _authorize_scope(binding, "read_extended", params["run_id"], params["peer_id"])
    _remaining(deadline)
    resp = custodian.fresh_read_extended(
        run_id=params["run_id"],
        peer_id=params["peer_id"],
        challenge=params["challenge"],
        from_seq=params["from_seq"],
        from_record_digest=params["from_record_digest"],
        max_steps=params["max_steps"],
        _rpc_guard=rpc_guard,
        _deadline=deadline,
    )
    return {"response": resp}


def handle_lookup_request(
    custodian: cust.Custodian,
    binding: ClientRoleBinding,
    params: dict[str, Any],
    rpc_guard: cust.RpcGuard,
    deadline: float,
) -> dict[str, Any]:
    require(
        params.keys() == {"run_id", "peer_id", "request_id", "challenge"},
        ERR_RPC_SCHEMA, "invalid lookup_request params",
    )
    require(cust._is_hex64_nz(params["run_id"]), ERR_RPC_SCHEMA, "invalid run_id")
    require(type(params["peer_id"]) is str and c._NODE_ID_RE.fullmatch(params["peer_id"]) is not None, ERR_RPC_SCHEMA, "invalid peer_id")
    require(cust._is_hex64_nz(params["request_id"]), ERR_RPC_SCHEMA, "invalid request_id")
    require(cust._is_hex64_nz(params["challenge"]), ERR_RPC_SCHEMA, "invalid challenge")
    _authorize_scope(binding, "lookup_request", params["run_id"], params["peer_id"])
    _remaining(deadline)
    resp = custodian.lookup_request(
        run_id=params["run_id"],
        peer_id=params["peer_id"],
        request_id=params["request_id"],
        challenge=params["challenge"],
        _rpc_guard=rpc_guard,
        _deadline=deadline,
    )
    return {"response": resp}


def handle_check_enrollment(
    custodian: cust.Custodian,
    binding: ClientRoleBinding,
    params: dict[str, Any],
    rpc_guard: cust.RpcGuard,
    deadline: float,
) -> dict[str, Any]:
    require(params.keys() == {"run_id", "inventory"}, ERR_RPC_SCHEMA, "invalid check_enrollment params")
    require(cust._is_hex64_nz(params["run_id"]), ERR_RPC_SCHEMA, "invalid run_id")
    inv = params["inventory"]
    require(type(inv) is dict and inv.keys() == _INVENTORY_KEYS, ERR_RPC_SCHEMA, "invalid inventory fields")
    require(len(cust._canon(inv)) <= cust.MAX_ENROLLMENT_BYTES, ERR_RPC_SIZE, "inventory exceeds bound")
    require(cust._is_hex64_nz(inv["config_sha256"]) and cust._is_hex64_nz(inv["seal"]) and cust._is_hex64_nz(inv["store_meta"]),
            ERR_RPC_SCHEMA, "invalid inventory digests")
    require(contract.is_strict_int(inv["generation"], 1, c.MAX_GENERATION), ERR_RPC_SCHEMA, "invalid inventory generation")
    require(type(inv["topology"]) is dict and type(inv["routes"]) is dict, ERR_RPC_SCHEMA, "invalid inventory structures")
    _authorize_scope(binding, "check_enrollment", params["run_id"])
    _remaining(deadline)
    enr_digest = custodian.check_enrollment(
        run_id=params["run_id"], inventory=inv, _rpc_guard=rpc_guard, _deadline=deadline
    )
    return {"enrollment_digest": enr_digest}


def handle_get_slot_state(
    custodian: cust.Custodian,
    binding: ClientRoleBinding,
    params: dict[str, Any],
    rpc_guard: cust.RpcGuard,
    deadline: float,
) -> dict[str, Any]:
    require(params.keys() == {"run_id", "peer_id"}, ERR_RPC_SCHEMA, "invalid get_slot_state params")
    require(cust._is_hex64_nz(params["run_id"]), ERR_RPC_SCHEMA, "invalid run_id")
    require(type(params["peer_id"]) is str and c._NODE_ID_RE.fullmatch(params["peer_id"]) is not None, ERR_RPC_SCHEMA, "invalid peer_id")
    _authorize_scope(binding, "get_slot_state", params["run_id"], params["peer_id"])
    _remaining(deadline)
    env, blob, seq, r_digest = custodian.get_slot_state(
        run_id=params["run_id"], peer_id=params["peer_id"], _rpc_guard=rpc_guard, _deadline=deadline
    )
    return {
        "signed_envelope_b64": _encode_b64(env),
        "state_blob_b64": None if blob is None else _encode_b64(blob),
        "seq": seq,
        "record_digest": r_digest,
    }


def handle_record_witness_signed(
    custodian: cust.Custodian,
    binding: ClientRoleBinding,
    params: dict[str, Any],
    rpc_guard: cust.RpcGuard,
    deadline: float,
) -> dict[str, Any]:
    require(
        params.keys() == {
            "run_id", "peer_id", "witness_envelope_b64", "bundle_b64",
            "expected_seq", "expected_record_digest", "request_id",
        },
        ERR_RPC_SCHEMA, "invalid record_witness_signed params",
    )
    require(cust._is_hex64_nz(params["run_id"]), ERR_RPC_SCHEMA, "invalid run_id")
    require(type(params["peer_id"]) is str and c._NODE_ID_RE.fullmatch(params["peer_id"]) is not None, ERR_RPC_SCHEMA, "invalid peer_id")
    require(contract.is_strict_int(params["expected_seq"], 1, cust.MAX_CHAIN_SEQ - 1), ERR_RPC_SCHEMA, "invalid expected_seq")
    require(cust._is_hex64_nz(params["expected_record_digest"]), ERR_RPC_SCHEMA, "invalid expected_record_digest")
    require(cust._is_hex64_nz(params["request_id"]), ERR_RPC_SCHEMA, "invalid request_id")
    wit_raw = _decode_b64(params["witness_envelope_b64"], max_bytes=contract.MAX_WITNESS_BYTES)
    bundle_raw = _decode_b64(params["bundle_b64"], max_bytes=contract.MAX_BUNDLE_BYTES)
    _authorize_scope(binding, "record_witness_signed", params["run_id"], params["peer_id"])
    _remaining(deadline)
    receipt = custodian.record_witness_signed(
        run_id=params["run_id"],
        peer_id=params["peer_id"],
        witness_envelope=wit_raw,
        bundle_raw=bundle_raw,
        expected_seq=params["expected_seq"],
        expected_record_digest=params["expected_record_digest"],
        request_id=params["request_id"],
        _rpc_guard=rpc_guard,
        _deadline=deadline,
    )
    return {"receipt": receipt}


def handle_commit_state_transition(
    custodian: cust.Custodian,
    binding: ClientRoleBinding,
    params: dict[str, Any],
    rpc_guard: cust.RpcGuard,
    deadline: float,
) -> dict[str, Any]:
    require(
        params.keys() == {
            "run_id", "peer_id", "transition", "expected_seq", "expected_record_digest",
            "request_id", "old_state_b64", "new_state_b64",
            "package_sha256", "decision_sha256", "reason",
        },
        ERR_RPC_SCHEMA, "invalid commit_state_transition params",
    )
    require(cust._is_hex64_nz(params["run_id"]), ERR_RPC_SCHEMA, "invalid run_id")
    require(type(params["peer_id"]) is str and c._NODE_ID_RE.fullmatch(params["peer_id"]) is not None, ERR_RPC_SCHEMA, "invalid peer_id")
    require(type(params["transition"]) is str and params["transition"] in _STATE_TRANSITIONS, ERR_RPC_SCHEMA, "invalid transition")
    require(contract.is_strict_int(params["expected_seq"], 1, cust.MAX_CHAIN_SEQ - 1), ERR_RPC_SCHEMA, "invalid expected_seq")
    require(cust._is_hex64_nz(params["expected_record_digest"]), ERR_RPC_SCHEMA, "invalid expected_record_digest")
    require(cust._is_hex64_nz(params["request_id"]), ERR_RPC_SCHEMA, "invalid request_id")
    old_raw = (
        None if params["old_state_b64"] is None
        else _decode_b64(params["old_state_b64"], max_bytes=cust.MAX_STATE_BYTES)
    )
    new_raw = _decode_b64(params["new_state_b64"], max_bytes=cust.MAX_STATE_BYTES)
    pkg_sha = _check_opt_hex64(params["package_sha256"], "package_sha256")
    dec_sha = _check_opt_hex64(params["decision_sha256"], "decision_sha256")
    reason = params["reason"]
    if reason is not None:
        try:
            c._check_reason(reason)
        except OperatorError as exc:
            raise OperatorError(ERR_RPC_SCHEMA, exc.detail) from exc
    _authorize_scope(binding, "commit_state_transition", params["run_id"], params["peer_id"])
    _remaining(deadline)
    receipt = custodian.commit_state_transition(
        run_id=params["run_id"],
        peer_id=params["peer_id"],
        transition=params["transition"],
        expected_seq=params["expected_seq"],
        expected_record_digest=params["expected_record_digest"],
        request_id=params["request_id"],
        old_state_raw=old_raw,
        new_state_raw=new_raw,
        package_sha256=pkg_sha,
        decision_sha256=dec_sha,
        reason=reason,
        _rpc_guard=rpc_guard,
        _deadline=deadline,
    )
    return {"receipt": receipt}


# Fixed route table; NEVER getattr(Custodian, user_input).
ROUTES: dict[str, Callable[..., dict[str, Any]]] = {
    "read_extended": handle_read_extended,
    "lookup_request": handle_lookup_request,
    "check_enrollment": handle_check_enrollment,
    "get_slot_state": handle_get_slot_state,
    "record_witness_signed": handle_record_witness_signed,
    "commit_state_transition": handle_commit_state_transition,
}


@dataclass(frozen=True)
class CustodianRpcConfig:
    """Default-disabled foreground private mTLS listener config for Custodian C."""

    custodian_dir: Path
    endpoint: str
    expected_generation: int
    server_ca_path: Path
    client_ca_path: Path
    server_cert_path: Path
    server_key_path: Path
    server_ca_sha256: str
    client_ca_sha256: str
    server_spki_sha256: str
    authorized_clients: tuple[ClientRoleBinding, ...]
    enabled: bool = False
    request_timeout_s: float = 5.0
    drain_timeout_s: float = 5.0
    max_concurrent: int = 8
    rate_limit_requests: int = 60
    rate_limit_window_s: float = 10.0
    allow_loopback_test: bool = False
    listener_state_dir: Path | None = None
    clients_file_path: Path | None = None


def _http_status_for_error(code: str) -> int:
    if code == cust.ERR_AUTH:
        return 403
    if code in (cust.ERR_CAS, cust.ERR_CONFLICT):
        return 409
    if code == ERR_RPC_SIZE:
        return 413
    if code == ERR_RPC_ROUTE:
        return 404
    if code == ERR_RPC_TIMEOUT:
        return 408
    if code in (cust.ERR_DISABLED, ERR_RPC_DISABLED, ERR_RPC_UNAVAILABLE):
        return 503
    if code in (ERR_RPC_VERSION, ERR_RPC_SCHEMA, ERR_RPC_PROTOCOL, ERR_RPC_PERMIT, cust.ERR_SCOPE):
        return 400
    return 422


def _format_rpc_response(status: int, body: bytes, *, extra_headers: dict[str, str] | None = None) -> bytes:
    reason = {
        200: "OK",
        400: "Bad Request",
        401: "Unauthorized",
        403: "Forbidden",
        404: "Not Found",
        405: "Method Not Allowed",
        408: "Request Timeout",
        409: "Conflict",
        413: "Payload Too Large",
        422: "Unprocessable Entity",
        429: "Too Many Requests",
        503: "Service Unavailable",
    }.get(status, "Error")
    lines = [
        f"HTTP/1.1 {status} {reason}",
        "Server: ailee-custodian-rpc",
        "Content-Type: application/json",
        f"Content-Length: {len(body)}",
        "Cache-Control: no-store",
        "X-Content-Type-Options: nosniff",
        "Connection: close",
    ]
    if extra_headers:
        for k, v in extra_headers.items():
            lines.append(f"{k}: {v}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + body


class CustodianRpcServer:
    """Default-disabled, non-root, foreground, bounded TLS 1.3 mTLS RPC server.

    Lifecycle state machine:
        STARTING -> RUNNING -> DRAINING -> CLOSED

    Strict lock order (outermost -> innermost; never invert):
        1. listener_state_dir flock (optional in disposable loopback test mode only)
        2. custodian_dir/.rpc-listener.lock flock (single custodian-scoped ownership domain)
        3. custodian_dir directory_lock (per-operation OS lock)
        4. custodian.db SQLite BEGIN IMMEDIATE transaction lock
        5. self._lifecycle_lock / self._lifecycle_cond (leaf lock: NEVER held across
           socket I/O, accept, thread.join, Cond.wait, directory_lock, SQLite, or subprocesses)
    """

    def __init__(self, config: CustodianRpcConfig) -> None:
        c.require_non_root()
        require(config.enabled is True, ERR_RPC_DISABLED, "custodian RPC listener is disabled by default")
        require(type(config.allow_loopback_test) is bool, cust.ERR_SCOPE, "allow_loopback_test must be boolean")
        require(contract.is_strict_int(config.expected_generation, 1, c.MAX_GENERATION), cust.ERR_SCOPE, "invalid expected_generation")
        timeout_s = _check_timeout(config.request_timeout_s, "request_timeout_s")
        require(
            type(config.drain_timeout_s) in (int, float)
            and math.isfinite(float(config.drain_timeout_s))
            and 0.1 <= float(config.drain_timeout_s) <= 30.0,
            cust.ERR_SCOPE, "drain_timeout_s must be in [0.1, 30.0]",
        )
        drain_timeout_s = float(config.drain_timeout_s)
        require(contract.is_strict_int(config.max_concurrent, 1, transport.MAX_CONCURRENT_LIMIT), cust.ERR_SCOPE, "invalid max_concurrent")
        require(contract.is_strict_int(config.rate_limit_requests, 1, 10_000), cust.ERR_SCOPE, "invalid rate_limit_requests")
        require(type(config.rate_limit_window_s) in (int, float) and 0.1 <= float(config.rate_limit_window_s) <= 3600.0,
                cust.ERR_SCOPE, "invalid rate_limit_window_s")
        # Validate endpoint syntax before checking the mandatory production
        # lease path, so invalid endpoints retain the established refusal code.
        _check_custodian_endpoint(
            config.endpoint, allow_loopback_test=config.allow_loopback_test,
            allow_port_zero=config.allow_loopback_test,
        )
        if not config.allow_loopback_test:
            require(
                config.listener_state_dir is not None,
                cust.ERR_SCOPE, "explicit listener_state_dir required in production mode",
            )
        require(
            type(config.authorized_clients) is tuple and 1 <= len(config.authorized_clients) <= _MAX_AUTHORIZED_CLIENTS,
            cust.ERR_SCOPE, "supply 1..64 authorized client bindings",
        )
        bindings: dict[str, ClientRoleBinding] = {}
        for b in config.authorized_clients:
            require(type(b) is ClientRoleBinding, cust.ERR_SCOPE, "ClientRoleBinding required")
            b.validate()
            require(b.spki_sha256 not in bindings, "ERR_OP_CREDENTIAL_REUSE", "duplicate client SPKI binding")
            bindings[b.spki_sha256] = b

        self._lifecycle_lock = threading.Lock()
        self._lifecycle_cond = threading.Condition(self._lifecycle_lock)
        self._state = _STATE_STARTING
        self._lease_owned = False
        self._config_invalidated = False
        self._revoked = False
        self._written_owner_state = False
        self._active_workers: dict[int, tuple[ssl.SSLSocket, threading.Thread | None]] = {}
        # Volatile owner-scoped authority: no token survives restart or drain.
        self._permits: dict[str, _AdmissionPermit] = {}
        self._next_worker_id = 1
        self._serve_loops = 0
        self._serve_thread_ident: int | None = None
        self._stop_event = threading.Event()
        self._lease_ctx = None
        self._custodian_dir_fd: int | None = None
        self._custodian_lease_fd: int | None = None
        self._listen_sock: ssl.SSLSocket | None = None
        self._raw_sock: socket.socket | None = None
        self._owner_epoch = 0
        self._owner_id = ""
        self._listener_config_sha256 = ""
        self._drain_timeout_s = drain_timeout_s
        self._max_concurrent = config.max_concurrent

        material = _load_tls_files(
            side="server",
            endpoint=config.endpoint,
            server_ca_path=config.server_ca_path,
            client_ca_path=config.client_ca_path,
            leaf_cert_path=config.server_cert_path,
            leaf_key_path=config.server_key_path,
            server_ca_sha256=config.server_ca_sha256,
            client_ca_sha256=config.client_ca_sha256,
            server_spki_sha256=config.server_spki_sha256,
            client_spki_sha256=None,
            allow_loopback_test=config.allow_loopback_test,
            allow_port_zero=config.allow_loopback_test,
        )
        reserved_spkis = {material["leaf_spki"], *material["ca_spkis"]}
        for spki in bindings:
            require(spki not in reserved_spkis, "ERR_OP_CREDENTIAL_REUSE", "client SPKI overlaps server or CA key")

        # Snapshot startup file identities and SHA-256 digests for live integrity verification.
        file_snaps: dict[str, tuple[Path, int, bool, tuple[int, ...], str]] = {
            "server_ca": (config.server_ca_path, transport.MAX_CERT_BYTES, False, *_file_snapshot(config.server_ca_path, transport.MAX_CERT_BYTES, secret=False)),
            "client_ca": (config.client_ca_path, transport.MAX_CERT_BYTES, False, *_file_snapshot(config.client_ca_path, transport.MAX_CERT_BYTES, secret=False)),
            "server_cert": (config.server_cert_path, transport.MAX_CERT_BYTES, False, *_file_snapshot(config.server_cert_path, transport.MAX_CERT_BYTES, secret=False)),
            "server_key": (config.server_key_path, transport.MAX_KEY_BYTES, True, *_file_snapshot(config.server_key_path, transport.MAX_KEY_BYTES, secret=True)),
        }
        if config.clients_file_path is not None:
            file_snaps["clients_file"] = (
                config.clients_file_path, _MAX_CLIENTS_FILE_BYTES, True,
                *_file_snapshot(config.clients_file_path, _MAX_CLIENTS_FILE_BYTES, secret=True, code=cust.ERR_SCOPE),
            )

        ctx = _build_ssl_context("server", material)
        custodian = cust.Custodian(config.custodian_dir)
        # Pre-check custodian enabled/generation read-only before claiming leases so
        # misconfigured startups fail cleanly with ERR_DISABLED/ERR_CAS.
        with c.directory_lock(config.custodian_dir, shared=True, timeout=5.0):
            pre_cfg, _ = custodian._load_config()
            require(pre_cfg["enabled"] is True, cust.ERR_DISABLED, "custodian is disabled")
            require(pre_cfg["generation"] == config.expected_generation, cust.ERR_CAS, "custodian generation mismatch")
        lease_ctx = None
        lease_dir_info: os.stat_result | None = None
        marker_snap: tuple[tuple[int, ...], str] | None = None
        cust_dir_fd: int | None = None
        cust_lease_fd: int | None = None
        cust_dir_info: os.stat_result | None = None
        cust_lease_info: os.stat_result | None = None
        raw_sock: socket.socket | None = None
        written_owner = False
        owner_epoch = 0
        owner_id = ""
        try:
            # Lock 1: explicit listener_state_dir lease (mandatory in production mode).
            if config.listener_state_dir is not None:
                c._check_disjoint_paths([config.custodian_dir, config.listener_state_dir], "custodian and listener state")
                lease_ctx = c.directory_lock(config.listener_state_dir, timeout=0)
                lease_ctx.__enter__()
                lease_dir_info = c.check_private_dir(config.listener_state_dir, code="ERR_OP_IDENTITY")
                marker_path = config.listener_state_dir / "managed"
                if marker_path.exists() or marker_path.is_symlink():
                    marker, m_info = c.read_checked_file(marker_path, 64, secret=True, code="ERR_OP_IDENTITY")
                    require(marker == LISTENER_LEASE_MARKER, "ERR_OP_IDENTITY", "unmanaged listener_state_dir")
                else:
                    c.atomic_write_new_mode(marker_path, LISTENER_LEASE_MARKER, 0o600)
                    marker, m_info = c.read_checked_file(marker_path, 64, secret=True, code="ERR_OP_IDENTITY")
                marker_snap = (_stat_identity(m_info), cust.sha256_bytes(marker).hex())

            # Lock 2: single stable custodian-scoped ownership domain (.rpc-listener.lock).
            # Changing caller-selected listener_state_dir cannot create a second owner.
            cust_dir_info = c.check_private_dir(config.custodian_dir, code=cust.ERR_CORRUPT)
            cust_dir_fd = os.open(config.custodian_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            require(os.path.samestat(cust_dir_info, os.fstat(cust_dir_fd)), cust.ERR_CORRUPT, "custodian directory changed")
            cust_lease_fd = os.open(
                cust.LISTENER_LOCK_FILE,
                os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW,
                0o600,
                dir_fd=cust_dir_fd,
            )
            cust_lease_info = os.fstat(cust_lease_fd)
            require(
                stat.S_ISREG(cust_lease_info.st_mode)
                and cust_lease_info.st_uid == os.geteuid()
                and cust_lease_info.st_nlink == 1
                and stat.S_IMODE(cust_lease_info.st_mode) == 0o600,
                cust.ERR_CORRUPT, "unsafe custodian listener lock file",
            )
            import fcntl as _fcntl
            try:
                _fcntl.flock(cust_lease_fd, _fcntl.LOCK_EX | _fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise OperatorError("ERR_OP_BUSY", "custodian already has an active RPC listener") from exc
            require(
                os.path.samestat(
                    cust_lease_info,
                    os.stat(cust.LISTENER_LOCK_FILE, dir_fd=cust_dir_fd, follow_symlinks=False),
                )
                and os.path.samestat(cust_dir_info, c.check_private_dir(config.custodian_dir, code=cust.ERR_CORRUPT)),
                cust.ERR_CORRUPT, "custodian listener lock identity changed",
            )
            os.lseek(cust_lease_fd, 0, os.SEEK_SET)
            lock_bytes = os.read(cust_lease_fd, 128)
            require(lock_bytes in (b"", LISTENER_LEASE_MARKER), cust.ERR_CORRUPT, "corrupt custodian listener lock marker")

            # Lock 3: validate custodian config/generation/verifier/key/DB and bind socket.
            with c.directory_lock(config.custodian_dir, timeout=5.0):
                c_cfg, c_sha = custodian._load_config()
                require(c_cfg["enabled"] is True, cust.ERR_DISABLED, "custodian is disabled")
                require(c_cfg["generation"] == config.expected_generation, cust.ERR_CAS, "custodian generation mismatch")
                c.check_pinned_binary(c_cfg["verifier_bin"], c_cfg["verifier_sha256"], kind="verifier")
                custodian._load_key(c_cfg["custodian_pub_hex"])
                with custodian._db_tx() as db:
                    cust._check_schema(db)
                    cust._load_meta(db, c_cfg["custodian_pub_hex"])

                prev_owner = cust._load_listener_state_locked(config.custodian_dir)
                if lock_bytes == LISTENER_LEASE_MARKER and prev_owner is None:
                    raise OperatorError(cust.ERR_CORRUPT, "missing rpc-listener.json after prior initialization")
                if prev_owner is not None:
                    require(
                        prev_owner["custodian_id"] == c_cfg["custodian_id"]
                        and prev_owner["custodian_pub_hex"] == c_cfg["custodian_pub_hex"],
                        cust.ERR_CORRUPT, "existing rpc-listener.json disagrees with custodian identity",
                    )
                    owner_epoch = int(prev_owner["owner_epoch"]) + 1
                else:
                    owner_epoch = 1
                owner_id = secrets.token_hex(32)

                try:
                    raw_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    raw_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    raw_sock.bind((material["host"], material["port"]))
                    raw_sock.listen(min(config.max_concurrent * 2, 64))
                except OSError as exc:
                    raise OperatorError("ERR_OP_ENDPOINT", "custodian RPC bind failed") from exc

                bound_addr = raw_sock.getsockname()
                bound_endpoint = f"https://{material['host']}:{bound_addr[1]}"
                canonical_listener_cfg = {
                    "version": RPC_VERSION,
                    "endpoint": config.endpoint,
                    "bound_endpoint": bound_endpoint,
                    "expected_generation": config.expected_generation,
                    "custodian_config_sha256": c_sha,
                    "server_ca_sha256": config.server_ca_sha256,
                    "client_ca_sha256": config.client_ca_sha256,
                    "server_spki_sha256": config.server_spki_sha256,
                    "tls_file_sha256s": {k: v[4] for k, v in sorted(file_snaps.items())},
                    "authorized_clients": [
                        {
                            "client_id": b.client_id,
                            "role": b.role,
                            "spki_sha256": b.spki_sha256,
                            "run_id": b.run_id,
                            "peer_ids": sorted(b.peer_ids),
                        }
                        for b in sorted(bindings.values(), key=lambda x: x.spki_sha256)
                    ],
                    "allow_loopback_test": config.allow_loopback_test,
                    "listener_state_dir": (
                        str(config.listener_state_dir.resolve(strict=False))
                        if config.listener_state_dir is not None else None
                    ),
                }
                listener_cfg_sha = cust.sha256_bytes(cust._canon(canonical_listener_cfg)).hex()
                owner_doc = cust._validate_listener_state_doc({
                    "version": cust.LISTENER_STATE_VERSION,
                    "custodian_id": c_cfg["custodian_id"],
                    "custodian_pub_hex": c_cfg["custodian_pub_hex"],
                    "active": True,
                    "owner_epoch": owner_epoch,
                    "owner_id": owner_id,
                    "config_sha256": c_sha,
                    "config_generation": c_cfg["generation"],
                    "endpoint": bound_endpoint,
                    "listener_config_sha256": listener_cfg_sha,
                })
                c.atomic_replace_private(config.custodian_dir / cust.LISTENER_STATE_FILE, cust._canon(owner_doc))
                written_owner = True
                if lock_bytes == b"":
                    os.lseek(cust_lease_fd, 0, os.SEEK_SET)
                    mv = memoryview(LISTENER_LEASE_MARKER)
                    written = 0
                    while written < len(mv):
                        n = os.write(cust_lease_fd, mv[written:])
                        require(n > 0, cust.ERR_CORRUPT, "failed writing custodian listener lock marker")
                        written += n
                    os.fsync(cust_lease_fd)
                    c.sync_directory(config.custodian_dir)

            listen_sock = ctx.wrap_socket(raw_sock, server_side=True, do_handshake_on_connect=False)
        except BaseException:
            if written_owner:
                try:
                    with c.directory_lock(config.custodian_dir, timeout=2.0):
                        cur = cust._load_listener_state_locked(config.custodian_dir)
                        if cur is not None and cur["owner_epoch"] == owner_epoch and cur["owner_id"] == owner_id and cur["active"] is True:
                            c.atomic_replace_private(
                                config.custodian_dir / cust.LISTENER_STATE_FILE,
                                cust._canon({**cur, "active": False}),
                            )
                except BaseException:
                    pass
            if raw_sock is not None:
                self._safe_close(raw_sock)
            if cust_lease_fd is not None:
                try:
                    os.close(cust_lease_fd)
                except OSError:
                    pass
            if cust_dir_fd is not None:
                try:
                    os.close(cust_dir_fd)
                except OSError:
                    pass
            if lease_ctx is not None:
                lease_ctx.__exit__(None, None, None)
            with self._lifecycle_lock:
                self._state = _STATE_CLOSED
                self._lease_owned = False
            raise

        self.config = config
        self._custodian = custodian
        self._custodian_config_sha256 = c_sha
        self._bindings = MappingProxyType(bindings)
        self._file_snaps = file_snaps
        self._cust_dir_info = cust_dir_info
        self._cust_lease_info = cust_lease_info
        self._lease_dir_info = lease_dir_info
        self._marker_snap = marker_snap
        self._client_ca_cert = material["client_ca_cert"]
        self._host = material["host"]
        self._request_timeout_s = timeout_s
        self._rate_limiter = transport._SlidingRateLimiter(config.rate_limit_requests, float(config.rate_limit_window_s))
        self._auth_fail_limiter = transport._SlidingRateLimiter(max(config.rate_limit_requests, 10), float(config.rate_limit_window_s))
        self._lease_ctx = lease_ctx
        self._custodian_dir_fd = cust_dir_fd
        self._custodian_lease_fd = cust_lease_fd
        self._ssl_ctx = ctx
        self._raw_sock = raw_sock
        self._listen_sock = listen_sock
        self.server_address = bound_addr
        self._expected_host_header = f"{self._host}:{self.server_address[1]}"
        self.socket = listen_sock
        self._owner_epoch = owner_epoch
        self._owner_id = owner_id
        self._listener_config_sha256 = listener_cfg_sha
        self._written_owner_state = True
        self._rpc_guard = cust.RpcGuard(
            expected_generation=config.expected_generation,
            config_sha256=c_sha,
            owner_epoch=owner_epoch,
            owner_id=owner_id,
            listener_config_sha256=listener_cfg_sha,
            is_live=self._is_live,
            verify_integrity=self._verify_listener_integrity,
            on_revoke=self._invalidate,
        )
        with self._lifecycle_lock:
            self._state = _STATE_RUNNING
            self._lease_owned = True

    @property
    def state(self) -> str:
        with self._lifecycle_lock:
            return self._state

    @property
    def owner_epoch(self) -> int:
        return self._owner_epoch

    @property
    def active_worker_count(self) -> int:
        with self._lifecycle_lock:
            return len(self._active_workers)

    @property
    def lease_owned(self) -> bool:
        with self._lifecycle_lock:
            return self._lease_owned

    def _invalidate(self) -> None:
        with self._lifecycle_lock:
            self._config_invalidated = True
            self._permits.clear()

    def _is_live(self) -> bool:
        with self._lifecycle_lock:
            return (
                self._state == _STATE_RUNNING
                and self._lease_owned
                and not self._config_invalidated
                and not self._stop_event.is_set()
            )

    def _verify_listener_integrity(self) -> None:
        """Confirm TLS files, client bindings file, lease marker, and dir inodes are unchanged."""
        try:
            cur_dir = c.check_private_dir(self.config.custodian_dir, code=cust.ERR_CORRUPT)
            require(
                self._cust_dir_info is not None and os.path.samestat(self._cust_dir_info, cur_dir),
                ERR_RPC_UNAVAILABLE, "custodian directory inode changed",
            )
            with self._lifecycle_lock:
                dir_fd = self._custodian_dir_fd
                lease_info = self._cust_lease_info
                lease_owned = self._lease_owned
            require(lease_owned and dir_fd is not None and lease_info is not None, ERR_RPC_UNAVAILABLE, "listener lease lost")
            cur_lock = os.stat(cust.LISTENER_LOCK_FILE, dir_fd=dir_fd, follow_symlinks=False)
            require(os.path.samestat(lease_info, cur_lock), ERR_RPC_UNAVAILABLE, "listener lock file replaced")
            if self.config.listener_state_dir is not None:
                cur_ldir = c.check_private_dir(self.config.listener_state_dir, code="ERR_OP_IDENTITY")
                require(
                    self._lease_dir_info is not None and os.path.samestat(self._lease_dir_info, cur_ldir),
                    ERR_RPC_UNAVAILABLE, "listener_state_dir inode changed",
                )
                marker_raw, m_info = c.read_checked_file(
                    self.config.listener_state_dir / "managed", 64, secret=True, code="ERR_OP_IDENTITY"
                )
                cur_m_snap = (_stat_identity(m_info), cust.sha256_bytes(marker_raw).hex())
                require(cur_m_snap == self._marker_snap and marker_raw == LISTENER_LEASE_MARKER, ERR_RPC_UNAVAILABLE, "listener lease marker changed")
            for label, (path, limit, secret, expected_stat, expected_sha) in self._file_snaps.items():
                cur_snap = _file_snapshot(path, limit, secret=secret, code=cust.ERR_CAS)
                require(cur_snap == (expected_stat, expected_sha), cust.ERR_CAS, f"listener {label} changed underneath running server")
        except OperatorError:
            self._invalidate()
            raise
        except OSError as exc:
            self._invalidate()
            raise OperatorError(ERR_RPC_UNAVAILABLE, "listener integrity check failed") from exc

    def _prune_permits_locked(self, now: float) -> None:
        for token in [token for token, entry in self._permits.items() if entry.expires_at <= now]:
            del self._permits[token]

    def _issue_permit(
        self, binding: ClientRoleBinding, params: dict[str, Any], deadline: float,
    ) -> dict[str, Any]:
        require(type(params) is dict and params.keys() == _PERMIT_REQUEST_FIELDS, ERR_RPC_SCHEMA, "invalid permit request fields")
        claims = {k: params[k] for k in _PERMIT_BINDING_FIELDS}
        _validate_permit_binding(claims)
        _authorize_scope(binding, claims["mutation_op"], claims["run_id"], claims["peer_id"])
        require(cust._is_hex64_nz(params["challenge"]), ERR_RPC_SCHEMA, "invalid permit challenge")
        require(contract.is_strict_int(params["ttl_ms"], MIN_PERMIT_TTL_MS, MAX_PERMIT_TTL_MS), ERR_RPC_SCHEMA, "invalid permit TTL")
        # Follow documented directory->lifecycle lock order; issue only under
        # the currently live, integrity-checked custodian owner/config.
        with c.directory_lock(self.config.custodian_dir, deadline=deadline, timeout_code=ERR_RPC_TIMEOUT):
            cfg, cfg_sha = self._custodian._load_config()
            self._custodian._check_rpc_guard(cfg, cfg_sha, self._rpc_guard)
            with self._lifecycle_lock:
                require(self._state == _STATE_RUNNING and self._lease_owned
                        and not self._config_invalidated and not self._stop_event.is_set(),
                        ERR_RPC_UNAVAILABLE, "listener not admitting permits")
                now = time.monotonic()
                self._prune_permits_locked(now)
                ttl_ms = min(params["ttl_ms"], MAX_PERMIT_TTL_MS, int((deadline - now) * 1000))
                require(ttl_ms >= MIN_PERMIT_TTL_MS, ERR_RPC_TIMEOUT, "permit issue deadline")
                require(len(self._permits) < MAX_LIVE_PERMITS
                        and sum(entry.client_spki == binding.spki_sha256 for entry in self._permits.values()) < MAX_PERMITS_PER_CLIENT,
                        ERR_RPC_UNAVAILABLE, "admission permit capacity exhausted")
                token = secrets.token_hex(32)
                require(token not in self._permits, ERR_RPC_UNAVAILABLE, "admission token collision")
                self._permits[token] = _AdmissionPermit(
                    binding.spki_sha256, self._owner_epoch, cust._canon(claims), now + ttl_ms / 1000
                )
                return {**params, "ttl_ms": ttl_ms, "permit_id": token, "owner_epoch": self._owner_epoch}

    def _claim_permit(
        self, binding: ClientRoleBinding, op: str, params: dict[str, Any], token: Any, deadline: float,
    ) -> float:
        require(cust._is_hex64_nz(token), ERR_RPC_PERMIT, "missing admission permit")
        claims = _mutation_binding(op, params)
        _authorize_scope(binding, op, claims["run_id"], claims["peer_id"])
        with self._lifecycle_lock:
            require(self._state == _STATE_RUNNING and self._lease_owned
                    and not self._config_invalidated and not self._stop_event.is_set(),
                    ERR_RPC_UNAVAILABLE, "listener not admitting mutations")
            now = time.monotonic()
            entry = self._permits.get(token)
            if entry is not None and entry.expires_at <= now:
                self._permits.pop(token, None)
                raise OperatorError(ERR_RPC_TIMEOUT, "admission permit expired")
            self._prune_permits_locked(now)
            require(entry is not None and entry.client_spki == binding.spki_sha256
                    and entry.owner_epoch == self._owner_epoch
                    and entry.binding_bytes == cust._canon(claims),
                    ERR_RPC_PERMIT, "unknown, spent, foreign or mismatched admission permit")
            admission_deadline = min(deadline, entry.expires_at)
            require(now < admission_deadline, ERR_RPC_TIMEOUT, "admission deadline expired")
            # One shot even if the handler rejects or crashes. Journal
            # idempotency remains independently bound to the logical request.
            del self._permits[token]
        return admission_deadline

    def request_stop(self) -> None:
        """Lock-free, signal-safe stop trigger for foreground CLI handlers."""
        self._stop_event.set()

    def serve_forever(self, poll_interval: float = 0.2) -> None:
        with self._lifecycle_lock:
            if self._state != _STATE_RUNNING or self._config_invalidated or self._stop_event.is_set():
                return
            listen_sock = self._listen_sock
            if listen_sock is None:
                return
            self._serve_loops += 1
            self._serve_thread_ident = threading.get_ident()
        try:
            listen_sock.settimeout(poll_interval)
            while not self._stop_event.is_set():
                try:
                    conn, _ = listen_sock.accept()
                except TimeoutError:
                    continue
                except OSError:
                    if self._stop_event.is_set() or not self._is_live():
                        break
                    continue
                self._dispatch(conn)
        finally:
            with self._lifecycle_lock:
                self._serve_loops -= 1
                if self._serve_loops == 0:
                    self._serve_thread_ident = None
                    # A draining owner has detached the listener from future
                    # accepts. Its serving thread owns the final close, after
                    # the outstanding accept has returned.
                    if self._listen_sock is None:
                        self._safe_close(listen_sock)
                self._lifecycle_cond.notify_all()

    def _revoke_on_disk(self, drain_deadline: float) -> bool:
        with self._lifecycle_lock:
            if self._revoked:
                return True
            written = self._written_owner_state
        if not written:
            with self._lifecycle_lock:
                self._revoked = True
            return True
        try:
            with c.directory_lock(self.config.custodian_dir, deadline=drain_deadline, timeout_code="ERR_OP_BUSY"):
                cur = cust._load_listener_state_locked(self.config.custodian_dir)
                if cur is not None and cur["owner_epoch"] == self._owner_epoch and cur["owner_id"] == self._owner_id:
                    if cur["active"] is True:
                        revoked_doc = {**cur, "active": False}
                        c.atomic_replace_private(self.config.custodian_dir / cust.LISTENER_STATE_FILE, cust._canon(revoked_doc))
                with self._lifecycle_lock:
                    self._revoked = True
                return True
        except OperatorError:
            return False

    def _interrupt_conn_locked(self, conn: socket.socket) -> None:
        # Interrupt the kernel's I/O without SSLSocket.shutdown(), which
        # clears _sslobj, or close(), which may recycle the fd while another
        # thread is inside OpenSSL/poll (notably on macOS). The I/O owner
        # closes under the lifecycle lock after it leaves that operation.
        try:
            socket.socket.shutdown(conn, socket.SHUT_RDWR)
        except OSError:
            pass

    def _drain_and_maybe_close(self, *, release_leases: bool) -> None:
        drain_deadline = time.monotonic() + self._drain_timeout_s
        caller_ident = threading.get_ident()
        with self._lifecycle_lock:
            if self._state == _STATE_CLOSED:
                return
            if self._state in (_STATE_STARTING, _STATE_RUNNING):
                self._state = _STATE_DRAINING
            self._stop_event.set()
            self._permits.clear()
            listen_sock = self._listen_sock
            self._listen_sock = None
            if listen_sock is not None:
                if self._serve_loops:
                    self._interrupt_conn_locked(listen_sock)
                else:
                    self._safe_close(listen_sock)
            # Interrupt while serialized with each worker's final close.
            # Do not touch SSL state or close a descriptor owned by I/O.
            for conn, _ in self._active_workers.values():
                self._interrupt_conn_locked(conn)

        self._revoke_on_disk(drain_deadline)

        release_cust_lease_fd: int | None = None
        release_cust_dir_fd: int | None = None
        release_lease_ctx = None
        with self._lifecycle_lock:
            while True:
                serve_done = self._serve_loops == 0 or self._serve_thread_ident == caller_ident
                if not self._active_workers and serve_done:
                    break
                left = drain_deadline - time.monotonic()
                if left <= 0.0:
                    break
                self._lifecycle_cond.wait(timeout=left)

            serve_done = self._serve_loops == 0 or self._serve_thread_ident == caller_ident
            drained = (not self._active_workers) and serve_done
            revoked = self._revoked
            if not drained or not revoked:
                # Stay fenced in DRAINING and retain exclusive leases!
                raise OperatorError("ERR_OP_BUSY", "listener drain or revocation timed out; lease retained and fenced")
            if release_leases and self._state != _STATE_CLOSED:
                self._state = _STATE_CLOSED
                self._lease_owned = False
                release_cust_lease_fd = self._custodian_lease_fd
                release_cust_dir_fd = self._custodian_dir_fd
                release_lease_ctx = self._lease_ctx
                self._custodian_lease_fd = None
                self._custodian_dir_fd = None
                self._lease_ctx = None
                self._lifecycle_cond.notify_all()

        if release_cust_lease_fd is not None:
            try:
                os.close(release_cust_lease_fd)
            except OSError:
                pass
        if release_cust_dir_fd is not None:
            try:
                os.close(release_cust_dir_fd)
            except OSError:
                pass
        if release_lease_ctx is not None:
            release_lease_ctx.__exit__(None, None, None)

    def shutdown(self) -> None:
        self._drain_and_maybe_close(release_leases=False)

    def server_close(self) -> None:
        self._drain_and_maybe_close(release_leases=True)

    def _safe_close(self, conn: socket.socket) -> None:
        try:
            conn.close()
        except OSError:
            pass

    def _dispatch(self, conn: ssl.SSLSocket) -> None:
        with self._lifecycle_lock:
            if (
                self._state != _STATE_RUNNING
                or not self._lease_owned
                or self._config_invalidated
                or self._stop_event.is_set()
                or len(self._active_workers) >= self._max_concurrent
            ):
                reject = True
                worker_id = -1
            else:
                reject = False
                worker_id = self._next_worker_id
                self._next_worker_id += 1
                thread = threading.Thread(target=self._handle_connection, args=(conn, worker_id), daemon=True)
                self._active_workers[worker_id] = (conn, thread)
        if reject:
            self._safe_close(conn)
            return
        try:
            thread.start()
        except BaseException:
            with self._lifecycle_lock:
                self._safe_close(conn)
                self._active_workers.pop(worker_id, None)
                self._lifecycle_cond.notify_all()

    def _send_error(
        self,
        conn: ssl.SSLSocket,
        deadline: float,
        status: int,
        code: str,
        op: str | None = None,
        *,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        with self._lifecycle_lock:
            stopping = self._state in (_STATE_DRAINING, _STATE_CLOSED) or self._stop_event.is_set()
        if stopping or time.monotonic() >= deadline:
            return
        body = cust._canon({"error": code, "ok": False, "op": op, "version": RPC_VERSION})
        transport._send_all_deadline(conn, _format_rpc_response(status, body, extra_headers=extra_headers), deadline)

    def _handle_connection(self, conn: ssl.SSLSocket, worker_id: int) -> None:
        deadline = time.monotonic() + self._request_timeout_s
        op: str | None = None
        try:
            if not self._is_live():
                return
            conn.settimeout(_remaining(deadline))
            conn.do_handshake()
            if not self._is_live() or conn.version() != "TLSv1.3":
                return
            try:
                client_spki = _validate_peer_cert_der(
                    conn.getpeercert(binary_form=True),
                    self._client_ca_cert,
                    role="client",
                    err_code=cust.ERR_AUTH,
                )
            except OperatorError:
                self._send_error(conn, deadline, 403, cust.ERR_AUTH)
                return

            binding = self._bindings.get(client_spki)
            if binding is None:
                allowed, retry_after = self._auth_fail_limiter.allow(f"spki:{client_spki}")
                if not allowed:
                    self._send_error(conn, deadline, 429, ERR_RPC_UNAVAILABLE, extra_headers={"Retry-After": str(retry_after)})
                    return
                self._send_error(conn, deadline, 403, cust.ERR_AUTH)
                return

            allowed, retry_after = self._rate_limiter.allow(client_spki)
            if not allowed:
                self._send_error(conn, deadline, 429, ERR_RPC_UNAVAILABLE, extra_headers={"Retry-After": str(retry_after)})
                return

            reader = transport._DeadlineSocketReader(conn, deadline)
            req_line = reader.read_crlf_line(transport.MAX_REQUEST_LINE_BYTES, too_long_code=ERR_RPC_PROTOCOL)
            if req_line is transport._EOF_MARKER or req_line == b"":
                return
            parts = req_line.split(b" ")
            if len(parts) != 3 or not all(parts) or parts[2] != b"HTTP/1.1":
                self._send_error(conn, deadline, 400, ERR_RPC_PROTOCOL)
                return
            try:
                method = parts[0].decode("ascii")
                path = parts[1].decode("ascii")
            except UnicodeDecodeError:
                self._send_error(conn, deadline, 400, ERR_RPC_PROTOCOL)
                return
            headers = transport._parse_headers_bounded(reader, error_code=ERR_RPC_PROTOCOL)
            if method != "POST":
                self._send_error(conn, deadline, 405, ERR_RPC_ROUTE, extra_headers={"Allow": "POST"})
                return
            if len(headers.get("host", [])) != 1 or headers["host"][0] != self._expected_host_header:
                self._send_error(conn, deadline, 400, ERR_RPC_PROTOCOL)
                return
            if "transfer-encoding" in headers:
                self._send_error(conn, deadline, 400, ERR_RPC_PROTOCOL)
                return
            if any(ch in path for ch in ("?", "#", "\\", "%")) or ".." in path or not path.startswith(RPC_PREFIX):
                self._send_error(conn, deadline, 404, ERR_RPC_ROUTE)
                return
            candidate_op = path[len(RPC_PREFIX):]
            handler = ROUTES.get(candidate_op)
            if handler is None and candidate_op != "issue_permit":
                self._send_error(conn, deadline, 404, ERR_RPC_ROUTE)
                return
            op = candidate_op
            if op not in _ROLE_OPS[binding.role]:
                self._send_error(conn, deadline, 403, cust.ERR_AUTH, op=op)
                return
            ct_headers = headers.get("content-type", [])
            if len(ct_headers) != 1 or ct_headers[0] != "application/json":
                self._send_error(conn, deadline, 400, ERR_RPC_PROTOCOL, op=op)
                return
            req_len = _parse_content_length(headers.get("content-length", []), code=ERR_RPC_PROTOCOL)
            if req_len < 1 or req_len > MAX_REQ_BYTES[op]:
                self._send_error(conn, deadline, 413, ERR_RPC_SIZE, op=op)
                return

            body = reader.read_exact(req_len, max_bytes=MAX_REQ_BYTES[op])
            envelope = _parse_canonical_json(body, max_bytes=MAX_REQ_BYTES[op], code=ERR_RPC_SCHEMA)
            required_fields = _REQ_ENVELOPE_KEYS | ({"permit_id"} if op in _MUTATION_OPS else set())
            if envelope.keys() != required_fields:
                self._send_error(conn, deadline, 400, ERR_RPC_SCHEMA, op=op)
                return
            if envelope["version"] != RPC_VERSION:
                self._send_error(conn, deadline, 400, ERR_RPC_VERSION, op=op)
                return
            if envelope["op"] != op or type(envelope["params"]) is not dict:
                self._send_error(conn, deadline, 400, ERR_RPC_SCHEMA, op=op)
                return

            require(self._is_live(), ERR_RPC_UNAVAILABLE, "listener is no longer running")
            _remaining(deadline)
            if op == "issue_permit":
                result = self._issue_permit(binding, envelope["params"], deadline)
            else:
                assert handler is not None
                # A mutation may be claimed while still fresh but wait behind
                # C's lock/replay. Its server-local expiry is passed to the
                # existing transaction admission guard, which checks again.
                admission_deadline = (
                    self._claim_permit(binding, op, envelope["params"], envelope["permit_id"], deadline)
                    if op in _MUTATION_OPS else deadline
                )
                result = handler(self._custodian, binding, envelope["params"], self._rpc_guard, admission_deadline)
            resp_body = cust._canon({"ok": True, "op": op, "result": result, "version": RPC_VERSION})
            require(len(resp_body) <= MAX_RESP_BYTES[op], ERR_RPC_SIZE, "response exceeds byte bound")
            _remaining(deadline)
            require(self._is_live(), ERR_RPC_UNAVAILABLE, "listener revoked before response release")
            transport._send_all_deadline(conn, _format_rpc_response(200, resp_body), deadline)
        except transport._HttpParseError as exc:
            try:
                self._send_error(conn, deadline, exc.status, ERR_RPC_PROTOCOL, op=op)
            except (OSError, ssl.SSLError, OperatorError):
                pass
        except OperatorError as exc:
            try:
                self._send_error(conn, deadline, _http_status_for_error(exc.code), exc.code, op=op)
            except (OSError, ssl.SSLError, OperatorError):
                pass
        except (TimeoutError, ssl.SSLError, OSError):
            pass
        except Exception:
            try:
                self._send_error(conn, deadline, 503, ERR_RPC_UNAVAILABLE, op=op)
            except (OSError, ssl.SSLError, OperatorError):
                pass
        finally:
            with self._lifecycle_lock:
                self._safe_close(conn)
                self._active_workers.pop(worker_id, None)
                self._lifecycle_cond.notify_all()


def _load_clients_file(path: Path) -> tuple[ClientRoleBinding, ...]:
    raw, _ = c.read_checked_file(path, _MAX_CLIENTS_FILE_BYTES, secret=True, code=cust.ERR_SCOPE)
    doc = c.parse_strict_json(raw, max_bytes=_MAX_CLIENTS_FILE_BYTES, code=cust.ERR_SCOPE)
    require(doc.keys() == _CLIENTS_FILE_KEYS and doc["version"] == RPC_VERSION, cust.ERR_SCOPE, "invalid clients file")
    entries = doc["clients"]
    require(type(entries) is list and 1 <= len(entries) <= _MAX_AUTHORIZED_CLIENTS, cust.ERR_SCOPE, "invalid clients list")
    out: list[ClientRoleBinding] = []
    for item in entries:
        require(type(item) is dict and item.keys() == _CLIENT_BINDING_KEYS, cust.ERR_SCOPE, "invalid client binding entry")
        pids = item["peer_ids"]
        require(type(pids) is list and all(type(p) is str for p in pids) and len(pids) == len(set(pids)),
                cust.ERR_SCOPE, "invalid client peer_ids")
        b = ClientRoleBinding(
            client_id=item["client_id"],
            role=item["role"],
            spki_sha256=item["spki_sha256"],
            run_id=item["run_id"],
            peer_ids=frozenset(pids),
        )
        b.validate()
        out.append(b)
    return tuple(out)


def _cli(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python3 -m pilots.network.custodian_transport", description=__doc__, allow_abbrev=False)
    sub = parser.add_subparsers(dest="command", required=True)
    p_srv = sub.add_parser("serve", allow_abbrev=False)
    p_srv.add_argument("--custodian-dir", type=Path, required=True)
    p_srv.add_argument("--endpoint", required=True)
    p_srv.add_argument("--expected-generation", type=int, required=True)
    p_srv.add_argument("--server-ca", type=Path, required=True)
    p_srv.add_argument("--client-ca", type=Path, required=True)
    p_srv.add_argument("--server-cert", type=Path, required=True)
    p_srv.add_argument("--server-key", type=Path, required=True)
    p_srv.add_argument("--server-ca-sha256", required=True)
    p_srv.add_argument("--client-ca-sha256", required=True)
    p_srv.add_argument("--server-spki-sha256", required=True)
    p_srv.add_argument("--clients-file", type=Path, required=True)
    p_srv.add_argument("--listener-state-dir", type=Path, required=True)
    p_srv.add_argument("--request-timeout-s", type=float, default=5.0)
    p_srv.add_argument("--max-concurrent", type=int, default=8)
    p_srv.add_argument("--enable-rpc", action="store_true")
    p_srv.add_argument("--allow-loopback-test", action="store_true")

    args = parser.parse_args(argv)
    try:
        c.require_non_root()
        require(args.enable_rpc is True, ERR_RPC_DISABLED, "explicit --enable-rpc is required")
        clients = _load_clients_file(args.clients_file)
        srv = CustodianRpcServer(CustodianRpcConfig(
            custodian_dir=args.custodian_dir,
            endpoint=args.endpoint,
            enabled=True,
            expected_generation=args.expected_generation,
            server_ca_path=args.server_ca,
            client_ca_path=args.client_ca,
            server_cert_path=args.server_cert,
            server_key_path=args.server_key,
            server_ca_sha256=args.server_ca_sha256,
            client_ca_sha256=args.client_ca_sha256,
            server_spki_sha256=args.server_spki_sha256,
            authorized_clients=clients,
            request_timeout_s=args.request_timeout_s,
            max_concurrent=args.max_concurrent,
            allow_loopback_test=args.allow_loopback_test,
            listener_state_dir=args.listener_state_dir,
            clients_file_path=args.clients_file,
        ))
    except OperatorError as exc:
        print(json.dumps({
            "error": exc.code,
            "detail": exc.detail,
            "rpc_version": RPC_VERSION,
            "cross_host_custody": "blocked_48e2",
        }, sort_keys=True), file=sys.stderr)
        return 1

    def _stop(_signum: int, _frame: Any) -> None:
        srv.request_stop()

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)
    try:
        print(json.dumps({
            "serving": True,
            "rpc_version": RPC_VERSION,
            "host": srv._host,
            "port": srv.server_address[1],
            "tls": "1.3-mtls",
            "loopback_test_mode": args.allow_loopback_test,
            "custody_independence_proven": False,
            "cross_host_custody": "blocked_48e2",
        }, sort_keys=True), flush=True)
        srv.serve_forever()
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(_cli())
