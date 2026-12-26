"""Phase 48E.1 private mTLS 1.3 RPC transport for the 48D continuity custodian.

Versioned independently (`ailee-custodian-rpc/1`). Existing signed artifact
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
import os
import re
import signal
import socket
import ssl
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from ipaddress import IPv4Address
from pathlib import Path
from typing import Any, Callable

from cryptography import x509

from pilots.interchange import contract, transport
from pilots.network import components as c, custodian as cust
from pilots.network.components import OperatorError, require

RPC_VERSION = "ailee-custodian-rpc/1"
RPC_PREFIX = "/custodian/v1/rpc/"
LISTENER_LEASE_MARKER = b"ailee-custodian-rpc-lease/1\n"

# Error codes
ERR_RPC_DISABLED = "ERR_CUSTODY_RPC_DISABLED"
ERR_RPC_VERSION = "ERR_CUSTODY_RPC_VERSION"
ERR_RPC_ROUTE = "ERR_CUSTODY_RPC_ROUTE"
ERR_RPC_SCHEMA = "ERR_CUSTODY_RPC_SCHEMA"
ERR_RPC_SIZE = "ERR_CUSTODY_RPC_SIZE"
ERR_RPC_PROTOCOL = "ERR_CUSTODY_RPC_PROTOCOL"
ERR_RPC_TIMEOUT = "ERR_CUSTODY_RPC_TIMEOUT"
ERR_RPC_UNAVAILABLE = "ERR_CUSTODY_RPC_UNAVAILABLE"
ERR_TLS = "ERR_CUSTODY_TRANSPORT_TLS"

_STATE_TRANSITIONS = frozenset((
    "reserve_attempt", "intent", "commit_complete", "state_sync", "disable", "reenable",
))
_ALLOWED_ROLES = frozenset(("witness", "relying"))
_ROLE_OPS = {
    "witness": frozenset(("read_extended", "lookup_request", "record_witness_signed")),
    "relying": frozenset((
        "read_extended", "lookup_request", "check_enrollment",
        "get_slot_state", "commit_state_transition",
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
    "read_extended": 2_048,
    "lookup_request": 2_048,
    "check_enrollment": cust.MAX_ENROLLMENT_BYTES + 2_048,
    "get_slot_state": 1_024,
    "record_witness_signed": _b64_len(contract.MAX_WITNESS_BYTES) + _b64_len(contract.MAX_BUNDLE_BYTES) + 2_048,
    "commit_state_transition": 2 * _b64_len(cust.MAX_STATE_BYTES) + 4_096,
}
MAX_RESP_BYTES: dict[str, int] = {
    "read_extended": cust.MAX_EXTENDED_READ_BYTES + 1_024,
    "lookup_request": cust.MAX_LOOKUP_BYTES + 1_024,
    "check_enrollment": 2_048,
    "get_slot_state": _b64_len(contract.MAX_WITNESS_BYTES) + _b64_len(cust.MAX_STATE_BYTES) + 2_048,
    "record_witness_signed": cust.MAX_RECEIPT_BYTES + 1_024,
    "commit_state_transition": cust.MAX_RECEIPT_BYTES + 1_024,
}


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
        if status_line is transport._EOF_MARKER or status_line == b"":
            raise OperatorError(ERR_RPC_PROTOCOL, "empty RPC response")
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
    cl_headers = headers.get("content-length", [])
    require(len(cl_headers) == 1 and _DIGITS_RE.fullmatch(cl_headers[0]) is not None, ERR_RPC_PROTOCOL, "missing Content-Length")
    expected_len = int(cl_headers[0])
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

    def _call(self, op: str, params: dict[str, Any]) -> dict[str, Any]:
        require(op in MAX_REQ_BYTES, ERR_RPC_ROUTE, "disallowed RPC operation")
        material = self.config.validate()
        host, port = material["host"], material["port"]
        payload = cust._canon({"version": RPC_VERSION, "op": op, "params": params})
        require(len(payload) <= MAX_REQ_BYTES[op], ERR_RPC_SIZE, "RPC request exceeds per-operation cap")
        ctx = _build_ssl_context("client", material)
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
            connect_deadline = time.monotonic() + float(self.config.connect_timeout_s)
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

            rpc_deadline = time.monotonic() + float(self.config.read_timeout_s)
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

    def fresh_read_extended(
        self,
        *,
        run_id: str,
        peer_id: str,
        challenge: str,
        from_seq: int,
        from_record_digest: str,
        max_steps: int = cust.MAX_PROOF_STEP,
    ) -> dict[str, Any]:
        result = self._call("read_extended", {
            "run_id": run_id,
            "peer_id": peer_id,
            "challenge": challenge,
            "from_seq": from_seq,
            "from_record_digest": from_record_digest,
            "max_steps": max_steps,
        })
        require(result.keys() == {"response"} and type(result["response"]) is dict, ERR_RPC_PROTOCOL, "invalid read_extended result")
        return result["response"]

    def lookup_request(
        self,
        *,
        run_id: str,
        peer_id: str,
        request_id: str,
        challenge: str,
    ) -> dict[str, Any]:
        result = self._call("lookup_request", {
            "run_id": run_id,
            "peer_id": peer_id,
            "request_id": request_id,
            "challenge": challenge,
        })
        require(result.keys() == {"response"} and type(result["response"]) is dict, ERR_RPC_PROTOCOL, "invalid lookup_request result")
        return result["response"]

    def check_enrollment(self, *, run_id: str, inventory: dict[str, Any]) -> str:
        result = self._call("check_enrollment", {"run_id": run_id, "inventory": inventory})
        require(result.keys() == {"enrollment_digest"}, ERR_RPC_PROTOCOL, "invalid check_enrollment result")
        return cust._check_hex64(result["enrollment_digest"], "enrollment_digest")

    def get_slot_state(self, *, run_id: str, peer_id: str) -> tuple[bytes, bytes | None, int, str]:
        result = self._call("get_slot_state", {"run_id": run_id, "peer_id": peer_id})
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
    ) -> dict[str, Any]:
        require(type(witness_envelope) is bytes and 1 <= len(witness_envelope) <= contract.MAX_WITNESS_BYTES, cust.ERR_SCOPE, "invalid witness_envelope")
        require(type(bundle_raw) is bytes and 1 <= len(bundle_raw) <= contract.MAX_BUNDLE_BYTES, cust.ERR_SCOPE, "invalid bundle_raw")
        result = self._call("record_witness_signed", {
            "run_id": run_id,
            "peer_id": peer_id,
            "witness_envelope_b64": _encode_b64(witness_envelope),
            "bundle_b64": _encode_b64(bundle_raw),
            "expected_seq": expected_seq,
            "expected_record_digest": expected_record_digest,
            "request_id": request_id,
        })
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
    ) -> dict[str, Any]:
        if old_state_raw is not None:
            require(type(old_state_raw) is bytes and 1 <= len(old_state_raw) <= cust.MAX_STATE_BYTES, cust.ERR_QUOTA, "invalid old_state_raw")
        require(type(new_state_raw) is bytes and 1 <= len(new_state_raw) <= cust.MAX_STATE_BYTES, cust.ERR_QUOTA, "invalid new_state_raw")
        result = self._call("commit_state_transition", {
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
        })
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
    rpc_guard: tuple[int, str],
    _deadline: float,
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
    _remaining(_deadline)
    resp = custodian.fresh_read_extended(
        run_id=params["run_id"],
        peer_id=params["peer_id"],
        challenge=params["challenge"],
        from_seq=params["from_seq"],
        from_record_digest=params["from_record_digest"],
        max_steps=params["max_steps"],
        _rpc_guard=rpc_guard,
    )
    return {"response": resp}


def handle_lookup_request(
    custodian: cust.Custodian,
    binding: ClientRoleBinding,
    params: dict[str, Any],
    rpc_guard: tuple[int, str],
    _deadline: float,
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
    _remaining(_deadline)
    resp = custodian.lookup_request(
        run_id=params["run_id"],
        peer_id=params["peer_id"],
        request_id=params["request_id"],
        challenge=params["challenge"],
        _rpc_guard=rpc_guard,
    )
    return {"response": resp}


def handle_check_enrollment(
    custodian: cust.Custodian,
    binding: ClientRoleBinding,
    params: dict[str, Any],
    rpc_guard: tuple[int, str],
    _deadline: float,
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
    _remaining(_deadline)
    enr_digest = custodian.check_enrollment(run_id=params["run_id"], inventory=inv, _rpc_guard=rpc_guard)
    return {"enrollment_digest": enr_digest}


def handle_get_slot_state(
    custodian: cust.Custodian,
    binding: ClientRoleBinding,
    params: dict[str, Any],
    rpc_guard: tuple[int, str],
    _deadline: float,
) -> dict[str, Any]:
    require(params.keys() == {"run_id", "peer_id"}, ERR_RPC_SCHEMA, "invalid get_slot_state params")
    require(cust._is_hex64_nz(params["run_id"]), ERR_RPC_SCHEMA, "invalid run_id")
    require(type(params["peer_id"]) is str and c._NODE_ID_RE.fullmatch(params["peer_id"]) is not None, ERR_RPC_SCHEMA, "invalid peer_id")
    _authorize_scope(binding, "get_slot_state", params["run_id"], params["peer_id"])
    _remaining(_deadline)
    env, blob, seq, r_digest = custodian.get_slot_state(
        run_id=params["run_id"], peer_id=params["peer_id"], _rpc_guard=rpc_guard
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
    rpc_guard: tuple[int, str],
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
    rpc_guard: tuple[int, str],
    _deadline: float,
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
    _remaining(_deadline)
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
    max_concurrent: int = 8
    rate_limit_requests: int = 60
    rate_limit_window_s: float = 10.0
    allow_loopback_test: bool = False
    listener_state_dir: Path | None = None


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
    if code in (ERR_RPC_VERSION, ERR_RPC_SCHEMA, ERR_RPC_PROTOCOL, cust.ERR_SCOPE):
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
    """Default-disabled, non-root, foreground, bounded TLS 1.3 mTLS RPC server."""

    def __init__(self, config: CustodianRpcConfig) -> None:
        c.require_non_root()
        require(config.enabled is True, ERR_RPC_DISABLED, "custodian RPC listener is disabled by default")
        require(contract.is_strict_int(config.expected_generation, 1, c.MAX_GENERATION), cust.ERR_SCOPE, "invalid expected_generation")
        timeout_s = _check_timeout(config.request_timeout_s, "request_timeout_s")
        require(contract.is_strict_int(config.max_concurrent, 1, transport.MAX_CONCURRENT_LIMIT), cust.ERR_SCOPE, "invalid max_concurrent")
        require(contract.is_strict_int(config.rate_limit_requests, 1, 10_000), cust.ERR_SCOPE, "invalid rate_limit_requests")
        require(type(config.rate_limit_window_s) in (int, float) and 0.1 <= float(config.rate_limit_window_s) <= 3600.0,
                cust.ERR_SCOPE, "invalid rate_limit_window_s")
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

        # Validate custodian config, generation, verifier hash, key, and DB BEFORE binding.
        custodian = cust.Custodian(config.custodian_dir)
        with c.directory_lock(config.custodian_dir, shared=True):
            c_cfg, c_sha = custodian._load_config()
            require(c_cfg["enabled"] is True, cust.ERR_DISABLED, "custodian is disabled")
            require(c_cfg["generation"] == config.expected_generation, cust.ERR_CAS, "custodian generation mismatch")
            c.check_pinned_binary(c_cfg["verifier_bin"], c_cfg["verifier_sha256"], kind="verifier")
            custodian._load_key(c_cfg["custodian_pub_hex"])
            with custodian._db_tx() as db:
                cust._check_schema(db)
                cust._load_meta(db, c_cfg["custodian_pub_hex"])

        lease_ctx = None
        if config.listener_state_dir is not None:
            c._check_disjoint_paths([config.custodian_dir, config.listener_state_dir], "custodian and listener state")
            lease_ctx = c.directory_lock(config.listener_state_dir, timeout=0)
            lease_ctx.__enter__()
            try:
                marker_path = config.listener_state_dir / "managed"
                if marker_path.exists() or marker_path.is_symlink():
                    marker, _ = c.read_checked_file(marker_path, 64, secret=True, code="ERR_OP_IDENTITY")
                    require(marker == LISTENER_LEASE_MARKER, "ERR_OP_IDENTITY", "unmanaged listener_state_dir")
                else:
                    c.atomic_write_new_mode(marker_path, LISTENER_LEASE_MARKER, 0o600)
            except BaseException:
                lease_ctx.__exit__(None, None, None)
                raise

        ctx = _build_ssl_context("server", material)
        try:
            raw_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            raw_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            raw_sock.bind((material["host"], material["port"]))
            raw_sock.listen(min(config.max_concurrent * 2, 64))
        except OSError as exc:
            if lease_ctx is not None:
                lease_ctx.__exit__(None, None, None)
            raise OperatorError("ERR_OP_ENDPOINT", "custodian RPC bind failed") from exc

        self.config = config
        self._custodian = custodian
        self._rpc_guard = (config.expected_generation, c_sha)
        self._bindings = bindings
        self._client_ca_cert = material["client_ca_cert"]
        self._host = material["host"]
        self._request_timeout_s = timeout_s
        self._rate_limiter = transport._SlidingRateLimiter(config.rate_limit_requests, float(config.rate_limit_window_s))
        self._auth_fail_limiter = transport._SlidingRateLimiter(max(config.rate_limit_requests, 10), float(config.rate_limit_window_s))
        self._slots = threading.BoundedSemaphore(config.max_concurrent)
        self._stop_event = threading.Event()
        self._lease_ctx = lease_ctx
        self._ssl_ctx = ctx
        self._raw_sock = raw_sock
        self.server_address = raw_sock.getsockname()
        self._expected_host_header = f"{self._host}:{self.server_address[1]}"
        self.socket = self._ssl_ctx.wrap_socket(raw_sock, server_side=True, do_handshake_on_connect=False)

    def serve_forever(self, poll_interval: float = 0.2) -> None:
        self._stop_event.clear()
        self.socket.settimeout(poll_interval)
        while not self._stop_event.is_set():
            try:
                conn, _ = self.socket.accept()
            except TimeoutError:
                continue
            except OSError:
                if self._stop_event.is_set():
                    break
                continue
            self._dispatch(conn)

    def shutdown(self) -> None:
        self._stop_event.set()

    def server_close(self) -> None:
        self._stop_event.set()
        try:
            self.socket.close()
        except OSError:
            pass
        if self._lease_ctx is not None:
            ctx = self._lease_ctx
            self._lease_ctx = None
            ctx.__exit__(None, None, None)

    def _safe_close(self, conn: socket.socket) -> None:
        try:
            conn.close()
        except OSError:
            pass

    def _dispatch(self, conn: ssl.SSLSocket) -> None:
        if not self._slots.acquire(blocking=False):
            self._safe_close(conn)
            return
        try:
            thread = threading.Thread(target=self._handle_connection, args=(conn,), daemon=True)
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
        op: str | None = None,
        *,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        body = cust._canon({"error": code, "ok": False, "op": op, "version": RPC_VERSION})
        transport._send_all_deadline(conn, _format_rpc_response(status, body, extra_headers=extra_headers), deadline)

    def _handle_connection(self, conn: ssl.SSLSocket) -> None:
        deadline = time.monotonic() + self._request_timeout_s
        op: str | None = None
        try:
            conn.settimeout(_remaining(deadline))
            conn.do_handshake()
            if conn.version() != "TLSv1.3":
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
            if handler is None:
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
            cl_headers = headers.get("content-length", [])
            if len(cl_headers) != 1 or _DIGITS_RE.fullmatch(cl_headers[0]) is None:
                self._send_error(conn, deadline, 400, ERR_RPC_PROTOCOL, op=op)
                return
            req_len = int(cl_headers[0])
            if req_len < 1 or req_len > MAX_REQ_BYTES[op]:
                self._send_error(conn, deadline, 413, ERR_RPC_SIZE, op=op)
                return

            body = reader.read_exact(req_len, max_bytes=MAX_REQ_BYTES[op])
            envelope = _parse_canonical_json(body, max_bytes=MAX_REQ_BYTES[op], code=ERR_RPC_SCHEMA)
            if envelope.keys() != _REQ_ENVELOPE_KEYS:
                self._send_error(conn, deadline, 400, ERR_RPC_SCHEMA, op=op)
                return
            if envelope["version"] != RPC_VERSION:
                self._send_error(conn, deadline, 400, ERR_RPC_VERSION, op=op)
                return
            if envelope["op"] != op or type(envelope["params"]) is not dict:
                self._send_error(conn, deadline, 400, ERR_RPC_SCHEMA, op=op)
                return

            result = handler(self._custodian, binding, envelope["params"], self._rpc_guard, deadline)
            resp_body = cust._canon({"ok": True, "op": op, "result": result, "version": RPC_VERSION})
            require(len(resp_body) <= MAX_RESP_BYTES[op], ERR_RPC_SIZE, "response exceeds byte bound")
            _remaining(deadline)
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
            self._safe_close(conn)
            self._slots.release()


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
        srv.shutdown()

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
