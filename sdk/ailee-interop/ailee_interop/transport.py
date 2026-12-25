"""mTLS 1.3 transport (0-RTT disabled), SPKI pinning, pre-auth bounds, and monotonic deadlines."""
from __future__ import annotations

from dataclasses import dataclass, field
import datetime
import ipaddress
import os
from pathlib import Path
import socket
import ssl
import threading
import time
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from ailee_interop.cbor import (
    MAX_FRAME_BYTES,
    WireParseError,
    decode_cbor,
    encode_cbor,
    frame_decode_length,
    frame_encode,
)
from ailee_interop.crypto import (
    ED25519_PUB_BYTES,
    MLDSA65_PUB_BYTES,
    PROFILE_AILEE_COSE,
    PROFILE_VCP_NATIVE,
    assert_raw_keys_distinct,
    decode_hex,
    sha256_hex,
    verify_ailee_cose_pair,
    verify_vcp_hybrid_bundle,
)

WIRE_SCHEMA = "ailee-42a-wire-frame-v1"
PROTOCOL_VERSION_42A = "ailee-vcp-wire/42a-v1"
PROTOCOL_VERSION_42B = "ailee-vcp-wire/42b-v1"
PROTOCOL_VERSION_42D = "ailee-vcp-wire/42d-v1"
SUPPORTED_WIRE_VERSIONS = (
    PROTOCOL_VERSION_42A,
    PROTOCOL_VERSION_42B,
    PROTOCOL_VERSION_42D,
)
PRE_AUTH_TIMEOUT_S = 2.0
MAX_CONCURRENT_CONNECTIONS = 8
MAX_INFLIGHT_FRAMES = 16


@dataclass(frozen=True)
class MonotonicDeadline:
    """Local CLOCK_MONOTONIC deadline strictly independent of peer wall clocks."""

    deadline_ns: int
    started_ns: int

    @classmethod
    def from_ms(cls, budget_ms: int) -> "MonotonicDeadline":
        if budget_ms <= 0:
            raise ValueError("deadline budget_ms must be positive")
        now = time.monotonic_ns()
        return cls(deadline_ns=now + int(budget_ms) * 1_000_000, started_ns=now)

    @classmethod
    def from_seconds(cls, budget_s: float) -> "MonotonicDeadline":
        if budget_s <= 0:
            raise ValueError("deadline budget_s must be positive")
        now = time.monotonic_ns()
        return cls(deadline_ns=now + int(budget_s * 1_000_000_000), started_ns=now)

    def expired(self) -> bool:
        return time.monotonic_ns() > self.deadline_ns

    def remaining_s(self) -> float:
        rem = (self.deadline_ns - time.monotonic_ns()) / 1_000_000_000.0
        return max(0.0, rem)

    def elapsed_ms(self) -> float:
        return round((time.monotonic_ns() - self.started_ns) / 1_000_000.0, 3)


@dataclass
class PreAuthMetrics:
    """Thread-safe transport & pre-auth crypto-accounting counters."""

    tls_handshake_rejections: int = 0
    allowlist_rejections: int = 0
    pre_auth_rejections: int = 0
    crypto_verifications: int = 0
    crypto_rejections: int = 0
    accepted_frames: int = 0
    last_error_code: str | None = None
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def bump(self, field_name: str, *, error_code: str | None = None) -> int:
        with self._lock:
            val = getattr(self, field_name) + 1
            setattr(self, field_name, val)
            if error_code is not None:
                self.last_error_code = error_code
            return val

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "tls_handshake_rejections": self.tls_handshake_rejections,
                "allowlist_rejections": self.allowlist_rejections,
                "pre_auth_rejections": self.pre_auth_rejections,
                "crypto_verifications": self.crypto_verifications,
                "crypto_rejections": self.crypto_rejections,
                "accepted_frames": self.accepted_frames,
                "last_error_code": self.last_error_code,
            }


def cert_spki_sha256(der_bytes: bytes) -> tuple[str, str]:
    """Return (spki_sha256_hex, cert_sha256_hex) for a DER X.509 certificate."""
    cert = x509.load_der_x509_certificate(der_bytes)
    spki = cert.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return sha256_hex(spki), sha256_hex(der_bytes)


def generate_mtls_identity(
    out_dir: str | Path,
    name: str,
    *,
    common_name: str,
    san_ips: tuple[str, ...] = ("127.0.0.1",),
    san_dns: tuple[str, ...] = ("localhost",),
    ca_cert_path: str | Path | None = None,
    ca_key_path: str | Path | None = None,
    is_ca: bool = False,
    validity_days: int = 3650,
    serial: int | None = None,
) -> dict[str, str]:
    """Generate a P-256 ECDSA X.509 certificate/keypair for mTLS 1.3 and compute SPKI SHA-256."""
    dest = Path(out_dir)
    dest.mkdir(parents=True, exist_ok=True)
    priv = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])

    if is_ca or ca_cert_path is None or ca_key_path is None:
        issuer_name = subject
        issuer_key = priv
    else:
        ca_cert = x509.load_pem_x509_certificate(Path(ca_cert_path).read_bytes())
        ca_key = serialization.load_pem_private_key(Path(ca_key_path).read_bytes(), password=None)
        issuer_name = ca_cert.subject
        issuer_key = ca_key

    cert_serial = serial if serial is not None else int.from_bytes(os.urandom(8), "big")
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_name)
        .public_key(priv.public_key())
        .serial_number(cert_serial)
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=validity_days))
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
    )
    if not is_ca:
        sans: list[x509.GeneralName] = [x509.DNSName(d) for d in san_dns]
        sans.extend(x509.IPAddress(ipaddress.ip_address(ip)) for ip in san_ips)
        builder = builder.add_extension(x509.SubjectAlternativeName(sans), critical=False)
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH, ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
    cert = builder.sign(issuer_key, hashes.SHA256())

    crt_path = dest / f"{name}.crt.pem"
    key_path = dest / f"{name}.key.pem"
    crt_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(
            fd,
            priv.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ),
        )
        os.fsync(fd)
    finally:
        os.close(fd)

    spki_sha, cert_sha = cert_spki_sha256(cert.public_bytes(serialization.Encoding.DER))
    return {
        "cert_path": str(crt_path),
        "key_path": str(key_path),
        "spki_sha256": spki_sha,
        "cert_sha256": cert_sha,
    }


def build_tls_context(*, server: bool, cert_file: str | Path, key_file: str | Path, ca_file: str | Path) -> ssl.SSLContext:
    """Build strict TLS 1.3-only mutual-TLS SSLContext with 0-RTT and session tickets disabled."""
    purpose = ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT
    ctx = ssl.SSLContext(purpose)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = False
    ctx.options |= ssl.OP_NO_TICKET
    if server:
        ctx.num_tickets = 0
    ctx.load_verify_locations(cafile=str(ca_file))
    ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
    return ctx


def transport_policy_snapshot(ctx: ssl.SSLContext) -> dict[str, Any]:
    """Return verifiable TLS 1.3 and zero-0RTT attributes."""
    stats = ctx.session_stats() if hasattr(ctx, "session_stats") else {}
    return {
        "tls_min_version": ctx.minimum_version.name,
        "tls_max_version": ctx.maximum_version.name,
        "verify_mode": ctx.verify_mode.name,
        "no_ticket_option": bool(ctx.options & ssl.OP_NO_TICKET),
        "num_tickets": ctx.num_tickets if ctx.protocol == ssl.PROTOCOL_TLS_SERVER else 0,
        "max_early_data_size": 0,
        "session_hits": int(stats.get("hits", 0)),
    }


def _collect_allowlist_entries(allowlist: dict[str, Any]) -> list[dict[str, Any]]:
    schema = allowlist.get("schema")
    if schema == "ailee-42a-allowlist-v1":
        peers = allowlist.get("peers")
        if type(peers) is not dict or len(peers) < 2:
            raise ValueError("ERR_ALLOWLIST_PEERS")
        entries = list(peers.values())
        sec = allowlist.get("secondary_peers")
        if isinstance(sec, dict):
            entries.extend(sec.values())
        return entries
    if schema == "ailee-42d-allowlist-v1":
        entries = []
        ek = allowlist.get("epoch_keys")
        if type(ek) is not dict or not ek:
            raise ValueError("ERR_ALLOWLIST_PEERS")
        entries.extend(ek.values())
        for k in ("executor", "fenced_standby"):
            if isinstance(allowlist.get(k), dict):
                entries.append(allowlist[k])
        return entries
    raise ValueError("ERR_ALLOWLIST_SCHEMA")


def validate_allowlist(allowlist: dict[str, Any]) -> bool:
    """Validate static allowlist structure, key lengths (32B/1952B), and raw-key/SPKI distinctness."""
    entries = _collect_allowlist_entries(allowlist)
    for entry in entries:
        ver = entry.get("protocol_version")
        if ver is not None and ver not in SUPPORTED_WIRE_VERSIONS:
            raise ValueError(f"ERR_ALLOWLIST_VERSION: {entry.get('node_id')}")
        ed_raw = decode_hex(entry["ed25519_pub_hex"])
        pq_raw = decode_hex(entry["mldsa65_pub_hex"])
        if len(ed_raw) != ED25519_PUB_BYTES or len(pq_raw) != MLDSA65_PUB_BYTES:
            raise ValueError(f"ERR_ALLOWLIST_KEY_LEN: {entry.get('node_id')}")
        decode_hex(entry["tls_spki_sha256"], expected_bytes=32)
        decode_hex(entry["tls_cert_sha256"], expected_bytes=32)
    assert_raw_keys_distinct(entries)
    return True


def verify_peer_cert_pin(
    tls_sock: ssl.SSLSocket,
    allowlist: dict[str, Any],
    *,
    expected_node_id: str | None = None,
) -> tuple[str, str, str]:
    """Verify completed TLS 1.3 non-reused handshake and match peer cert SPKI against allowlist."""
    if tls_sock.version() != "TLSv1.3":
        raise ValueError(f"ERR_TLS_VERSION_DOWNGRADE: {tls_sock.version()}")
    if getattr(tls_sock, "session_reused", False):
        raise ValueError("ERR_UNEXPECTED_TLS_SESSION_REUSE")
    der = tls_sock.getpeercert(binary_form=True)
    if not der:
        raise ValueError("ERR_TLS_NO_PEER_CERT")
    spki_sha, cert_sha = cert_spki_sha256(der)
    for entry in _collect_allowlist_entries(allowlist):
        nid = entry.get("node_id")
        if expected_node_id is not None and nid != expected_node_id:
            continue
        if entry.get("tls_spki_sha256") == spki_sha and entry.get("tls_cert_sha256") == cert_sha:
            return str(nid), spki_sha, cert_sha
    raise ValueError("ERR_PEER_NOT_ALLOWLISTED")


def recv_exact(sock: socket.socket, n: int, *, deadline: MonotonicDeadline | None = None) -> bytes:
    """Read exact byte count from socket enforcing optional local CLOCK_MONOTONIC deadline."""
    buf = bytearray()
    while len(buf) < n:
        if deadline is not None:
            rem = deadline.remaining_s()
            if rem <= 0.0:
                raise WireParseError("ERR_FRAME_READ", "pre-auth monotonic deadline exceeded")
            sock.settimeout(rem)
        try:
            chunk = sock.recv(n - len(buf))
        except (TimeoutError, socket.timeout) as exc:
            raise WireParseError("ERR_FRAME_READ", "pre-auth socket read timeout") from exc
        if not chunk:
            raise EOFError("connection closed before frame complete")
        buf.extend(chunk)
    return bytes(buf)


def read_wire_frame(
    sock: socket.socket,
    *,
    timeout_s: float = PRE_AUTH_TIMEOUT_S,
    deadline: MonotonicDeadline | None = None,
) -> tuple[bytes, dict[str, Any]]:
    """Read 4-byte u32be frame enforcing local monotonic deadline, MAX_FRAME_BYTES, and strict CBOR."""
    dl = deadline if deadline is not None else MonotonicDeadline.from_seconds(timeout_s)
    header = recv_exact(sock, 4, deadline=dl)
    length = frame_decode_length(header)
    body = recv_exact(sock, length, deadline=dl)
    envelope = decode_cbor(body)
    if type(envelope) is not dict:
        raise WireParseError("ERR_ENVELOPE_SHAPE", "wire frame must decode to CBOR map")
    return header + body, envelope


def write_wire_frame(sock: socket.socket, envelope_obj: dict[str, Any]) -> bytes:
    """Encode envelope as strict deterministic CBOR with 4-byte u32be frame header and send all bytes."""
    raw_cbor = encode_cbor(envelope_obj)
    framed = frame_encode(raw_cbor)
    sock.sendall(framed)
    return framed


def connect_mtls(
    host: str,
    port: int,
    *,
    allowlist: dict[str, Any],
    cert_file: str | Path,
    key_file: str | Path,
    ca_file: str | Path,
    expected_node_id: str | None = None,
    timeout_s: float = PRE_AUTH_TIMEOUT_S,
) -> tuple[ssl.SSLSocket, tuple[str, str, str]]:
    """Open an authenticated mTLS 1.3 connection (0-RTT disabled) and pin peer SPKI SHA-256."""
    validate_allowlist(allowlist)
    ctx = build_tls_context(server=False, cert_file=cert_file, key_file=key_file, ca_file=ca_file)
    raw_sock = socket.create_connection((host, int(port)), timeout=timeout_s)
    tls_sock = ctx.wrap_socket(raw_sock, server_hostname="localhost", do_handshake_on_connect=False)
    try:
        tls_sock.do_handshake()
        pin = verify_peer_cert_pin(tls_sock, allowlist, expected_node_id=expected_node_id)
        return tls_sock, pin
    except BaseException:
        tls_sock.close()
        raise


def _lookup_peer_entry(allowlist: dict[str, Any], node_id: str | None, spki_sha: str | None) -> dict[str, Any] | None:
    for entry in _collect_allowlist_entries(allowlist):
        if node_id is not None and entry.get("node_id") != node_id:
            continue
        if spki_sha is not None and entry.get("tls_spki_sha256") != spki_sha:
            continue
        return entry
    return None


_KIND_BY_MSG_AND_VER = {
    (PROTOCOL_VERSION_42A, "NodeHello"): "ailee-42a-hello-v1",
    (PROTOCOL_VERSION_42A, "GrantEnvelopePreview"): "ailee-42a-preview-v1",
    (PROTOCOL_VERSION_42B, "NodeHello"): "ailee-42b-hello-v1",
    (PROTOCOL_VERSION_42B, "DispatchGrant"): "ailee-42b-dispatch-v1",
    (PROTOCOL_VERSION_42B, "StatusQuery"): "ailee-42b-status-query-v1",
    (PROTOCOL_VERSION_42D, "NodeHello"): "ailee-42d-hello-v1",
    (PROTOCOL_VERSION_42D, "DispatchGrant"): "ailee-42d-dispatch-v1",
    (PROTOCOL_VERSION_42D, "StatusQuery"): "ailee-42d-status-query-v1",
}


def verify_wire_frame_message(
    framed_bytes: bytes,
    *,
    allowlist: dict[str, Any],
    expected_protocol_version: str | None = None,
    peer_node_id: str | None = None,
    peer_spki_sha256: str | None = None,
    expected_receiver_id: str | None = None,
    min_epoch: int = 1,
    metrics: PreAuthMetrics | None = None,
    now: int | None = None,
) -> dict[str, Any]:
    """Validate framing, strict CBOR, envelope, anti-downgrade, identity bindings, and hybrid signatures.

    Strictly enforces all pre-auth bounds prior to incrementing metrics.crypto_verifications.
    """
    validate_allowlist(allowlist)

    try:
        if len(framed_bytes) < 4:
            raise WireParseError("ERR_FRAME_HEADER_TRUNCATED", "wire frame shorter than 4-byte header")
        expected_len = frame_decode_length(framed_bytes[:4])
        body = framed_bytes[4:]
        if len(body) != expected_len:
            raise WireParseError("ERR_FRAME_LENGTH_MISMATCH", f"body len {len(body)} != {expected_len}")
        outer = decode_cbor(body)
        if type(outer) is not dict:
            raise WireParseError("ERR_ENVELOPE_SHAPE", "outer wire frame must be CBOR map")

        if outer.get("msg_type") == "WireReject" and outer.get("pre_auth") is True:
            expected_rej = {"authority_granted", "detail", "error_code", "msg_type", "pre_auth", "protocol_version", "wire_schema"}
            if set(outer) == expected_rej:
                if outer.get("authority_granted") is not False:
                    raise WireParseError("ERR_AUTHORITY_BOUNDARY", "WireReject must have authority_granted=false")
                if metrics:
                    metrics.bump("pre_auth_rejections", error_code=str(outer["error_code"]))
                return {"verified": False, "pre_auth_reject": True, "outer": outer, "payload": None}

        expected_outer = {"auth", "msg_type", "payload_cbor", "profile_id", "protocol_version", "wire_schema"}
        if set(outer) != expected_outer:
            raise WireParseError("ERR_ENVELOPE_SHAPE", "invalid outer envelope keys")
        if outer["wire_schema"] != WIRE_SCHEMA:
            raise WireParseError("ERR_WIRE_SCHEMA", f"unexpected wire_schema {outer['wire_schema']}")
        ver = outer["protocol_version"]
        if ver not in SUPPORTED_WIRE_VERSIONS:
            raise WireParseError("ERR_VERSION_MISMATCH", f"unsupported protocol_version {ver}")
        if expected_protocol_version is not None and ver != expected_protocol_version:
            raise WireParseError("ERR_VERSION_MISMATCH", f"expected {expected_protocol_version}, got {ver}")
        prof = outer["profile_id"]
        if prof not in (PROFILE_AILEE_COSE, PROFILE_VCP_NATIVE):
            raise WireParseError("ERR_PROFILE_MISMATCH", f"unsupported profile_id {prof}")
        if type(outer["payload_cbor"]) is not bytes:
            raise WireParseError("ERR_PAYLOAD_TYPE", "payload_cbor must be raw bytes")

        payload = decode_cbor(outer["payload_cbor"], allow_tag18=False)
        if type(payload) is not dict:
            raise WireParseError("ERR_PAYLOAD_SHAPE", "payload_cbor must decode to CBOR map")
        if payload.get("protocol_version") != ver or payload.get("profile_id") != prof:
            raise WireParseError("ERR_DOWNGRADE_OR_PROFILE_MISMATCH", "signed payload version/profile mismatch")
        if payload.get("msg_type") != outer["msg_type"]:
            raise WireParseError("ERR_MSG_TYPE_SPLICE", "signed msg_type differs from outer")

        if (
            outer.get("msg_type") == "WireReject"
            and payload.get("pre_auth") is True
            and outer.get("auth") == {"kind": "none"}
        ):
            if payload.get("authority_granted") is not False:
                raise WireParseError("ERR_AUTHORITY_BOUNDARY", "WireReject must have authority_granted=false")
            if metrics:
                metrics.bump("pre_auth_rejections", error_code=str(payload.get("error_code", "PRE_AUTH_REJECT")))
            return {"verified": False, "pre_auth_reject": True, "outer": outer, "payload": payload}

        sender_id = payload.get("sender_node_id")
        sender_spki = payload.get("sender_tls_spki_sha256")
        if peer_node_id is not None and sender_id != peer_node_id:
            raise WireParseError("ERR_SENDER_NODE_ID_MISMATCH", "sender_node_id != verified mTLS peer")
        if expected_receiver_id is not None and payload.get("receiver_node_id") != expected_receiver_id:
            raise WireParseError("ERR_RECEIVER_NODE_ID_MISMATCH", "receiver_node_id mismatch")
        if peer_spki_sha256 is not None and sender_spki != peer_spki_sha256:
            raise WireParseError("ERR_TLS_SPKI_BINDING_MISMATCH", "sender_tls_spki_sha256 != verified SPKI")

        epoch = payload.get("epoch")
        if type(epoch) is not int or epoch < 1:
            raise WireParseError("ERR_EPOCH_SHAPE", "epoch must be integer >= 1")
        if epoch < min_epoch:
            raise WireParseError("ERR_STALE_EPOCH", f"epoch {epoch} < min_epoch {min_epoch}")
        nonce = payload.get("nonce")
        if type(nonce) is not str or len(nonce) == 0:
            raise WireParseError("ERR_NONCE_SHAPE", "invalid nonce")

        auth = outer["auth"]
        if type(auth) is not dict:
            raise WireParseError("ERR_AUTH_SHAPE", "auth must be CBOR map")
        if prof == PROFILE_AILEE_COSE:
            if set(auth) != {"kind", "pair"} or auth.get("kind") != "cose_pair_v1":
                raise WireParseError("ERR_AUTH_SHAPE", "invalid cose_pair_v1 auth container")
            pair = auth["pair"]
            if type(pair) is not list or len(pair) != 2 or not all(type(x) is bytes and len(x) > 0 for x in pair):
                raise WireParseError("ERR_HYBRID_PAIR_INCOMPLETE", "both Ed25519 and ML-DSA-65 envelopes required")
        else:
            if set(auth) != {"bundle", "kind"} or auth.get("kind") != "vcp_hybrid_v1" or type(auth.get("bundle")) is not dict:
                raise WireParseError("ERR_AUTH_SHAPE", "invalid vcp_hybrid_v1 auth container")

        signer_entry = _lookup_peer_entry(allowlist, sender_id, sender_spki)
        if signer_entry is None:
            raise WireParseError("ERR_PEER_NOT_ALLOWLISTED", "sender not in allowlist")
    except WireParseError as exc:
        if metrics:
            metrics.bump("pre_auth_rejections", error_code=exc.code)
        raise

    # Signature verification begins ONLY after all pre-auth bounds and structural checks pass.
    if metrics:
        metrics.bump("crypto_verifications")

    ed_pub = decode_hex(signer_entry["ed25519_pub_hex"], expected_bytes=ED25519_PUB_BYTES)
    pq_pub = decode_hex(signer_entry["mldsa65_pub_hex"], expected_bytes=MLDSA65_PUB_BYTES)

    if prof == PROFILE_AILEE_COSE:
        kind = _KIND_BY_MSG_AND_VER.get((ver, outer["msg_type"]), f"ailee-wire-{outer['msg_type'].lower()}-v1")
        sig_ok = verify_ailee_cose_pair(
            auth["pair"],
            ed_pub,
            pq_pub,
            outer["payload_cbor"],
            role_name="issuer",
            epoch=epoch,
            kind=kind,
            content_type="application/cbor",
            require_empty_uh=True,
        )
    else:
        sig_ok = verify_vcp_hybrid_bundle(
            auth["bundle"],
            outer["payload_cbor"],
            ed_pub,
            pq_pub,
            epoch,
            now=now,
        )

    if not sig_ok:
        if metrics:
            metrics.bump("crypto_rejections", error_code="ERR_SIGNATURE_INVALID")
        raise WireParseError("ERR_SIGNATURE_INVALID", "dual-profile signature verification failed")

    if metrics:
        metrics.bump("accepted_frames")
    return {
        "verified": True,
        "pre_auth_reject": False,
        "protocol_version": ver,
        "profile_id": prof,
        "msg_type": outer["msg_type"],
        "sender_node_id": sender_id,
        "epoch": epoch,
        "outer": outer,
        "payload": payload,
    }
